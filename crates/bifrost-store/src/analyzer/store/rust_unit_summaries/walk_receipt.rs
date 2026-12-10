//! Sealed walk evidence for a Rust unit summary.
//!
//! A fresh derivation records how its module walk reached every file, which
//! path questions it asked and their answers, and the dependency and dropped
//! edge inputs of the legacy topology digest. The rows hold only portable
//! values: content OIDs, surface ordinals and workspace paths, never a dense
//! ID. The publication transaction stages them; the summary writer writes the
//! child rows and inserts the receipt last. A summary without a receipt has no
//! witness, so a reader reports it Unavailable rather than empty.
use super::*;

/// The evidence of one attempt, with every value already portable.
pub(in crate::analyzer::store) struct WalkEvidence {
    pub manifest_path: String,
    pub root_path: String,
    pub compile_role: &'static str,
    pub target_triple: Option<String>,
    pub raw_inventory_complete: bool,
    pub broad_target_complete: bool,
    pub inventory_error: Option<String>,
    /// In legacy walk order; the index is the walk ordinal.
    pub rows: Vec<WalkRowEvidence>,
    /// In placement order; the index is the placement ordinal.
    pub occurrences: Vec<OccurrenceEvidence>,
    /// One module scope for each occurrence whose source has a blob.
    pub module_scopes: Vec<ScopeEvidence>,
    /// In question order; the index is the question ordinal.
    pub questions: Vec<QuestionEvidence>,
    pub dependencies: Vec<DependencyEvidence>,
    pub dropped_edges: Vec<DroppedEdgeEvidence>,
    /// The placement ordinals of each member's occurrences, by module path
    /// and file. Not recorded: it attaches the exporter's enum census.
    pub member_placements: BTreeMap<(String, String), Vec<i64>>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(in crate::analyzer::store) struct WalkRowEvidence {
    pub module_path: String,
    pub rel_path: Option<String>,
    pub parent_module_path: Option<String>,
    pub placement: String,
    pub activation: i64,
    pub frontier: bool,
    pub depth_capped: bool,
    /// The inline module's scope in the surface's module-scope space.
    pub scope_surface_ordinal: Option<i64>,
    pub source_oid: Option<String>,
    pub parse_variant: Option<Vec<u8>>,
    pub attachment: &'static str,
    pub mount_oid: Option<String>,
    pub mount_start: Option<i64>,
    pub multiplicity: i64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(in crate::analyzer::store) struct OccurrenceEvidence {
    pub walk_ordinal: i64,
    pub parent_placement_ordinal: Option<i64>,
    pub rel_path: Option<String>,
    pub path_role: &'static str,
    pub source_site_kind: &'static str,
    pub declaring_path: Option<String>,
    pub declaring_role: Option<&'static str>,
    /// The declaration (module) or invocation (`include!`) surface ordinal in
    /// the declaring source.
    pub source_site_surface_ordinal: Option<i64>,
    pub depth: i64,
    pub activation: i64,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(in crate::analyzer::store) struct ScopeKey {
    pub rel_path: String,
    pub source_role: &'static str,
    pub placement_ordinal: i64,
    pub scope_ordinal: i64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(in crate::analyzer::store) struct ScopeEvidence {
    pub key: ScopeKey,
    pub scope_kind: &'static str,
    pub source_oid: String,
    pub parse_variant: Vec<u8>,
    pub scope_surface_ordinal: Option<i64>,
    pub parent: Option<ScopeKey>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(in crate::analyzer::store) struct QuestionEvidence {
    pub phase: &'static str,
    pub kind: &'static str,
    pub key: String,
    pub placement_ordinal: Option<i64>,
    pub classification: &'static str,
    /// The complete recorded bucket of a fold question, in byte order.
    pub results: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(in crate::analyzer::store) struct DependencyEvidence {
    pub extern_name: String,
    pub kind: &'static str,
    pub assigned_key: Option<[u8; 32]>,
    pub availability: &'static str,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(in crate::analyzer::store) struct DroppedEdgeEvidence {
    pub from_manifest: String,
    pub to_manifest: String,
    pub extern_name: String,
}

/// Why an attempt records no evidence. Each leaves the summary without a
/// receipt, which a reader reports Unavailable.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::analyzer::store) enum WalkEvidenceRefusal {
    /// An `include!` edge without its invocation occurrence has no portable
    /// site key.
    NullInvocationOccurrence,
    /// A dense declaration, invocation or scope has no surface ordinal.
    MissingSurfaceMapping,
    /// The configuration names no single build.
    CompileContextUnavailable,
    /// The walk reached more occurrences than one pass keeps
    /// (`WALK_OCCURRENCE_LIMIT`), as nested `include!`s can.
    OccurrenceLimit,
    /// The path questions' fold buckets would record more result rows than
    /// one receipt holds (`QUESTION_RESULT_LIMIT`).
    ResultLimit,
    /// The member files' enums, repeated under every placement of their
    /// file, would record more scopes than one receipt holds
    /// (`ENUM_SCOPE_LIMIT`).
    EnumScopeLimit,
}

fn text(hash: &mut CanonicalHasher, name: &str, value: Option<&str>) {
    match value {
        Some(value) => hash.field(name, value.as_bytes()),
        None => hash.field("absent", name.as_bytes()),
    }
}

fn integer(hash: &mut CanonicalHasher, name: &str, value: Option<i64>) {
    match value {
        Some(value) => hash.field(name, &value.to_le_bytes()),
        None => hash.field("absent", name.as_bytes()),
    }
}

fn flag(hash: &mut CanonicalHasher, name: &str, value: bool) {
    hash.field(name, &[u8::from(value)]);
}

fn walk_digest(rows: &[WalkRowEvidence]) -> [u8; 32] {
    let mut hash = CanonicalHasher::new(b"rust-summary-walk-walk:v1");
    hash.sequence("rows", rows, |hash, row| {
        hash.field("module-path", row.module_path.as_bytes());
        text(hash, "rel-path", row.rel_path.as_deref());
        text(
            hash,
            "parent-module-path",
            row.parent_module_path.as_deref(),
        );
        hash.field("placement", row.placement.as_bytes());
        integer(hash, "activation", Some(row.activation));
        flag(hash, "frontier", row.frontier);
        flag(hash, "depth-capped", row.depth_capped);
        integer(hash, "scope-surface-ordinal", row.scope_surface_ordinal);
        text(hash, "source-oid", row.source_oid.as_deref());
        match &row.parse_variant {
            Some(variant) => hash.field("parse-variant", variant),
            None => hash.field("absent", b"parse-variant"),
        }
        hash.field("attachment", row.attachment.as_bytes());
        text(hash, "mount-oid", row.mount_oid.as_deref());
        integer(hash, "mount-start", row.mount_start);
        integer(hash, "multiplicity", Some(row.multiplicity));
    });
    hash.finish()
}

fn occurrence_digest(occurrences: &[OccurrenceEvidence]) -> [u8; 32] {
    let mut hash = CanonicalHasher::new(b"rust-summary-walk-occurrence:v1");
    hash.sequence("occurrences", occurrences, |hash, occurrence| {
        integer(hash, "walk-ordinal", Some(occurrence.walk_ordinal));
        integer(hash, "parent", occurrence.parent_placement_ordinal);
        text(hash, "rel-path", occurrence.rel_path.as_deref());
        hash.field("path-role", occurrence.path_role.as_bytes());
        hash.field("site-kind", occurrence.source_site_kind.as_bytes());
        text(hash, "declaring-path", occurrence.declaring_path.as_deref());
        text(hash, "declaring-role", occurrence.declaring_role);
        integer(hash, "site", occurrence.source_site_surface_ordinal);
        integer(hash, "depth", Some(occurrence.depth));
        integer(hash, "activation", Some(occurrence.activation));
    });
    hash.finish()
}

/// Scopes are hashed in primary-key order, whatever order the caller holds.
fn scope_digest(domain: &[u8], scopes: &[ScopeEvidence]) -> [u8; 32] {
    let mut sorted: Vec<&ScopeEvidence> = scopes.iter().collect();
    sorted.sort_by(|left, right| left.key.cmp(&right.key));
    let mut hash = CanonicalHasher::new(domain);
    hash.sequence("scopes", &sorted, |hash, scope| {
        let key = |hash: &mut CanonicalHasher, prefix: &str, key: Option<&ScopeKey>| match key {
            Some(key) => {
                hash.field(prefix, b"present");
                hash.field("rel-path", key.rel_path.as_bytes());
                hash.field("source-role", key.source_role.as_bytes());
                integer(hash, "placement", Some(key.placement_ordinal));
                integer(hash, "scope", Some(key.scope_ordinal));
            }
            None => hash.field("absent", prefix.as_bytes()),
        };
        key(hash, "key", Some(&scope.key));
        hash.field("scope-kind", scope.scope_kind.as_bytes());
        hash.field("source-oid", scope.source_oid.as_bytes());
        hash.field("parse-variant", &scope.parse_variant);
        integer(hash, "scope-surface-ordinal", scope.scope_surface_ordinal);
        key(hash, "parent", scope.parent.as_ref());
    });
    hash.finish()
}

fn question_digest(questions: &[QuestionEvidence]) -> [u8; 32] {
    let mut hash = CanonicalHasher::new(b"rust-summary-walk-question:v1");
    hash.sequence("questions", questions, |hash, question| {
        hash.field("phase", question.phase.as_bytes());
        hash.field("kind", question.kind.as_bytes());
        hash.field("key", question.key.as_bytes());
        integer(hash, "placement", question.placement_ordinal);
        hash.field("classification", question.classification.as_bytes());
        hash.sequence("results", &question.results, |hash, path| {
            hash.field("exact-path", path.as_bytes());
        });
    });
    hash.finish()
}

fn dependency_digest(dependencies: &[DependencyEvidence]) -> [u8; 32] {
    let mut hash = CanonicalHasher::new(b"rust-summary-walk-dependency:v1");
    hash.sequence("dependencies", dependencies, |hash, dependency| {
        hash.field("extern-name", dependency.extern_name.as_bytes());
        hash.field("kind", dependency.kind.as_bytes());
        match &dependency.assigned_key {
            Some(key) => hash.field("assigned-key", key),
            None => hash.field("absent", b"assigned-key"),
        }
        hash.field("availability", dependency.availability.as_bytes());
    });
    hash.finish()
}

fn dropped_edge_digest(edges: &[DroppedEdgeEvidence]) -> [u8; 32] {
    let mut hash = CanonicalHasher::new(b"rust-summary-walk-dropped-edge:v1");
    hash.sequence("edges", edges, |hash, edge| {
        hash.field("from", edge.from_manifest.as_bytes());
        hash.field("to", edge.to_manifest.as_bytes());
        hash.field("extern-name", edge.extern_name.as_bytes());
    });
    hash.finish()
}

/// The receipt's scalar columns, in column order.
#[derive(Debug, PartialEq, Eq)]
struct ReceiptScalars {
    analysis_epoch: String,
    manifest_path: String,
    configuration_directory: String,
    root_path: String,
    compile_role: String,
    target_triple: Option<String>,
    raw_inventory_complete: bool,
    broad_target_complete: bool,
    inventory_error: Option<String>,
}

/// The receipt's counts and family digests, in column order.
#[derive(Debug, PartialEq, Eq)]
struct ReceiptFamilies {
    walk_count: i64,
    occurrence_count: i64,
    scope_count: i64,
    question_count: i64,
    result_count: i64,
    dependency_count: i64,
    dropped_edge_count: i64,
    walk_digest: [u8; 32],
    occurrence_digest: [u8; 32],
    module_scope_digest: [u8; 32],
    enum_scope_digest: [u8; 32],
    question_digest: [u8; 32],
    dependency_digest: [u8; 32],
    dropped_edge_digest: [u8; 32],
}

const FORMAT_VERSION: i64 = 1;

/// Seal one attempt's walk witness: its analysis epoch, paths, inventory
/// result and seven family digests. The compile provenance (`compile_role`
/// and `target_triple`) is deliberately not sealed. The summary's topology
/// already binds the effective cfg, and equivalent spellings of one build
/// (no `build.target` and an explicit host triple, or two triples whose
/// target cfg atoms agree) reuse one summary and walk the same evidence.
/// Sealing the spelling would make the second attempt a second witness for
/// that summary (#15357).
fn witness_seal(scalars: &ReceiptScalars, families: &ReceiptFamilies) -> [u8; 32] {
    let mut hash = CanonicalHasher::new(b"rust-summary-walk-witness:v1");
    integer(&mut hash, "format-version", Some(FORMAT_VERSION));
    hash.field("analysis-epoch", scalars.analysis_epoch.as_bytes());
    hash.field("manifest-path", scalars.manifest_path.as_bytes());
    hash.field(
        "configuration-directory",
        scalars.configuration_directory.as_bytes(),
    );
    hash.field("root-path", scalars.root_path.as_bytes());
    flag(
        &mut hash,
        "raw-inventory-complete",
        scalars.raw_inventory_complete,
    );
    flag(
        &mut hash,
        "broad-target-complete",
        scalars.broad_target_complete,
    );
    text(
        &mut hash,
        "inventory-error",
        scalars.inventory_error.as_deref(),
    );
    for (name, count) in [
        ("walk-count", families.walk_count),
        ("occurrence-count", families.occurrence_count),
        ("scope-count", families.scope_count),
        ("question-count", families.question_count),
        ("result-count", families.result_count),
        ("dependency-count", families.dependency_count),
        ("dropped-edge-count", families.dropped_edge_count),
    ] {
        integer(&mut hash, name, Some(count));
    }
    for (name, digest) in [
        ("walk-digest", &families.walk_digest),
        ("occurrence-digest", &families.occurrence_digest),
        ("module-scope-digest", &families.module_scope_digest),
        ("enum-scope-digest", &families.enum_scope_digest),
        ("question-digest", &families.question_digest),
        ("dependency-digest", &families.dependency_digest),
        ("dropped-edge-digest", &families.dropped_edge_digest),
    ] {
        hash.field(name, digest);
    }
    hash.finish()
}

/// The TEMP tables one unit's staged evidence occupies, each keyed by
/// `unit_key`: the header row, then one table for each child family.
pub(in crate::analyzer::store) const STAGING_TABLES: [&str; 8] = [
    "rust_summary_walk_evidence",
    "rust_summary_walk_staged_rows",
    "rust_summary_walk_staged_occurrences",
    "rust_summary_walk_staged_scopes",
    "rust_summary_walk_staged_questions",
    "rust_summary_walk_staged_results",
    "rust_summary_walk_staged_dependencies",
    "rust_summary_walk_staged_dropped_edges",
];

pub(in crate::analyzer::store) fn prepare(conn: &Connection) -> Result<()> {
    // One header row per unit, and the child families as typed rows that only
    // the writer below reads back. Family value columns are untyped, so each
    // value keeps the storage class it was bound with.
    conn.execute_batch(
        "CREATE TEMP TABLE IF NOT EXISTS rust_summary_walk_evidence(
        unit_key BLOB PRIMARY KEY,analysis_epoch TEXT NOT NULL,manifest_path TEXT NOT NULL,
        configuration_directory TEXT NOT NULL,root_path TEXT NOT NULL,compile_role TEXT NOT NULL,
        target_triple TEXT,raw_inventory_complete INTEGER NOT NULL,broad_target_complete INTEGER NOT NULL,
        inventory_error TEXT,walk_count INTEGER NOT NULL,occurrence_count INTEGER NOT NULL,
        module_scope_count INTEGER NOT NULL,enum_scope_count INTEGER NOT NULL,
        question_count INTEGER NOT NULL,result_count INTEGER NOT NULL,
        dependency_count INTEGER NOT NULL,dropped_edge_count INTEGER NOT NULL,walk_digest BLOB NOT NULL,
        occurrence_digest BLOB NOT NULL,module_scope_digest BLOB NOT NULL,enum_scope_digest BLOB NOT NULL,
        question_digest BLOB NOT NULL,dependency_digest BLOB NOT NULL,dropped_edge_digest BLOB NOT NULL,
        backfill_summary INTEGER)
        WITHOUT ROWID;
        CREATE TEMP TABLE IF NOT EXISTS rust_summary_walk_staged_rows(
        unit_key BLOB NOT NULL,walk_ordinal INTEGER NOT NULL,module_path,rel_path,parent_module_path,
        placement,activation,frontier,depth_capped,scope_surface_ordinal,source_oid,parse_variant,
        attachment,mount_oid,mount_start,multiplicity,PRIMARY KEY(unit_key,walk_ordinal))
        WITHOUT ROWID;
        CREATE TEMP TABLE IF NOT EXISTS rust_summary_walk_staged_occurrences(
        unit_key BLOB NOT NULL,placement_ordinal INTEGER NOT NULL,walk_ordinal,
        parent_placement_ordinal,rel_path,path_role,source_site_kind,declaring_path,declaring_role,
        source_site_surface_ordinal,depth,activation,PRIMARY KEY(unit_key,placement_ordinal))
        WITHOUT ROWID;
        CREATE TEMP TABLE IF NOT EXISTS rust_summary_walk_staged_scopes(
        unit_key BLOB NOT NULL,seq INTEGER NOT NULL,rel_path,source_role,placement_ordinal,
        scope_ordinal,scope_kind,source_oid,parse_variant,scope_surface_ordinal,parent_rel_path,
        parent_source_role,parent_placement_ordinal,parent_scope_ordinal,PRIMARY KEY(unit_key,seq))
        WITHOUT ROWID;
        CREATE TEMP TABLE IF NOT EXISTS rust_summary_walk_staged_questions(
        unit_key BLOB NOT NULL,question_ordinal INTEGER NOT NULL,phase,kind,key,placement_ordinal,
        classification,PRIMARY KEY(unit_key,question_ordinal))
        WITHOUT ROWID;
        CREATE TEMP TABLE IF NOT EXISTS rust_summary_walk_staged_results(
        unit_key BLOB NOT NULL,seq INTEGER NOT NULL,phase,kind,key,path,PRIMARY KEY(unit_key,seq))
        WITHOUT ROWID;
        CREATE TEMP TABLE IF NOT EXISTS rust_summary_walk_staged_dependencies(
        unit_key BLOB NOT NULL,dependency_ordinal INTEGER NOT NULL,extern_name,kind,assigned_key,
        availability,PRIMARY KEY(unit_key,dependency_ordinal))
        WITHOUT ROWID;
        CREATE TEMP TABLE IF NOT EXISTS rust_summary_walk_staged_dropped_edges(
        unit_key BLOB NOT NULL,edge_ordinal INTEGER NOT NULL,from_manifest,to_manifest,extern_name,
        PRIMARY KEY(unit_key,edge_ordinal))
        WITHOUT ROWID;",
    )?;
    Ok(())
}

pub(in crate::analyzer::store) fn clear(conn: &Connection) -> Result<()> {
    for table in STAGING_TABLES {
        conn.prepare_cached(&format!("DELETE FROM temp.{table}"))?
            .execute([])?;
    }
    Ok(())
}

/// Drop the staged evidence of `key` from every staging table.
fn drop_staged(conn: &Connection, key: &[u8; 32]) -> Result<()> {
    for table in STAGING_TABLES {
        conn.prepare_cached(&format!("DELETE FROM temp.{table} WHERE unit_key=?1"))?
            .execute([key.as_slice()])?;
    }
    Ok(())
}

/// A parse variant is empty or a 32-byte digest, as the schema checks.
fn checked_parse_variant(variant: &[u8]) -> &[u8] {
    assert!(
        variant.is_empty() || variant.len() == 32,
        "parse variant {variant:?}"
    );
    variant
}

fn ordinal(index: usize) -> i64 {
    i64::try_from(index).expect("staged ordinals fit i64")
}

/// Stage one family's rows. A cancelled publication fails, and its
/// transaction rolls back every row it staged.
fn stage_rows<R: super::super::row_batch::RowBindings>(
    conn: &Connection,
    table: &str,
    row_sql: &str,
    rows: &[R],
    cancellation: &crate::CancellationToken,
) -> Result<()> {
    if !super::super::row_batch::insert_typed_rows(
        conn,
        &format!("INSERT INTO temp.{table} VALUES"),
        row_sql,
        rows,
        cancellation,
    )? {
        return Err(StoreError::cancelled("walk evidence staging cancelled"));
    }
    Ok(())
}

/// The rules one row's CHECKs cannot state. A module scope's parent is its
/// parent occurrence's module scope, and an enum's parent is its own
/// occurrence's module scope.
fn assert_scope_parents(evidence: &WalkEvidence, enum_scopes: &[ScopeEvidence]) {
    let modules: BTreeMap<i64, &ScopeKey> = evidence
        .module_scopes
        .iter()
        .map(|scope| (scope.key.placement_ordinal, &scope.key))
        .collect();
    for scope in &evidence.module_scopes {
        assert_eq!(scope.scope_kind, "module");
        assert_eq!(scope.key.scope_ordinal, 0);
        let occurrence = &evidence.occurrences[usize::try_from(scope.key.placement_ordinal)
            .expect("placement ordinals are non-negative")];
        let expected = occurrence.parent_placement_ordinal.map(|parent| {
            *modules
                .get(&parent)
                .expect("a declaring occurrence has a blob")
        });
        assert_eq!(
            scope.parent.as_ref(),
            expected,
            "a module scope's parent is its declaring occurrence's module scope: {scope:?}"
        );
    }
    for scope in enum_scopes {
        assert_eq!(scope.scope_kind, "enum");
        let module = modules
            .get(&scope.key.placement_ordinal)
            .expect("an enum belongs to a recorded module scope");
        assert_eq!(scope.parent.as_ref(), Some(*module), "{scope:?}");
    }
}

/// Stage one attempt's evidence with the exporter's enum scopes, or withdraw
/// an earlier attempt's staged evidence when this one refused. A refusal only
/// stops this attempt from sealing a new receipt: a receipt already sealed
/// describes the evidence of its own summary, and the live reader re-validates
/// it against current facts. An attested hit stages nothing, unless its
/// summary lost its receipt: then `backfill_for` names that summary, the
/// summary writer ignores the row, and only `backfill_receipt` may seal it.
pub(in crate::analyzer::store) fn stage_walk_evidence(
    conn: &Connection,
    key: &[u8; 32],
    epoch: &str,
    evidence: Option<(&WalkEvidence, &[ScopeEvidence])>,
    backfill_for: Option<i64>,
    cancellation: &crate::CancellationToken,
) -> Result<()> {
    drop_staged(conn, key)?;
    let Some((evidence, enum_scopes)) = evidence else {
        return Ok(());
    };
    assert_scope_parents(evidence, enum_scopes);
    let staged = conn
        .prepare_cached(
            "INSERT INTO temp.rust_summary_walk_evidence
             SELECT ?1,?2,?3,configuration_directory,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,
                    ?18,?19,?20,?21,?22,?23,?24,?25
             FROM temp.rust_discovery_features WHERE unit_key=?1",
        )?
        .execute(params![
            key.as_slice(),
            epoch,
            evidence.manifest_path,
            evidence.root_path,
            evidence.compile_role,
            evidence.target_triple,
            evidence.raw_inventory_complete,
            evidence.broad_target_complete,
            evidence.inventory_error,
            ordinal(evidence.rows.len()),
            ordinal(evidence.occurrences.len()),
            ordinal(evidence.module_scopes.len()),
            ordinal(enum_scopes.len()),
            ordinal(evidence.questions.len()),
            ordinal(
                evidence
                    .questions
                    .iter()
                    .map(|question| question.results.len())
                    .sum()
            ),
            ordinal(evidence.dependencies.len()),
            ordinal(evidence.dropped_edges.len()),
            walk_digest(&evidence.rows).as_slice(),
            occurrence_digest(&evidence.occurrences).as_slice(),
            scope_digest(b"rust-summary-walk-module-scope:v1", &evidence.module_scopes).as_slice(),
            scope_digest(b"rust-summary-walk-enum-scope:v1", enum_scopes).as_slice(),
            question_digest(&evidence.questions).as_slice(),
            dependency_digest(&evidence.dependencies).as_slice(),
            dropped_edge_digest(&evidence.dropped_edges).as_slice(),
            backfill_for,
        ])?;
    assert_eq!(
        staged, 1,
        "a unit with walk evidence has a staged discovery row: {key:?}"
    );
    let key = key.as_slice();
    stage_rows(
        conn,
        "rust_summary_walk_staged_rows",
        "(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        &evidence
            .rows
            .iter()
            .enumerate()
            .map(|(index, row)| {
                (
                    key,
                    ordinal(index),
                    row.module_path.as_str(),
                    row.rel_path.as_deref(),
                    row.parent_module_path.as_deref(),
                    row.placement.as_str(),
                    row.activation,
                    row.frontier,
                    row.depth_capped,
                    row.scope_surface_ordinal,
                    row.source_oid.as_deref(),
                    row.parse_variant.as_deref().map(checked_parse_variant),
                    row.attachment,
                    row.mount_oid.as_deref(),
                    row.mount_start,
                    row.multiplicity,
                )
            })
            .collect::<Vec<_>>(),
        cancellation,
    )?;
    stage_rows(
        conn,
        "rust_summary_walk_staged_occurrences",
        "(?,?,?,?,?,?,?,?,?,?,?,?)",
        &evidence
            .occurrences
            .iter()
            .enumerate()
            .map(|(index, occurrence)| {
                (
                    key,
                    ordinal(index),
                    occurrence.walk_ordinal,
                    occurrence.parent_placement_ordinal,
                    occurrence.rel_path.as_deref(),
                    occurrence.path_role,
                    occurrence.source_site_kind,
                    occurrence.declaring_path.as_deref(),
                    occurrence.declaring_role,
                    occurrence.source_site_surface_ordinal,
                    occurrence.depth,
                    occurrence.activation,
                )
            })
            .collect::<Vec<_>>(),
        cancellation,
    )?;
    // Module scopes first: an enum's parent is its occurrence's module scope.
    stage_rows(
        conn,
        "rust_summary_walk_staged_scopes",
        "(?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        &evidence
            .module_scopes
            .iter()
            .chain(enum_scopes)
            .enumerate()
            .map(|(index, scope)| {
                let parent = scope.parent.as_ref();
                (
                    key,
                    ordinal(index),
                    scope.key.rel_path.as_str(),
                    scope.key.source_role,
                    scope.key.placement_ordinal,
                    scope.key.scope_ordinal,
                    scope.scope_kind,
                    scope.source_oid.as_str(),
                    checked_parse_variant(&scope.parse_variant),
                    scope.scope_surface_ordinal,
                    parent.map(|key| key.rel_path.as_str()),
                    parent.map(|key| key.source_role),
                    parent.map(|key| key.placement_ordinal),
                    parent.map(|key| key.scope_ordinal),
                )
            })
            .collect::<Vec<_>>(),
        cancellation,
    )?;
    stage_rows(
        conn,
        "rust_summary_walk_staged_questions",
        "(?,?,?,?,?,?,?)",
        &evidence
            .questions
            .iter()
            .enumerate()
            .map(|(index, question)| {
                (
                    key,
                    ordinal(index),
                    question.phase,
                    question.kind,
                    question.key.as_str(),
                    question.placement_ordinal,
                    question.classification,
                )
            })
            .collect::<Vec<_>>(),
        cancellation,
    )?;
    stage_rows(
        conn,
        "rust_summary_walk_staged_results",
        "(?,?,?,?,?,?)",
        &evidence
            .questions
            .iter()
            .flat_map(|recorded| {
                recorded.results.iter().map(move |path| {
                    (
                        recorded.phase,
                        recorded.kind,
                        recorded.key.as_str(),
                        path.as_str(),
                    )
                })
            })
            .enumerate()
            .map(|(index, (phase, kind, question_key, path))| {
                (key, ordinal(index), phase, kind, question_key, path)
            })
            .collect::<Vec<_>>(),
        cancellation,
    )?;
    stage_rows(
        conn,
        "rust_summary_walk_staged_dependencies",
        "(?,?,?,?,?,?)",
        &evidence
            .dependencies
            .iter()
            .enumerate()
            .map(|(index, dependency)| {
                (
                    key,
                    ordinal(index),
                    dependency.extern_name.as_str(),
                    dependency.kind,
                    dependency.assigned_key.as_ref().map(<[u8; 32]>::as_slice),
                    dependency.availability,
                )
            })
            .collect::<Vec<_>>(),
        cancellation,
    )?;
    stage_rows(
        conn,
        "rust_summary_walk_staged_dropped_edges",
        "(?,?,?,?,?)",
        &evidence
            .dropped_edges
            .iter()
            .enumerate()
            .map(|(index, edge)| {
                (
                    key,
                    ordinal(index),
                    edge.from_manifest.as_str(),
                    edge.to_manifest.as_str(),
                    edge.extern_name.as_str(),
                )
            })
            .collect::<Vec<_>>(),
        cancellation,
    )?;
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ReceiptOutcome {
    Sealed,
    Unchanged,
    Conflict,
    CensusViolation,
}

struct StagedReceipt {
    scalars: ReceiptScalars,
    families: ReceiptFamilies,
    /// The summary's recorded seal.
    existing: Option<[u8; 32]>,
}

/// The staged evidence of `key`, with `summary`'s recorded receipt if any.
fn staged_receipt(conn: &Connection, key: &[u8; 32], summary: i64) -> Result<StagedReceipt> {
    Ok(conn
        .prepare_cached(
            "SELECT staged.analysis_epoch,staged.manifest_path,staged.configuration_directory,staged.root_path,staged.compile_role,
                    staged.target_triple,staged.raw_inventory_complete,staged.broad_target_complete,staged.inventory_error,
                    staged.walk_count,staged.occurrence_count,
                    staged.module_scope_count,staged.enum_scope_count,
                    staged.question_count,staged.result_count,
                    staged.dependency_count,staged.dropped_edge_count,
                    staged.walk_digest,staged.occurrence_digest,staged.module_scope_digest,staged.enum_scope_digest,
                    staged.question_digest,staged.dependency_digest,staged.dropped_edge_digest,
                    receipt.witness_seal
             FROM temp.rust_summary_walk_evidence AS staged
             LEFT JOIN main.rust_resolution_unit_summary_walk_receipts AS receipt
               ON receipt.summary_id=?2
             WHERE staged.unit_key=?1",
        )?
        .query_row(params![key.as_slice(), summary], |row| {
            Ok(StagedReceipt {
                scalars: ReceiptScalars {
                    analysis_epoch: row.get(0)?,
                    manifest_path: row.get(1)?,
                    configuration_directory: row.get(2)?,
                    root_path: row.get(3)?,
                    compile_role: row.get(4)?,
                    target_triple: row.get(5)?,
                    raw_inventory_complete: row.get(6)?,
                    broad_target_complete: row.get(7)?,
                    inventory_error: row.get(8)?,
                },
                families: ReceiptFamilies {
                    walk_count: row.get(9)?,
                    occurrence_count: row.get(10)?,
                    scope_count: row.get::<_, i64>(11)? + row.get::<_, i64>(12)?,
                    question_count: row.get(13)?,
                    result_count: row.get(14)?,
                    dependency_count: row.get(15)?,
                    dropped_edge_count: row.get(16)?,
                    walk_digest: row.get(17)?,
                    occurrence_digest: row.get(18)?,
                    module_scope_digest: row.get(19)?,
                    enum_scope_digest: row.get(20)?,
                    question_digest: row.get(21)?,
                    dependency_digest: row.get(22)?,
                    dropped_edge_digest: row.get(23)?,
                },
                existing: row.get(24)?,
            })
        })
?)
}

const DELETE_RECEIPT_SQL: [&str; 6] = [
    "DELETE FROM rust_resolution_unit_summary_walk_receipts WHERE summary_id=?1",
    "DELETE FROM rust_resolution_unit_summary_path_questions WHERE summary_id=?1",
    "DELETE FROM rust_resolution_unit_summary_path_question_results WHERE summary_id=?1",
    "DELETE FROM rust_resolution_unit_summary_walk_rows WHERE summary_id=?1",
    "DELETE FROM rust_resolution_unit_summary_dependencies WHERE summary_id=?1",
    "DELETE FROM rust_resolution_unit_summary_dropped_edges WHERE summary_id=?1",
];

/// Withdraw `summary`'s receipt and children, so it reads Unavailable.
pub(in crate::analyzer::store) fn withdraw_receipt(conn: &Connection, summary: i64) -> Result<()> {
    for statement in DELETE_RECEIPT_SQL {
        conn.prepare_cached(statement)?.execute([summary])?;
    }
    Ok(())
}

/// What `backfill_receipt` did for one attested hit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::analyzer::store) enum Backfill {
    /// The accepted summary's receipt is written, or an equal one was there.
    Written,
    /// A read-only connection cannot write; the summary stays without one.
    Skipped,
    /// The worker staged nothing, or the turn did not accept the attested
    /// summary or was cancelled; any staging is dropped.
    Dropped,
}

/// Restore the receipt of an attested hit's summary that lost it, from the
/// hit's own staged evidence, once the publication turn `accepted` that
/// summary as the unit's open version: the unit is settled (attempted, not
/// pending; a turn that defers on a pending dependency clears `attempted`)
/// and its open version is still the attested summary. It seals exactly what a fresh build
/// seals for the same inputs, through the summary writer's own path: an equal
/// receipt is kept, a different one is the seal conflict. A cancelled pass
/// seals nothing. The staged row is dropped either way, so a summary the
/// barrier writes instead never takes it.
pub(in crate::analyzer::store) fn backfill_receipt(
    conn: &mut Connection,
    snapshot: &WorkspaceSnapshotId,
    key: &[u8; 32],
    attested: i64,
    accepted: bool,
    cancellation: &crate::CancellationToken,
    fence: super::super::unit_summaries::SummaryWriteFence,
) -> Result<Backfill> {
    // A worker that refused the evidence (past a bound, or unmapped) staged
    // nothing: there is nothing to seal or drop, and no lock to take.
    let staged: bool = conn
        .prepare_cached(
            "SELECT EXISTS(SELECT 1 FROM temp.rust_summary_walk_evidence
                           WHERE unit_key=?1 AND backfill_summary=?2)",
        )?
        .query_row(params![key.as_slice(), attested], |row| row.get(0))?;
    if !staged {
        return Ok(Backfill::Dropped);
    }
    let drop_staging = |conn: &Connection| drop_staged(conn, key);
    if !accepted || cancellation.is_cancelled() {
        drop_staging(conn)?;
        return Ok(Backfill::Dropped);
    }
    if conn.is_readonly(rusqlite::MAIN_DB)? {
        drop_staging(conn)?;
        return Ok(Backfill::Skipped);
    }
    // Immediate: the open version is read under the write lock, so a source
    // publication committed after the read cannot fail the upgrade.
    let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    // The lock wait can outlast a cancellation; a cancelled pass seals nothing.
    if cancellation.is_cancelled() {
        drop_staging(&tx)?;
        tx.commit()?;
        return Ok(Backfill::Dropped);
    }
    fence.require_current(&tx, snapshot)?;
    let open: Option<i64> = tx
        .prepare_cached(
            "SELECT version.summary_id FROM main.resolution_unit_summary_versions AS version
             JOIN temp.rust_summary_walk_evidence AS staged
               ON staged.unit_key=version.unit_key AND staged.backfill_summary=version.summary_id
             JOIN temp.rust_unit_summary_units AS unit
               ON unit.crate_key=version.unit_key AND unit.attempted=1 AND unit.pending=0
             WHERE version.workspace_id=?1 AND version.lang='rust' AND version.generation=?2
               AND version.unit_key=?3 AND version.valid_until IS NULL",
        )?
        .query_row(
            params![
                snapshot.workspace_id.as_str(),
                snapshot.generation.get(),
                key.as_slice()
            ],
            |row| row.get(0),
        )
        .optional()?;
    let backfill = if open == Some(attested) {
        let _owner = super::super::sealed_families::Scope::new(
            &tx,
            super::super::sealed_families::Owner::UnitSummary,
        );
        let outcome = write_staged_receipt(&tx, key, attested)?;
        crate::profiling::note_with(|| {
            format!(
                "rust_summary.walk_receipt_backfill summary={attested} unit={key:?} outcome={outcome:?}"
            )
        });
        Backfill::Written
    } else {
        Backfill::Dropped
    };
    drop_staging(&tx)?;
    tx.commit()?;
    Ok(backfill)
}

/// Write the staged evidence of `key` for `summary`, sealing the receipt
/// last. Called only when `declared_inputs::write_state` reports staged
/// evidence. A summary that already has a receipt keeps it when the staged
/// evidence seals the same; a different seal withdraws the receipt and its
/// children, so the summary reads Unavailable until an ordinary rederive.
pub(in crate::analyzer::store) fn write_receipt(
    conn: &Connection,
    key: &[u8; 32],
    summary: i64,
) -> Result<()> {
    let outcome = write_staged_receipt(conn, key, summary)?;
    // The staged families are consumed; release them now rather than at
    // pass cleanup, so staging never holds the whole workspace's evidence.
    drop_staged(conn, key)?;
    crate::profiling::note_with(|| {
        format!("rust_summary.walk_receipt summary={summary} unit={key:?} outcome={outcome:?}")
    });
    Ok(())
}

fn write_staged_receipt(conn: &Connection, key: &[u8; 32], summary: i64) -> Result<ReceiptOutcome> {
    let StagedReceipt {
        scalars,
        families,
        existing,
    } = staged_receipt(conn, key, summary)?;
    let seal = witness_seal(&scalars, &families);
    if let Some(recorded) = existing {
        if recorded == seal {
            return Ok(ReceiptOutcome::Unchanged);
        }
        withdraw_receipt(conn, summary)?;
        eprintln!(
            "Rust summary {summary} (unit {}) has a walk receipt sealed {} but this attempt seals {}; \
             withdrew the receipt: staged {scalars:?} {families:?}",
            lower_hex_string(key),
            lower_hex_string(&recorded),
            lower_hex_string(&seal),
        );
        debug_assert!(
            false,
            "one Rust summary must not have two walk witnesses: summary {summary}"
        );
        return Ok(ReceiptOutcome::Conflict);
    }
    // The child families reference the summary, not the header, so a
    // summary that lost only its header keeps them, whether a backfill or
    // an ordinary publication that rebinds it reaches it next. Clear them so
    // the staged children replace them.
    for statement in &DELETE_RECEIPT_SQL[1..] {
        conn.prepare_cached(statement)?.execute([summary])?;
    }
    let inserted = insert_children(conn, key, summary)?;
    assert_eq!(
        inserted,
        [
            families.walk_count,
            families.occurrence_count,
            families.scope_count,
            families.question_count,
            families.result_count,
            families.dependency_count,
            families.dropped_edge_count,
        ],
        "the written walk children are the staged ones: summary {summary}"
    );
    match super::walk_census::verify_walk_census(conn, summary) {
        Ok(()) => {}
        Err(super::walk_census::CensusViolation::Sqlite(error)) => return Err(error.into()),
        Err(violation) => {
            withdraw_receipt(conn, summary)?;
            eprintln!(
                "Rust summary {summary} (unit {}) staged walk evidence that breaks the census, \
                 so it has no receipt: {violation:?}; staged {scalars:?} {families:?}",
                lower_hex_string(key),
            );
            debug_assert!(
                false,
                "the Rust walk evidence of summary {summary} breaks the census: {violation}"
            );
            return Ok(ReceiptOutcome::CensusViolation);
        }
    }
    conn.prepare_cached(
        "INSERT INTO rust_resolution_unit_summary_walk_receipts VALUES(
         ?1,?2,1,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18,?19,?20,?21,?22,?23,?24,?25,?26)",
    )?
    .execute(params![
        summary,
        FORMAT_VERSION,
        scalars.analysis_epoch,
        scalars.manifest_path,
        scalars.configuration_directory,
        scalars.root_path,
        scalars.compile_role,
        scalars.target_triple,
        scalars.raw_inventory_complete,
        scalars.broad_target_complete,
        scalars.inventory_error,
        families.walk_count,
        families.occurrence_count,
        families.scope_count,
        families.question_count,
        families.result_count,
        families.dependency_count,
        families.dropped_edge_count,
        families.walk_digest.as_slice(),
        families.occurrence_digest.as_slice(),
        families.module_scope_digest.as_slice(),
        families.enum_scope_digest.as_slice(),
        families.question_digest.as_slice(),
        families.dependency_digest.as_slice(),
        families.dropped_edge_digest.as_slice(),
        seal.as_slice(),
    ])?;
    Ok(ReceiptOutcome::Sealed)
}

/// Copy the staged families into the durable tables, parents before
/// children, and return the row count of each receipt family.
fn insert_children(conn: &Connection, key: &[u8; 32], summary: i64) -> Result<[i64; 7]> {
    let run = |statement: &str| -> Result<i64> {
        let count = conn
            .prepare_cached(statement)?
            .execute(params![key.as_slice(), summary])?;
        Ok(i64::try_from(count).expect("row counts fit i64"))
    };
    let walk = run("INSERT INTO rust_resolution_unit_summary_walk_rows
         SELECT ?2,walk_ordinal,module_path,rel_path,parent_module_path,placement,activation,frontier,
                depth_capped,scope_surface_ordinal,source_oid,parse_variant,attachment,mount_oid,
                mount_start,multiplicity
         FROM temp.rust_summary_walk_staged_rows WHERE unit_key=?1 ORDER BY walk_ordinal")?;
    let occurrences = run("INSERT INTO rust_resolution_unit_summary_walk_occurrences
         SELECT ?2,placement_ordinal,walk_ordinal,parent_placement_ordinal,rel_path,path_role,
                source_site_kind,declaring_path,declaring_role,source_site_surface_ordinal,depth,activation
         FROM temp.rust_summary_walk_staged_occurrences WHERE unit_key=?1 ORDER BY placement_ordinal")?;
    let scopes = run("INSERT INTO rust_resolution_unit_summary_walk_scopes
         SELECT ?2,rel_path,source_role,placement_ordinal,scope_ordinal,scope_kind,source_oid,
                parse_variant,scope_surface_ordinal,parent_rel_path,parent_source_role,
                parent_placement_ordinal,parent_scope_ordinal
         FROM temp.rust_summary_walk_staged_scopes WHERE unit_key=?1 ORDER BY seq")?;
    let questions = run(
        "INSERT INTO rust_resolution_unit_summary_path_questions
         SELECT ?2,question_ordinal,phase,kind,key,placement_ordinal,classification
         FROM temp.rust_summary_walk_staged_questions WHERE unit_key=?1 ORDER BY question_ordinal",
    )?;
    let results = run(
        "INSERT INTO rust_resolution_unit_summary_path_question_results
         SELECT ?2,phase,kind,key,path
         FROM temp.rust_summary_walk_staged_results WHERE unit_key=?1 ORDER BY seq",
    )?;
    let dependencies = run("INSERT INTO rust_resolution_unit_summary_dependencies
         SELECT ?2,dependency_ordinal,extern_name,kind,assigned_key,availability
         FROM temp.rust_summary_walk_staged_dependencies WHERE unit_key=?1 ORDER BY dependency_ordinal")?;
    let dropped_edges = run(
        "INSERT INTO rust_resolution_unit_summary_dropped_edges
         SELECT ?2,edge_ordinal,from_manifest,to_manifest,extern_name
         FROM temp.rust_summary_walk_staged_dropped_edges WHERE unit_key=?1 ORDER BY edge_ordinal",
    )?;
    Ok([
        walk,
        occurrences,
        scopes,
        questions,
        results,
        dependencies,
        dropped_edges,
    ])
}

// The live reader (B4) reads receipts through `recorded_walk`; until it
// does, only the round-trip tests call it, so it is compiled for them.
#[cfg(any(test, feature = "test-support"))]
/// The legacy topology digest inputs one sealed receipt records. The fold
/// also hashes the unit's edition, cfg, naming and broad completeness, which
/// the summary records elsewhere; the caller supplies those.
pub(in crate::analyzer::store) struct RecordedWalk {
    pub analysis_epoch: String,
    pub raw_inventory_complete: bool,
    pub inventory_error: Option<String>,
    rows: Vec<WalkRowEvidence>,
    /// Each row's dense scope in the current surface of its source.
    scopes: Vec<i64>,
    admitted: std::collections::HashSet<(String, String)>,
    dependencies: Vec<DependencyEvidence>,
    dropped_edges: Vec<DroppedEdgeEvidence>,
}

#[cfg(any(test, feature = "test-support"))]
impl RecordedWalk {
    pub fn legacy_rows(&self) -> Vec<super::super::rust_crates::LegacyRawRow<'_>> {
        self.rows
            .iter()
            .zip(&self.scopes)
            .map(|(row, scope)| super::super::rust_crates::LegacyRawRow {
                module_path: &row.module_path,
                path: row.rel_path.as_deref(),
                placement: &row.placement,
                parent_path: row.parent_module_path.as_deref(),
                activation: row.activation,
                scope: *scope,
                depth_capped: row.depth_capped,
                mount_start: row.mount_start,
                frontier: row.frontier,
                mount_oid: row.mount_oid.clone(),
                source_oid: row.source_oid.clone(),
            })
            .collect()
    }

    /// Check raw module rows and consistency with published admission.
    /// Enum claims are not sealed in walk_rows: its STRICT placement CHECK is
    /// closed. Published member/placement links supply admission for collisions.
    pub fn legacy_placed(&self) -> Vec<super::super::rust_crates::LegacyPlacedModule<'_>> {
        use super::super::rust_crates::{placement_counts, walk_placement_gap};
        let counts = placement_counts(self.rows.iter().map(|row| {
            (
                row.module_path.as_str(),
                row.placement.as_str(),
                row.activation,
            )
        }));
        self.rows
            .iter()
            .filter(|row| {
                row.frontier
                    && row.rel_path.as_ref().is_some_and(|path| {
                        self.admitted
                            .contains(&(row.module_path.clone(), path.clone()))
                    })
                    && walk_placement_gap(
                        row.activation,
                        row.parse_variant.is_some(),
                        &row.module_path,
                        &counts,
                    )
                    .is_none()
            })
            .map(|row| super::super::rust_crates::LegacyPlacedModule {
                module_path: &row.module_path,
                oid: row.source_oid.clone().expect("a member has a source"),
                rel_path: row.rel_path.as_deref().expect("a member has a path"),
                placement: &row.placement,
            })
            .collect()
    }

    pub fn legacy_dependencies(&self) -> Vec<super::super::rust_crates::LegacyDependency<'_>> {
        use super::super::rust_crates::DirectDependencyAvailability;
        self.dependencies
            .iter()
            .map(|dependency| super::super::rust_crates::LegacyDependency {
                name: &dependency.extern_name,
                kind: dependency.kind,
                assigned: dependency.assigned_key.map(|key| {
                    let availability = match dependency.availability {
                        "published" => DirectDependencyAvailability::Published,
                        "unpublished" => DirectDependencyAvailability::Unpublished,
                        "unsupported_manifest" => DirectDependencyAvailability::Missing,
                        other => {
                            unreachable!("assigned dependency availability is checked: {other}")
                        }
                    };
                    (key, availability)
                }),
            })
            .collect()
    }

    pub fn legacy_dropped_edges(&self) -> Vec<(String, String, &str)> {
        self.dropped_edges
            .iter()
            .map(|edge| {
                (
                    edge.from_manifest.clone(),
                    edge.to_manifest.clone(),
                    edge.extern_name.as_str(),
                )
            })
            .collect()
    }
}

#[cfg(any(test, feature = "test-support"))]
/// Why a summary's recorded walk cannot be read. Either way a reader reports
/// the summary Unavailable.
#[derive(Debug, PartialEq, Eq)]
pub(in crate::analyzer::store) enum RecordedWalkUnavailable {
    NoReceipt,
    /// An inline module's recorded scope names no module scope of its source
    /// in the current surface.
    UnmappedScope {
        module_path: String,
        source_oid: String,
        scope_surface_ordinal: i64,
    },
}

#[cfg(any(test, feature = "test-support"))]
fn static_text(value: &str, domain: &[&'static str]) -> &'static str {
    domain
        .iter()
        .find(|candidate| **candidate == value)
        .copied()
        .unwrap_or_else(|| unreachable!("the schema checks {value} against {domain:?}"))
}

#[cfg(any(test, feature = "test-support"))]
/// Read the sealed walk evidence of `summary` back into the legacy digest's
/// inputs. The rows must still hash to the receipt's family digests; an inline
/// module's scope is resolved through the current surface of its source in
/// `generation`.
pub(in crate::analyzer::store) fn recorded_walk(
    conn: &Connection,
    summary: i64,
    generation: i64,
) -> Result<std::result::Result<RecordedWalk, RecordedWalkUnavailable>> {
    let Some((analysis_epoch, raw_inventory_complete, inventory_error, digests)) = conn
        .prepare_cached(
            "SELECT analysis_epoch,raw_inventory_complete,inventory_error,
                    walk_digest,dependency_digest,dropped_edge_digest
             FROM main.rust_resolution_unit_summary_walk_receipts WHERE summary_id=?1",
        )?
        .query_row([summary], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, bool>(1)?,
                row.get::<_, Option<String>>(2)?,
                [
                    row.get::<_, [u8; 32]>(3)?,
                    row.get::<_, [u8; 32]>(4)?,
                    row.get::<_, [u8; 32]>(5)?,
                ],
            ))
        })
        .optional()?
    else {
        return Ok(Err(RecordedWalkUnavailable::NoReceipt));
    };
    let rows: Vec<WalkRowEvidence> = conn
        .prepare_cached(
            "SELECT module_path,rel_path,parent_module_path,placement,activation,frontier,
                    depth_capped,scope_surface_ordinal,source_oid,parse_variant,attachment,
                    mount_oid,mount_start,multiplicity
             FROM main.rust_resolution_unit_summary_walk_rows WHERE summary_id=?1
             ORDER BY walk_ordinal",
        )?
        .query_map([summary], |row| {
            Ok(WalkRowEvidence {
                module_path: row.get(0)?,
                rel_path: row.get(1)?,
                parent_module_path: row.get(2)?,
                placement: row.get(3)?,
                activation: row.get(4)?,
                frontier: row.get(5)?,
                depth_capped: row.get(6)?,
                scope_surface_ordinal: row.get(7)?,
                source_oid: row.get(8)?,
                parse_variant: row.get(9)?,
                attachment: static_text(
                    &row.get::<_, String>(10)?,
                    &["unplaced", "no_blob", "no_manifest", "building", "complete"],
                ),
                mount_oid: row.get(11)?,
                mount_start: row.get(12)?,
                multiplicity: row.get(13)?,
            })
        })?
        .collect::<rusqlite::Result<_>>()?;
    let dependencies: Vec<DependencyEvidence> = conn
        .prepare_cached(
            "SELECT extern_name,kind,assigned_key,availability
             FROM main.rust_resolution_unit_summary_dependencies WHERE summary_id=?1
             ORDER BY ordinal",
        )?
        .query_map([summary], |row| {
            Ok(DependencyEvidence {
                extern_name: row.get(0)?,
                kind: static_text(&row.get::<_, String>(1)?, &["normal", "dev", "build"]),
                assigned_key: row.get(2)?,
                availability: static_text(
                    &row.get::<_, String>(3)?,
                    &[
                        "published",
                        "unpublished",
                        "unsupported_manifest",
                        "unassigned",
                    ],
                ),
            })
        })?
        .collect::<rusqlite::Result<_>>()?;
    let dropped_edges: Vec<DroppedEdgeEvidence> = conn
        .prepare_cached(
            "SELECT from_manifest,to_manifest,extern_name
             FROM main.rust_resolution_unit_summary_dropped_edges WHERE summary_id=?1
             ORDER BY ordinal",
        )?
        .query_map([summary], |row| {
            Ok(DroppedEdgeEvidence {
                from_manifest: row.get(0)?,
                to_manifest: row.get(1)?,
                extern_name: row.get(2)?,
            })
        })?
        .collect::<rusqlite::Result<_>>()?;
    let recorded = [
        walk_digest(&rows),
        dependency_digest(&dependencies),
        dropped_edge_digest(&dropped_edges),
    ];
    if recorded != digests {
        return Err(StoreError::corrupt(format!(
            "Rust summary {summary}'s walk rows do not match their receipt: \
             recorded walk/dependency/dropped-edge digests {digests:?}, rows hash to {recorded:?}"
        )));
    }

    let mut dense_scope = conn.prepare_cached(
        "SELECT ids.dense_id FROM main.blobs AS blob
         JOIN main.surface_sets AS sets ON sets.blob_id=blob.id AND sets.list_digest=?4
         JOIN main.surface_ids AS ids ON ids.set_id=sets.set_id AND ids.id_space=7
          AND ids.surface_ordinal=?3
         WHERE blob.blob_oid=?1 AND blob.lang='rust' AND blob.parse_variant=?2 AND blob.generation=?5",
    )?;
    let list = super::super::surface_relations::surface_list_digest("rust");
    let mut scopes = Vec::with_capacity(rows.len());
    for row in &rows {
        let scope = match (
            row.scope_surface_ordinal,
            &row.source_oid,
            &row.parse_variant,
        ) {
            (None, _, _) => 0,
            (Some(ordinal), Some(oid), Some(variant)) => {
                match dense_scope
                    .query_row(
                        params![oid, variant, ordinal, list.as_slice(), generation],
                        |found| found.get(0),
                    )
                    .optional()?
                {
                    Some(dense) => dense,
                    None => {
                        return Ok(Err(RecordedWalkUnavailable::UnmappedScope {
                            module_path: row.module_path.clone(),
                            source_oid: oid.clone(),
                            scope_surface_ordinal: ordinal,
                        }));
                    }
                }
            }
            (Some(_), _, _) => unreachable!("an inline module's source has a blob: {row:?}"),
        };
        scopes.push(scope);
    }
    let admitted = conn
        .prepare_cached(
            "SELECT CASE placement.container_path WHEN '' THEN 'crate' ELSE placement.container_path END, member.rel_path
         FROM main.resolution_unit_summary_placements AS placement
         JOIN main.resolution_unit_summary_members AS member USING(summary_id, member_ordinal)
         WHERE placement.summary_id=?1",
        )?
        .query_map([summary], |row| Ok((row.get(0)?, row.get(1)?)))?
        .collect::<rusqlite::Result<_>>()?;
    Ok(Ok(RecordedWalk {
        analysis_epoch,
        raw_inventory_complete,
        inventory_error,
        rows,
        scopes,
        admitted,
        dependencies,
        dropped_edges,
    }))
}
