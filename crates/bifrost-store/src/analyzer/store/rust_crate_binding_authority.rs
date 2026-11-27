//! Own bindings and their coverage, with logical source identities at publication.
//! Lexical inheritance, selected content and requester access remain query work.
use super::*;

pub(super) const SCHEMA_SQL: &str = "
CREATE TEMP TABLE IF NOT EXISTS cr_authority_source_paths(
 crate_key BLOB NOT NULL,blob_id INTEGER NOT NULL,rel_path TEXT NOT NULL,
 PRIMARY KEY(crate_key,blob_id)) WITHOUT ROWID;
CREATE TEMP TABLE IF NOT EXISTS cr_authority_local_seeds AS SELECT * FROM cr_binding_targets WHERE 0;
CREATE TEMP TABLE IF NOT EXISTS cr_authority_blockers(
 owner INTEGER NOT NULL,namespace TEXT NOT NULL,name TEXT NOT NULL,
 reason TEXT NOT NULL,boundary TEXT NOT NULL,evidence_crate_key BLOB NOT NULL,evidence_module_path TEXT NOT NULL,
 evidence_rel_path TEXT NOT NULL,evidence_kind TEXT NOT NULL,evidence_key INTEGER NOT NULL,owner_gap INTEGER NOT NULL,
 evidence_reason TEXT NOT NULL,evidence_name TEXT NOT NULL,evidence_namespace TEXT NOT NULL,evidence_occurrences INTEGER NOT NULL,
 inventory_gap INTEGER NOT NULL, inventory_only INTEGER NOT NULL CHECK(inventory_only IN (0,1)),
 PRIMARY KEY(owner,namespace,name,reason,boundary,evidence_crate_key,evidence_module_path,evidence_rel_path,evidence_kind,evidence_key,owner_gap,evidence_reason,evidence_name,evidence_namespace,evidence_occurrences,inventory_gap,inventory_only)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS cr_authority_blockers_active
 ON cr_authority_blockers(owner,namespace,name) WHERE inventory_only=0;
-- A declaration-body wrapper belongs to its native parent, not an enclosing
-- source extent. In particular, a module inside a function is still a module.
CREATE TEMP VIEW IF NOT EXISTS cr_authority_module_contexts AS
 SELECT context.blob_id,context.occurrence_id FROM source_rust_item_contexts context
 LEFT JOIN source_rust_item_contexts parent ON context.context_kind=6
 AND parent.blob_id=context.blob_id AND parent.occurrence_id=context.parent_occurrence_id
 WHERE COALESCE(parent.context_kind,context.context_kind) IN (0,1);
CREATE TEMP TABLE IF NOT EXISTS cr_authority_explicit_names(node INTEGER NOT NULL PRIMARY KEY) WITHOUT ROWID;
-- Inventories remain open. This relation answers only whether their unscoped
-- evidence can change this particular own type/value binding.
CREATE TEMP VIEW IF NOT EXISTS cr_authority_name_blockers AS
 SELECT node.name AS lookup_name,blocker.*
 FROM cr_binding_nodes node CROSS JOIN cr_authority_blockers blocker
 ON blocker.owner=node.owner AND blocker.namespace=node.namespace
 AND blocker.name IN ('',node.name)
 WHERE blocker.inventory_only=0 AND (blocker.name<>'' OR NOT (
 blocker.reason IN ('OpenBoundary','UnsupportedMacroGeneratedModule','UnresolvedVisibility','unresolved_visibility')
 -- An unknown cfg on a different glob cannot shadow an active explicit
 -- binding either. Unknown activation of the binding/module itself stays.
 OR (blocker.reason='unknown_activation' AND blocker.evidence_kind='import'
 AND blocker.evidence_crate_key=(SELECT crate_key FROM cr_identity)
 AND EXISTS(SELECT 1 FROM cr_members member CROSS JOIN cr_member_imports source
 ON source.blob_id=member.blob_id AND source.module_path=member.module_path
 WHERE member.rel_path=blocker.evidence_rel_path AND source.module_path=blocker.evidence_module_path
 AND source.import_ordinal=blocker.evidence_key AND source.is_glob=1)))
 OR NOT EXISTS(SELECT 1 FROM cr_authority_explicit_names own WHERE own.node=node.node))
;
CREATE TEMP VIEW IF NOT EXISTS cr_authority_owner_keys AS
 SELECT owner.owner,owner.module_path,
 CASE WHEN owner.blob_id=0 THEN 'module' ELSE 'local' END AS kind,
 CASE WHEN owner.blob_id=0 THEN '' ELSE member.rel_path END AS rel_path,
 CASE WHEN owner.blob_id=0 THEN X'' ELSE scope.identity_digest END AS scope_identity,
 NULLIF(owner.blob_id,0) AS blob_id,
 CASE WHEN owner.blob_id<>0 THEN owner.binder_scope END AS native_scope,
 owner.parent_owner
 FROM cr_binding_owners owner CROSS JOIN cr_identity identity ON identity.crate_key=owner.crate_key
 LEFT JOIN cr_members member ON owner.blob_id<>0 AND member.blob_id=owner.blob_id
 AND member.module_path=owner.module_path
 LEFT JOIN resolution_node_catalog scope ON scope.blob_id=owner.blob_id AND scope.source_scope=owner.binder_scope
 WHERE owner.binder_scope>=0 AND (owner.blob_id=0 OR scope.kind=1)
 AND NOT EXISTS(SELECT 1 FROM cr_binding_masks mask WHERE mask.owner=owner.owner);
";

// Unknown sources, rather than the coarse owners.open bit, decide universal
// coverage. Carry the original owner-wide evidence through glob chains and
// SCCs: unlisted names have no binding nodes, so the derivation cannot carry
// it. Per-name evidence comes only from cr_gaps, where the derivation already
// carried it along the binding edges that can actually import the name.
// owner_gap marks the owner's own unscoped gaps. They void macro certificates,
// but own explicit type/value bindings can exclude unrelated frontier evidence
// through cr_authority_name_blockers. The owner's inventory remains open.
// A gap belongs to an owner when its subject is the owner's module path or
// that path joined with one of the owner's names. Both cases are equi-joins on
// cr_gaps_subject; a prefix test instead paired every owner with every gap.
// The blocker's evidence is the item the gap names, in the module that holds
// it. A module-level gap's subject is that module, so a gap reached through a
// name (`crate::provider` for the owner `crate`) names its evidence in the
// child module. A binding-level gap's subject is the binding, whose item is in
// the owner's own module, and a gap without an item is owner-wide evidence.
pub(super) static BLOCKERS_SQL: std::sync::LazyLock<String> = std::sync::LazyLock::new(|| {
    super::captured_statement_sql(
        super::foreign_capture::Reader::AuthorityBlockers,
        include_str!("rust_crate_captured_authority_blockers_writer.sql"),
    )
});
// Run after the import fixpoint, never during its monotone propagation. Start
// with own witnesses, then remove certificates whose route reaches evidence
// that still applies. Deletion converges without changing SCC/negative strata.
// A terminal indexed declaration must positively establish the namespace.
// An unindexed sysroot route alone is never a precedence certificate.
pub(super) static EXPLICIT_NAMES_SQL: std::sync::LazyLock<String> =
    std::sync::LazyLock::new(|| {
        super::captured_statement_sql(
            super::foreign_capture::Reader::ExplicitNames,
            include_str!("rust_crate_captured_explicit_names_writer.sql"),
        )
    });
// Validate every prefix and negative predecessor of each indexed route.
pub(super) const REJECT_EXPLICIT_NAMES_SQL: &str = "WITH RECURSIVE reach(root,node) AS (
 SELECT node,node FROM cr_authority_explicit_names
 UNION SELECT reach.root,edge.target FROM reach
 CROSS JOIN cr_binding_edges edge ON edge.source=reach.node
 ) DELETE FROM cr_authority_explicit_names WHERE node IN (
 SELECT reach.root FROM reach CROSS JOIN cr_binding_nodes name ON name.node=reach.node
 CROSS JOIN cr_authority_name_blockers blocker ON blocker.owner=name.owner
 AND blocker.namespace=name.namespace AND blocker.lookup_name=name.name
 )";

pub(super) fn derive_explicit_names(
    conn: &Connection,
    foreign: &mut super::ForeignCaptureContext<'_>,
) -> Result<()> {
    #[cfg(any(test, feature = "test-support"))]
    let _cost = super::capture_equality::observe_explicit_name_pass(conn);
    // The import fixpoint may discover names after the initial module-openness
    // pass. Witness their completeness obligations before granting certificates.
    let new_obligations = super::execute_derivation_statement(
        conn,
        foreign,
        super::binding_relation::FOREIGN_OPEN_SQL.as_str(),
    )?;
    conn.execute_batch("DELETE FROM cr_authority_explicit_names;")?;
    if new_obligations != 0 {
        // Late obligations mean topology and summary completeness disagree.
        // The monotone fixpoint has already settled names, so publish this
        // damaged crate open rather than retracting or trusting those proofs.
        // Include every own module so nested affected queries remain open too.
        super::topology_statement(
            conn,
            "INSERT INTO cr_gaps(gap_kind,subject,detail)
            SELECT DISTINCT 'open_export_inventory',owner.module_path,
             json_object('subject_level','module','reason','OpenBoundary',
                         'boundary','workspace_local')
            FROM cr_binding_owners owner CROSS JOIN cr_identity identity
             ON identity.crate_key=owner.crate_key
            WHERE owner.blob_id=0 AND owner.binder_scope=0",
        )?
        .execute([])?;
        super::execute_derivation_statement(conn, foreign, BLOCKERS_SQL.as_str())?;
        // Issuing explicit certificates here could exempt a name from the new
        // owner-wide blocker, including a partially missing alternative set.
        return Ok(());
    }
    super::execute_derivation_statement(conn, foreign, EXPLICIT_NAMES_SQL.as_str())?;
    while super::topology_statement(conn, REJECT_EXPLICIT_NAMES_SQL)?.execute([])? != 0 {}
    Ok(())
}

pub(super) const OWNERS_SQL: &str = "SELECT DISTINCT owner.module_path,owner.kind,owner.rel_path,
 owner.scope_identity,owner.blob_id,owner.native_scope,
 CASE WHEN owner.kind='local' THEN parent.module_path ELSE COALESCE(member.parent_module_path,enum.module_path) END,
 CASE WHEN owner.kind='local' THEN COALESCE(parent.rel_path,'') ELSE '' END,
 CASE WHEN owner.kind='local' THEN COALESCE(parent.scope_identity,X'') ELSE X'' END,
 NOT EXISTS(SELECT 1 FROM cr_authority_blockers blocker WHERE blocker.owner=owner.owner AND blocker.name='')
 FROM cr_authority_owner_keys owner
 LEFT JOIN cr_authority_owner_keys parent ON parent.owner=owner.parent_owner
 LEFT JOIN cr_members member ON owner.kind='module' AND member.module_path=owner.module_path
 LEFT JOIN cr_enums enum ON owner.kind='module' AND enum.container_path=owner.module_path
 ORDER BY 1,3,4";

pub(super) const NAMES_SQL: &str =
    "SELECT DISTINCT owner.module_path,owner.rel_path,owner.scope_identity,
 name.namespace,name.name,EXISTS(SELECT 1 FROM cr_binding_complete complete
 WHERE complete.owner=name.owner AND complete.namespace=name.namespace AND complete.name=name.name)
 AND NOT EXISTS(SELECT 1 FROM cr_authority_name_blockers blocker WHERE blocker.owner=name.owner
 AND blocker.namespace=name.namespace AND blocker.lookup_name=name.name AND blocker.owner_gap)
 FROM cr_authority_owner_keys owner CROSS JOIN cr_binding_names name ON name.owner=owner.owner
 WHERE name.name<>'self' ORDER BY 1,2,3,4,5";

// This complete order is both the normalized blocker key and its spool
// ordinal. The origin stream can address a blocker before the writer assigns
// summary-local handles, without joining two copies of the wide key.
const BLOCKER_KEY: &str = "module_path,rel_path,scope_identity,namespace,name,reason,boundary,
 evidence_crate_key,evidence_module_path,evidence_rel_path,evidence_kind,evidence_key,
 evidence_reason,evidence_name,evidence_namespace,evidence_occurrences";
const PROJECTED_BLOCKERS: &str = "SELECT owner.module_path,owner.rel_path,owner.scope_identity,
 blocker.namespace,blocker.name,blocker.reason,blocker.boundary,blocker.evidence_crate_key,
 blocker.evidence_module_path,blocker.evidence_rel_path,blocker.evidence_kind,blocker.evidence_key,
 blocker.evidence_reason,blocker.evidence_name,blocker.evidence_namespace,blocker.evidence_occurrences,
 blocker.inventory_gap,blocker.inventory_only
 FROM cr_authority_owner_keys owner CROSS JOIN cr_authority_blockers blocker ON blocker.owner=owner.owner";

#[cfg(any(test, feature = "test-support"))]
pub(super) static REASONS_SQL: std::sync::LazyLock<String> = std::sync::LazyLock::new(|| {
    format!(
        "SELECT DISTINCT {BLOCKER_KEY} FROM ({PROJECTED_BLOCKERS})
             WHERE inventory_only=0 ORDER BY {BLOCKER_KEY}"
    )
});

pub(super) static SUMMARY_REASONS_SQL: std::sync::LazyLock<String> =
    std::sync::LazyLock::new(|| {
        format!(
            "SELECT {BLOCKER_KEY},min(inventory_only) AS inventory_only FROM ({PROJECTED_BLOCKERS})
             GROUP BY {BLOCKER_KEY} ORDER BY {BLOCKER_KEY}"
        )
    });

pub(super) const INVENTORY_ONLY_COLUMN: usize = 16;

pub(super) const INVENTORY_DECISIONS_SQL: &str = include_str!("rust_crate_inventory_decisions.sql");

// Keep origin associations separate from the existing DISTINCT blocker projection.
// The gap rowid is an attempt-local join key and never leaves owned staging.
pub(super) static BLOCKER_ORIGINS_SQL: std::sync::LazyLock<String> =
    std::sync::LazyLock::new(|| {
        format!(
            "WITH ranked AS (
                SELECT dense_rank() OVER (ORDER BY {BLOCKER_KEY})-1 AS blocker_row_ordinal,
                    rel_path,scope_identity,inventory_gap
                FROM ({PROJECTED_BLOCKERS})
             )
             SELECT DISTINCT blocker_row_ordinal,inventory_gap FROM ranked
             WHERE rel_path='' AND scope_identity=X'' AND inventory_gap<>0
             ORDER BY blocker_row_ordinal,inventory_gap"
        )
    });

pub(super) const OWNERS_INSERT_SQL: &str = "INSERT INTO rust_crate_binding_owners(
 topology_id,module_path,kind,rel_path,scope_identity,blob_id,native_scope,closed)
 VALUES(?1,?2,?3,?4,?5,?6,?7,?11)";

pub(super) const PARENTS_UPDATE_SQL: &str = "UPDATE rust_crate_binding_owners SET parent_owner_id=(
 SELECT parent.owner_id FROM rust_crate_binding_owners parent WHERE parent.topology_id=?1
 AND parent.module_path=?8 AND parent.rel_path=?9 AND parent.scope_identity=?10)
 WHERE topology_id=?1 AND module_path=?2 AND rel_path=?4 AND scope_identity=?5";

pub(super) const NAMES_INSERT_SQL: &str = "INSERT INTO rust_crate_binding_names
 SELECT owner_id,?5,?6,?7 FROM rust_crate_binding_owners
 WHERE topology_id=?1 AND module_path=?2 AND rel_path=?3 AND scope_identity=?4";

pub(super) const REASONS_INSERT_SQL: &str = "INSERT INTO rust_crate_binding_blockers(owner_id,namespace,name,reason,boundary,evidence_crate_key,evidence_module_path,evidence_rel_path,evidence_kind,evidence_key,owner_crate_key,evidence_form,evidence_reason,evidence_name,evidence_namespace,evidence_occurrences)
 SELECT owner_id,?5,?6,?7,?8,?9,?10,CASE WHEN ?9=t.crate_key AND ?12<>'owner' AND ?11<>'' THEN ?11 END,?12,CASE WHEN ?9=t.crate_key AND ?12<>'owner' AND ?11<>'' THEN ?13 END,t.crate_key,
 CASE WHEN ?9<>t.crate_key THEN 'foreign' WHEN ?12='owner' THEN 'owner' WHEN ?11='' THEN 'unplaced' ELSE 'local' END,?14,?15,?16,?17 FROM rust_crate_binding_owners o JOIN rust_crate_topologies t USING(topology_id)
 WHERE o.topology_id=?1 AND module_path=?2 AND rel_path=?3 AND scope_identity=?4";

// Declaration witnesses are local seeds, never inherited copies. Imported
// witnesses come from the same admitted first-hop relation summaries consume.
pub(super) static ALTERNATIVES_SQL: std::sync::LazyLock<String> = std::sync::LazyLock::new(|| {
    super::captured_statement_sql(
        super::foreign_capture::Reader::AuthorityAlternatives,
        include_str!("rust_crate_captured_authority_alternatives_writer.sql"),
    )
});

pub(super) const ALTERNATIVES_INSERT_SQL: &str = "INSERT INTO rust_crate_binding_alternatives(
 owner_id,namespace,name,target_crate_key,target_module_path,target_name,target_container_path,origin,
 declaration_blob_id,declaration_site,generated_declaration_id,visibility,restricted_module_path,
 provider_crate_key,provider_module_path,provider_rel_path,provider_scope_identity,glob_visibility,glob_restricted_module_path,owner_crate_key,target_kind,target_occurrences,target_form)
 SELECT owner_id,?5,?6,?7,?8,?9,?10,?11,
 CASE WHEN ?7=(SELECT crate_key FROM rust_crate_topologies WHERE topology_id=?1) THEN ?12 END,
 CASE WHEN ?7=(SELECT crate_key FROM rust_crate_topologies WHERE topology_id=?1) THEN ?13 END,
 CASE WHEN ?7=(SELECT crate_key FROM rust_crate_topologies WHERE topology_id=?1) THEN ?14 END,
 ?15,?16,?17,?18,?19,?20,?21,?22,
 (SELECT crate_key FROM rust_crate_topologies WHERE topology_id=?1),
 ?26,?27,
 CASE WHEN ?7<>(SELECT crate_key FROM rust_crate_topologies WHERE topology_id=?1) THEN 'foreign'
      WHEN ?26='module' THEN 'anchor' WHEN ?26='generated' THEN 'local_generated' ELSE 'local_site' END
 FROM rust_crate_binding_owners WHERE topology_id=?1 AND module_path=?2 AND rel_path=?3 AND scope_identity=?4";

// The digest hashes name-level columns only, never a dense coordinate (a
// declaration or scope ordinal, an import ordinal, a row order): an edit that
// changes no name-level output must leave the digest equal so dependents keep
// their derivations (#11764). A row set is a multiset: its rows are sorted by
// their own encoded name-level cells, whatever order the SQL produced, and
// repeated rows keep their count.
//
// The rows are no longer held in memory. They are captured into the worker's
// spool, and SQLite sorts and streams them back into the SAME hash bytes:
//   cell tags   Null 0, Text 1, Blob 2, Integer 3 (then the payload);
//   integers    signed i64, BIG endian;
//   each cell   hashed with the u64 LITTLE endian length prefix (`hash_cell`);
//   family      name, then the u64 BIG endian row count, then the sorted rows;
//   sort        lexicographic over the encoded cells: tag, then payload bytes.
// The payload order is BINARY for Text and Blob, and for an Integer the
// big-endian bytes order every non-negative value before every negative one,
// each group ascending. A Real in any hashed cell is rejected, as before.
// The independent in-memory encoders below stay as the test oracle.
//
// An owner row is module-level when its scope identity (column 3 of owners, 2
// of the rest) is the empty blob. A scope identity that is not a blob is an
// invalid construction and is rejected BEFORE any scope filtering.
fn order_key(column: &str) -> String {
    format!(
        "CASE typeof({column}) WHEN 'null' THEN 0 WHEN 'text' THEN 1 WHEN 'blob' THEN 2 ELSE 3 END,\
         CASE WHEN typeof({column})='integer' AND {column}<0 THEN 1 ELSE 0 END,{column}"
    )
}

/// Hash one scalar exactly as `hash_cell(tag || payload)` would, streaming the
/// length prefix, type tag and payload straight from SQLite's value, so no
/// per-cell buffer (and no budget reservation) is needed. Tags: Null 0, Text 1,
/// Blob 2, Integer 3 (big-endian i64). Floating point is rejected.
fn hash_value(digest: &mut Sha256, value: rusqlite::types::ValueRef<'_>) -> Result<()> {
    use rusqlite::types::ValueRef;
    let (tag, payload): (u8, &[u8]) = match value {
        ValueRef::Null => (0, &[]),
        ValueRef::Text(text) => (1, text),
        ValueRef::Blob(blob) => (2, blob),
        ValueRef::Integer(number) => {
            let bytes = number.to_be_bytes();
            digest.update(((1 + bytes.len()) as u64).to_le_bytes());
            digest.update([3]);
            digest.update(bytes);
            return Ok(());
        }
        ValueRef::Real(_) => {
            return Err(StoreError::corrupt(
                "binding authority contains no floating point values",
            ));
        }
    };
    digest.update(((1 + payload.len()) as u64).to_le_bytes());
    digest.update([tag]);
    digest.update(payload);
    Ok(())
}

/// One hashed family: which spool relation, which columns, which rows.
struct HashedFamily<'a> {
    name: &'a str,
    table: &'static str,
    /// Ascending column indexes, as the former `module_level_rows` filtered.
    columns: &'a [usize],
    /// Column holding the scope identity, when only module-level rows count.
    scope: Option<usize>,
    /// Names only: the row must match an alternative or blocker.
    visible_only: bool,
}

const NAME_KEY: usize = 5;

fn count_where(spool: &OwnedRows, sql: &str) -> Result<i64> {
    spool.with_connection(|conn| {
        Ok(conn
            .prepare(&OwnedRows::sql(sql))?
            .query_row([], |row| row.get(0))?)
    })
}

fn typeof_real(alias: &str, columns: &[String], indexes: &[usize]) -> String {
    indexes
        .iter()
        .map(|index| format!("typeof({alias}.{})='real'", columns[*index]))
        .collect::<Vec<_>>()
        .join(" OR ")
}

/// NULL-safe typed equality of the five name-level key cells. Ordinary `=`
/// drops matching NULLs and equates 1 with 1.0; the encoded cells never did.
fn same_name_key(
    left: &str,
    left_columns: &[String],
    right: &str,
    right_columns: &[String],
) -> String {
    (0..NAME_KEY)
        .map(|index| {
            let (l, r) = (&left_columns[index], &right_columns[index]);
            format!("({left}.{l} IS {right}.{r} AND typeof({left}.{l})=typeof({right}.{r}))")
        })
        .collect::<Vec<_>>()
        .join(" AND ")
}

fn hash_spooled(digest: &mut Sha256, spool: &OwnedRows, family: &HashedFamily<'_>) -> Result<()> {
    hash_cell(digest, family.name.as_bytes());
    if !spool.has_family(family.table) {
        hash_cell(digest, &0u64.to_be_bytes());
        return Ok(());
    }
    let columns = spool.column_names(family.table);
    let table = format!("{} n", OwnedRows::table(family.table));
    let candidates = if family.visible_only {
        let mut sources = Vec::new();
        for other in ["binding_alternatives", "binding_blockers"] {
            if spool.has_family(other) {
                let other_columns = spool.column_names(other);
                let legacy = if other == "binding_blockers" {
                    format!(" AND o.{}=0", other_columns[INVENTORY_ONLY_COLUMN])
                } else {
                    String::new()
                };
                sources.push(format!(
                    "EXISTS(SELECT 1 FROM {} o WHERE {}{legacy})",
                    OwnedRows::table(other),
                    same_name_key("o", &other_columns, "n", &columns)
                ));
            }
        }
        if sources.is_empty() {
            "0".to_owned()
        } else {
            sources.join(" OR ")
        }
    } else if family.table == "binding_blockers" {
        format!("n.{}=0", columns[INVENTORY_ONLY_COLUMN])
    } else {
        "1".to_owned()
    };
    let mut selected = format!("({candidates})");
    if let Some(scope) = family.scope {
        let scope = &columns[scope];
        // Construction check first: the scope identity is always a blob.
        let invalid = count_where(
            spool,
            &format!(
                "SELECT count(*) FROM {table} WHERE ({candidates}) AND typeof(n.{scope})<>'blob'"
            ),
        )?;
        if invalid != 0 {
            return Err(StoreError::corrupt(format!(
                "a scope identity is a blob: {} rows of {} are not",
                invalid, family.name
            )));
        }
        selected = format!("({candidates}) AND n.{scope}=x''");
    }
    let reals = typeof_real("n", &columns, family.columns);
    if count_where(
        spool,
        &format!("SELECT count(*) FROM {table} WHERE ({selected}) AND ({reals})"),
    )? != 0
    {
        return Err(StoreError::corrupt(
            "binding authority contains no floating point values",
        ));
    }
    let rows = count_where(
        spool,
        &format!("SELECT count(*) FROM {table} WHERE {selected}"),
    )?;
    hash_cell(digest, &(rows as u64).to_be_bytes());
    let names: Vec<&str> = family
        .columns
        .iter()
        .map(|index| columns[*index].as_str())
        .collect();
    let keys: Vec<String> = names
        .iter()
        .map(|name| order_key(&format!("n.{name}")))
        .collect();
    spool.with_connection(|conn| {
        let mut statement = conn.prepare(&OwnedRows::sql(&format!(
            "SELECT {} FROM {table} WHERE {selected} ORDER BY {}",
            names
                .iter()
                .map(|name| format!("n.{name}"))
                .collect::<Vec<_>>()
                .join(","),
            keys.join(",")
        )))?;
        let mut sorted = statement.query([])?;
        while let Some(row) = sorted.next()? {
            for index in 0..names.len() {
                hash_value(digest, row.get_ref(index)?)?;
            }
        }
        Ok(())
    })
}

/// Hash binding owners, visible names, alternatives and blockers from the spool.
pub(super) fn hash_authority(digest: &mut Sha256, spool: &OwnedRows) -> Result<()> {
    // Real cells in the five key columns were rejected when the key sets were
    // encoded in memory, for every row of the three name-keyed relations.
    for table in ["binding_names", "binding_alternatives", "binding_blockers"] {
        if spool.has_family(table) {
            let columns = spool.column_names(table);
            let reals = typeof_real("n", &columns, &[0, 1, 2, 3, 4]);
            if count_where(
                spool,
                &format!(
                    "SELECT count(*) FROM {} n WHERE {reals}",
                    OwnedRows::table(table)
                ),
            )? != 0
            {
                return Err(StoreError::corrupt(
                    "binding authority contains no floating point values",
                ));
            }
        }
    }
    // Name keys are matched many times; index the two probed relations once.
    for (table, index) in [
        ("binding_alternatives", "rust_owned_alternatives_key"),
        ("binding_blockers", "rust_owned_blockers_key"),
    ] {
        if spool.has_family(table) {
            let columns = spool.column_names(table);
            spool.with_connection(|conn| {
                conn.execute_batch(&OwnedRows::sql(&format!(
                    "CREATE INDEX main.{index} ON rust_owned_{table}({})",
                    columns[..NAME_KEY].join(",")
                )))?;
                Ok(())
            })?;
        }
    }
    hash_spooled(
        digest,
        spool,
        &HashedFamily {
            name: "binding-owners",
            table: "binding_owners",
            columns: &[0, 1, 6, 9],
            scope: Some(3),
            visible_only: false,
        },
    )?;
    hash_spooled(
        digest,
        spool,
        &HashedFamily {
            name: "binding-names",
            table: "binding_names",
            columns: &[0, 3, 4, 5],
            scope: Some(2),
            visible_only: true,
        },
    )?;
    hash_spooled(
        digest,
        spool,
        &HashedFamily {
            name: "binding-alternatives",
            table: "binding_alternatives",
            columns: &[
                0, 3, 4, 5, 6, 7, 8, 9, 13, 14, 15, 16, 17, 19, 20, 21, 23, 24, 25,
            ],
            scope: Some(2),
            visible_only: false,
        },
    )?;
    hash_spooled(
        digest,
        spool,
        &HashedFamily {
            name: "binding-blockers",
            table: "binding_blockers",
            columns: &[0, 3, 4, 5, 6, 7, 8, 10, 12, 13, 14, 15],
            scope: Some(2),
            visible_only: false,
        },
    )
}

/// Hash one digest-only projection captured into the spool: every column of
/// every row, as the former `encode_name_level_row` set did.
pub(super) fn hash_surface_family(
    digest: &mut Sha256,
    spool: &OwnedRows,
    family: &str,
    table: &'static str,
) -> Result<()> {
    let width = spool.column_names(table).len();
    let columns: Vec<usize> = (0..width).collect();
    hash_spooled(
        digest,
        spool,
        &HashedFamily {
            name: family,
            table,
            columns: &columns,
            scope: None,
            visible_only: false,
        },
    )
}

// Independent in-memory encoders: the test oracle for the spooled hash.
#[cfg(test)]
pub(super) fn encode_name_level_row<'a>(cells: impl Iterator<Item = &'a Value>) -> Vec<Vec<u8>> {
    cells
        .map(|value| {
            let mut cell = Vec::new();
            match value {
                Value::Null => cell.push(0),
                Value::Text(value) => {
                    cell.push(1);
                    cell.extend_from_slice(value.as_bytes());
                }
                Value::Blob(value) => {
                    cell.push(2);
                    cell.extend_from_slice(value);
                }
                Value::Integer(value) => {
                    cell.push(3);
                    cell.extend_from_slice(&value.to_be_bytes());
                }
                Value::Real(_) => {
                    unreachable!("binding authority contains no floating point values")
                }
            }
            cell
        })
        .collect()
}

#[cfg(test)]
pub(super) fn hash_row_set(digest: &mut Sha256, family: &str, mut rows: Vec<Vec<Vec<u8>>>) {
    hash_cell(digest, family.as_bytes());
    hash_cell(digest, &(rows.len() as u64).to_be_bytes());
    rows.sort_unstable();
    for row in rows {
        for cell in row {
            hash_cell(digest, &cell);
        }
    }
}

/// The hashed columns of the module-level rows of one binding-authority family.
///
/// A row of a fn-local owner is omitted. A local owner's only key is a scope
/// ordinal, and no unit other than the crate itself reads one: a dependent
/// reads a foreign crate's module owners and module-level exports, and
/// summaries reject a lexical provider in another unit. The crate's own
/// derivations are reached by its own member blobs, not by this digest.
/// `scope_identity_column` is the dense scope column used to recognise a module
/// owner (empty for a module, per `cr_authority_owner_keys`).
#[cfg(test)]
pub(super) fn module_level_rows(
    rows: &[Vec<Value>],
    scope_identity_column: usize,
    columns: &[usize],
) -> Vec<Vec<Vec<u8>>> {
    rows.iter()
        .filter(|row| {
            let Value::Blob(scope) = &row[scope_identity_column] else {
                unreachable!(
                    "a scope identity is a blob: {:?}",
                    row[scope_identity_column]
                )
            };
            scope.is_empty()
        })
        .map(|row| {
            encode_name_level_row(
                row.iter()
                    .enumerate()
                    .filter(|(column, _)| columns.contains(column))
                    .map(|(_, value)| value),
            )
        })
        .collect()
}

// A declaration is owned by the scope head of its direct definition path.
// This reads native structure, not source extents guessed from spelling.
pub(super) const LOCAL_DECLARATIONS_SQL: &str = "INSERT OR IGNORE INTO cr_authority_local_seeds
 SELECT DISTINCT owner.owner,cr_authority_namespace(name.namespace),
 name.spelling,owner.crate_key,owner.module_path,name.spelling,
 authority.blob_id,authority.source_site,'declaration','private',NULL
 FROM cr_binding_owners owner CROSS JOIN cr_identity identity ON identity.crate_key=owner.crate_key
 CROSS JOIN resolution_node_catalog scope ON scope.blob_id=owner.blob_id AND scope.source_scope=owner.binder_scope
 CROSS JOIN resolution_paths path INDEXED BY resolution_paths_forward
 ON path.blob_id=scope.blob_id AND path.start_node=scope.local_key
 CROSS JOIN resolution_identities name ON name.id=path.start_lead_identity
 CROSS JOIN resolution_node_catalog endpoint ON endpoint.blob_id=path.blob_id AND endpoint.local_key=path.end_node
 CROSS JOIN resolution_rust_declaration_authorities authority
 ON authority.blob_id=endpoint.blob_id AND authority.semantic_key=endpoint.semantic_local_key
 WHERE owner.blob_id<>0 AND owner.binder_scope>=0 AND scope.kind=1
 AND path.root_terminal IS NULL AND path.end_lead_identity IS NULL AND path.end_lead_local IS NULL
 AND cr_authority_cfg(json(authority.cfg_condition),?1)=1";

// Walk forward from scope heads: endpoints have no semantic-key index, so
// starting from authorities scanned every node and path of the blob per declaration.
pub(super) const LOCAL_OWNERS_SQL: &str = "INSERT INTO cr_binding_owners(crate_key,module_path,blob_id,binder_scope)
 SELECT * FROM (
SELECT identity.crate_key,member.module_path,scope.blob_id,scope.source_scope
 FROM cr_member_blobs selected CROSS JOIN cr_identity identity
 CROSS JOIN resolution_node_catalog scope ON scope.blob_id=selected.blob_id AND scope.kind=1
 CROSS JOIN resolution_paths path INDEXED BY resolution_paths_forward
 ON path.blob_id=scope.blob_id AND path.start_node=scope.local_key
 CROSS JOIN resolution_node_catalog endpoint ON endpoint.blob_id=path.blob_id AND endpoint.local_key=path.end_node
 CROSS JOIN resolution_rust_declaration_authorities authority
 ON authority.blob_id=endpoint.blob_id AND authority.semantic_key=endpoint.semantic_local_key
 CROSS JOIN source_declarations declaration ON declaration.blob_id=authority.blob_id AND declaration.declaration_id=authority.declaration
 CROSS JOIN cr_members member ON member.blob_id=scope.blob_id
 AND declaration.start_byte>=member.start_byte AND declaration.end_byte<=member.end_byte
 CROSS JOIN source_rust_module_scopes module ON module.blob_id=member.blob_id AND module.ordinal=member.scope_ordinal
 WHERE scope.source_scope IS NOT NULL AND scope.source_scope<>module.resolution_scope
 AND path.start_lead_identity IS NOT NULL AND path.root_terminal IS NULL
 AND NOT EXISTS(SELECT 1 FROM resolution_member_scope_properties body WHERE body.blob_id=scope.blob_id AND body.scope_head_node_key=scope.local_key)
 AND NOT EXISTS(SELECT 1 FROM cr_scopes inner_module WHERE inner_module.blob_id=member.blob_id
 AND inner_module.scope_ordinal<>member.scope_ordinal AND inner_module.start_byte>=member.start_byte
 AND inner_module.end_byte<=member.end_byte AND declaration.start_byte>=inner_module.start_byte
 AND declaration.end_byte<=inner_module.end_byte)
) WHERE true ON CONFLICT DO NOTHING";

pub(super) const LOCAL_PARENTS_SQL: &str = "WITH RECURSIVE ancestors(owner,blob_id,node) AS (
 SELECT owner.owner,scope.blob_id,path.end_node
 FROM cr_binding_owners owner
 CROSS JOIN resolution_node_catalog scope ON scope.blob_id=owner.blob_id AND scope.source_scope=owner.binder_scope
 CROSS JOIN resolution_paths path INDEXED BY resolution_paths_forward ON path.blob_id=scope.blob_id AND path.start_node=scope.local_key
 WHERE owner.blob_id<>0 AND path.start_lead_identity IS NULL AND path.start_lead_local IS NULL
 AND path.end_lead_identity IS NULL AND path.end_lead_local IS NULL AND path.end_node>=0
 UNION
 SELECT ancestor.owner,ancestor.blob_id,path.end_node FROM ancestors ancestor
 CROSS JOIN resolution_node_catalog node ON node.blob_id=ancestor.blob_id AND node.local_key=ancestor.node
 CROSS JOIN resolution_paths path INDEXED BY resolution_paths_forward ON path.blob_id=node.blob_id AND path.start_node=node.local_key
 WHERE path.start_lead_identity IS NULL AND path.start_lead_local IS NULL
 AND path.end_lead_identity IS NULL AND path.end_lead_local IS NULL AND path.end_node>=0
 AND NOT EXISTS(SELECT 1 FROM cr_binding_owners matched WHERE matched.blob_id=node.blob_id AND matched.binder_scope=node.source_scope)
 ) UPDATE cr_binding_owners AS owner SET parent_owner=COALESCE((
 SELECT parent.owner FROM ancestors ancestor
 CROSS JOIN resolution_node_catalog node ON node.blob_id=ancestor.blob_id AND node.local_key=ancestor.node
 CROSS JOIN cr_binding_owners parent ON parent.blob_id=node.blob_id AND parent.binder_scope=node.source_scope
 AND parent.crate_key=owner.crate_key AND parent.module_path=owner.module_path
 WHERE ancestor.owner=owner.owner),parent_owner) WHERE owner.blob_id<>0";

#[cfg(test)]
mod spooled_hash_tests {
    use super::*;
    use crate::analyzer::store::cache_budget::StoreCacheBudget;
    use brokk_bifrost_core::retention_budget::RetentionBudget;

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#14160: undemanded cfg blockers need a summary proof without changing the topology or foreign capture"
    )]
    fn summary_only_blockers_preserve_topology_reasons_and_capture_digest() {
        use super::foreign_capture::{LookupKey, Reader};
        let store = AnalyzerStore::open_ephemeral().unwrap();
        let conn = store.conn.lock().unwrap();
        let _fixture = crate::analyzer::store::sealed_families::Fixture::new(&conn);
        prepare_tables(&conn).unwrap();
        conn.execute_batch(
            "INSERT INTO resolution_unit_summaries
               (summary_id,lang,unit_kind,unit_key,summary_digest,producer_epoch,derivation_identity,complete,publication_state)
             VALUES(1,'rust','rust_crate',zeroblob(32),zeroblob(32),'test',zeroblob(32),1,'building');
             INSERT INTO resolution_unit_summary_members(summary_id,member_ordinal,rel_path,source_role)
             VALUES(1,0,'src/a.rs','source');
             INSERT INTO rust_resolution_unit_summary_binding_owners
               (summary_id,owner_handle,module_path,kind,closed) VALUES(1,0,'crate','module',0);
             INSERT INTO cr_identity VALUES(zeroblob(32));
             INSERT INTO cr_binding_owners(owner,crate_key,module_path,blob_id,binder_scope)
             VALUES(1,zeroblob(32),'crate',0,0);
             INSERT INTO cr_authority_blockers VALUES
             (1,'value','','OpenBoundary','workspace_local',zeroblob(32),'crate','','owner',0,1,
              'OpenBoundary','','value',1,0,0);
             INSERT INTO cr_foreign VALUES(zeroblob(32),1,'provider');
             INSERT INTO cr_foreign_summary VALUES(zeroblob(32),1);
             INSERT INTO rust_resolution_unit_summary_binding_blockers
               (summary_id,owner_handle,namespace,name,reason,boundary,evidence_unit_key,
                evidence_module_path,evidence_kind,blocker_ordinal,evidence_form,evidence_owner_handle)
             VALUES(1,0,'value','','OpenBoundary','workspace_local',zeroblob(32),'crate','owner',0,'owner',0);",
        ).unwrap();
        let directory = tempfile::tempdir().unwrap();
        let projection = || {
            let mut families = families(0);
            families.blockers = query_values(&conn, SUMMARY_REASONS_SQL.as_str()).unwrap();
            let topology_digest = spooled(&spool_of(directory.path(), &families)).unwrap();
            let legacy = query_values(&conn, REASONS_SQL.as_str()).unwrap();
            let reader = Reader::AuthorityBlockers;
            let (captures, _) = foreign_capture::capture_raw(
                &conn,
                reader,
                &[LookupKey::Module {
                    unit_key: [0; 32],
                    module_path: "crate".into(),
                }],
                &brokk_bifrost_core::retention_budget::RetentionBudget::retain_nothing(),
                &crate::CancellationToken::default(),
            )
            .unwrap();
            assert_eq!(captures.len(), 1);
            (
                legacy,
                topology_digest,
                foreign_capture::key_digest(reader, &captures[0]),
            )
        };
        let without = projection();
        assert_eq!(without.0.len(), 1);
        conn.execute_batch(
            "INSERT INTO cr_authority_blockers VALUES
             (1,'value','maybe','unknown_activation','workspace_local',zeroblob(32),'crate','src/a.rs','import',2,0,
              'unknown_activation','maybe','value',1,1,1);
             INSERT INTO rust_resolution_unit_summary_binding_blockers
               (summary_id,owner_handle,namespace,name,reason,boundary,evidence_unit_key,
                evidence_module_path,evidence_kind,blocker_ordinal,evidence_form,evidence_member_ordinal,evidence_import_ordinal,inventory_decision_count)
             VALUES(1,0,'value','maybe','unknown_activation','workspace_local',zeroblob(32),'crate','import',0,'local',0,2,1);",
        ).unwrap();
        assert_eq!(
            query_values(&conn, SUMMARY_REASONS_SQL.as_str())
                .unwrap()
                .len(),
            2
        );
        assert_eq!(projection(), without);
    }
    use std::collections::BTreeSet;

    fn cell(seed: u64) -> Value {
        match seed % 9 {
            0 => Value::Null,
            1 => Value::Text(String::new()),
            2 => Value::Text("a\0b".into()),
            3 => Value::Text("é".into()),
            4 => Value::Blob(vec![]),
            5 => Value::Blob(vec![0, 255]),
            6 => Value::Integer(0),
            7 => Value::Integer(-1),
            _ => Value::Integer([i64::MIN, i64::MAX, 1][(seed / 9 % 3) as usize]),
        }
    }
    /// Rows whose first five (key) cells repeat every `period` rows, so keys
    /// collide across families and rows repeat exactly (multiplicity matters).
    fn rows(
        width: usize,
        scope: Option<usize>,
        count: usize,
        period: usize,
        salt: u64,
    ) -> Vec<Vec<Value>> {
        (0..count)
            .map(|r| {
                (0..width)
                    .map(|c| match (Some(c) == scope, c < 5) {
                        (true, _) => Value::Blob(if r % 3 == 0 { vec![] } else { vec![r as u8] }),
                        (false, true) => cell(((r % period) * 3 + c * 5) as u64),
                        (false, false) => cell(((r % 4) * 2) as u64 + c as u64 * 3 + salt),
                    })
                    .collect()
            })
            .collect()
    }
    struct Families {
        owners: Vec<Vec<Value>>,
        names: Vec<Vec<Value>>,
        alternatives: Vec<Vec<Value>>,
        blockers: Vec<Vec<Value>>,
    }
    fn families(salt: u64) -> Families {
        Families {
            owners: rows(10, Some(3), 24, 5, salt),
            names: rows(6, Some(2), 40, 7, salt),
            alternatives: rows(26, Some(2), 30, 5, salt),
            blockers: rows(16, Some(2), 18, 4, salt)
                .into_iter()
                .map(|mut row| {
                    row.push(Value::Integer(0));
                    row
                })
                .collect(),
        }
    }
    fn legacy(f: &Families) -> (Vec<u8>, usize) {
        let mut digest = Sha256::new();
        hash_row_set(
            &mut digest,
            "binding-owners",
            module_level_rows(&f.owners, 3, &[0, 1, 6, 9]),
        );
        let bound: BTreeSet<_> = f
            .alternatives
            .iter()
            .chain(&f.blockers)
            .map(|row| encode_name_level_row(row[..5].iter()))
            .collect();
        let visible: Vec<_> = f
            .names
            .iter()
            .filter(|row| bound.contains(&encode_name_level_row(row[..5].iter())))
            .cloned()
            .collect();
        let visible_count = visible.len();
        hash_row_set(
            &mut digest,
            "binding-names",
            module_level_rows(&visible, 2, &[0, 3, 4, 5]),
        );
        hash_row_set(
            &mut digest,
            "binding-alternatives",
            module_level_rows(
                &f.alternatives,
                2,
                &[
                    0, 3, 4, 5, 6, 7, 8, 9, 13, 14, 15, 16, 17, 19, 20, 21, 23, 24, 25,
                ],
            ),
        );
        hash_row_set(
            &mut digest,
            "binding-blockers",
            module_level_rows(&f.blockers, 2, &[0, 3, 4, 5, 6, 7, 8, 10, 12, 13, 14, 15]),
        );
        (digest.finalize().to_vec(), visible_count)
    }
    fn spool_of(directory: &Path, f: &Families) -> OwnedRows {
        let owner = RetentionBudget::new(64 * 1024 * 1024);
        let budget = StoreCacheBudget::new(&owner).for_rust_request(&owner);
        let spool =
            OwnedRows::create_in(directory, &budget, &crate::CancellationToken::default()).unwrap();
        for (family, rows) in [
            ("binding_owners", &f.owners),
            ("binding_names", &f.names),
            ("binding_alternatives", &f.alternatives),
            ("binding_blockers", &f.blockers),
        ] {
            spool.append(family, rows.iter().cloned().map(Ok)).unwrap();
        }
        spool
    }
    fn spooled(spool: &OwnedRows) -> Result<Vec<u8>> {
        let mut digest = Sha256::new();
        hash_authority(&mut digest, spool)?;
        Ok(digest.finalize().to_vec())
    }

    #[test]
    fn spooled_authority_hash_equals_the_in_memory_multiset_hash() {
        let directory = tempfile::tempdir().unwrap();
        for salt in [0, 1, 5, 11] {
            let f = families(salt);
            let (expected, visible) = legacy(&f);
            assert!(
                0 < visible && visible < f.names.len(),
                "the fixture must both admit and drop names (salt {salt}): {visible}"
            );
            let spool = spool_of(directory.path(), &f);
            assert_eq!(spooled(&spool).unwrap(), expected, "salt {salt}");
        }
    }

    #[test]
    fn spooled_surface_hash_orders_every_storage_class_like_the_encoded_cells() {
        let directory = tempfile::tempdir().unwrap();
        let rows: Vec<Vec<Value>> = [
            [Value::Integer(-1), Value::Text("a".into())],
            [Value::Integer(i64::MAX), Value::Blob(vec![1])],
            [Value::Integer(i64::MIN), Value::Null],
            [Value::Integer(0), Value::Text(String::new())],
            [Value::Text("b".into()), Value::Blob(vec![])],
            [Value::Blob(vec![0]), Value::Text("a\0".into())],
            [Value::Null, Value::Integer(7)],
            [Value::Text("a\0".into()), Value::Text("é".into())],
            [Value::Text("a".into()), Value::Text("a".into())],
            [Value::Text("a".into()), Value::Text("a".into())],
        ]
        .into_iter()
        .map(Vec::from)
        .collect();
        let f = families(0);
        let spool = spool_of(directory.path(), &f);
        spool.declare("surface_probe", &["left", "right"]);
        spool
            .append("surface_probe", rows.iter().cloned().map(Ok))
            .unwrap();
        let mut actual = Sha256::new();
        hash_surface_family(&mut actual, &spool, "probe", "surface_probe").unwrap();
        let mut expected = Sha256::new();
        hash_row_set(
            &mut expected,
            "probe",
            rows.iter()
                .map(|row| encode_name_level_row(row.iter()))
                .collect(),
        );
        assert_eq!(actual.finalize(), expected.finalize());
    }

    #[test]
    fn spooled_hash_rejects_real_cells_and_invalid_scope_identities_like_the_multiset_hash() {
        let directory = tempfile::tempdir().unwrap();
        let rejected = |mutate: &dyn Fn(&mut Families)| {
            let mut f = families(0);
            mutate(&mut f);
            let legacy = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| legacy(&f)));
            let spooled = spooled(&spool_of(directory.path(), &f));
            assert!(legacy.is_err(), "the multiset hash rejects this input");
            assert!(spooled.is_err(), "the spooled hash rejects this input");
        };
        // A hashed Real, a Real in a name key, and a scope that is not a blob.
        rejected(&|f| f.owners[0][0] = Value::Real(0.5));
        rejected(&|f| f.alternatives[0][1] = Value::Real(1.0));
        rejected(&|f| f.names[0][4] = Value::Real(2.0));
        rejected(&|f| f.blockers[1][2] = Value::Integer(3));
        rejected(&|f| f.owners[2][3] = Value::Null);
    }
}
