//! Rewrite every registered id of TEMP relations (test builds).
//!
//! `rename_ids` applies one mapping to every registered integer column, every
//! `Tagged` arm and every registered JSON leaf. An incremental derivation that
//! re-allocates ids does the same to its retained state, and the renumbering
//! property of the canonical-order slice calls it to rename an attempt's input
//! and compare. Values that are not ids, surrogates and sentinels stay as they
//! are.
//!
//! The mapping receives the id's space, the blob that owns it and the id. A
//! dense id is allocated per blob, so declaration 1 of one file and declaration
//! 1 of another are different ids and a mapping may move one and not the other.
//! The owner is the blob's id before the rename; a blob id itself, a surrogate
//! and every other blob-independent value has no owner (`None`). A per-blob id
//! whose row names no blob (an evidence key of an unplaced file) also reaches
//! the mapping with `None`.
use std::collections::HashMap;

use rusqlite::Connection;
use rusqlite::types::Value;

use super::IdSpace;
use super::id_registry::{
    BlobOwner, ID_COLUMNS, IdKind, JSON_COLUMNS, NegativeEncoding, integer_leaves, json_column,
    registered,
};
use crate::analyzer::store::{Result, StoreError};

/// The mapping of one rename: (space, owning blob before the rename, id).
pub type Rename = dyn Fn(IdSpace, Option<i64>, i64) -> i64;

/// The renamed value of one cell of `kind` owned by `owner`. `discriminator`
/// is the rendered value of the discriminating column for a `Tagged` kind.
pub fn rename_value(
    kind: IdKind,
    owner: Option<i64>,
    value: i64,
    discriminator: Option<&str>,
    f: &Rename,
) -> i64 {
    match kind {
        IdKind::Space(space) => f(space, owner, value),
        IdKind::SpaceOrSentinel(space, sentinels) => {
            if sentinels.contains(&value) {
                value
            } else {
                f(space, owner, value)
            }
        }
        IdKind::Signed {
            space,
            sentinels,
            negative,
        } => {
            if sentinels.contains(&value) {
                value
            } else if value >= 0 {
                f(space, owner, value)
            } else {
                match negative {
                    // A rank over the imports in id order: an order-preserving
                    // rename keeps it, and `rename_ids` refuses a rename that
                    // does not.
                    NegativeEncoding::MaskRank => value,
                    NegativeEncoding::ImplRelationKey => {
                        // -2 - 4k is the subject path of relation key k, -3 - 4k its trait path.
                        let (offset, key) = match (-2 - value) % 4 {
                            0 => (2, (-2 - value) / 4),
                            1 => (3, (-3 - value) / 4),
                            other => unreachable!(
                                "an impl header ordinal is -2-4k or -3-4k, not {value} ({other})"
                            ),
                        };
                        -offset - 4 * f(IdSpace::RelationKey, owner, key)
                    }
                }
            }
        }
        tagged @ IdKind::Tagged { .. } => {
            let resolved =
                tagged.resolve(discriminator.expect("a tagged kind needs its discriminator"));
            assert!(
                !matches!(resolved, IdKind::Tagged { .. }),
                "a tagged arm is not tagged again"
            );
            rename_value(resolved, owner, value, None, f)
        }
        IdKind::Value | IdKind::Surrogate(_) | IdKind::DerivedFromDense | IdKind::Byte => value,
    }
}

/// The text a discriminating cell renders as.
fn render(value: &Value) -> String {
    match value {
        Value::Null => "NULL".to_owned(),
        Value::Integer(value) => value.to_string(),
        Value::Real(value) => value.to_string(),
        Value::Text(value) => value.clone(),
        Value::Blob(value) => format!("{value:?}"),
    }
}

/// One relation, read and renamed in memory.
struct Rewrite {
    relation: String,
    names: Vec<String>,
    has_rowid: bool,
    rows: Vec<Vec<Value>>,
}

impl Rewrite {
    /// The columns the rows are inserted with: the rowid first when the table
    /// has one that no column aliases.
    fn insert_columns(&self) -> Vec<&str> {
        let lead = if self.has_rowid { Some("rowid") } else { None };
        lead.into_iter()
            .chain(self.names.iter().map(String::as_str))
            .collect()
    }
}

/// Rename every registered id of `relations` (TEMP tables) with `f`.
///
/// The rows are read and renamed in memory first, so a rename that is refused
/// writes nothing. A rename is refused when a relation holds a numeric mask
/// scope (`-1 - row_number()` over the imports ordered by blob id, import
/// ordinal and module path) and `f` changes the relative order of the masked
/// imports: the scope is derived from that order, so renaming the imports
/// without recomputing it would leave a stale scope. A re-derivation is the
/// way to recompute it. Then each table is emptied and written back with its
/// rowids, with its TEMP triggers removed during the rewrite and restored
/// after it, so no trigger sees the rewrite as new facts.
pub fn rename_ids(conn: &Connection, relations: &[&str], f: &Rename) -> Result<()> {
    // The crate's own source paths, before any rename: the owner of a row that
    // names its file by path.
    let paths: HashMap<String, i64> = if table_exists(conn, "cr_authority_source_paths")? {
        conn.prepare("SELECT rel_path, blob_id FROM temp.cr_authority_source_paths")?
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?
            .collect::<rusqlite::Result<_>>()?
    } else {
        HashMap::new()
    };
    let mut masked = false;
    let mut rewrites = Vec::new();
    for relation in relations {
        if let Some(rewrite) = read_and_rename(conn, relation, f, &paths, &mut masked)? {
            rewrites.push(rewrite);
        }
    }
    if masked {
        check_mask_order(conn, f)?;
    }
    for rewrite in rewrites {
        write_back(conn, &rewrite)?;
    }
    Ok(())
}

fn table_exists(conn: &Connection, table: &str) -> Result<bool> {
    Ok(conn
        .prepare("SELECT 1 FROM temp.sqlite_schema WHERE type='table' AND name=?1")?
        .exists([table])?)
}

/// The blob that owns the id in `row`. `Ok(None)` for a row that names no blob.
/// A row that names a file the crate does not place is an error, not a skip.
fn owner_of(
    owner: BlobOwner,
    names: &[String],
    row: &[Value],
    paths: &HashMap<String, i64>,
    describe: impl Fn() -> String,
) -> Result<Option<i64>> {
    let at = |column: &str| {
        names
            .iter()
            .position(|name| name == column)
            .unwrap_or_else(|| panic!("owner column {column} is not a column of the relation"))
    };
    match owner {
        BlobOwner::Independent => Ok(None),
        BlobOwner::Column(column) => Ok(match &row[at(column)] {
            Value::Integer(blob) => Some(*blob),
            _ => None,
        }),
        BlobOwner::SourcePath(column) => match &row[at(column)] {
            Value::Text(path) if !path.is_empty() => paths.get(path).copied().map(Some).ok_or_else(|| {
                // cr_authority_source_paths keeps one path per blob, so a second
                // file with the same content, or a path of another crate, does
                // not resolve here. Resolving them is #16239.
                StoreError::new(format!(
                    "cannot rename {}: its source path {path:?} is not a placed path of this                      crate's own blobs (one path is kept per blob; a second file sharing a \
                     blob and a foreign path do not resolve, #16239)",
                    describe()
                ))
            }),
            _ => Ok(None),
        },
    }
}

fn read_and_rename(
    conn: &Connection,
    relation: &str,
    f: &Rename,
    paths: &HashMap<String, i64>,
    masked: &mut bool,
) -> Result<Option<Rewrite>> {
    let columns: Vec<(String, String, bool)> = conn
        .prepare(&format!(
            "SELECT name, type, pk FROM pragma_table_info('{relation}', 'temp')"
        ))?
        .query_map([], |row| {
            Ok((row.get(0)?, row.get(1)?, row.get::<_, i64>(2)? > 0))
        })?
        .collect::<rusqlite::Result<_>>()?;
    assert!(!columns.is_empty(), "{relation} is not a TEMP table");
    let names: Vec<String> = columns.iter().map(|(name, ..)| name.clone()).collect();
    let entries: Vec<Option<&'static super::id_registry::IdColumn>> = names
        .iter()
        .map(|name| {
            ID_COLUMNS
                .iter()
                .find(|entry| entry.relation == relation && entry.column == *name)
        })
        .collect();
    let json: Vec<_> = names
        .iter()
        .map(|name| json_column(relation, name))
        .collect();
    if entries
        .iter()
        .all(|entry| entry.is_none_or(|entry| matches!(entry.kind, IdKind::Value)))
        && json.iter().all(Option::is_none)
    {
        return Ok(None);
    }
    let has_rowid = conn
        .prepare(&format!("SELECT rowid FROM temp.{relation} LIMIT 0"))
        .is_ok();
    // A single INTEGER PRIMARY KEY column is the rowid itself.
    let alias = has_rowid
        && columns.iter().filter(|(_, _, pk)| *pk).count() == 1
        && columns
            .iter()
            .any(|(_, declared, pk)| *pk && declared.eq_ignore_ascii_case("INTEGER"));
    let lead = usize::from(has_rowid && !alias);
    let select = format!(
        "SELECT {}{} FROM temp.{relation}",
        if lead == 1 { "rowid, " } else { "" },
        names.join(", ")
    );
    let mut rows: Vec<Vec<Value>> = Vec::new();
    {
        let mut statement = conn.prepare(&select)?;
        let mut cursor = statement.query([])?;
        while let Some(row) = cursor.next()? {
            rows.push(
                (0..lead + names.len())
                    .map(|at| row.get::<_, Value>(at))
                    .collect::<rusqlite::Result<_>>()?,
            );
        }
    }
    for row in &mut rows {
        let snapshot: Vec<Value> = row[lead..].to_vec();
        for at in 0..names.len() {
            let cell = &mut row[lead + at];
            if let (Some(entry), Value::Integer(value)) = (entries[at], &mut *cell) {
                let discriminator = match entry.kind {
                    IdKind::Tagged { discriminator, .. } => {
                        let index = names
                            .iter()
                            .position(|name| name == discriminator)
                            .unwrap_or_else(|| panic!("{relation}: no column {discriminator}"));
                        Some(render(&snapshot[index]))
                    }
                    _ => None,
                };
                let owner = owner_of(entry.owner, &names, &snapshot, paths, || {
                    format!("{relation}.{} = {value}", entry.column)
                })?;
                let resolved = match entry.kind {
                    IdKind::Tagged { .. } => entry.kind.resolve(discriminator.as_deref().unwrap()),
                    other => other,
                };
                *masked |= is_mask(resolved, *value);
                *value = rename_value(entry.kind, owner, *value, discriminator.as_deref(), f);
            }
            if let (Some(column), Value::Text(text)) = (json[at], &mut *cell)
                && let Ok(document) = serde_json::from_str::<serde_json::Value>(text)
            {
                // json_replace keeps the key order of the stored text, so a
                // document no leaf of which moves is not rewritten.
                let mut replacements: Vec<(String, i64)> = Vec::new();
                for leaf in integer_leaves(&document) {
                    if let Some(kind) = leaf.kind_in(column) {
                        *masked |= is_mask(kind, leaf.value);
                        let owner = leaf.owner_in(column, paths).map_err(|path| {
                            StoreError::new(format!(
                                "cannot rename {relation}.{} leaf {} = {}: its source path {path:?} \
                                 is not a placed path of this crate's own blobs (#16239)",
                                column.column, leaf.key, leaf.value
                            ))
                        })?;
                        let renamed = rename_value(kind, owner, leaf.value, None, f);
                        if renamed != leaf.value {
                            replacements.push((leaf.path, renamed));
                        }
                    }
                }
                if !replacements.is_empty() {
                    let sql = format!(
                        "SELECT json_replace(?1{})",
                        (0..replacements.len())
                            .map(|n| format!(", ?{}, ?{}", 2 + 2 * n, 3 + 2 * n))
                            .collect::<String>()
                    );
                    let mut parameters: Vec<Value> = vec![Value::Text(text.clone())];
                    for (path, renamed) in replacements {
                        parameters.push(Value::Text(path));
                        parameters.push(Value::Integer(renamed));
                    }
                    *text = conn.query_row(
                        &sql,
                        rusqlite::params_from_iter(parameters.iter()),
                        |row| row.get(0),
                    )?;
                }
            }
        }
    }
    Ok(Some(Rewrite {
        relation: relation.to_owned(),
        names,
        has_rowid: lead == 1,
        rows,
    }))
}

/// Whether `value` is a numeric mask scope of `kind`.
fn is_mask(kind: IdKind, value: i64) -> bool {
    matches!(
        kind,
        IdKind::Signed {
            sentinels,
            negative: NegativeEncoding::MaskRank,
            ..
        } if value < 0 && !sentinels.contains(&value)
    )
}

/// The masked imports keep their relative order under `f`.
fn check_mask_order(conn: &Connection, f: &Rename) -> Result<()> {
    if !table_exists(conn, "cr_binding_masks")? {
        return Ok(());
    }
    let import_ordinal = registered("cr_binding_masks", "import_ordinal")
        .expect("the mask relation's import ordinal is registered");
    let mut keys: Vec<(i64, i64, String)> = conn
        .prepare("SELECT DISTINCT blob_id, import_ordinal, module_path FROM temp.cr_binding_masks")?
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))?
        .collect::<rusqlite::Result<_>>()?;
    keys.sort();
    let renamed: Vec<(i64, i64, &str)> = keys
        .iter()
        .map(|(blob, ordinal, module)| {
            (
                f(IdSpace::Blob, None, *blob),
                rename_value(import_ordinal, Some(*blob), *ordinal, None, f),
                module.as_str(),
            )
        })
        .collect();
    if let Some(at) = (1..renamed.len()).find(|&at| renamed[at - 1] >= renamed[at]) {
        return Err(StoreError::new(format!(
            "the renaming changes the relative order of masked imports, which numeric mask scopes \
             (-1 - row_number() over blob id, import ordinal, module path) are derived from: \
             {:?} and {:?} would be renamed to {:?} and {:?}; derive again instead of renaming",
            keys[at - 1],
            keys[at],
            renamed[at - 1],
            renamed[at]
        )));
    }
    Ok(())
}

fn write_back(conn: &Connection, rewrite: &Rewrite) -> Result<()> {
    let relation = &rewrite.relation;
    let triggers: Vec<(String, String)> = conn
        .prepare("SELECT name, sql FROM temp.sqlite_schema WHERE type='trigger' AND tbl_name=?1")?
        .query_map([relation], |row| Ok((row.get(0)?, row.get(1)?)))?
        .collect::<rusqlite::Result<_>>()?;
    for (name, _) in &triggers {
        conn.execute_batch(&format!("DROP TRIGGER temp.{name}"))?;
    }
    conn.execute_batch(&format!("DELETE FROM temp.{relation}"))?;
    let columns = rewrite.insert_columns();
    let insert = format!(
        "INSERT INTO temp.{relation}({}) VALUES({})",
        columns.join(", "),
        vec!["?"; columns.len()].join(", ")
    );
    let mut statement = conn.prepare(&insert)?;
    for row in &rewrite.rows {
        statement.execute(rusqlite::params_from_iter(row.iter()))?;
    }
    drop(statement);
    for (_, sql) in triggers {
        conn.execute_batch(&sql)?;
    }
    Ok(())
}

/// Every `cr_*` TEMP table that has a registered id column or JSON column.
pub fn registered_relations(conn: &Connection) -> Result<Vec<String>> {
    let tables: Vec<String> = conn
        .prepare(
            "SELECT name FROM temp.sqlite_schema
             WHERE type='table' AND name LIKE 'cr\\_%' ESCAPE '\\' ORDER BY name",
        )?
        .query_map([], |row| row.get(0))?
        .collect::<rusqlite::Result<_>>()?;
    Ok(tables
        .into_iter()
        .filter(|table| {
            ID_COLUMNS.iter().any(|entry| entry.relation == *table)
                || JSON_COLUMNS.iter().any(|json| json.relation == *table)
        })
        .collect())
}
