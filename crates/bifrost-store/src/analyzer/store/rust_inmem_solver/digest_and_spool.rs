//! Typed downstream gap evidence and its canonical publication rendering.
//!
//! Surface gaps retain interned identities, not per-occurrence JSON strings.
//! Candidate evidence is assembled once at the publication boundary from the
//! settled facts and ordered by natural crate key and module path.

use super::arena::{ArenaBudget, KeyId, SolverArena, StrId};
use super::public_surface::{SurfaceFactKind, SurfaceGraph, SurfaceReachability};
use crate::analyzer::store::{Result, StoreError};
use brokk_bifrost_core::analyzer::canonical_hash::lower_hex_string;
use rusqlite::types::Value;
use serde::Serialize;
use sha2::Sha256;
use std::collections::HashMap;
use std::marker::PhantomData;

fn declaration_kind(kind: Option<i64>) -> &'static str {
    match kind {
        Some(0) => "struct",
        Some(1) => "enum",
        Some(2) => "union",
        Some(3) => "trait",
        Some(4) => "inline_module",
        Some(5) => "external_module",
        Some(6) => "function",
        Some(7) => "function_signature",
        Some(8) => "field",
        Some(9) => "enum_variant",
        Some(10) => "const",
        Some(11) => "static",
        Some(12) => "macro",
        Some(13) => "type_alias",
        Some(14) => "associated_type",
        _ => "unknown",
    }
}

fn count_extra_rows<'a>(
    solver: &super::stage1::Solver<'_>,
    rows: impl Iterator<Item = &'a super::arena::ExtraInputRow>,
) -> Result<usize> {
    let mut count = 0usize;
    for _ in rows {
        if count.is_multiple_of(1024) {
            solver.foreign.check_cancelled()?;
        }
        count = count.saturating_add(1);
    }
    Ok(count)
}

/// Stream authority owner placements and their logical parents in SQL order.
pub(in crate::analyzer::store) fn spool_authority_owners(
    solver: &super::stage1::Solver<'_>,
    keys: &super::authority::AuthorityOwnerKeys,
    blockers: &super::authority::AuthorityBlockers,
    spool: &crate::analyzer::store::rust_unit_summaries::staged::owned::OwnedRows,
    owner: &brokk_bifrost_core::retention_budget::RetentionBudget,
) -> Result<()> {
    use super::authority::AuthorityOwnerKey;
    use super::state::OwnerId;

    solver.foreign.check_cancelled()?;
    let mut scratch = ArenaBudget::new(owner);
    scratch.ensure(
        keys.rows()
            .len()
            .saturating_mul(160)
            .saturating_add(solver.arena.members.len().saturating_mul(128))
            .saturating_add(blockers.rows().len().saturating_mul(64)),
    );
    let mut keys_by_owner = HashMap::<OwnerId, Vec<AuthorityOwnerKey>>::new();
    for (index, &key) in keys.rows().iter().enumerate() {
        if index % 1024 == 0 {
            solver.foreign.check_cancelled()?;
        }
        keys_by_owner.entry(key.owner).or_default().push(key);
    }
    let mut member_parents = HashMap::<StrId, Vec<Option<StrId>>>::new();
    for (index, member) in solver.arena.members.iter().enumerate() {
        if index % 1024 == 0 {
            solver.foreign.check_cancelled()?;
        }
        member_parents
            .entry(member.module_path)
            .or_default()
            .push(member.parent_module_path);
    }
    let (columns, rows) = solver
        .extra_rows("cr_enums")
        .ok_or_else(|| StoreError::corrupt("Rust authority lacks staged enums"))?;
    let mut enum_parents = HashMap::<StrId, Vec<StrId>>::new();
    for (index, row) in rows.enumerate() {
        if index % 1024 == 0 {
            solver.foreign.check_cancelled()?;
        }
        let (Some(container), Some(module)) = (
            solver.cell_str_id(columns, row, "container_path"),
            solver.cell_str_id(columns, row, "module_path"),
        ) else {
            return Err(StoreError::corrupt("invalid staged Rust enum"));
        };
        scratch.ensure(128);
        enum_parents.entry(container).or_default().push(module);
    }
    let mut open_owners = std::collections::HashSet::new();
    for (index, blocker) in blockers.rows().iter().enumerate() {
        if index % 1024 == 0 {
            solver.foreign.check_cancelled()?;
        }
        if solver.arena.string(blocker.name).is_empty() {
            open_owners.insert(blocker.owner);
        }
    }
    const SCRATCH: &str = "inmem_authority_owners";
    const COLUMNS: &[&str] = &[
        "module_path",
        "kind",
        "rel_path",
        "scope_identity",
        "blob_id",
        "native_scope",
        "parent_module_path",
        "parent_rel_path",
        "parent_scope_identity",
        "closed",
    ];
    spool.declare(SCRATCH, COLUMNS);
    spool.append(
        SCRATCH,
        keys.rows().iter().flat_map(|key| {
            let text = |id| Value::Text(solver.arena.string(id).to_owned());
            let rel = move |key: &AuthorityOwnerKey| match (key.scope_digest, key.rel_path) {
                (None, _) => Value::Text(String::new()),
                (Some(_), Some(path)) => text(path),
                (Some(_), None) => Value::Null,
            };
            let scope = |key: &AuthorityOwnerKey| {
                Value::Blob(
                    key.scope_digest
                        .map_or_else(Vec::new, |digest| digest.to_vec()),
                )
            };
            let closed = !open_owners.contains(&key.owner);
            let make_row =
                move |parent_module: Option<StrId>, parent_rel: Value, parent_scope: Value| {
                    Ok(vec![
                        text(key.module),
                        Value::Text(
                            if key.scope_digest.is_some() {
                                "local"
                            } else {
                                "module"
                            }
                            .to_owned(),
                        ),
                        rel(key),
                        scope(key),
                        key.blob_id.map_or(Value::Null, Value::Integer),
                        key.native_scope.map_or(Value::Null, Value::Integer),
                        parent_module.map_or(Value::Null, text),
                        parent_rel,
                        parent_scope,
                        Value::Integer(i64::from(closed)),
                    ])
                };
            if key.scope_digest.is_some() {
                let parents = key.parent.and_then(|id| keys_by_owner.get(&id));
                let missing = parents.is_none_or(Vec::is_empty);
                let iter = parents
                    .into_iter()
                    .flatten()
                    .map(Some)
                    .chain(std::iter::once(None).filter(move |_| missing));
                Box::new(iter.map(move |parent| {
                    make_row(
                        parent.map(|p| p.module),
                        parent.map_or_else(
                            || Value::Text(String::new()),
                            |p| match rel(p) {
                                Value::Null => Value::Text(String::new()),
                                value => value,
                            },
                        ),
                        parent.map_or_else(|| Value::Blob(Vec::new()), scope),
                    )
                })) as Box<dyn Iterator<Item = Result<Vec<Value>>> + '_>
            } else {
                let members = member_parents.get(&key.module);
                let enums = enum_parents.get(&key.module);
                let missing_member = members.is_none_or(Vec::is_empty);
                let missing_enum = enums.is_none_or(Vec::is_empty);
                let members = members
                    .into_iter()
                    .flatten()
                    .copied()
                    .chain(std::iter::once(None).filter(move |_| missing_member));
                Box::new(members.flat_map(move |parent| {
                    enums
                        .into_iter()
                        .flatten()
                        .copied()
                        .map(Some)
                        .chain(std::iter::once(None).filter(move |_| missing_enum))
                        .map(move |enum_parent| {
                            make_row(
                                parent.or(enum_parent),
                                Value::Text(String::new()),
                                Value::Blob(Vec::new()),
                            )
                        })
                })) as Box<dyn Iterator<Item = Result<Vec<Value>>> + '_>
            }
        }),
    )?;
    spool.declare("binding_owners", COLUMNS);
    if spool.has_family(SCRATCH) {
        spool.with_connection(|conn| {
            let table =
                crate::analyzer::store::rust_unit_summaries::staged::owned::OwnedRows::table(
                    SCRATCH,
                );
            let sql = crate::analyzer::store::rust_unit_summaries::staged::owned::OwnedRows::sql(
                &format!(
                    "SELECT DISTINCT {} FROM {table} ORDER BY 1,3,4",
                    COLUMNS.join(",")
                ),
            );
            let mut statement = conn.prepare(&sql)?;
            let rows = statement.query_map([], |row| {
                (0..COLUMNS.len())
                    .map(|index| row.get::<_, Value>(index))
                    .collect::<rusqlite::Result<Vec<_>>>()
            })?;
            spool.append("binding_owners", rows.map(|row| row.map_err(Into::into)))
        })?;
    }
    spool.drop_family(SCRATCH)
}

/// Stream complete-name decisions for every published owner placement.
pub(in crate::analyzer::store) fn spool_authority_names(
    solver: &super::stage1::Solver<'_>,
    keys: &super::authority::AuthorityOwnerKeys,
    blocked: &super::authority::AuthorityBlockedNames,
    spool: &crate::analyzer::store::rust_unit_summaries::staged::owned::OwnedRows,
    owner: &brokk_bifrost_core::retention_budget::RetentionBudget,
) -> Result<()> {
    use super::authority::AuthorityOwnerKey;
    use super::state::OwnerId;

    solver.foreign.check_cancelled()?;
    let mut scratch = ArenaBudget::new(owner);
    scratch.ensure(keys.rows().len().saturating_mul(160));
    let mut placements = HashMap::<OwnerId, Vec<AuthorityOwnerKey>>::new();
    for (index, &key) in keys.rows().iter().enumerate() {
        if index % 1024 == 0 {
            solver.foreign.check_cancelled()?;
        }
        placements.entry(key.owner).or_default().push(key);
    }
    const SCRATCH: &str = "inmem_authority_names";
    const COLUMNS: &[&str] = &[
        "module_path",
        "rel_path",
        "scope_identity",
        "namespace",
        "name",
        "complete",
    ];
    spool.declare(SCRATCH, COLUMNS);
    spool.append(
        SCRATCH,
        solver
            .state
            .names
            .iter()
            .flat_map(|&(owner_id, namespace, name)| {
                let node = solver.state.node_id(owner_id, namespace, name);
                let complete = solver.state.complete.contains(&(owner_id, namespace, name))
                    && node.is_none_or(|node| !blocked.contains(node));
                placements
                    .get(&owner_id)
                    .into_iter()
                    .flatten()
                    .filter(move |_| solver.arena.string(name) != "self")
                    .map(move |key| {
                        let rel = match (key.scope_digest, key.rel_path) {
                            (None, _) => Value::Text(String::new()),
                            (Some(_), Some(path)) => {
                                Value::Text(solver.arena.string(path).to_owned())
                            }
                            (Some(_), None) => Value::Null,
                        };
                        Ok(vec![
                            Value::Text(solver.arena.string(key.module).to_owned()),
                            rel,
                            Value::Blob(
                                key.scope_digest
                                    .map_or_else(Vec::new, |digest| digest.to_vec()),
                            ),
                            Value::Text(solver.arena.string(namespace).to_owned()),
                            Value::Text(solver.arena.string(name).to_owned()),
                            Value::Integer(i64::from(complete)),
                        ])
                    })
            }),
    )?;
    spool.declare("binding_names", COLUMNS);
    if spool.has_family(SCRATCH) {
        spool.with_connection(|conn| {
            let table =
                crate::analyzer::store::rust_unit_summaries::staged::owned::OwnedRows::table(
                    SCRATCH,
                );
            let sql = crate::analyzer::store::rust_unit_summaries::staged::owned::OwnedRows::sql(
                &format!(
                    "SELECT DISTINCT {} FROM {table} ORDER BY 1,2,3,4,5",
                    COLUMNS.join(",")
                ),
            );
            let mut statement = conn.prepare(&sql)?;
            let rows = statement.query_map([], |row| {
                (0..COLUMNS.len())
                    .map(|index| row.get::<_, Value>(index))
                    .collect::<rusqlite::Result<Vec<_>>>()
            })?;
            spool.append("binding_names", rows.map(|row| row.map_err(Into::into)))
        })?;
    }
    spool.drop_family(SCRATCH)
}

/// Preserve the publisher's blocker key order and gap-origin ordinals.
pub(in crate::analyzer::store) fn spool_authority_blockers(
    solver: &super::stage1::Solver<'_>,
    keys: &super::authority::AuthorityOwnerKeys,
    blockers: &super::authority::AuthorityBlockers,
    spool: &crate::analyzer::store::rust_unit_summaries::staged::owned::OwnedRows,
    owner: &brokk_bifrost_core::retention_budget::RetentionBudget,
) -> Result<()> {
    use super::authority::AuthorityOwnerKey;
    use super::state::OwnerId;

    solver.foreign.check_cancelled()?;
    let mut scratch = ArenaBudget::new(owner);
    scratch.ensure(keys.rows().len().saturating_mul(160));
    let mut placements = HashMap::<OwnerId, Vec<AuthorityOwnerKey>>::new();
    for (index, &key) in keys.rows().iter().enumerate() {
        if index % 1024 == 0 {
            solver.foreign.check_cancelled()?;
        }
        placements.entry(key.owner).or_default().push(key);
    }
    const SCRATCH: &str = "inmem_authority_blockers";
    const KEY: &str = "module_path,rel_path,scope_identity,namespace,name,reason,boundary,evidence_crate_key,evidence_module_path,evidence_rel_path,evidence_kind,evidence_key,evidence_reason,evidence_name,evidence_namespace,evidence_occurrences";
    const COLUMNS: &[&str] = &[
        "module_path",
        "rel_path",
        "scope_identity",
        "namespace",
        "name",
        "reason",
        "boundary",
        "evidence_crate_key",
        "evidence_module_path",
        "evidence_rel_path",
        "evidence_kind",
        "evidence_key",
        "evidence_reason",
        "evidence_name",
        "evidence_namespace",
        "evidence_occurrences",
        "inventory_gap",
        "inventory_only",
    ];
    spool.declare(SCRATCH, COLUMNS);
    spool.append(
        SCRATCH,
        blockers.rows().iter().flat_map(|blocker| {
            placements
                .get(&blocker.owner)
                .into_iter()
                .flatten()
                .map(move |key| {
                    let text = |id| Value::Text(solver.arena.string(id).to_owned());
                    let rel = match (key.scope_digest, key.rel_path) {
                        (None, _) => Value::Text(String::new()),
                        (Some(_), Some(path)) => text(path),
                        (Some(_), None) => Value::Null,
                    };
                    Ok(vec![
                        text(key.module),
                        rel,
                        Value::Blob(
                            key.scope_digest
                                .map_or_else(Vec::new, |digest| digest.to_vec()),
                        ),
                        text(blocker.namespace),
                        text(blocker.name),
                        text(blocker.reason),
                        text(blocker.boundary),
                        Value::Blob(solver.arena.key(blocker.evidence_unit).to_vec()),
                        text(blocker.evidence_module),
                        text(blocker.evidence_path),
                        text(blocker.evidence_kind),
                        Value::Integer(blocker.evidence_key),
                        text(blocker.evidence_reason),
                        text(blocker.evidence_name),
                        text(blocker.evidence_namespace),
                        Value::Integer(blocker.evidence_occurrences),
                        Value::Integer(
                            blocker.inventory_gap.map_or(0, |gap| {
                                i64::try_from(gap + 1).expect("gap index fits i64")
                            }),
                        ),
                        Value::Integer(i64::from(blocker.inventory_only)),
                    ])
                })
        }),
    )?;
    spool.declare(
        "binding_blockers",
        &COLUMNS[..16]
            .iter()
            .copied()
            .chain(std::iter::once("inventory_only"))
            .collect::<Vec<_>>(),
    );
    spool.declare(
        "binding_blocker_origins",
        &["blocker_row_ordinal", "gap_id"],
    );
    if spool.has_family(SCRATCH) {
        spool.with_connection(|conn| {
            let table = crate::analyzer::store::rust_unit_summaries::staged::owned::OwnedRows::table(SCRATCH);
            let sql = crate::analyzer::store::rust_unit_summaries::staged::owned::OwnedRows::sql(&format!("SELECT {KEY},min(inventory_only) FROM {table} GROUP BY {KEY} ORDER BY {KEY}"));
            let mut statement = conn.prepare(&sql)?;
            let rows = statement.query_map([], |row| (0..17).map(|index| row.get::<_, Value>(index)).collect::<rusqlite::Result<Vec<_>>>())?;
            spool.append("binding_blockers", rows.map(|row| row.map_err(Into::into)))?;
            let sql = crate::analyzer::store::rust_unit_summaries::staged::owned::OwnedRows::sql(&format!("WITH ranked AS (SELECT dense_rank() OVER (ORDER BY {KEY})-1 AS blocker_row_ordinal,rel_path,scope_identity,inventory_gap FROM {table}) SELECT DISTINCT blocker_row_ordinal,inventory_gap FROM ranked WHERE rel_path='' AND scope_identity=X'' AND inventory_gap<>0 ORDER BY 1,2"));
            let mut statement = conn.prepare(&sql)?;
            let rows = statement.query_map([], |row| Ok(vec![row.get::<_,Value>(0)?,row.get::<_,Value>(1)?]))?;
            spool.append("binding_blocker_origins", rows.map(|row| row.map_err(Into::into)))
        })?;
    }
    spool.drop_family(SCRATCH)
}

/// Extract the scalar values used by the inventory schema without retaining
/// a JSON tree in the graph. Structured values are not valid for these fields.
fn inventory_scalar(value: Option<&serde_json::Value>) -> Result<Value> {
    Ok(match value {
        None | Some(serde_json::Value::Null) => Value::Null,
        Some(serde_json::Value::Bool(value)) => Value::Integer(i64::from(*value)),
        Some(serde_json::Value::Number(value)) => {
            if let Some(number) = value.as_i64() {
                Value::Integer(number)
            } else {
                Value::Real(
                    value
                        .as_f64()
                        .ok_or_else(|| StoreError::corrupt("invalid Rust inventory number"))?,
                )
            }
        }
        Some(serde_json::Value::String(value)) => Value::Text(value.clone()),
        Some(_) => return Err(StoreError::corrupt("non-scalar Rust inventory field")),
    })
}

fn inventory_unhex(value: &str) -> Option<Vec<u8>> {
    fn nibble(value: u8) -> Option<u8> {
        match value {
            b'0'..=b'9' => Some(value - b'0'),
            b'a'..=b'f' => Some(value - b'a' + 10),
            b'A'..=b'F' => Some(value - b'A' + 10),
            _ => None,
        }
    }
    let (pairs, remainder) = value.as_bytes().as_chunks::<2>();
    if !remainder.is_empty() {
        return None;
    }
    pairs
        .iter()
        .try_fold(Vec::with_capacity(value.len() / 2), |mut decoded, pair| {
            decoded.push((nibble(pair[0])? << 4) | nibble(pair[1])?);
            Some(decoded)
        })
}

/// Stream inventory decisions from typed gap coordinates. The bounded owned
/// spool evaluates SQLite's JSON equality partition only for occurrence ranks;
/// gap evidence itself is decoded once and no TEMP relation is populated.
pub(in crate::analyzer::store) fn spool_inventory_decisions(
    solver: &super::stage1::Solver<'_>,
    blockers: &super::authority::AuthorityBlockers,
    spool: &crate::analyzer::store::rust_unit_summaries::staged::owned::OwnedRows,
    owner: &brokk_bifrost_core::retention_budget::RetentionBudget,
) -> Result<()> {
    use super::state::GapRow;
    use std::collections::HashSet;

    solver.foreign.check_cancelled()?;
    let identity = solver
        .identity()
        .ok_or_else(|| StoreError::corrupt("Rust inventory has no crate identity"))?;
    let mut scratch = ArenaBudget::new(owner);
    scratch.ensure(
        blockers
            .rows()
            .len()
            .saturating_mul(64)
            .saturating_add(solver.state.owners.len().saturating_mul(64))
            .saturating_add(solver.arena.members.len().saturating_mul(128)),
    );
    let mut linked = HashSet::new();
    for (index, blocker) in blockers.rows().iter().enumerate() {
        if index % 1024 == 0 {
            solver.foreign.check_cancelled()?;
        }
        if let Some(gap) = blocker.inventory_gap {
            linked.insert(gap);
        }
    }
    let mut local_modules = HashSet::new();
    for (index, row) in solver.state.owners.iter().enumerate() {
        if index % 1024 == 0 {
            solver.foreign.check_cancelled()?;
        }
        if row.crate_key == identity && row.blob_id == 0 && row.binder_scope == 0 {
            local_modules.insert(row.module_path);
        }
    }
    let mut members = HashMap::<(StrId, i64), Vec<StrId>>::new();
    for (index, row) in solver.arena.members.iter().enumerate() {
        if index % 1024 == 0 {
            solver.foreign.check_cancelled()?;
        }
        members
            .entry((row.module_path, solver.arena.blob_store_id(row.blob_id)))
            .or_default()
            .push(row.rel_path);
    }
    const SCRATCH: &str = "inmem_inventory_decisions";
    const COLUMNS: &[&str] = &[
        "gap_id",
        "gap_kind",
        "subject",
        "module_path",
        "subject_level",
        "gap_namespace",
        "source_namespace",
        "source_unit_key",
        "source_module_path",
        "blob_id",
        "source_placement",
        "rel_path",
        "declaration_id",
        "invocation_occurrence",
        "import_ordinal",
        "reason",
        "boundary",
        "decided",
        "replay_covered",
        "invocation_name",
        "macro_name",
        "invocation_origin",
        "detail",
    ];
    spool.declare(SCRATCH, COLUMNS);
    let rows = solver
        .state
        .gaps
        .iter()
        .enumerate()
        .filter_map(|(index, gap)| {
            if index % 1024 == 0
                && let Err(error) = solver.foreign.check_cancelled()
            {
                return Some(Err(error));
            }
            let kind = gap.gap_kind?;
            let subject = gap.subject?;
            if !matches!(
                solver.arena.string(kind),
                "open_export_inventory"
                    | "unknown_activation"
                    | "unresolved_visibility"
                    | "unplaced_module"
                    | "duplicate_placement"
            ) {
                return None;
            }
            let subject_text = solver.arena.string(subject);
            const PREFIX: &str = "public-module-surface:";
            if subject_text
                .get(..PREFIX.len())
                .is_some_and(|prefix| prefix.eq_ignore_ascii_case(PREFIX))
            {
                return None;
            }
            let module = gap.inventory_owner_module.unwrap_or(subject);
            if !linked.contains(&index) && !local_modules.contains(&module) {
                return None;
            }
            Some((|| -> Result<Vec<Value>> {
                let mut json_budget = ArenaBudget::new(owner);
                // A parsed tree can use many values and map entries per byte.
                json_budget.ensure(
                    gap.detail
                        .as_ref()
                        .map_or(0, |detail| detail.len().saturating_mul(32))
                        .saturating_add(512),
                );
                let document: serde_json::Value = match &gap.detail {
                    Some(detail) => serde_json::from_str(detail).map_err(|error| {
                        StoreError::corrupt(format!("invalid Rust inventory JSON: {error}"))
                    })?,
                    None => serde_json::Value::Null,
                };
                let routed = document
                    .get("inventory")
                    .is_some_and(serde_json::Value::is_object);
                let source = if routed {
                    &document["inventory"]
                } else {
                    &document
                };
                let original: Option<&GapRow> = match gap.sources.as_slice() {
                    [source] => solver.state.gaps.get(*source),
                    _ => None,
                };
                let source_module = original
                    .and_then(|row| row.inventory_source_module)
                    .or(gap.inventory_source_module);
                let source_path = original
                    .and_then(|row| row.inventory_source_path)
                    .or(gap.inventory_source_path);
                let source_module_text = if let Some(module) = source_module {
                    Some(solver.arena.string(module))
                } else {
                    match source.get("module_path") {
                        None | Some(serde_json::Value::Null) => None,
                        Some(serde_json::Value::String(module)) => Some(module.as_str()),
                        Some(_) => {
                            return Err(StoreError::corrupt(
                                "invalid Rust inventory source module",
                            ));
                        }
                    }
                };
                let source_key = match source.get("unit_key") {
                    Some(serde_json::Value::String(value)) => inventory_unhex(value),
                    _ => Some(solver.arena.key(identity).to_vec()),
                };
                let blob = match inventory_scalar(source.get("member_blob"))? {
                    Value::Null | Value::Integer(0) => None,
                    Value::Integer(value) => Some(value),
                    _ => return Err(StoreError::corrupt("invalid Rust inventory member blob")),
                };
                let mut unique_placement = None;
                if source_key.as_deref() == Some(solver.arena.key(identity).as_slice())
                    && (!routed || (source_path.is_some() && source_module.is_some()))
                    && let Some((module_id, blob)) = source_module_text
                        .and_then(|module| solver.arena.find_str(module))
                        .zip(blob)
                    && let Some(paths) = members.get(&(module_id, blob))
                {
                    let mut match_count = 0usize;
                    for (path_index, &path) in paths.iter().enumerate() {
                        if path_index % 1024 == 0 {
                            solver.foreign.check_cancelled()?;
                        }
                        if source_path.is_none_or(|expected| expected == path) {
                            match_count += 1;
                            unique_placement = Some((module_id, path));
                            if match_count > 1 {
                                unique_placement = None;
                                break;
                            }
                        }
                    }
                }
                let gap_namespace = if gap.inventory_secondary_namespace.is_some() {
                    Value::Null
                } else {
                    match gap
                        .inventory_namespace
                        .map(|id| solver.arena.string(id))
                        .filter(|value| !value.is_empty())
                    {
                        Some(value) => Value::Text(value.to_owned()),
                        None => match inventory_scalar(document.get("namespace"))? {
                            Value::Text(value) if value.is_empty() => Value::Null,
                            value => value,
                        },
                    }
                };
                let fallback = |field: &str, default: &str| -> Result<Value> {
                    let value = inventory_scalar(document.get(field))?;
                    Ok(if value == Value::Null {
                        Value::Text(default.to_owned())
                    } else {
                        value
                    })
                };
                let placed_module = unique_placement
                    .map(|(module, _)| Value::Text(solver.arena.string(module).to_owned()))
                    .unwrap_or(Value::Null);
                let placed_path = unique_placement
                    .map(|(_, path)| Value::Text(solver.arena.string(path).to_owned()))
                    .unwrap_or(Value::Null);
                let source_module = source_module_text
                    .filter(|value| !value.is_empty())
                    .unwrap_or(solver.arena.string(module));
                Ok(vec![
                    Value::Integer(i64::try_from(index + 1).expect("gap index fits i64")),
                    Value::Text(solver.arena.string(kind).to_owned()),
                    Value::Text(subject_text.to_owned()),
                    Value::Text(solver.arena.string(module).to_owned()),
                    inventory_scalar(document.get("subject_level"))?,
                    gap_namespace,
                    inventory_scalar(source.get("namespace"))?,
                    source_key.map_or(Value::Null, Value::Blob),
                    Value::Text(source_module.to_owned()),
                    blob.map_or(Value::Null, Value::Integer),
                    placed_module,
                    placed_path,
                    inventory_scalar(source.get("declaration_id"))?,
                    inventory_scalar(source.get("invocation_occurrence"))?,
                    inventory_scalar(source.get("import_ordinal"))?,
                    fallback("reason", solver.arena.string(kind))?,
                    fallback("boundary", "workspace_local")?,
                    inventory_scalar(source.get("decided"))?,
                    inventory_scalar(source.get("replay_covered"))?,
                    inventory_scalar(source.get("name"))?,
                    inventory_scalar(source.get("macro"))?,
                    inventory_scalar(source.get("origin"))?,
                    gap.detail
                        .as_ref()
                        .map_or(Value::Null, |detail| Value::Text(detail.clone())),
                ])
            })())
        });
    spool.append(SCRATCH, rows)?;
    const OUTPUT: &[&str] = &[
        "gap_id",
        "gap_kind",
        "subject",
        "module_path",
        "equal_ordinal",
        "subject_level",
        "gap_namespace",
        "source_namespace",
        "source_unit_key",
        "source_module_path",
        "blob_id",
        "source_placement",
        "rel_path",
        "declaration_id",
        "invocation_occurrence",
        "import_ordinal",
        "reason",
        "boundary",
        "decided",
        "replay_covered",
        "invocation_name",
        "macro_name",
        "invocation_origin",
        "detail",
    ];
    spool.declare("binding_inventory_decisions", OUTPUT);
    if spool.has_family(SCRATCH) {
        spool.with_connection(|conn| {
            let table = crate::analyzer::store::rust_unit_summaries::staged::owned::OwnedRows::table(SCRATCH);
            let sql = crate::analyzer::store::rust_unit_summaries::staged::owned::OwnedRows::sql(&format!("SELECT gap_id,gap_kind,subject,module_path,row_number() OVER (PARTITION BY gap_kind,subject,json(detail) ORDER BY gap_id)-1,{} FROM {table} ORDER BY gap_id", COLUMNS[4..].join(",")));
            let mut statement = conn.prepare(&sql)?;
            let rows = statement.query_map([], |row| (0..OUTPUT.len()).map(|index| row.get::<_,Value>(index)).collect::<rusqlite::Result<Vec<_>>>())?;
            spool.append("binding_inventory_decisions", rows.map(|row| row.map_err(Into::into)))
        })?;
    }
    spool.drop_family(SCRATCH)
}

#[derive(Clone, Copy)]
struct AlternativeMacroItem {
    blob: Option<i64>,
    declaration: Option<i64>,
    fqn: Option<StrId>,
    foreign_occurrences: Option<i64>,
}

/// Collect the publisher's authority alternatives directly from settled
/// witnesses and pinned inputs. All cross-row joins use owner-charged indexes;
/// the owned spool supplies only DISTINCT and the publication order.
pub(in crate::analyzer::store) const NATIVE_DEMANDED_SITE_IDENTITIES_SQL: &str = "SELECT sites.blob_id, sites.source_site, coalesce(catalog.identity_digest, shared.identity_digest) FROM json_each(?1) demand CROSS JOIN main.resolution_semantic_sites sites LEFT JOIN main.resolution_semantic_catalog catalog ON catalog.blob_id=sites.blob_id AND catalog.local_key=sites.semantic_key LEFT JOIN main.resolution_identities shared ON shared.id=catalog.shared_identity WHERE sites.blob_id=json_extract(demand.value,'$[0]') AND sites.source_site=json_extract(demand.value,'$[1]') AND sites.semantic_role='definition'";

pub(in crate::analyzer::store) fn spool_authority_alternatives(
    conn: &rusqlite::Connection,
    solver: &super::stage1::Solver<'_>,
    keys: &super::authority::AuthorityOwnerKeys,
    placed: &super::authority::PlacedAlternativeWitnesses,
    captured: &super::authority::AuthorityAlternativeWitnesses,
    spool: &crate::analyzer::store::rust_unit_summaries::staged::owned::OwnedRows,
    owner: &brokk_bifrost_core::retention_budget::RetentionBudget,
) -> Result<()> {
    use super::authority::{AlternativeOrigin, AuthorityOwnerKey, ForeignAlternativeKey};
    use super::state::{EndpointKey, OwnerId};
    use crate::analyzer::store::rust_crates::derivation::foreign_capture::LookupKey;
    use std::collections::HashSet;

    solver.foreign.check_cancelled()?;
    let identity = solver
        .identity()
        .ok_or_else(|| StoreError::corrupt("Rust alternatives have no crate identity"))?;
    let mut scratch = ArenaBudget::new(owner);
    scratch.ensure(
        keys.rows()
            .len()
            .saturating_mul(160)
            .saturating_add(solver.arena.members.len().saturating_mul(128))
            .saturating_add(solver.arena.containers.len().saturating_mul(64))
            .saturating_add(solver.arena.speculative_foreign.len().saturating_mul(64))
            .saturating_add(solver.state.foreign_symbols.len().saturating_mul(96))
            .saturating_add(solver.state.exports.len().saturating_mul(96)),
    );
    let mut owners = HashMap::<OwnerId, Vec<AuthorityOwnerKey>>::new();
    for (index, &key) in keys.rows().iter().enumerate() {
        if index % 1024 == 0 {
            solver.foreign.check_cancelled()?;
        }
        owners.entry(key.owner).or_default().push(key);
    }
    let mut paths = HashMap::<i64, StrId>::new();
    for (index, member) in solver.arena.members.iter().enumerate() {
        if index % 1024 == 0 {
            solver.foreign.check_cancelled()?;
        }
        paths
            .entry(solver.arena.blob_store_id(member.blob_id))
            .and_modify(|path| {
                if solver.arena.string(member.rel_path) < solver.arena.string(*path) {
                    *path = member.rel_path;
                }
            })
            .or_insert(member.rel_path);
    }
    let speculative: HashSet<_> = solver.arena.speculative_foreign.iter().copied().collect();
    let mut containers = HashSet::new();
    for (index, row) in solver.arena.containers.iter().enumerate() {
        if index % 1024 == 0 {
            solver.foreign.check_cancelled()?;
        }
        if !speculative.contains(&row.crate_key)
            || solver.state.promoted_units.contains(&row.crate_key)
        {
            containers.insert((row.crate_key, row.container_path));
        }
    }
    let mut foreign_declarations = HashSet::new();
    for (index, row) in solver.state.foreign_symbols.keys().enumerate() {
        if index % 1024 == 0 {
            solver.foreign.check_cancelled()?;
        }
        foreign_declarations.insert((
            row.target_crate_key,
            row.target_module_path,
            row.namespace,
            row.target_name,
        ));
    }
    for (index, row) in solver.state.exports.iter().enumerate() {
        if index % 1024 == 0 {
            solver.foreign.check_cancelled()?;
        }
        if row.origin == Some(solver.known.declaration) {
            foreign_declarations.insert((row.crate_key, row.module_path, row.namespace, row.name));
        }
    }

    // One snapshot-bound join for precisely the local sites whose digest can
    // be emitted. The old full relation scan ignored missing semantic rows.
    scratch.ensure(placed.rows().len().saturating_mul(64));
    let demanded: std::collections::BTreeSet<_> = placed
        .rows()
        .iter()
        .filter(|row| row.witness.target_unit == identity)
        .filter_map(|row| {
            row.witness
                .declaration_blob
                .filter(|id| *id != 0)
                .zip(row.witness.declaration_site)
        })
        .collect();
    let mut identities = HashMap::<(i64, i64), [u8; 32]>::new();
    if !demanded.is_empty() {
        scratch.ensure(demanded.len().saturating_mul(48));
        let encoded = serde_json::to_string(&demanded).expect("site keys serialize");
        let mut statement = conn.prepare_cached(NATIVE_DEMANDED_SITE_IDENTITIES_SQL)?;
        let mut rows = statement.query([encoded])?;
        while let Some(row) = rows.next()? {
            solver.foreign.check_cancelled()?;
            let blob: i64 = row.get(0)?;
            let site: i64 = row.get(1)?;
            let digest: Option<Vec<u8>> = row.get(2)?;
            if let Some(digest) = digest {
                let digest: [u8; 32] = digest
                    .try_into()
                    .map_err(|_| StoreError::corrupt("invalid Rust alternative identity digest"))?;
                scratch.ensure(128);
                assert!(
                    identities.insert((blob, site), digest).is_none(),
                    "definition site must be unique"
                );
            }
        }
    }

    let (columns, rows) = solver
        .extra_rows("main.code_units")
        .ok_or_else(|| StoreError::corrupt("Rust alternatives lack staged code units"))?;
    let mut units = HashMap::<(i64, i64), Option<StrId>>::new();
    for (index, row) in rows.enumerate() {
        if index % 1024 == 0 {
            solver.foreign.check_cancelled()?;
        }
        let blob = solver
            .cell_int(columns, row, "blob_id")
            .ok_or_else(|| StoreError::corrupt("Rust code unit lacks blob"))?;
        let key = solver
            .cell_int(columns, row, "unit_key")
            .ok_or_else(|| StoreError::corrupt("Rust code unit lacks key"))?;
        scratch.ensure(96);
        units.insert((blob, key), solver.cell_str_id(columns, row, "exact_fqn"));
    }
    let (columns, rows) = solver
        .extra_rows("main.source_declaration_units")
        .ok_or_else(|| StoreError::corrupt("Rust alternatives lack staged declaration units"))?;
    let mut declaration_units = HashMap::<(i64, i64), Vec<Option<StrId>>>::new();
    for (index, row) in rows.enumerate() {
        if index % 1024 == 0 {
            solver.foreign.check_cancelled()?;
        }
        let blob = solver
            .cell_int(columns, row, "blob_id")
            .ok_or_else(|| StoreError::corrupt("Rust declaration mapping lacks blob"))?;
        let declaration = solver
            .cell_int(columns, row, "declaration_id")
            .ok_or_else(|| StoreError::corrupt("Rust declaration mapping lacks id"))?;
        let unit = solver
            .cell_int(columns, row, "unit_key")
            .ok_or_else(|| StoreError::corrupt("Rust declaration mapping lacks unit"))?;
        scratch.ensure(128);
        declaration_units
            .entry((blob, declaration))
            .or_default()
            .push(units.get(&(blob, unit)).copied().flatten());
    }
    let (columns, rows) = solver
        .extra_rows("cr_macro_items")
        .ok_or_else(|| StoreError::corrupt("Rust alternatives lack staged macro items"))?;
    let mut items = HashMap::<ForeignAlternativeKey, Vec<AlternativeMacroItem>>::new();
    for (index, row) in rows.enumerate() {
        if index % 1024 == 0 {
            solver.foreign.check_cancelled()?;
        }
        let required_text = |column| {
            solver
                .cell_str_id(columns, row, column)
                .ok_or_else(|| StoreError::corrupt(format!("Rust macro item lacks {column}")))
        };
        let module = required_text("module_path")?;
        let namespace = required_text("namespace")?;
        let name = required_text("name")?;
        let blob = solver
            .cell_int(columns, row, "blob_id")
            .ok_or_else(|| StoreError::corrupt("Rust macro item lacks blob"))?;
        let declaration = solver
            .cell_int(columns, row, "declaration_id")
            .ok_or_else(|| StoreError::corrupt("Rust macro item lacks declaration"))?;
        let mappings = declaration_units.get(&(blob, declaration));
        let missing = mappings.is_none_or(Vec::is_empty);
        for (mapping_index, fqn) in mappings
            .into_iter()
            .flatten()
            .copied()
            .chain(std::iter::once(None).filter(|_| missing))
            .enumerate()
        {
            if mapping_index % 1024 == 0 {
                solver.foreign.check_cancelled()?;
            }
            scratch.ensure(160);
            items
                .entry((identity, module, namespace, name))
                .or_default()
                .push(AlternativeMacroItem {
                    blob: Some(blob),
                    declaration: Some(declaration),
                    fqn,
                    foreign_occurrences: None,
                });
        }
    }
    for (index, key) in captured.keys().iter().enumerate() {
        if index % 1024 == 0 {
            solver.foreign.check_cancelled()?;
        }
        let LookupKey::Name {
            unit_key,
            module_path,
            namespace,
            name,
        } = key
        else {
            return Err(StoreError::corrupt(
                "Rust alternative has a non-name capture",
            ));
        };
        let unit = solver
            .arena
            .find_key(unit_key)
            .ok_or_else(|| StoreError::corrupt("Rust alternative unit is not interned"))?;
        let module = solver
            .arena
            .find_str(module_path)
            .ok_or_else(|| StoreError::corrupt("Rust alternative module is not interned"))?;
        let namespace = solver
            .arena
            .find_str(namespace)
            .ok_or_else(|| StoreError::corrupt("Rust alternative namespace is not interned"))?;
        let name = solver
            .arena
            .find_str(name)
            .ok_or_else(|| StoreError::corrupt("Rust alternative name is not interned"))?;
        let endpoint = (unit, module, namespace, name);
        for (row_index, row) in captured.generated(endpoint).iter().enumerate() {
            if row_index % 1024 == 0 {
                solver.foreign.check_cancelled()?;
            }
            scratch.ensure(160);
            items
                .entry(endpoint)
                .or_default()
                .push(AlternativeMacroItem {
                    blob: row.declaration_blob,
                    declaration: row.declaration_id,
                    fqn: row.exact_fqn,
                    foreign_occurrences: Some(row.occurrences),
                });
        }
    }
    const SCRATCH: &str = "inmem_authority_alternatives";
    const COLUMNS: &[&str] = &[
        "module_path",
        "rel_path",
        "scope_identity",
        "namespace",
        "name",
        "target_crate_key",
        "target_module_path",
        "target_name",
        "target_container_path",
        "origin",
        "declaration_blob_id",
        "declaration_site",
        "declaration_id",
        "visibility",
        "restricted_module_path",
        "provider_crate_key",
        "provider_module_path",
        "provider_rel_path",
        "provider_scope_identity",
        "glob_visibility",
        "glob_restricted_module_path",
        "declaring_rel_path",
        "legacy_identity_digest",
        "exact_fqn",
        "target_kind",
        "target_occurrences",
    ];
    spool.declare(SCRATCH, COLUMNS);
    let owners = &owners;
    let paths = &paths;
    let containers = &containers;
    let foreign_declarations = &foreign_declarations;
    let identities = &identities;
    let items = &items;
    let mut joined_path = String::new();
    let mut joined_path_budget = ArenaBudget::new(owner);
    let rows = placed
        .rows()
        .iter()
        .filter(|row| row.witness.name != solver.known.self_)
        .flat_map(|placed| {
            let witness = placed.witness;
            let declaration_blob = witness.declaration_blob.filter(|blob| *blob != 0);
            let endpoint = (
                witness.target_unit,
                witness.target_module,
                witness.namespace,
                witness.target_name,
            );
            let target_items = items.get(&endpoint);
            let macro_items = if declaration_blob.is_none() {
                target_items
            } else {
                None
            };
            let no_item = macro_items.is_none_or(Vec::is_empty);
            let foreign_occurrences = target_items
                .into_iter()
                .flatten()
                .filter_map(|item| item.foreign_occurrences)
                .max();
            let endpoint_key = EndpointKey {
                target_crate_key: witness.target_unit,
                target_module_path: witness.target_module,
                namespace: witness.namespace,
                target_name: witness.target_name,
            };
            let occurrences = if witness.target_unit == identity {
                1
            } else {
                foreign_occurrences
                    .or_else(|| {
                        solver
                            .state
                            .foreign_endpoints
                            .get(&endpoint_key)
                            .map(|value| value.0)
                    })
                    .unwrap_or(1)
            };
            let container = if witness.target_name == solver.known.self_ {
                Some(witness.target_module)
            } else {
                let module = solver.arena.string(witness.target_module);
                let name = solver.arena.string(witness.target_name);
                let needed = module.len().saturating_add(name.len()).saturating_add(2);
                joined_path.clear();
                if joined_path.capacity() < needed {
                    joined_path_budget.ensure(needed.saturating_mul(2));
                    joined_path.reserve(needed);
                }
                joined_path.push_str(module);
                joined_path.push_str("::");
                joined_path.push_str(name);
                solver.arena.find_str(&joined_path)
            }
            .filter(|container| containers.contains(&(witness.target_unit, *container)));
            let identity_digest = if witness.target_unit == identity {
                declaration_blob
                    .zip(witness.declaration_site)
                    .and_then(|site| identities.get(&site).copied())
            } else {
                None
            };
            let foreign_declaration = foreign_declarations.contains(&endpoint);
            let provider = witness.provider.map(|id| solver.state.owner(id));
            owners
                .get(&witness.owner)
                .into_iter()
                .flatten()
                .flat_map(move |key| {
                    macro_items
                        .into_iter()
                        .flatten()
                        .copied()
                        .map(Some)
                        .chain(std::iter::once(None).filter(move |_| no_item))
                        .map(move |item| {
                            let text = |id| Value::Text(solver.arena.string(id).to_owned());
                            let rel = match (key.scope_digest, key.rel_path) {
                                (None, _) => Value::Text(String::new()),
                                (Some(_), Some(path)) => text(path),
                                (Some(_), None) => Value::Null,
                            };
                            let blob = declaration_blob.or_else(|| item.and_then(|item| item.blob));
                            let path = if witness.target_unit == identity {
                                blob.and_then(|blob| paths.get(&blob).copied())
                            } else {
                                None
                            };
                            let target_kind = if witness.target_unit == identity {
                                if declaration_blob.is_some() {
                                    "declaration"
                                } else if item.is_some() {
                                    "generated"
                                } else {
                                    "module"
                                }
                            } else if item.is_some() {
                                "generated"
                            } else if foreign_declaration {
                                "declaration"
                            } else {
                                "module"
                            };
                            Ok(vec![
                                text(key.module),
                                rel,
                                Value::Blob(
                                    key.scope_digest
                                        .map_or_else(Vec::new, |digest| digest.to_vec()),
                                ),
                                text(witness.namespace),
                                text(witness.name),
                                Value::Blob(solver.arena.key(witness.target_unit).to_vec()),
                                text(witness.target_module),
                                text(witness.target_name),
                                container.map_or(Value::Null, text),
                                Value::Text(
                                    match witness.origin {
                                        AlternativeOrigin::Declaration => "declaration",
                                        AlternativeOrigin::NamedImport => "named_import",
                                        AlternativeOrigin::Glob => "glob",
                                    }
                                    .to_owned(),
                                ),
                                blob.map_or(Value::Null, Value::Integer),
                                if declaration_blob.is_some() {
                                    witness.declaration_site.map_or(Value::Null, Value::Integer)
                                } else {
                                    Value::Null
                                },
                                item.and_then(|item| item.declaration)
                                    .map_or(Value::Null, Value::Integer),
                                text(witness.visibility),
                                witness.restriction.map_or(Value::Null, text),
                                provider.map_or(Value::Null, |provider| {
                                    Value::Blob(solver.arena.key(provider.crate_key).to_vec())
                                }),
                                provider.map_or(Value::Null, |provider| text(provider.module_path)),
                                provider.map_or(Value::Null, |_| {
                                    placed
                                        .provider_path
                                        .map_or_else(|| Value::Text(String::new()), text)
                                }),
                                provider.map_or(Value::Null, |_| {
                                    Value::Blob(
                                        placed
                                            .provider_scope
                                            .map_or_else(Vec::new, |digest| digest.to_vec()),
                                    )
                                }),
                                witness.glob_visibility.map_or(Value::Null, text),
                                witness.glob_restriction.map_or(Value::Null, text),
                                path.map_or_else(|| Value::Text(String::new()), text),
                                identity_digest
                                    .map_or(Value::Null, |digest| Value::Blob(digest.to_vec())),
                                item.and_then(|item| item.fqn).map_or(Value::Null, text),
                                Value::Text(target_kind.to_owned()),
                                Value::Integer(occurrences),
                            ])
                        })
                })
        });
    spool.append(SCRATCH, rows)?;
    spool.declare("binding_alternatives", COLUMNS);
    if spool.has_family(SCRATCH) {
        spool.with_connection(|conn| {
            let table = crate::analyzer::store::rust_unit_summaries::staged::owned::OwnedRows::table(SCRATCH);
            // The production key leaves source coordinates tied; extend it so
            // equivalent runs always publish those ties in a stable order.
            let sql = crate::analyzer::store::rust_unit_summaries::staged::owned::OwnedRows::sql(&format!("SELECT DISTINCT {} FROM {table} ORDER BY 1,2,3,4,5,6,7,8,9,10,14,15,16,17,18,19,20,21,22,23,24,11,12,13,25,26",COLUMNS.join(",")));
            let mut statement = conn.prepare(&sql)?;
            let rows = statement.query_map([],|row| (0..COLUMNS.len()).map(|index| row.get::<_,Value>(index)).collect::<rusqlite::Result<Vec<_>>>())?;
            spool.append("binding_alternatives",rows.map(|row| row.map_err(Into::into)))
        })?;
    }
    spool.drop_family(SCRATCH)
}

/// Hash the public export/declaration join with the production family frame.
pub(in crate::analyzer::store) fn hash_public_exports(
    solver: &super::stage1::Solver<'_>,
    spool: &crate::analyzer::store::rust_unit_summaries::staged::owned::OwnedRows,
    digest: &mut Sha256,
    owner: &brokk_bifrost_core::retention_budget::RetentionBudget,
) -> Result<()> {
    solver.foreign.check_cancelled()?;
    let identity = solver
        .identity()
        .ok_or_else(|| StoreError::corrupt("Rust exports have no crate identity"))?;
    let mut budget = ArenaBudget::new(owner);
    type DefinitionKey = (i64, i64, StrId);
    type Definition = (StrId, StrId);
    let bytes = std::mem::size_of::<DefinitionKey>()
        + std::mem::size_of::<Vec<Definition>>()
        + 64
        + 4 * std::mem::size_of::<Definition>();
    budget.ensure(solver.state.exports.len().saturating_mul(bytes));
    let mut definitions: HashMap<DefinitionKey, Vec<Definition>> = HashMap::new();
    for (index, row) in solver.state.exports.iter().enumerate() {
        if index % 1024 == 0 {
            solver.foreign.check_cancelled()?;
        }
        if row.crate_key != identity || row.origin != Some(solver.known.declaration) {
            continue;
        }
        if let Some((blob, site)) = row.declaration_blob_id.zip(row.declaration_site) {
            definitions
                .entry((blob, site, row.namespace))
                .or_default()
                .push((row.module_path, row.name));
        }
    }
    const FAMILY: &str = "surface_exports";
    spool.declare(
        FAMILY,
        &[
            "module_path",
            "namespace",
            "name",
            "origin",
            "definition_module_path",
            "definition_name",
        ],
    );
    let rows = solver
        .state
        .exports
        .iter()
        .enumerate()
        .flat_map(|(index, row)| {
            let error = if index % 1024 == 0 {
                solver.foreign.check_cancelled().err()
            } else {
                None
            };
            let targets = if error.is_none()
                && row.crate_key == identity
                && row.visibility == Some(solver.known.public)
            {
                row.declaration_blob_id
                    .zip(row.declaration_site)
                    .and_then(|(blob, site)| definitions.get(&(blob, site, row.namespace)))
            } else {
                None
            };
            error
                .into_iter()
                .map(Err)
                .chain(targets.into_iter().flatten().map(move |&(module, name)| {
                    let text = |id| Value::Text(solver.arena.string(id).to_owned());
                    Ok(vec![
                        text(row.module_path),
                        text(row.namespace),
                        text(row.name),
                        row.origin.map_or(Value::Null, text),
                        text(module),
                        text(name),
                    ])
                }))
        });
    spool.append(FAMILY, rows)?;
    crate::analyzer::store::rust_crates::derivation::binding_authority::hash_surface_family(
        digest, spool, "exports", FAMILY,
    )?;
    spool.drop_family(FAMILY)
}

/// Stream exact module-level declaration exports in the SQL's natural order.
/// The spool sorts its own scalar rows, so no whole-unit export vector exists.
pub(in crate::analyzer::store) fn spool_exact_exports(
    solver: &super::stage1::Solver<'_>,
    spool: &crate::analyzer::store::rust_unit_summaries::staged::owned::OwnedRows,
    owner: &brokk_bifrost_core::retention_budget::RetentionBudget,
) -> Result<()> {
    use super::state::{EndpointKey, TargetKey};
    solver.foreign.check_cancelled()?;
    let identity = solver
        .identity()
        .ok_or_else(|| StoreError::corrupt("Rust exports have no crate identity"))?;
    let (_, bridge_rows) = solver
        .extra_rows("main.source_native_declaration_bridges")
        .ok_or_else(|| StoreError::corrupt("Rust exports lack declaration bridges"))?;
    let (_, property_rows) = solver
        .extra_rows("main.source_rust_declaration_properties")
        .ok_or_else(|| StoreError::corrupt("Rust exports lack declaration properties"))?;
    let bridge_count = count_extra_rows(solver, bridge_rows)?;
    let property_count = count_extra_rows(solver, property_rows)?;
    let (bridge_columns, bridges) = solver
        .extra_rows("main.source_native_declaration_bridges")
        .ok_or_else(|| StoreError::corrupt("Rust exports lack declaration bridges"))?;
    let (property_columns, properties) = solver
        .extra_rows("main.source_rust_declaration_properties")
        .ok_or_else(|| StoreError::corrupt("Rust exports lack declaration properties"))?;
    let mut budget = ArenaBudget::new(owner);
    let entry = std::mem::size_of::<((i64, i64), i64)>() + 64;
    budget.ensure(
        bridge_count
            .saturating_add(property_count)
            .saturating_add(solver.arena.members.len())
            .saturating_mul(entry),
    );
    let mut kinds = HashMap::new();
    for (index, row) in properties.enumerate() {
        if index % 1024 == 0 {
            solver.foreign.check_cancelled()?;
        }
        let blob = solver
            .cell_int(property_columns, row, "blob_id")
            .ok_or_else(|| StoreError::corrupt("export property has no blob"))?;
        let declaration = solver
            .cell_int(property_columns, row, "declaration_id")
            .ok_or_else(|| StoreError::corrupt("export property has no declaration"))?;
        kinds.insert(
            (blob, declaration),
            solver.cell_int(property_columns, row, "declaration_kind"),
        );
    }
    let mut sites = HashMap::new();
    for (index, row) in bridges.enumerate() {
        if index % 1024 == 0 {
            solver.foreign.check_cancelled()?;
        }
        let blob = solver
            .cell_int(bridge_columns, row, "blob_id")
            .ok_or_else(|| StoreError::corrupt("export bridge has no blob"))?;
        let declaration = solver
            .cell_int(bridge_columns, row, "declaration_id")
            .ok_or_else(|| StoreError::corrupt("export bridge has no declaration"))?;
        let site = solver
            .cell_int(bridge_columns, row, "source_site")
            .ok_or_else(|| StoreError::corrupt("export bridge has no site"))?;
        sites.insert(
            (blob, site),
            kinds.get(&(blob, declaration)).copied().flatten(),
        );
    }
    let mut members = HashMap::<(StrId, i64), i64>::new();
    for (index, row) in solver.arena.members.iter().enumerate() {
        if index % 1024 == 0 {
            solver.foreign.check_cancelled()?;
        }
        *members
            .entry((row.module_path, solver.arena.blob_store_id(row.blob_id)))
            .or_default() += 1;
    }
    const SCRATCH: &str = "inmem_export_candidates";
    const COLUMNS: &[&str] = &[
        "module_path",
        "namespace",
        "name",
        "origin",
        "visibility",
        "restricted_module_path",
        "declaration_blob_id",
        "declaration_site",
        "target_crate_key",
        "target_module_path",
        "target_name",
        "target_kind",
        "target_occurrences",
        "declaration_kind",
    ];
    spool.declare(SCRATCH, COLUMNS);
    spool.append(
        SCRATCH,
        solver.state.certain.iter().enumerate().filter_map(
            |(index, &(node_id, unit, module, name))| {
                if index % 1024 == 0
                    && let Err(error) = solver.foreign.check_cancelled()
                {
                    return Some(Err(error));
                }
                if solver.state.unproven.contains(&node_id)
                    || solver
                        .state
                        .unproven_endpoints
                        .contains(&(node_id, unit, module, name))
                {
                    return None;
                }
                let node = solver.state.node(node_id);
                let source = solver.state.owner(node.owner);
                if source.crate_key != identity || source.blob_id != 0 || source.binder_scope != 0 {
                    return None;
                }
                let key = TargetKey {
                    owner: node.owner,
                    namespace: node.namespace,
                    name: node.name,
                    target_crate_key: unit,
                    target_module_path: module,
                    target_name: name,
                };
                let target = solver.state.targets.get(&key)?;
                if target.origin != solver.known.declaration
                    && target.visibility == solver.known.private
                {
                    return None;
                }
                let endpoint = EndpointKey {
                    target_crate_key: unit,
                    target_module_path: module,
                    namespace: node.namespace,
                    target_name: name,
                };
                let foreign = solver.state.foreign_endpoints.get(&endpoint);
                if !target.declaration_blob_id.is_some_and(|blob| blob != 0) && foreign.is_none() {
                    return None;
                }
                let (occurrences, kind) = if unit == identity {
                    let count = target
                        .declaration_blob_id
                        .and_then(|blob| members.get(&(module, blob)).copied())
                        .unwrap_or(0)
                        .max(1);
                    let kind = target
                        .declaration_blob_id
                        .zip(target.declaration_site)
                        .and_then(|site| sites.get(&site).copied())
                        .flatten();
                    (count, declaration_kind(kind))
                } else {
                    foreign.map_or((1, "unknown"), |(count, kind)| {
                        (*count, solver.arena.string(*kind))
                    })
                };
                let text = |id| Value::Text(solver.arena.string(id).to_owned());
                Some(Ok(vec![
                    text(source.module_path),
                    text(node.namespace),
                    text(node.name),
                    text(target.origin),
                    text(target.visibility),
                    target.restricted_module_path.map_or(Value::Null, text),
                    target
                        .declaration_blob_id
                        .map_or(Value::Null, Value::Integer),
                    target.declaration_site.map_or(Value::Null, Value::Integer),
                    Value::Blob(solver.arena.key(unit).to_vec()),
                    text(module),
                    text(name),
                    Value::Text("declaration".into()),
                    Value::Integer(occurrences),
                    Value::Text(kind.to_owned()),
                ]))
            },
        ),
    )?;
    if !spool.has_family(SCRATCH) {
        return spool.drop_family(SCRATCH);
    }
    spool.with_connection(|conn| {
        let sql = crate::analyzer::store::rust_unit_summaries::staged::owned::OwnedRows::sql(&format!(
            "SELECT {} FROM {} ORDER BY module_path,namespace,name,target_crate_key,target_module_path,target_name",
            COLUMNS.join(","), crate::analyzer::store::rust_unit_summaries::staged::owned::OwnedRows::table(SCRATCH)));
        let mut statement = conn.prepare(&sql)?;
        let rows = statement.query_map([], |row| (0..COLUMNS.len()).map(|index| row.get::<_, Value>(index)).collect::<rusqlite::Result<Vec<_>>>())?;
        spool.append("exports", rows.map(|row| row.map_err(Into::into)))
    })?;
    spool.drop_family(SCRATCH)
}

/// Stream exact public or restricted reexports without retaining output rows
/// in the solver. The private spool resolves namespace duplicates in SQL's
/// natural target order before exposing the publisher family.
pub(in crate::analyzer::store) fn spool_reexports(
    solver: &super::stage1::Solver<'_>,
    spool: &crate::analyzer::store::rust_unit_summaries::staged::owned::OwnedRows,
) -> Result<()> {
    use super::state::TargetKey;
    solver.foreign.check_cancelled()?;
    let identity = solver
        .identity()
        .ok_or_else(|| StoreError::corrupt("Rust reexports have no crate identity"))?;
    const SCRATCH: &str = "inmem_reexport_candidates";
    spool.declare(
        SCRATCH,
        &[
            "module_path",
            "bound_name",
            "target_crate_key",
            "target_module_path",
            "target_name",
            "visibility",
            "restricted_module_path",
            "namespace",
        ],
    );
    spool.append(
        SCRATCH,
        solver.state.certain.iter().enumerate().filter_map(
            |(index, &(node_id, unit, module, name))| {
                if index % 1024 == 0
                    && let Err(error) = solver.foreign.check_cancelled()
                {
                    return Some(Err(error));
                }
                if solver.state.unproven.contains(&node_id)
                    || solver
                        .state
                        .unproven_endpoints
                        .contains(&(node_id, unit, module, name))
                {
                    return None;
                }
                let node = solver.state.node(node_id);
                let source = solver.state.owner(node.owner);
                if source.crate_key != identity || source.blob_id != 0 || source.binder_scope != 0 {
                    return None;
                }
                let key = TargetKey {
                    owner: node.owner,
                    namespace: node.namespace,
                    name: node.name,
                    target_crate_key: unit,
                    target_module_path: module,
                    target_name: name,
                };
                let target = solver.state.targets.get(&key)?;
                if target.visibility == solver.known.private
                    || !(target.origin == solver.known.reexport
                        || (target.origin == solver.known.glob_reexport
                            && name == solver.known.self_))
                {
                    return None;
                }
                let text = |id| Value::Text(solver.arena.string(id).to_owned());
                Some(Ok(vec![
                    text(source.module_path),
                    text(node.name),
                    Value::Blob(solver.arena.key(unit).to_vec()),
                    text(module),
                    text(name),
                    text(target.visibility),
                    target.restricted_module_path.map_or(Value::Null, text),
                    text(node.namespace),
                ]))
            },
        ),
    )?;
    if spool.has_family(SCRATCH) {
        spool.with_connection(|conn| {
            let table = crate::analyzer::store::rust_unit_summaries::staged::owned::OwnedRows::table(SCRATCH);
            let sql = crate::analyzer::store::rust_unit_summaries::staged::owned::OwnedRows::sql(&format!(
                "SELECT module_path,bound_name,target_crate_key,target_module_path,target_name,visibility,restricted_module_path FROM (SELECT *,row_number() OVER (PARTITION BY module_path,bound_name,target_crate_key,target_module_path,target_name ORDER BY namespace) AS winner FROM {table}) WHERE winner=1 ORDER BY module_path,bound_name,target_crate_key,target_module_path,target_name"));
            let mut statement = conn.prepare(&sql)?;
            let rows = statement.query_map([], |row| (0..7).map(|index| row.get::<_,Value>(index)).collect::<rusqlite::Result<Vec<_>>>())?;
            spool.append("reexports", rows.map(|row| row.map_err(Into::into)))
        })?;
    }
    spool.drop_family(SCRATCH)
}

/// Hash exactly the public reexport projection with the production family frame.
pub(in crate::analyzer::store) fn hash_reexports(
    spool: &crate::analyzer::store::rust_unit_summaries::staged::owned::OwnedRows,
    digest: &mut Sha256,
) -> Result<()> {
    const FAMILY: &str = "surface_reexports";
    spool.declare(
        FAMILY,
        &[
            "module_path",
            "bound_name",
            "target_crate_key",
            "target_module_path",
            "target_name",
        ],
    );
    if spool.has_family("reexports") {
        spool.with_connection(|conn| {
            let table = crate::analyzer::store::rust_unit_summaries::staged::owned::OwnedRows::table("reexports");
            let sql = crate::analyzer::store::rust_unit_summaries::staged::owned::OwnedRows::sql(&format!(
                "SELECT module_path,bound_name,target_crate_key,target_module_path,target_name FROM {table} WHERE visibility='public' ORDER BY 1,2,3,4,5"));
            let mut statement = conn.prepare(&sql)?;
            let rows = statement.query_map([], |row| (0..5).map(|index| row.get::<_,Value>(index)).collect::<rusqlite::Result<Vec<_>>>())?;
            spool.append(FAMILY, rows.map(|row| row.map_err(Into::into)))
        })?;
    }
    crate::analyzer::store::rust_crates::derivation::binding_authority::hash_surface_family(
        digest,
        spool,
        "reexports",
        FAMILY,
    )?;
    spool.drop_family(FAMILY)
}

/// Stream module-scope glob reexports, preserving repeated member placements.
pub(in crate::analyzer::store) fn spool_glob_reexports(
    solver: &super::stage1::Solver<'_>,
    routes: &super::routes_and_imports::RouteProducts,
    spool: &crate::analyzer::store::rust_unit_summaries::staged::owned::OwnedRows,
    owner: &brokk_bifrost_core::retention_budget::RetentionBudget,
) -> Result<()> {
    use super::routes_and_imports::RouteKind;
    solver.foreign.check_cancelled()?;
    let (columns, rows) = solver
        .extra_rows("cr_module_imports")
        .ok_or_else(|| StoreError::corrupt("Rust glob reexports lack module imports"))?;
    let count = count_extra_rows(solver, rows)?;
    let mut budget = ArenaBudget::new(owner);
    budget.ensure(
        count
            .saturating_add(solver.arena.restrictions.len())
            .saturating_mul(192),
    );
    let restrictions: HashMap<_, _> = solver
        .arena
        .restrictions
        .iter()
        .map(|row| {
            (
                (row.module_path, row.visibility),
                row.restricted_module_path,
            )
        })
        .collect();
    let (_, rows) = solver.extra_rows("cr_module_imports").unwrap();
    let mut imports = HashMap::<(i64, i64, StrId), Vec<(StrId, Option<StrId>)>>::new();
    for (index, row) in rows.enumerate() {
        if index % 1024 == 0 {
            solver.foreign.check_cancelled()?;
        }
        if solver.cell_int(columns, row, "is_glob") != Some(1) {
            continue;
        }
        let (Some(blob), Some(ordinal), Some(module), Some(raw)) = (
            solver.cell_int(columns, row, "blob_id"),
            solver.cell_int(columns, row, "import_ordinal"),
            solver.cell_str_id(columns, row, "module_path"),
            solver.cell_str_id(columns, row, "visibility"),
        ) else {
            return Err(StoreError::corrupt("invalid Rust module glob import"));
        };
        let visibility = solver.normalize_visibility(raw);
        if visibility == solver.known.private {
            continue;
        }
        let restriction = restrictions.get(&(module, raw)).copied().flatten();
        if visibility == solver.known.restricted && restriction.is_none() {
            continue;
        }
        imports
            .entry((blob, ordinal, module))
            .or_default()
            .push((visibility, restriction));
    }
    spool.append(
        "glob_reexports",
        routes
            .routes()
            .iter()
            .enumerate()
            .flat_map(|(index, route)| {
                let error = if index % 1024 == 0 {
                    solver.foreign.check_cancelled().err()
                } else {
                    None
                };
                let matches = if error.is_none() && route.kind == RouteKind::Import {
                    imports.get(&(route.blob, route.source, route.module))
                } else {
                    None
                };
                error
                    .into_iter()
                    .map(Err)
                    .chain(
                        matches
                            .into_iter()
                            .flatten()
                            .map(move |&(visibility, restriction)| {
                                let text = |id| Value::Text(solver.arena.string(id).to_owned());
                                Ok(vec![
                                    text(route.module),
                                    Value::Blob(solver.arena.key(route.target_unit).to_vec()),
                                    text(route.target_module),
                                    text(visibility),
                                    restriction.map_or(Value::Null, text),
                                ])
                            }),
                    )
            }),
    )
}

pub(in crate::analyzer::store) fn hash_glob_reexports(
    spool: &crate::analyzer::store::rust_unit_summaries::staged::owned::OwnedRows,
    digest: &mut Sha256,
) -> Result<()> {
    const FAMILY: &str = "surface_globs";
    spool.declare(
        FAMILY,
        &["module_path", "target_crate_key", "target_module_path"],
    );
    if spool.has_family("glob_reexports") {
        spool.with_connection(|conn| {
            let table=crate::analyzer::store::rust_unit_summaries::staged::owned::OwnedRows::table("glob_reexports");
            let sql=crate::analyzer::store::rust_unit_summaries::staged::owned::OwnedRows::sql(&format!(
                "SELECT module_path,target_crate_key,target_module_path FROM {table} WHERE visibility='public' ORDER BY 1,2,3"));
            let mut statement=conn.prepare(&sql)?;
            let rows=statement.query_map([],|row| (0..3).map(|index| row.get::<_,Value>(index)).collect::<rusqlite::Result<Vec<_>>>())?;
            spool.append(FAMILY,rows.map(|row| row.map_err(Into::into)))
        })?;
    }
    crate::analyzer::store::rust_crates::derivation::binding_authority::hash_surface_family(
        digest, spool, "globs", FAMILY,
    )?;
    spool.drop_family(FAMILY)
}

/// Publish provenance in deterministic logical value order.
pub(in crate::analyzer::store) fn spool_binding_provenance(
    solver: &super::stage1::Solver<'_>,
    rows: &super::routes_and_imports::ProvenanceRows,
    spool: &crate::analyzer::store::rust_unit_summaries::staged::owned::OwnedRows,
) -> Result<()> {
    const SCRATCH: &str = "inmem_binding_provenance";
    const COLUMNS: &[&str] = &[
        "module_path",
        "blob_id",
        "binder_scope",
        "namespace",
        "name",
        "import_ordinal",
        "provider_crate_key",
        "provider_module_path",
        "provider_blob_id",
        "provider_binder_scope",
        "provider_name",
        "target_crate_key",
        "target_module_path",
        "target_name",
    ];
    solver.foreign.check_cancelled()?;
    spool.declare(SCRATCH, COLUMNS);
    spool.append(
        SCRATCH,
        rows.rows().iter().map(|row| {
            let provider = solver.state.owner(row.provider);
            Ok(vec![
                Value::Text(solver.arena.string(row.import.module_path).to_owned()),
                Value::Integer(row.import.blob_id),
                row.binder_scope.map_or(Value::Null, Value::Integer),
                Value::Text(solver.arena.string(row.namespace).to_owned()),
                Value::Text(solver.arena.string(row.name).to_owned()),
                Value::Integer(row.import.import_ordinal),
                Value::Blob(solver.arena.key(provider.crate_key).to_vec()),
                Value::Text(solver.arena.string(provider.module_path).to_owned()),
                Value::Integer(provider.blob_id),
                Value::Integer(provider.binder_scope),
                Value::Text(solver.arena.string(row.provider_name).to_owned()),
                Value::Blob(solver.arena.key(row.target_unit).to_vec()),
                Value::Text(solver.arena.string(row.target_module).to_owned()),
                Value::Text(solver.arena.string(row.target_name).to_owned()),
            ])
        }),
    )?;
    if spool.has_family(SCRATCH) {
        spool.with_connection(|conn| {
            let table =
                crate::analyzer::store::rust_unit_summaries::staged::owned::OwnedRows::table(
                    SCRATCH,
                );
            let sql = crate::analyzer::store::rust_unit_summaries::staged::owned::OwnedRows::sql(
                &format!(
                    "SELECT {} FROM {table} ORDER BY {}",
                    COLUMNS.join(","),
                    COLUMNS.join(",")
                ),
            );
            let mut statement = conn.prepare(&sql)?;
            let rows = statement.query_map([], |row| {
                (0..COLUMNS.len())
                    .map(|index| row.get::<_, Value>(index))
                    .collect::<rusqlite::Result<Vec<_>>>()
            })?;
            spool.append(
                "binding_provenance",
                rows.map(|row| row.map_err(Into::into)),
            )
        })?;
    }
    spool.drop_family(SCRATCH)
}

/// Hash logical module provenance with the production family framing.
pub(in crate::analyzer::store) fn hash_binding_provenance(
    solver: &super::stage1::Solver<'_>,
    rows: &super::routes_and_imports::ProvenanceRows,
    spool: &crate::analyzer::store::rust_unit_summaries::staged::owned::OwnedRows,
    digest: &mut Sha256,
    owner: &brokk_bifrost_core::retention_budget::RetentionBudget,
) -> Result<()> {
    use std::collections::HashSet;
    solver.foreign.check_cancelled()?;
    let (columns, imports) = solver
        .extra_rows("cr_module_imports")
        .ok_or_else(|| StoreError::corrupt("Rust provenance lacks module imports"))?;
    let count = count_extra_rows(solver, imports)?;
    let (_, imports) = solver
        .extra_rows("cr_module_imports")
        .expect("checked above");
    let mut budget = ArenaBudget::new(owner);
    budget.ensure(
        count
            .saturating_mul(96)
            .saturating_add(solver.arena.members.len().saturating_mul(160)),
    );
    let mut module_imports = HashSet::new();
    for (index, row) in imports.enumerate() {
        if index % 1024 == 0 {
            solver.foreign.check_cancelled()?;
        }
        let blob = solver
            .cell_int(columns, row, "blob_id")
            .ok_or_else(|| StoreError::corrupt("module import has no blob"))?;
        let ordinal = solver
            .cell_int(columns, row, "import_ordinal")
            .ok_or_else(|| StoreError::corrupt("module import has no ordinal"))?;
        let module = solver
            .cell_str_id(columns, row, "module_path")
            .ok_or_else(|| StoreError::corrupt("module import has no module"))?;
        module_imports.insert((blob, ordinal, module));
    }
    let mut members = HashMap::<(StrId, i64), Vec<StrId>>::new();
    for (index, row) in solver.arena.members.iter().enumerate() {
        if index % 1024 == 0 {
            solver.foreign.check_cancelled()?;
        }
        members
            .entry((row.module_path, solver.arena.blob_store_id(row.blob_id)))
            .or_default()
            .push(row.rel_path);
    }
    const CANDIDATES: &str = "surface_provenance_candidates";
    const FAMILY: &str = "surface_provenance";
    const COLUMNS: &[&str] = &[
        "module_path",
        "rel_path",
        "owner_kind",
        "namespace",
        "name",
        "import_ordinal",
        "provider_crate_key",
        "provider_module_path",
        "provider_masked",
        "provider_name",
        "target_crate_key",
        "target_module_path",
        "target_name",
    ];
    spool.declare(CANDIDATES, COLUMNS);
    spool.append(
        CANDIDATES,
        rows.rows()
            .iter()
            .filter(|row| {
                module_imports.contains(&(
                    row.import.blob_id,
                    row.import.import_ordinal,
                    row.import.module_path,
                ))
            })
            .flat_map(|row| {
                members
                    .get(&(row.import.module_path, row.import.blob_id))
                    .into_iter()
                    .flatten()
                    .map(move |&rel_path| {
                        let provider = solver.state.owner(row.provider);
                        Ok(vec![
                            Value::Text(solver.arena.string(row.import.module_path).to_owned()),
                            Value::Text(solver.arena.string(rel_path).to_owned()),
                            Value::Text("module".to_owned()),
                            Value::Text(solver.arena.string(row.namespace).to_owned()),
                            Value::Text(solver.arena.string(row.name).to_owned()),
                            Value::Integer(row.import.import_ordinal),
                            Value::Blob(solver.arena.key(provider.crate_key).to_vec()),
                            Value::Text(solver.arena.string(provider.module_path).to_owned()),
                            Value::Integer(i64::from(provider.binder_scope < -1)),
                            Value::Text(solver.arena.string(row.provider_name).to_owned()),
                            Value::Blob(solver.arena.key(row.target_unit).to_vec()),
                            Value::Text(solver.arena.string(row.target_module).to_owned()),
                            Value::Text(solver.arena.string(row.target_name).to_owned()),
                        ])
                    })
            }),
    )?;
    spool.declare(
        FAMILY,
        &[
            "module_path",
            "rel_path",
            "owner_kind",
            "namespace",
            "name",
            "provider_crate_key",
            "provider_module_path",
            "provider_masked",
            "provider_name",
            "target_crate_key",
            "target_module_path",
            "target_name",
        ],
    );
    if spool.has_family(CANDIDATES) {
        spool.with_connection(|conn| {
            let table = crate::analyzer::store::rust_unit_summaries::staged::owned::OwnedRows::table(CANDIDATES);
            let sql = crate::analyzer::store::rust_unit_summaries::staged::owned::OwnedRows::sql(&format!(
                "SELECT module_path,rel_path,owner_kind,namespace,name,provider_crate_key,provider_module_path,provider_masked,provider_name,target_crate_key,target_module_path,target_name FROM (SELECT DISTINCT {} FROM {table})", COLUMNS.join(",")));
            let mut statement = conn.prepare(&sql)?;
            let rows = statement.query_map([], |row| (0..12).map(|index| row.get::<_,Value>(index)).collect::<rusqlite::Result<Vec<_>>>())?;
            spool.append(FAMILY, rows.map(|row| row.map_err(Into::into)))
        })?;
    }
    crate::analyzer::store::rust_crates::derivation::binding_authority::hash_surface_family(
        digest,
        spool,
        "binding-provenance",
        FAMILY,
    )?;
    spool.drop_family(CANDIDATES)?;
    spool.drop_family(FAMILY)
}

/// Publish enum containers and their matching member placements.
pub(in crate::analyzer::store) fn spool_enum_containers(
    solver: &super::stage1::Solver<'_>,
    spool: &crate::analyzer::store::rust_unit_summaries::staged::owned::OwnedRows,
    owner: &brokk_bifrost_core::retention_budget::RetentionBudget,
) -> Result<()> {
    solver.foreign.check_cancelled()?;
    let (columns, rows) = solver
        .extra_rows("cr_enums")
        .ok_or_else(|| StoreError::corrupt("Rust summary lacks staged enums"))?;
    let count = count_extra_rows(solver, rows)?;
    let (_, rows) = solver.extra_rows("cr_enums").expect("checked above");
    // Charge the decoded tuples and the member index including hash and vector slack.
    let mut budget = ArenaBudget::new(owner);
    budget.ensure(
        count
            .saturating_mul(64)
            .saturating_add(solver.arena.members.len().saturating_mul(160)),
    );
    let mut enums = Vec::with_capacity(count);
    for (index, row) in rows.enumerate() {
        if index % 1024 == 0 {
            solver.foreign.check_cancelled()?;
        }
        let required_text = |column| {
            solver
                .cell_str_id(columns, row, column)
                .ok_or_else(|| StoreError::corrupt(format!("Rust enum lacks {column}")))
        };
        let required_int = |column| {
            solver
                .cell_int(columns, row, column)
                .ok_or_else(|| StoreError::corrupt(format!("Rust enum lacks {column}")))
        };
        enums.push((
            required_text("container_path")?,
            required_int("blob_id")?,
            required_int("scope_node_key")?,
            required_text("module_path")?,
        ));
    }
    let mut members = HashMap::<(StrId, i64), Vec<StrId>>::new();
    for (index, row) in solver.arena.members.iter().enumerate() {
        if index % 1024 == 0 {
            solver.foreign.check_cancelled()?;
        }
        members
            .entry((row.module_path, solver.arena.blob_store_id(row.blob_id)))
            .or_default()
            .push(row.rel_path);
    }
    const CONTAINERS: &str = "inmem_enum_containers";
    const SOURCES: &str = "inmem_enum_sources";
    spool.declare(CONTAINERS, &["container_path"]);
    spool.append(
        CONTAINERS,
        enums
            .iter()
            .map(|(path, _, _, _)| Ok(vec![Value::Text(solver.arena.string(*path).to_owned())])),
    )?;
    spool.declare(
        SOURCES,
        &[
            "container_path",
            "blob_id",
            "scope_ordinal",
            "rel_path",
            "source_kind",
            "enum_scope_node_key",
            "parent_container_path",
        ],
    );
    spool.append(
        SOURCES,
        enums.iter().flat_map(|&(path, blob, scope, module)| {
            members
                .get(&(module, blob))
                .into_iter()
                .flatten()
                .map(move |&rel_path| {
                    Ok(vec![
                        Value::Text(solver.arena.string(path).to_owned()),
                        Value::Integer(blob),
                        Value::Null,
                        Value::Text(solver.arena.string(rel_path).to_owned()),
                        Value::Text("declared".to_owned()),
                        Value::Integer(scope),
                        Value::Text(solver.arena.string(module).to_owned()),
                    ])
                })
        }),
    )?;
    if spool.has_family(CONTAINERS) {
        spool.with_connection(|conn| {
            let table = crate::analyzer::store::rust_unit_summaries::staged::owned::OwnedRows::table(CONTAINERS);
            let sql = crate::analyzer::store::rust_unit_summaries::staged::owned::OwnedRows::sql(&format!(
                "SELECT DISTINCT container_path,'enum','enum_declaration' FROM {table} ORDER BY container_path"));
            let mut statement = conn.prepare(&sql)?;
            let rows = statement.query_map([], |row| (0..3).map(|index| row.get::<_, Value>(index)).collect::<rusqlite::Result<Vec<_>>>())?;
            spool.append("containers", rows.map(|row| row.map_err(Into::into)))
        })?;
    }
    if spool.has_family(SOURCES) {
        spool.with_connection(|conn| {
            let table = crate::analyzer::store::rust_unit_summaries::staged::owned::OwnedRows::table(SOURCES);
            let sql = crate::analyzer::store::rust_unit_summaries::staged::owned::OwnedRows::sql(&format!(
                "SELECT container_path,blob_id,scope_ordinal,rel_path,source_kind,enum_scope_node_key,parent_container_path FROM {table} ORDER BY container_path,rel_path"));
            let mut statement = conn.prepare(&sql)?;
            let rows = statement.query_map([], |row| (0..7).map(|index| row.get::<_, Value>(index)).collect::<rusqlite::Result<Vec<_>>>())?;
            spool.append("container_sources", rows.map(|row| row.map_err(Into::into)))
        })?;
    }
    spool.drop_family(CONTAINERS)?;
    spool.drop_family(SOURCES)
}

/// Stream a staged input in the publisher's natural row order.
fn spool_staged_relation(
    solver: &super::stage1::Solver<'_>,
    spool: &crate::analyzer::store::rust_unit_summaries::staged::owned::OwnedRows,
    relation: &str,
    scratch: &'static str,
    output: &'static str,
    output_columns: &[&str],
    order: &str,
) -> Result<()> {
    use super::arena::ExtraInputCell;
    solver.foreign.check_cancelled()?;
    let (columns, rows) = solver
        .extra_rows(relation)
        .ok_or_else(|| StoreError::corrupt(format!("Rust summary lacks {relation}")))?;
    spool.declare(scratch, output_columns);
    spool.append(
        scratch,
        rows.enumerate().map(|(index, row)| {
            if index % 1024 == 0 {
                solver.foreign.check_cancelled()?;
            }
            output_columns
                .iter()
                .map(|column| {
                    let cell = solver.cell(columns, row, column).ok_or_else(|| {
                        StoreError::corrupt(format!("Rust {relation} lacks {column}"))
                    })?;
                    Ok(match cell {
                        ExtraInputCell::Null => Value::Null,
                        ExtraInputCell::Int(value) => Value::Integer(*value),
                        ExtraInputCell::Real(value) => Value::Real(f64::from_bits(*value)),
                        ExtraInputCell::Text(value) => {
                            Value::Text(solver.arena.string(*value).to_owned())
                        }
                        ExtraInputCell::Blob(value) => Value::Blob(value.clone()),
                    })
                })
                .collect::<Result<Vec<_>>>()
        }),
    )?;
    if spool.has_family(scratch) {
        spool.with_connection(|conn| {
            let table =
                crate::analyzer::store::rust_unit_summaries::staged::owned::OwnedRows::table(
                    scratch,
                );
            let sql = crate::analyzer::store::rust_unit_summaries::staged::owned::OwnedRows::sql(
                &format!(
                    "SELECT {} FROM {table} ORDER BY {order}",
                    output_columns.join(",")
                ),
            );
            let mut statement = conn.prepare(&sql)?;
            let rows = statement.query_map([], |row| {
                (0..output_columns.len())
                    .map(|index| row.get::<_, Value>(index))
                    .collect::<rusqlite::Result<Vec<_>>>()
            })?;
            spool.append(output, rows.map(|row| row.map_err(Into::into)))
        })?;
    }
    spool.drop_family(scratch)
}

pub(in crate::analyzer::store) fn spool_macro_items(
    solver: &super::stage1::Solver<'_>,
    spool: &crate::analyzer::store::rust_unit_summaries::staged::owned::OwnedRows,
) -> Result<()> {
    spool_staged_relation(
        solver,
        spool,
        "cr_macro_items",
        "inmem_macro_candidates",
        "macro_items",
        &[
            "module_path",
            "namespace",
            "name",
            "visibility",
            "restricted_module_path",
            "blob_id",
            "invocation_occurrence_id",
            "declaration_id",
            "module_item",
        ],
        "module_path,namespace,name,blob_id,declaration_id",
    )
}

pub(in crate::analyzer::store) fn spool_decided_item_macros(
    solver: &super::stage1::Solver<'_>,
    spool: &crate::analyzer::store::rust_unit_summaries::staged::owned::OwnedRows,
) -> Result<()> {
    spool_staged_relation(
        solver,
        spool,
        "cr_item_macro_decisions",
        "inmem_decided_macro_candidates",
        "decided_item_macros",
        &["blob_id", "invocation_occurrence_id", "decoration_cfg"],
        "blob_id,invocation_occurrence_id",
    )
}

pub(in crate::analyzer::store) fn hash_macro_items(
    spool: &crate::analyzer::store::rust_unit_summaries::staged::owned::OwnedRows,
    digest: &mut Sha256,
) -> Result<()> {
    const FAMILY: &str = "surface_macro_items";
    spool.declare(FAMILY, &["module_path", "namespace", "name"]);
    if spool.has_family("macro_items") {
        spool.with_connection(|conn| {
            let table=crate::analyzer::store::rust_unit_summaries::staged::owned::OwnedRows::table("macro_items");
            let sql=crate::analyzer::store::rust_unit_summaries::staged::owned::OwnedRows::sql(&format!(
                "SELECT module_path,namespace,name FROM {table} WHERE visibility='public' ORDER BY 1,2,3"));
            let mut statement=conn.prepare(&sql)?;
            let rows=statement.query_map([],|row| (0..3).map(|index| row.get::<_,Value>(index)).collect::<rusqlite::Result<Vec<_>>>())?;
            spool.append(FAMILY,rows.map(|row| row.map_err(Into::into)))
        })?;
    }
    crate::analyzer::store::rust_crates::derivation::binding_authority::hash_surface_family(
        digest,
        spool,
        "macro-items",
        FAMILY,
    )?;
    spool.drop_family(FAMILY)
}

/// Stream the surface projection into the bounded spool and hash it with the
/// production family framing and SQLite storage-class ordering.
pub(in crate::analyzer::store) fn hash_surface_graph(
    arena: &SolverArena,
    graph: &SurfaceGraph,
    spool: &crate::analyzer::store::rust_unit_summaries::staged::owned::OwnedRows,
    digest: &mut Sha256,
) -> Result<()> {
    if !graph.unavailable_units.is_empty() {
        return Err(StoreError::corrupt(
            "DemandsChanged: Rust surface has unavailable units",
        ));
    }
    const FAMILY: &str = "surface_public";
    spool_surface_facts(arena, graph, spool, FAMILY)?;
    crate::analyzer::store::rust_crates::derivation::binding_authority::hash_surface_family(
        digest,
        spool,
        "public-surface",
        FAMILY,
    )?;
    spool.drop_family(FAMILY)
}

pub(in crate::analyzer::store) fn spool_surface_facts(
    arena: &SolverArena,
    graph: &SurfaceGraph,
    spool: &crate::analyzer::store::rust_unit_summaries::staged::owned::OwnedRows,
    family: &'static str,
) -> Result<()> {
    spool.declare(
        family,
        &[
            "kind",
            "crate_key",
            "module_path",
            "namespace",
            "name",
            "target_crate_key",
            "target_module_path",
        ],
    );
    spool.append(
        family,
        graph.facts.iter().map(|fact| {
            let kind = match fact.kind {
                SurfaceFactKind::Node => "public_module_node",
                SurfaceFactKind::Binding => "public_module_binding",
                SurfaceFactKind::Edge => "public_module_edge",
                SurfaceFactKind::Terminal => "public_module_terminal",
                SurfaceFactKind::Ambiguous => "public_module_ambiguous",
                SurfaceFactKind::Unavailable => "public_module_unavailable",
                SurfaceFactKind::InventoryUnavailable => "public_module_inventory_unavailable",
            };
            let (target_key, target_module) = fact.target.map_or_else(
                || (Vec::new(), String::new()),
                |(unit, module)| (arena.key(unit).to_vec(), arena.string(module).to_owned()),
            );
            Ok(vec![
                Value::Text(kind.to_owned()),
                Value::Blob(arena.key(fact.unit).to_vec()),
                Value::Text(arena.string(fact.module).to_owned()),
                Value::Text(
                    fact.namespace
                        .map(|value| arena.string(value))
                        .unwrap_or("")
                        .to_owned(),
                ),
                Value::Text(
                    fact.name
                        .map(|value| arena.string(value))
                        .unwrap_or("")
                        .to_owned(),
                ),
                Value::Blob(target_key),
                Value::Text(target_module),
            ])
        }),
    )
}

/// Stream proven public modules into the publisher's bounded product spool.
pub(in crate::analyzer::store) fn spool_surface_reachability(
    arena: &SolverArena,
    reachability: &SurfaceReachability,
    spool: &crate::analyzer::store::rust_unit_summaries::staged::owned::OwnedRows,
) -> Result<()> {
    spool.append(
        "public_module_reachability",
        reachability.modules().iter().map(|&(unit, module)| {
            Ok(vec![
                Value::Blob(arena.key(unit).to_vec()),
                Value::Text(arena.string(module).to_owned()),
            ])
        }),
    )
}

/// Stream every settled glob route, including imports in local scopes.
pub(in crate::analyzer::store) fn spool_imports(
    solver: &super::stage1::Solver<'_>,
    imports: &super::routes_and_imports::ImportRows,
    spool: &crate::analyzer::store::rust_unit_summaries::staged::owned::OwnedRows,
) -> Result<()> {
    const SCRATCH: &str = "inmem_imports";
    const COLUMNS: &[&str] = &[
        "module_path",
        "namespace",
        "bound_name",
        "blob_id",
        "import_ordinal",
        "binder_scope",
        "target_crate_key",
        "target_module_path",
        "target_name",
    ];
    solver.foreign.check_cancelled()?;
    spool.declare(SCRATCH, COLUMNS);
    spool.append(
        SCRATCH,
        imports
            .rows()
            .iter()
            .enumerate()
            .map(|(index, (row, ordinal))| {
                if index % 1024 == 0 {
                    solver.foreign.check_cancelled()?;
                }
                Ok(vec![
                    Value::Text(solver.arena.string(row.module).to_owned()),
                    Value::Text(solver.arena.string(row.namespace).to_owned()),
                    Value::Text(solver.arena.string(row.name).to_owned()),
                    Value::Integer(row.blob),
                    Value::Integer(*ordinal),
                    row.binder_scope.map_or(Value::Null, Value::Integer),
                    Value::Blob(solver.arena.key(row.unit).to_vec()),
                    Value::Text(solver.arena.string(row.target_module).to_owned()),
                    Value::Text(solver.arena.string(row.target_name).to_owned()),
                ])
            }),
    )?;
    if spool.has_family(SCRATCH) {
        spool.with_connection(|conn| {
            let table = crate::analyzer::store::rust_unit_summaries::staged::owned::OwnedRows::table(SCRATCH);
            // Match the production GROUP BY order, including SQLite's NULL ordering.
            let sql = crate::analyzer::store::rust_unit_summaries::staged::owned::OwnedRows::sql(&format!(
                "SELECT {} FROM {table} ORDER BY module_path,namespace,bound_name,blob_id,binder_scope,target_crate_key,target_module_path,target_name", COLUMNS.join(",")
            ));
            let mut statement = conn.prepare(&sql)?;
            let rows = statement.query_map([], |row| (0..COLUMNS.len()).map(|index| row.get::<_, Value>(index)).collect::<rusqlite::Result<Vec<_>>>())?;
            spool.append("imports", rows.map(|row| row.map_err(Into::into)))
        })?;
    }
    spool.drop_family(SCRATCH)
}

pub(in crate::analyzer::store) fn spool_glob_imports(
    arena: &SolverArena,
    routes: &super::routes_and_imports::RouteProducts,
    spool: &crate::analyzer::store::rust_unit_summaries::staged::owned::OwnedRows,
    owner: &brokk_bifrost_core::retention_budget::RetentionBudget,
    cancellation: &crate::CancellationToken,
) -> Result<()> {
    use super::routes_and_imports::RouteKind;
    super::check_cancellation(cancellation, "Rust glob collection cancelled")?;
    let mut budget = ArenaBudget::new(owner);
    type SourceKey = (i64, i64, StrId);
    budget.ensure(arena.source_imports.len().saturating_mul(
        std::mem::size_of::<SourceKey>()
            + std::mem::size_of::<&super::arena::SourceImportRow>()
            + 64,
    ));
    let mut sources = HashMap::with_capacity(arena.source_imports.len());
    for (index, source) in arena.source_imports.iter().enumerate() {
        if index % 1024 == 0 {
            super::check_cancellation(cancellation, "Rust glob collection cancelled")?;
        }
        let key = (
            arena.blob_store_id(source.blob_id),
            source.import_ordinal,
            source.module_path,
        );
        if sources.insert(key, source).is_some() {
            return Err(StoreError::corrupt("duplicate Rust glob import source"));
        }
    }
    spool.append(
        "globs",
        routes
            .routes()
            .iter()
            .enumerate()
            .filter_map(|(index, route)| {
                if index % 1024 == 0
                    && let Err(error) =
                        super::check_cancellation(cancellation, "Rust glob collection cancelled")
                {
                    return Some(Err(error));
                }
                if route.kind != RouteKind::Import {
                    return None;
                }
                let source = sources.get(&(route.blob, route.source, route.module))?;
                if !source.is_glob {
                    return None;
                }
                Some(Ok(vec![
                    Value::Text(arena.string(route.module).to_owned()),
                    Value::Integer(route.blob),
                    Value::Integer(route.source),
                    source.binder_scope.map_or(Value::Null, Value::Integer),
                    Value::Blob(arena.key(route.target_unit).to_vec()),
                    Value::Text(arena.string(route.target_module).to_owned()),
                ]))
            }),
    )
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(in crate::analyzer::store) enum SurfaceGapReason {
    Ambiguous,
    Unavailable,
    InventoryUnavailable,
}

impl SurfaceGapReason {
    fn as_str(self) -> &'static str {
        match self {
            Self::Ambiguous => "public_module_ambiguous",
            Self::Unavailable => "public_module_unavailable",
            Self::InventoryUnavailable => "public_module_inventory_unavailable",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(in crate::analyzer::store) struct SurfaceGap {
    pub reason: SurfaceGapReason,
    pub unit: KeyId,
    pub module: StrId,
    pub namespace: Option<StrId>,
    pub name: Option<StrId>,
}

/// Compact gap identities retain their owner charge through publication.
pub(in crate::analyzer::store) struct SurfaceGaps {
    rows: Vec<SurfaceGap>,
    _budget: ArenaBudget,
}

impl SurfaceGaps {
    pub(in crate::analyzer::store) fn rows(&self) -> &[SurfaceGap] {
        &self.rows
    }
}

pub(in crate::analyzer::store) fn collect_surface_gaps(
    graph: &SurfaceGraph,
    owner: &brokk_bifrost_core::retention_budget::RetentionBudget,
    cancellation: &crate::CancellationToken,
) -> Result<SurfaceGaps> {
    super::check_cancellation(cancellation, "Rust surface gap collection cancelled")?;
    if !graph.unavailable_units.is_empty() {
        return Err(StoreError::corrupt(
            "DemandsChanged: Rust surface has unavailable units",
        ));
    }
    let reason = |kind| match kind {
        SurfaceFactKind::Ambiguous => Some(SurfaceGapReason::Ambiguous),
        SurfaceFactKind::Unavailable => Some(SurfaceGapReason::Unavailable),
        SurfaceFactKind::InventoryUnavailable => Some(SurfaceGapReason::InventoryUnavailable),
        _ => None,
    };
    let mut count = 0usize;
    for (index, fact) in graph.facts.iter().enumerate() {
        if index % 1024 == 0 {
            super::check_cancellation(cancellation, "Rust surface gap collection cancelled")?;
        }
        count += usize::from(reason(fact.kind).is_some());
    }
    let mut budget = ArenaBudget::new(owner);
    budget.ensure(count.saturating_mul(std::mem::size_of::<SurfaceGap>()));
    let mut rows = Vec::with_capacity(count);
    for (index, fact) in graph.facts.iter().enumerate() {
        if index % 1024 == 0 {
            super::check_cancellation(cancellation, "Rust surface gap collection cancelled")?;
        }
        if let Some(reason) = reason(fact.kind) {
            rows.push(SurfaceGap {
                reason,
                unit: fact.unit,
                module: fact.module,
                namespace: fact.namespace,
                name: fact.name,
            });
        }
    }
    Ok(SurfaceGaps {
        rows,
        _budget: budget,
    })
}

#[derive(Serialize)]
struct Candidate<'a> {
    crate_key: String,
    module_path: &'a str,
}

#[derive(Serialize)]
struct SurfaceGapDetail<'a> {
    subject_level: &'static str,
    reason: &'static str,
    crate_key: String,
    module_path: &'a str,
    namespace: &'a str,
    name: &'a str,
    candidates: Vec<Candidate<'a>>,
}

type SurfaceGapKey = (KeyId, StrId, Option<StrId>, Option<StrId>);

/// Index targets once so rendering many gaps does not rescan the fact graph.
pub(in crate::analyzer::store) struct SurfaceGapIndex<'a> {
    targets: HashMap<SurfaceGapKey, Vec<(KeyId, StrId)>>,
    // The charge must outlive the retained index.
    _budget: PhantomData<&'a mut ArenaBudget>,
}

impl<'a> SurfaceGapIndex<'a> {
    pub(in crate::analyzer::store) fn new(
        arena: &SolverArena,
        graph: &SurfaceGraph,
        budget: &'a mut ArenaBudget,
        cancellation: &crate::CancellationToken,
    ) -> Result<Self> {
        super::check_cancellation(cancellation, "Rust surface gap indexing cancelled")?;
        let mut edges = 0usize;
        for (position, fact) in graph.facts.iter().enumerate() {
            if position % 1024 == 0 {
                super::check_cancellation(cancellation, "Rust surface gap indexing cancelled")?;
            }
            edges += usize::from(
                matches!(fact.kind, SurfaceFactKind::Edge | SurfaceFactKind::Terminal)
                    && fact.target.is_some(),
            );
        }
        // At most one map entry and one initially allocated target vector per
        // edge; include bucket/control overhead and vector capacity growth.
        let bytes_per_edge = std::mem::size_of::<SurfaceGapKey>()
            + std::mem::size_of::<Vec<(KeyId, StrId)>>()
            + 64
            + 4 * std::mem::size_of::<(KeyId, StrId)>();
        budget.ensure(edges.saturating_mul(bytes_per_edge));
        let mut index = Self {
            targets: HashMap::with_capacity(edges),
            _budget: PhantomData,
        };
        for (position, fact) in graph.facts.iter().enumerate() {
            if position % 1024 == 0 {
                super::check_cancellation(cancellation, "Rust surface gap indexing cancelled")?;
            }
            if matches!(fact.kind, SurfaceFactKind::Edge | SurfaceFactKind::Terminal)
                && let Some(target) = fact.target
            {
                index
                    .targets
                    .entry((fact.unit, fact.module, fact.namespace, fact.name))
                    .or_default()
                    .push(target);
            }
        }
        for (position, targets) in index.targets.values_mut().enumerate() {
            if position % 1024 == 0 {
                super::check_cancellation(cancellation, "Rust surface gap indexing cancelled")?;
            }
            targets.sort_by(|left, right| {
                arena
                    .key(left.0)
                    .cmp(arena.key(right.0))
                    .then_with(|| arena.string(left.1).cmp(arena.string(right.1)))
            });
        }
        Ok(index)
    }
}

fn render_surface_gap(
    arena: &SolverArena,
    index: &SurfaceGapIndex<'_>,
    gap: SurfaceGap,
) -> Result<(String, String)> {
    let unit = lower_hex_string(arena.key(gap.unit)).to_ascii_uppercase();
    let module = arena.string(gap.module);
    let namespace = gap.namespace.map(|value| arena.string(value)).unwrap_or("");
    let name = gap.name.map(|value| arena.string(value)).unwrap_or("");
    let subject = format!("public-module-surface:{unit}:{module}:{namespace}:{name}");
    let candidates = index
        .targets
        .get(&(gap.unit, gap.module, gap.namespace, gap.name))
        .into_iter()
        .flatten()
        .map(|&(unit, module)| Candidate {
            crate_key: lower_hex_string(arena.key(unit)).to_ascii_uppercase(),
            module_path: arena.string(module),
        })
        .collect();
    let detail = SurfaceGapDetail {
        subject_level: "public_surface",
        reason: gap.reason.as_str(),
        crate_key: unit,
        module_path: module,
        namespace,
        name,
        candidates,
    };
    let detail = serde_json::to_string(&detail)
        .map_err(|error| StoreError::corrupt(format!("cannot render Rust surface gap: {error}")))?;
    Ok((subject, detail))
}

#[derive(Clone, Copy)]
pub(in crate::analyzer::store) enum ImplGapEvidence {
    Bound {
        module: StrId,
        name: StrId,
    },
    Unbound {
        reason: super::impls::ImplUnboundReason,
        route: Option<ImplGapRoute>,
    },
}

#[derive(Clone, Copy)]
pub(in crate::analyzer::store) struct ImplGapRoute {
    pub module: StrId,
    pub crate_name: Option<StrId>,
}

#[derive(Clone, Copy)]
pub(in crate::analyzer::store) struct ImplGap {
    pub module: StrId,
    pub spelling: Option<StrId>,
    pub side: StrId,
    pub impl_site: i64,
    pub impl_path: StrId,
    pub evidence: ImplGapEvidence,
}

pub(in crate::analyzer::store) struct ImplGaps {
    rows: Vec<ImplGap>,
    _budget: ArenaBudget,
}

impl ImplGaps {
    pub(in crate::analyzer::store) fn rows(&self) -> &[ImplGap] {
        &self.rows
    }
}

#[derive(Clone, Copy)]
pub(in crate::analyzer::store) enum TypedGap<'a> {
    Surface(SurfaceGap),
    UnresolvedTrait(ImplGap),
    ImportConflict(&'a super::routes_and_imports::ImportConflictGap),
    Import(&'a super::routes_and_imports::ImportGap),
}

pub(in crate::analyzer::store) struct RenderedGap {
    pub kind: &'static str,
    pub subject: Option<String>,
    pub detail: String,
}

#[derive(Serialize)]
struct ImplGapDetail<'a> {
    side: &'a str,
    spelling: Option<&'a str>,
    impl_site: i64,
    impl_rel_path: &'a str,
    reason: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    bound_module_path: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    bound_name: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    target_module_path: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    target_crate: Option<&'a str>,
}

/// The shared JSON publication boundary for typed downstream gap evidence.
pub(in crate::analyzer::store) fn render_gap(
    arena: &SolverArena,
    surface: Option<&SurfaceGapIndex<'_>>,
    gap: TypedGap<'_>,
) -> Result<RenderedGap> {
    match gap {
        TypedGap::Import(gap) => {
            use super::routes_and_imports::ImportGapKind;
            #[derive(Serialize)]
            struct Detail<'a> {
                import_ordinal: i64,
                imported_name: Option<&'a str>,
                member_blob: i64,
                #[serde(skip_serializing_if = "Option::is_none")]
                target_crate: Option<&'a str>,
                #[serde(skip_serializing_if = "Option::is_none")]
                target_module_path: Option<&'a str>,
            }
            let (target_crate, target_module_path) =
                gap.target.map_or((None, None), |(name, module)| {
                    (Some(arena.string(name)), Some(arena.string(module)))
                });
            let target_crate = target_crate
                .filter(|name| !name.is_empty())
                .or_else(|| gap.requested_crate.map(|name| arena.string(name)));
            let detail = serde_json::to_string(&Detail {
                import_ordinal: gap.ordinal,
                imported_name: gap.imported_name.map(|name| arena.string(name)),
                member_blob: gap.blob,
                target_crate,
                target_module_path,
            })
            .map_err(|error| {
                StoreError::corrupt(format!("cannot render Rust import gap: {error}"))
            })?;
            Ok(RenderedGap {
                kind: match gap.kind {
                    ImportGapKind::ExternalDependency => "external_dependency",
                    ImportGapKind::UnresolvedImport => "unresolved_import",
                    ImportGapKind::UnresolvedReexport => "unresolved_reexport",
                },
                subject: Some(format!(
                    "{}::{}",
                    arena.string(gap.module),
                    gap.bound_name.map(|name| arena.string(name)).unwrap_or("*")
                )),
                detail,
            })
        }
        TypedGap::ImportConflict(gap) => {
            #[derive(Serialize)]
            struct Detail<'a> {
                reason: &'static str,
                imports: &'a [i64],
            }
            let detail = serde_json::to_string(&Detail {
                reason: "conflicting bindings in one lexical scope",
                imports: &gap.ordinals,
            })
            .map_err(|error| {
                StoreError::corrupt(format!("cannot render Rust import conflict: {error}"))
            })?;
            Ok(RenderedGap {
                kind: "unresolved_import",
                subject: Some(format!(
                    "{}::{}:{}",
                    arena.string(gap.module),
                    arena.string(gap.name),
                    arena.string(gap.namespace)
                )),
                detail,
            })
        }
        TypedGap::Surface(gap) => {
            let index = surface
                .ok_or_else(|| StoreError::corrupt("Rust surface gap lacks candidate index"))?;
            let (subject, detail) = render_surface_gap(arena, index, gap)?;
            Ok(RenderedGap {
                kind: "open_export_inventory",
                subject: Some(subject),
                detail,
            })
        }
        TypedGap::UnresolvedTrait(gap) => {
            let (reason, bound_module, bound_name, route_module, route_crate) = match gap.evidence {
                ImplGapEvidence::Bound { module, name } => (
                    "bound_without_declaration",
                    Some(arena.string(module)),
                    Some(arena.string(name)),
                    None,
                    None,
                ),
                ImplGapEvidence::Unbound { reason, route } => (
                    reason.as_str(),
                    None,
                    None,
                    route.map(|route| arena.string(route.module)),
                    route
                        .and_then(|route| route.crate_name)
                        .map(|id| arena.string(id)),
                ),
            };
            let spelling = gap.spelling.map(|id| arena.string(id));
            let detail = ImplGapDetail {
                side: arena.string(gap.side),
                spelling,
                impl_site: gap.impl_site,
                impl_rel_path: arena.string(gap.impl_path),
                reason,
                bound_module_path: bound_module,
                bound_name,
                target_module_path: route_module,
                target_crate: route_crate,
            };
            let detail = serde_json::to_string(&detail).map_err(|error| {
                StoreError::corrupt(format!("cannot render Rust impl gap: {error}"))
            })?;
            Ok(RenderedGap {
                kind: "unresolved_trait_impl",
                subject: spelling.map(|name| format!("{}::{name}", arena.string(gap.module))),
                detail,
            })
        }
    }
}

/// Stream conflicting-import evidence without retaining JSON per occurrence.
pub(in crate::analyzer::store) fn spool_import_conflict_gap_evidence(
    arena: &SolverArena,
    gaps: &super::routes_and_imports::ImportConflictGaps,
    spool: &crate::analyzer::store::rust_unit_summaries::staged::owned::OwnedRows,
    owner: &brokk_bifrost_core::retention_budget::RetentionBudget,
    cancellation: &crate::CancellationToken,
) -> Result<()> {
    const FAMILY: &str = "inmem_import_conflict_gaps";
    super::check_cancellation(cancellation, "Rust import conflict rendering cancelled")?;
    spool.declare(FAMILY, &["gap_kind", "subject", "detail"]);
    let mut row_charge = None::<ArenaBudget>;
    spool.append(
        FAMILY,
        gaps.rows().iter().enumerate().map(|(index, gap)| {
            drop(row_charge.take());
            if index % 1024 == 0 {
                super::check_cancellation(
                    cancellation,
                    "Rust import conflict rendering cancelled",
                )?;
            }
            let size = arena
                .string(gap.module)
                .len()
                .saturating_add(arena.string(gap.name).len())
                .saturating_add(arena.string(gap.namespace).len())
                .saturating_add(gap.ordinals.len().saturating_mul(32));
            let mut charge = ArenaBudget::new(owner);
            charge.ensure(size.saturating_mul(8).saturating_add(512));
            let rendered = render_gap(arena, None, TypedGap::ImportConflict(gap))?;
            row_charge = Some(charge);
            Ok(vec![
                Value::Text(rendered.kind.into()),
                rendered.subject.map_or(Value::Null, Value::Text),
                Value::Text(rendered.detail),
            ])
        }),
    )?;
    drop(row_charge);
    Ok(())
}

/// Render surface evidence one row at a time, using the shared gap renderer.
pub(in crate::analyzer::store) fn spool_surface_gap_evidence(
    arena: &SolverArena,
    graph: &SurfaceGraph,
    gaps: &SurfaceGaps,
    spool: &crate::analyzer::store::rust_unit_summaries::staged::owned::OwnedRows,
    owner: &brokk_bifrost_core::retention_budget::RetentionBudget,
    cancellation: &crate::CancellationToken,
) -> Result<()> {
    const FAMILY: &str = "probe_surface_gap_evidence";
    spool.declare(FAMILY, &["gap_kind", "subject", "detail"]);
    let mut index_budget = ArenaBudget::new(owner);
    let index = SurfaceGapIndex::new(arena, graph, &mut index_budget, cancellation)?;
    let mut row_charge = None::<ArenaBudget>;
    spool.append(
        FAMILY,
        gaps.rows().iter().enumerate().map(|(position, &gap)| {
            drop(row_charge.take());
            if position % 1024 == 0 {
                super::check_cancellation(cancellation, "Rust surface gap rendering cancelled")?;
            }
            let mut size = arena.string(gap.module).len();
            for id in [gap.namespace, gap.name].into_iter().flatten() {
                size = size.saturating_add(arena.string(id).len());
            }
            for &(_, module) in index
                .targets
                .get(&(gap.unit, gap.module, gap.namespace, gap.name))
                .into_iter()
                .flatten()
            {
                size = size
                    .saturating_add(arena.string(module).len())
                    .saturating_add(128);
            }
            let mut charge = ArenaBudget::new(owner);
            charge.ensure(size.saturating_mul(16).saturating_add(1024));
            let rendered = render_gap(arena, Some(&index), TypedGap::Surface(gap))?;
            row_charge = Some(charge);
            Ok(vec![
                Value::Text(rendered.kind.into()),
                rendered.subject.map_or(Value::Null, Value::Text),
                Value::Text(rendered.detail),
            ])
        }),
    )?;
    drop(row_charge);
    Ok(())
}

/// Stream typed impl gap evidence to the owned spool without retaining JSON
/// for the whole unit. The row charge lives until the spool consumes it.
pub(in crate::analyzer::store) fn spool_impl_gap_evidence(
    arena: &SolverArena,
    gaps: &ImplGaps,
    spool: &crate::analyzer::store::rust_unit_summaries::staged::owned::OwnedRows,
    owner: &brokk_bifrost_core::retention_budget::RetentionBudget,
    cancellation: &crate::CancellationToken,
) -> Result<()> {
    const FAMILY: &str = "probe_impl_gap_evidence";
    const COLUMNS: &[&str] = &["gap_kind", "subject", "detail"];
    super::check_cancellation(cancellation, "Rust impl gap rendering cancelled")?;
    spool.declare(FAMILY, COLUMNS);
    let mut row_charge = None::<ArenaBudget>;
    spool.append(
        FAMILY,
        gaps.rows().iter().enumerate().map(|(index, &gap)| {
            drop(row_charge.take());
            if index % 1024 == 0 {
                super::check_cancellation(cancellation, "Rust impl gap rendering cancelled")?;
            }
            let mut size = arena
                .string(gap.module)
                .len()
                .saturating_add(arena.string(gap.side).len())
                .saturating_add(arena.string(gap.impl_path).len());
            if let Some(spelling) = gap.spelling {
                size = size.saturating_add(arena.string(spelling).len());
            }
            match gap.evidence {
                ImplGapEvidence::Bound { module, name } => {
                    size = size
                        .saturating_add(arena.string(module).len())
                        .saturating_add(arena.string(name).len());
                }
                ImplGapEvidence::Unbound {
                    route: Some(route), ..
                } => {
                    size = size.saturating_add(arena.string(route.module).len());
                    if let Some(name) = route.crate_name {
                        size = size.saturating_add(arena.string(name).len());
                    }
                }
                ImplGapEvidence::Unbound { route: None, .. } => {}
            }
            let mut charge = ArenaBudget::new(owner);
            charge.ensure(size.saturating_mul(16).saturating_add(1024));
            let rendered = render_gap(arena, None, TypedGap::UnresolvedTrait(gap))?;
            row_charge = Some(charge);
            Ok(vec![
                Value::Text(rendered.kind.into()),
                rendered.subject.map_or(Value::Null, Value::Text),
                Value::Text(rendered.detail),
            ])
        }),
    )?;
    drop(row_charge);
    Ok(())
}

/// Collect resolved implementation rows from the settled declaration chase.
/// The scratch rows live in the owned publisher spool; their window ordering
/// implements the SQL producer's physical-identity coalescing rules.
pub(in crate::analyzer::store) fn spool_resolved_impls(
    solver: &super::stage1::Solver<'_>,
    impls: &super::impls::ImplProducts,
    spool: &crate::analyzer::store::rust_unit_summaries::staged::owned::OwnedRows,
    owner: &brokk_bifrost_core::retention_budget::RetentionBudget,
) -> Result<()> {
    use super::arena::ExtraInputCell;
    use super::impls::ImplPlacement;

    #[derive(Clone, Copy)]
    struct Candidate {
        subject: ImplPlacement,
        implemented: Option<ImplPlacement>,
        blob: i64,
        relation: i64,
        module: StrId,
        site: i64,
        path: StrId,
        declaration: Option<i64>,
    }

    solver.foreign.check_cancelled()?;
    let own = solver
        .identity()
        .ok_or_else(|| StoreError::corrupt("Rust impl rows lack identity"))?;
    let mut budget = ArenaBudget::new(owner);
    // Preallocate both indexes and charge for hash bucket rounding and member
    // path vector capacity, including sparse maps with only one entry per key.
    let placement_entry = std::mem::size_of::<(
        (i64, i64, StrId),
        (Option<ImplPlacement>, Option<ImplPlacement>),
    )>() + 1;
    let member_entry = std::mem::size_of::<((StrId, i64), Vec<StrId>)>() + 1;
    budget.ensure(
        impls
            .chase()
            .placements()
            .len()
            .saturating_mul(placement_entry.saturating_mul(4))
            .saturating_add(
                solver.arena.members.len().saturating_mul(
                    member_entry.saturating_mul(4) + 8 * std::mem::size_of::<StrId>(),
                ),
            ),
    );
    let mut placements =
        HashMap::<(i64, i64, StrId), (Option<ImplPlacement>, Option<ImplPlacement>)>::with_capacity(
            impls.chase().placements().len(),
        );
    for (index, &placement) in impls.chase().placements().iter().enumerate() {
        if index % 1024 == 0 {
            solver.foreign.check_cancelled()?;
        }
        let binding = placement.binding;
        let entry = placements
            .entry((binding.blob, binding.relation, binding.module))
            .or_default();
        match solver.arena.string(binding.side) {
            "subject" => entry.0 = Some(placement),
            "trait" => entry.1 = Some(placement),
            _ => return Err(StoreError::corrupt("invalid Rust impl binding side")),
        }
    }
    let mut members =
        HashMap::<(StrId, i64), Vec<StrId>>::with_capacity(solver.arena.members.len());
    for (index, member) in solver.arena.members.iter().enumerate() {
        if index % 1024 == 0 {
            solver.foreign.check_cancelled()?;
        }
        members
            .entry((
                member.module_path,
                solver.arena.blob_store_id(member.blob_id),
            ))
            .or_default()
            .push(member.rel_path);
    }
    let (columns, sources) = solver
        .extra_rows("cr_impl_sources")
        .ok_or_else(|| StoreError::corrupt("Rust impl rows lack staged sources"))?;
    let mut traits = Vec::<Candidate>::new();
    let mut inherent = Vec::<Candidate>::new();
    for (index, source) in sources.enumerate() {
        if index % 1024 == 0 {
            solver.foreign.check_cancelled()?;
        }
        let integer = |name| {
            solver
                .cell_int(columns, source, name)
                .ok_or_else(|| StoreError::corrupt(format!("Rust impl source lacks {name}")))
        };
        let blob = integer("blob_id")?;
        let relation = integer("relation_key")?;
        let site = integer("impl_site")?;
        let module = solver
            .cell_str_id(columns, source, "module_path")
            .ok_or_else(|| StoreError::corrupt("Rust impl source lacks module_path"))?;
        let declaration = match solver.cell(columns, source, "impl_declaration_id") {
            Some(ExtraInputCell::Null) => None,
            Some(ExtraInputCell::Int(value)) => Some(*value),
            _ => return Err(StoreError::corrupt("invalid Rust impl declaration id")),
        };
        let is_inherent = match solver.cell(columns, source, "trait_name") {
            Some(ExtraInputCell::Null) => true,
            Some(ExtraInputCell::Text(_)) => false,
            _ => return Err(StoreError::corrupt("invalid Rust impl trait name")),
        };
        let Some(&(Some(subject), implemented)) = placements.get(&(blob, relation, module)) else {
            continue;
        };
        for &path in members.get(&(module, blob)).into_iter().flatten() {
            if traits
                .len()
                .saturating_add(inherent.len())
                .is_multiple_of(1024)
            {
                solver.foreign.check_cancelled()?;
            }
            let candidate = Candidate {
                subject,
                implemented,
                blob,
                relation,
                module,
                site,
                path,
                declaration,
            };
            if implemented.is_some() {
                budget.ensure(2 * std::mem::size_of::<Candidate>());
                traits.push(candidate);
            }
            if is_inherent && declaration.is_some() {
                budget.ensure(2 * std::mem::size_of::<Candidate>());
                inherent.push(candidate);
            }
        }
    }
    const TRAIT_SCRATCH: &str = "inmem_trait_impl_candidates";
    const INHERENT_SCRATCH: &str = "inmem_inherent_impl_candidates";
    const TRAIT_COLUMNS: &[&str] = &[
        "subject_declaration_blob_id",
        "subject_declaration_site",
        "subject_rel_path",
        "trait_declaration_blob_id",
        "trait_declaration_site",
        "trait_rel_path",
        "impl_blob_id",
        "impl_site",
        "impl_rel_path",
        "impl_declaration_id",
        "subject_declaring_crate_key",
        "subject_declaring_module_path",
        "subject_declaring_name",
        "trait_declaring_crate_key",
        "trait_declaring_module_path",
        "trait_declaring_name",
        "source_relation",
        "source_module",
    ];
    const INHERENT_COLUMNS: &[&str] = &[
        "subject_declaration_blob_id",
        "subject_declaration_site",
        "subject_rel_path",
        "impl_blob_id",
        "impl_site",
        "impl_rel_path",
        "impl_declaration_id",
        "declaring_unit_key",
        "declaring_module_path",
        "target_kind",
        "target_namespace",
        "declaring_name",
        "target_origin",
        "foreign_subject",
    ];
    let text = |id| Value::Text(solver.arena.string(id).to_owned());
    let key = |id| Value::Blob(solver.arena.key(id).to_vec());
    spool.declare(TRAIT_SCRATCH, TRAIT_COLUMNS);
    spool.append(
        TRAIT_SCRATCH,
        traits.into_iter().map(|row| {
            let subject = row.subject;
            let implemented = row
                .implemented
                .expect("trait candidates have both placements");
            Ok(vec![
                Value::Integer(subject.declaration_blob),
                Value::Integer(subject.declaration_site),
                text(subject.rel_path),
                Value::Integer(implemented.declaration_blob),
                Value::Integer(implemented.declaration_site),
                text(implemented.rel_path),
                Value::Integer(row.blob),
                Value::Integer(row.site),
                text(row.path),
                row.declaration.map_or(Value::Null, Value::Integer),
                key(subject.declaring.unit),
                text(subject.declaring.module),
                text(subject.declaring.name),
                key(implemented.declaring.unit),
                text(implemented.declaring.module),
                text(implemented.declaring.name),
                Value::Integer(row.relation),
                text(row.module),
            ])
        }),
    )?;
    spool.declare(INHERENT_SCRATCH, INHERENT_COLUMNS);
    spool.append(
        INHERENT_SCRATCH,
        inherent.into_iter().map(|row| {
            let subject = row.subject;
            Ok(vec![
                Value::Integer(subject.declaration_blob),
                Value::Integer(subject.declaration_site),
                text(subject.rel_path),
                Value::Integer(row.blob),
                Value::Integer(row.site),
                text(row.path),
                row.declaration.map_or(Value::Null, Value::Integer),
                key(subject.declaring.unit),
                text(subject.declaring.module),
                Value::Text("declaration".into()),
                Value::Text("type".into()),
                text(subject.declaring.name),
                Value::Text("declaration".into()),
                Value::Integer(i64::from(subject.declaring.unit != own)),
            ])
        }),
    )?;
    for (scratch, output, columns, partition, rank) in [
        (
            TRAIT_SCRATCH,
            "trait_impls",
            &TRAIT_COLUMNS[..16],
            "1,2,3,4,5,6,7,8,9",
            "impl_blob_id,source_relation,source_module",
        ),
        (
            INHERENT_SCRATCH,
            "inherent_impls",
            &INHERENT_COLUMNS[..13],
            "1,2,3,4,5,6",
            "foreign_subject,impl_declaration_id,declaring_unit_key,declaring_module_path,declaring_name",
        ),
    ] {
        if !spool.has_family(scratch) {
            continue;
        }
        spool.with_connection(|conn| {
            let table = crate::analyzer::store::rust_unit_summaries::staged::owned::OwnedRows::table(scratch);
            let names = columns.join(",");
            // Partition and final order use explicit column names: SQLite treats
            // integers in window ORDER BY and PARTITION BY as constants.
            let partition = partition.split(',').map(|index| columns[index.parse::<usize>().unwrap() - 1]).collect::<Vec<_>>().join(",");
            let sql = crate::analyzer::store::rust_unit_summaries::staged::owned::OwnedRows::sql(&format!(
                "SELECT {names} FROM (SELECT {names}, row_number() OVER (PARTITION BY {partition} ORDER BY {rank}) AS selected_rank FROM {table}) WHERE selected_rank=1 ORDER BY {partition}"));
            let mut statement = conn.prepare(&sql)?;
            let rows = statement.query_map([], |row| (0..columns.len()).map(|i| row.get::<_, Value>(i)).collect::<rusqlite::Result<Vec<_>>>())?;
            spool.append(output, rows.map(|row| row.map_err(Into::into)))
        })?;
    }
    spool.drop_family(TRAIT_SCRATCH)?;
    spool.drop_family(INHERENT_SCRATCH)
}

/// Collect unresolved inherent impls by physical placement and spelling.
pub(in crate::analyzer::store) fn spool_unresolved_inherent_impls(
    solver: &super::stage1::Solver<'_>,
    impls: &super::impls::ImplProducts,
    spool: &crate::analyzer::store::rust_unit_summaries::staged::owned::OwnedRows,
    owner: &brokk_bifrost_core::retention_budget::RetentionBudget,
) -> Result<()> {
    use super::arena::ExtraInputCell;
    use std::collections::HashSet;

    #[derive(Clone, Copy)]
    struct Candidate {
        spelling: Option<StrId>,
        blob: i64,
        site: i64,
        path: StrId,
        declaration: Option<i64>,
        target: Option<StrId>,
    }
    solver.foreign.check_cancelled()?;
    let mut budget = ArenaBudget::new(owner);
    let key_size = std::mem::size_of::<(i64, i64, StrId)>();
    let member_size = std::mem::size_of::<((StrId, i64), Vec<StrId>)>() + 1;
    budget.ensure(
        impls
            .bindings()
            .rows()
            .len()
            .saturating_mul(4 * (key_size + std::mem::size_of::<StrId>() + 1))
            .saturating_add(
                impls
                    .chase()
                    .placements()
                    .len()
                    .saturating_mul(4 * (key_size + 1)),
            )
            .saturating_add(
                solver
                    .arena
                    .members
                    .len()
                    .saturating_mul(4 * member_size + 8 * std::mem::size_of::<StrId>()),
            ),
    );
    let mut bindings = HashMap::with_capacity(impls.bindings().rows().len());
    for (index, row) in impls.bindings().rows().iter().enumerate() {
        if index % 1024 == 0 {
            solver.foreign.check_cancelled()?;
        }
        let key = row.binding;
        if solver.arena.string(key.side) == "subject" {
            bindings.insert((key.blob, key.relation, key.module), row.target.module);
        }
    }
    let mut declared = HashSet::with_capacity(impls.chase().placements().len());
    for (index, row) in impls.chase().placements().iter().enumerate() {
        if index % 1024 == 0 {
            solver.foreign.check_cancelled()?;
        }
        let key = row.binding;
        if solver.arena.string(key.side) == "subject" {
            declared.insert((key.blob, key.relation, key.module));
        }
    }
    let mut members =
        HashMap::<(StrId, i64), Vec<StrId>>::with_capacity(solver.arena.members.len());
    for (index, row) in solver.arena.members.iter().enumerate() {
        if index % 1024 == 0 {
            solver.foreign.check_cancelled()?;
        }
        members
            .entry((row.module_path, solver.arena.blob_store_id(row.blob_id)))
            .or_default()
            .push(row.rel_path);
    }
    let (columns, sources) = solver
        .extra_rows("cr_impl_sources")
        .ok_or_else(|| StoreError::corrupt("Rust unresolved impl rows lack staged sources"))?;
    let mut candidates = Vec::new();
    for (index, source) in sources.enumerate() {
        if index % 1024 == 0 {
            solver.foreign.check_cancelled()?;
        }
        match solver.cell(columns, source, "trait_name") {
            Some(ExtraInputCell::Null) => {}
            Some(ExtraInputCell::Text(_)) => continue,
            _ => return Err(StoreError::corrupt("invalid Rust impl trait name")),
        }
        let integer = |name| {
            solver
                .cell_int(columns, source, name)
                .ok_or_else(|| StoreError::corrupt(format!("Rust impl source lacks {name}")))
        };
        let blob = integer("blob_id")?;
        let relation = integer("relation_key")?;
        let site = integer("impl_site")?;
        let module = solver
            .cell_str_id(columns, source, "module_path")
            .ok_or_else(|| StoreError::corrupt("Rust impl source lacks module_path"))?;
        let spelling = match solver.cell(columns, source, "subject_name") {
            Some(ExtraInputCell::Null) => None,
            Some(ExtraInputCell::Text(value)) => Some(*value),
            _ => return Err(StoreError::corrupt("invalid Rust impl subject spelling")),
        };
        let declaration = match solver.cell(columns, source, "impl_declaration_id") {
            Some(ExtraInputCell::Null) => None,
            Some(ExtraInputCell::Int(value)) => Some(*value),
            _ => return Err(StoreError::corrupt("invalid Rust impl declaration id")),
        };
        let key = (blob, relation, module);
        if declaration.is_some() && declared.contains(&key) {
            continue;
        }
        for &path in members.get(&(module, blob)).into_iter().flatten() {
            if candidates.len() % 1024 == 0 {
                solver.foreign.check_cancelled()?;
            }
            budget.ensure(2 * std::mem::size_of::<Candidate>());
            candidates.push(Candidate {
                spelling,
                blob,
                site,
                path,
                declaration,
                target: bindings.get(&key).copied(),
            });
        }
    }
    const SCRATCH: &str = "inmem_unresolved_inherent_impl_candidates";
    const COLUMNS: &[&str] = &[
        "subject_name",
        "impl_blob_id",
        "impl_site",
        "impl_rel_path",
        "impl_declaration_id",
        "reason",
        "target_module_path",
    ];
    spool.declare(SCRATCH, COLUMNS);
    spool.append(
        SCRATCH,
        candidates.into_iter().map(|row| {
            let text = |id| Value::Text(solver.arena.string(id).to_owned());
            let reason = if row.declaration.is_none() {
                "impl_item_unbridged"
            } else if row.target.is_some() {
                "bound_without_declaration"
            } else {
                "unbound"
            };
            Ok(vec![
                row.spelling.map_or(Value::Null, text),
                Value::Integer(row.blob),
                Value::Integer(row.site),
                text(row.path),
                row.declaration.map_or(Value::Null, Value::Integer),
                Value::Text(reason.into()),
                row.target.map_or(Value::Null, text),
            ])
        }),
    )?;
    if spool.has_family(SCRATCH) {
        spool.with_connection(|conn| {
            let table =
                crate::analyzer::store::rust_unit_summaries::staged::owned::OwnedRows::table(
                    SCRATCH,
                );
            let names = COLUMNS.join(",");
            let sql = crate::analyzer::store::rust_unit_summaries::staged::owned::OwnedRows::sql(
                &format!("SELECT DISTINCT {names} FROM {table} ORDER BY {names}"),
            );
            let mut statement = conn.prepare(&sql)?;
            let rows = statement.query_map([], |row| {
                (0..COLUMNS.len())
                    .map(|i| row.get::<_, Value>(i))
                    .collect::<rusqlite::Result<Vec<_>>>()
            })?;
            spool.append(
                "unresolved_inherent_impls",
                rows.map(|row| row.map_err(Into::into)),
            )
        })?;
    }
    spool.drop_family(SCRATCH)
}

/// Collect both searchable halves of each unresolved trait impl.
#[allow(clippy::too_many_arguments)]
pub(in crate::analyzer::store) fn spool_unresolved_trait_impls(
    solver: &super::stage1::Solver<'_>,
    impls: &super::impls::ImplProducts,
    routes: &super::routes_and_imports::RouteProducts,
    core: &super::witness::CoreWitnesses,
    blockers: &super::authority::AuthorityBlockers,
    explicit: &super::authority::AuthorityNames,
    spool: &crate::analyzer::store::rust_unit_summaries::staged::owned::OwnedRows,
    owner: &brokk_bifrost_core::retention_budget::RetentionBudget,
) -> Result<ImplGaps> {
    use super::arena::ExtraInputCell;
    use super::impls::{
        BindingKey, GroupKey, ImplPlacement, ImplReasonIndex, ImplRequestIndex, ImplScopeIndex,
    };
    use super::routes_and_imports::RouteKind;

    #[derive(Clone, Copy)]
    struct Candidate {
        side: StrId,
        spelling: Option<StrId>,
        blob: i64,
        site: i64,
        path: StrId,
        declaration: Option<i64>,
        reason: &'static str,
        target: Option<StrId>,
        placement: Option<ImplPlacement>,
        module: StrId,
    }
    solver.foreign.check_cancelled()?;
    let (source_columns, source_rows) = solver
        .extra_rows("cr_impl_sources")
        .ok_or_else(|| StoreError::corrupt("Rust unresolved trait rows lack staged sources"))?;
    let mut has_trait_source = false;
    for (index, source) in source_rows.enumerate() {
        if index % 1024 == 0 {
            solver.foreign.check_cancelled()?;
        }
        match solver.cell(source_columns, source, "trait_name") {
            Some(ExtraInputCell::Null) => {}
            Some(ExtraInputCell::Text(_)) => {
                has_trait_source = true;
                break;
            }
            _ => return Err(StoreError::corrupt("invalid Rust impl trait name")),
        }
    }
    let mut gaps = Vec::new();
    let mut gap_budget = ArenaBudget::new(owner);
    if !has_trait_source {
        return Ok(ImplGaps {
            rows: gaps,
            _budget: gap_budget,
        });
    }
    let subject = solver
        .arena
        .find_str("subject")
        .ok_or_else(|| StoreError::corrupt("Rust impl rows lack subject side"))?;
    let trait_ = solver
        .arena
        .find_str("trait")
        .ok_or_else(|| StoreError::corrupt("Rust impl rows lack trait side"))?;
    let mut reason_indexes = None;
    let mut route_count = 0usize;
    for (index, row) in routes.routes().iter().enumerate() {
        if index % 1024 == 0 {
            solver.foreign.check_cancelled()?;
        }
        if matches!(row.kind, RouteKind::ImplSubject | RouteKind::ImplTrait) {
            route_count = route_count.saturating_add(1);
        }
    }
    let mut budget = ArenaBudget::new(owner);
    budget.ensure(
        impls
            .bindings()
            .rows()
            .len()
            .saturating_mul(256)
            .saturating_add(impls.chase().placements().len().saturating_mul(384))
            .saturating_add(route_count.saturating_mul(256))
            .saturating_add(solver.arena.members.len().saturating_mul(256)),
    );
    let mut bindings =
        HashMap::<BindingKey, GroupKey>::with_capacity(impls.bindings().rows().len());
    for (index, row) in impls.bindings().rows().iter().enumerate() {
        if index % 1024 == 0 {
            solver.foreign.check_cancelled()?;
        }
        bindings.insert(row.binding, row.target);
    }
    let mut placements =
        HashMap::<BindingKey, ImplPlacement>::with_capacity(impls.chase().placements().len());
    for (index, &row) in impls.chase().placements().iter().enumerate() {
        if index % 1024 == 0 {
            solver.foreign.check_cancelled()?;
        }
        placements.insert(row.binding, row);
    }
    let mut route_targets = HashMap::<BindingKey, (KeyId, StrId)>::with_capacity(route_count);
    for (index, row) in routes.routes().iter().enumerate() {
        if index % 1024 == 0 {
            solver.foreign.check_cancelled()?;
        }
        let side = match row.kind {
            RouteKind::ImplSubject => subject,
            RouteKind::ImplTrait => trait_,
            _ => continue,
        };
        let key = BindingKey {
            blob: row.blob,
            relation: row.source,
            module: row.module,
            side,
        };
        let target = (row.target_unit, row.target_module);
        route_targets
            .entry(key)
            .and_modify(|old| {
                if (solver.arena.key(target.0), solver.arena.string(target.1))
                    < (solver.arena.key(old.0), solver.arena.string(old.1))
                {
                    *old = target;
                }
            })
            .or_insert(target);
    }
    let mut members =
        HashMap::<(StrId, i64), Vec<StrId>>::with_capacity(solver.arena.members.len());
    for (index, row) in solver.arena.members.iter().enumerate() {
        if index % 1024 == 0 {
            solver.foreign.check_cancelled()?;
        }
        members
            .entry((row.module_path, solver.arena.blob_store_id(row.blob_id)))
            .or_default()
            .push(row.rel_path);
    }
    let (columns, sources) = solver
        .extra_rows("cr_impl_sources")
        .ok_or_else(|| StoreError::corrupt("Rust unresolved trait rows lack staged sources"))?;
    let mut candidates = Vec::<Candidate>::new();
    for (index, source) in sources.enumerate() {
        if index % 1024 == 0 {
            solver.foreign.check_cancelled()?;
        }
        let trait_name = match solver.cell(columns, source, "trait_name") {
            Some(ExtraInputCell::Null) => continue,
            Some(ExtraInputCell::Text(value)) => Some(*value),
            _ => return Err(StoreError::corrupt("invalid Rust impl trait name")),
        };
        let subject_name = match solver.cell(columns, source, "subject_name") {
            Some(ExtraInputCell::Null) => None,
            Some(ExtraInputCell::Text(value)) => Some(*value),
            _ => return Err(StoreError::corrupt("invalid Rust impl subject name")),
        };
        let integer = |name| {
            solver
                .cell_int(columns, source, name)
                .ok_or_else(|| StoreError::corrupt(format!("Rust impl source lacks {name}")))
        };
        let blob = integer("blob_id")?;
        let relation = integer("relation_key")?;
        let site = integer("impl_site")?;
        let module = solver
            .cell_str_id(columns, source, "module_path")
            .ok_or_else(|| StoreError::corrupt("Rust impl source lacks module"))?;
        let declaration = match solver.cell(columns, source, "impl_declaration_id") {
            Some(ExtraInputCell::Null) => None,
            Some(ExtraInputCell::Int(value)) => Some(*value),
            _ => return Err(StoreError::corrupt("invalid Rust impl declaration id")),
        };
        let key = |side| BindingKey {
            blob,
            relation,
            module,
            side,
        };
        if placements.contains_key(&key(subject)) && placements.contains_key(&key(trait_)) {
            continue;
        }
        for (side, spelling) in [(subject, subject_name), (trait_, trait_name)] {
            let binding = key(side);
            let placed = placements.get(&binding).copied();
            let bound = bindings.get(&binding).copied();
            let route = route_targets.get(&binding).copied();
            let target = bound
                .map(|target| target.module)
                .or_else(|| route.map(|target| target.1));
            let unbound = if placed.is_none() && bound.is_none() {
                if reason_indexes.is_none() {
                    reason_indexes = Some((
                        ImplReasonIndex::from_solver(solver, owner)?,
                        ImplRequestIndex::from_solver(solver, owner)?,
                        ImplScopeIndex::from_solver(solver, owner)?,
                        solver.name_blocker_index(blockers, false, owner)?,
                    ));
                }
                let (reasons, requests, scopes, blocker_index) = reason_indexes
                    .as_ref()
                    .expect("impl reason indexes were initialized");
                Some(reasons.classify(
                    solver,
                    requests,
                    scopes,
                    blocker_index,
                    explicit,
                    binding,
                    declaration,
                    owner,
                )?)
            } else {
                None
            };
            let reason = if placed.is_some() {
                "resolved"
            } else if bound.is_some() {
                "bound_without_declaration"
            } else {
                unbound.expect("unbound impl has a reason").as_str()
            };
            let gap_evidence = if placed.is_some() {
                None
            } else if let Some(bound) = bound {
                Some(ImplGapEvidence::Bound {
                    module: bound.module,
                    name: bound.name,
                })
            } else {
                let reason = unbound.expect("unbound impl has a reason");
                let route = match route {
                    Some((unit, module)) => {
                        let crate_name = if core.is_admitted(unit) {
                            Some(core.crate_name(unit).ok_or_else(|| {
                                StoreError::corrupt(
                                    "DemandsChanged: admitted Rust unit lacks crate name",
                                )
                            })?)
                        } else {
                            None
                        };
                        Some(ImplGapRoute { module, crate_name })
                    }
                    None => None,
                };
                Some(ImplGapEvidence::Unbound { reason, route })
            };
            for &path in members.get(&(module, blob)).into_iter().flatten() {
                if candidates.len().is_multiple_of(1024) {
                    solver.foreign.check_cancelled()?;
                }
                if let Some(evidence) = gap_evidence {
                    gap_budget.ensure(2 * std::mem::size_of::<ImplGap>());
                    gaps.push(ImplGap {
                        module,
                        spelling,
                        side,
                        impl_site: site,
                        impl_path: path,
                        evidence,
                    });
                }
                budget.ensure(2 * std::mem::size_of::<Candidate>());
                candidates.push(Candidate {
                    side,
                    spelling,
                    blob,
                    site,
                    path,
                    declaration,
                    reason,
                    target,
                    placement: placed,
                    module,
                });
            }
        }
    }
    const SCRATCH: &str = "inmem_unresolved_trait_impl_candidates";
    const COLUMNS: &[&str] = &[
        "side",
        "spelling",
        "impl_blob_id",
        "impl_site",
        "impl_rel_path",
        "impl_declaration_id",
        "reason",
        "target_module_path",
        "declaration_blob_id",
        "declaration_site",
        "declaration_rel_path",
        "owner_module_path",
        "declaring_crate_key",
        "declaring_module_path",
        "declaring_name",
    ];
    spool.declare(SCRATCH, COLUMNS);
    spool.append(
        SCRATCH,
        candidates.into_iter().map(|row| {
            let text = |id| Value::Text(solver.arena.string(id).to_owned());
            Ok(vec![
                text(row.side),
                row.spelling.map_or(Value::Null, text),
                Value::Integer(row.blob),
                Value::Integer(row.site),
                text(row.path),
                row.declaration.map_or(Value::Null, Value::Integer),
                Value::Text(row.reason.into()),
                row.target.map_or(Value::Null, text),
                row.placement
                    .map_or(Value::Null, |p| Value::Integer(p.declaration_blob)),
                row.placement
                    .map_or(Value::Null, |p| Value::Integer(p.declaration_site)),
                row.placement.map_or(Value::Null, |p| text(p.rel_path)),
                text(row.module),
                row.placement.map_or(Value::Null, |p| {
                    Value::Blob(solver.arena.key(p.declaring.unit).to_vec())
                }),
                row.placement
                    .map_or(Value::Null, |p| text(p.declaring.module)),
                row.placement
                    .map_or(Value::Null, |p| text(p.declaring.name)),
            ])
        }),
    )?;
    if spool.has_family(SCRATCH) {
        spool.with_connection(|conn| {
            let table =
                crate::analyzer::store::rust_unit_summaries::staged::owned::OwnedRows::table(
                    SCRATCH,
                );
            let names = COLUMNS.join(",");
            let sql = crate::analyzer::store::rust_unit_summaries::staged::owned::OwnedRows::sql(
                &format!("SELECT DISTINCT {names} FROM {table} ORDER BY {names}"),
            );
            let mut statement = conn.prepare(&sql)?;
            let rows = statement.query_map([], |row| {
                (0..COLUMNS.len())
                    .map(|i| row.get::<_, Value>(i))
                    .collect::<rusqlite::Result<Vec<_>>>()
            })?;
            spool.append(
                "unresolved_trait_impls",
                rows.map(|row| row.map_err(Into::into)),
            )
        })?;
    }
    spool.drop_family(SCRATCH)?;
    Ok(ImplGaps {
        rows: gaps,
        _budget: gap_budget,
    })
}

#[cfg(test)]
mod tests {
    use super::super::public_surface::SurfaceFact;
    use super::*;
    use brokk_bifrost_core::retention_budget::RetentionBudget;
    use std::collections::BTreeSet;

    #[test]
    fn demanded_site_join_keeps_local_shared_and_missing_semantics() {
        let conn = rusqlite::Connection::open_in_memory().unwrap();
        conn.execute_batch("CREATE TABLE resolution_semantic_sites(blob_id INTEGER,source_site INTEGER,semantic_role TEXT,semantic_key INTEGER,PRIMARY KEY(blob_id,source_site));
            CREATE TABLE resolution_semantic_catalog(blob_id INTEGER,local_key INTEGER,identity_digest BLOB,shared_identity INTEGER,PRIMARY KEY(blob_id,local_key));
            CREATE TABLE resolution_identities(id INTEGER PRIMARY KEY,identity_digest BLOB);
            INSERT INTO resolution_semantic_sites VALUES (1,1,'definition',11),(1,2,'definition',12),(1,3,'reference',13),(1,4,'definition',14),(1,5,'definition',15);
            INSERT INTO resolution_semantic_catalog VALUES (1,11,zeroblob(32),NULL),(1,12,NULL,7),(1,13,zeroblob(32),NULL),(1,15,NULL,99);
            INSERT INTO resolution_identities VALUES(7,unhex('0101010101010101010101010101010101010101010101010101010101010101'));").unwrap();
        let mut statement = conn.prepare(NATIVE_DEMANDED_SITE_IDENTITIES_SQL).unwrap();
        let rows = statement
            .query_map(["[[1,1],[1,2],[1,3],[1,4],[1,5],[1,6]]"], |row| {
                Ok((row.get::<_, i64>(1)?, row.get::<_, Option<Vec<u8>>>(2)?))
            })
            .unwrap()
            .collect::<rusqlite::Result<Vec<_>>>()
            .unwrap();
        assert_eq!(
            rows,
            vec![
                (1, Some(vec![0; 32])),
                (2, Some(vec![1; 32])),
                (4, None),
                (5, None)
            ]
        );
    }

    #[test]
    fn typed_impl_gap_rendering_preserves_semantic_evidence() {
        use super::super::impls::ImplUnboundReason;
        let budget = RetentionBudget::for_test_capacity(1024 * 1024);
        let mut arena = SolverArena::new(&budget);
        let module = arena.intern_str("crate::outer");
        let spelling = arena.intern_str("Name\"\\\n");
        let side = arena.intern_str("subject");
        let path = arena.intern_str("src/odd\\name.rs");
        let target_module = arena.intern_str("crate::target");
        let target_name = arena.intern_str("Target");
        let target_crate = arena.intern_str("dep");
        for evidence in [
            ImplGapEvidence::Bound {
                module: target_module,
                name: target_name,
            },
            ImplGapEvidence::Unbound {
                reason: ImplUnboundReason::Incomplete,
                route: None,
            },
            ImplGapEvidence::Unbound {
                reason: ImplUnboundReason::External,
                route: Some(ImplGapRoute {
                    module: target_module,
                    crate_name: None,
                }),
            },
            ImplGapEvidence::Unbound {
                reason: ImplUnboundReason::Ambiguous,
                route: Some(ImplGapRoute {
                    module: target_module,
                    crate_name: Some(target_crate),
                }),
            },
        ] {
            let gap = ImplGap {
                module,
                spelling: Some(spelling),
                side,
                impl_site: 42,
                impl_path: path,
                evidence,
            };
            let actual = render_gap(&arena, None, TypedGap::UnresolvedTrait(gap)).unwrap();
            let (reason, bound_module, bound_name, route_module, route_crate) = match evidence {
                ImplGapEvidence::Bound { module, name } => (
                    "bound_without_declaration",
                    Some(arena.string(module)),
                    Some(arena.string(name)),
                    None,
                    None,
                ),
                ImplGapEvidence::Unbound { reason, route } => (
                    reason.as_str(),
                    None,
                    None,
                    route.map(|route| arena.string(route.module)),
                    route
                        .and_then(|route| route.crate_name)
                        .map(|id| arena.string(id)),
                ),
            };
            let detail: serde_json::Value = serde_json::from_str(&actual.detail).unwrap();
            assert_eq!(detail["reason"], reason);
            assert_eq!(detail["side"], arena.string(side));
            assert_eq!(detail["spelling"], arena.string(spelling));
            assert_eq!(detail["impl_site"], 42);
            assert_eq!(detail["impl_rel_path"], arena.string(path));
            if let Some(value) = bound_module {
                assert_eq!(detail["bound_module_path"], value);
            }
            if let Some(value) = bound_name {
                assert_eq!(detail["bound_name"], value);
            }
            if let Some(value) = route_module {
                assert_eq!(detail["target_module_path"], value);
            }
            if let Some(value) = route_crate {
                assert_eq!(detail["target_crate"], value);
            }
            assert_eq!(actual.kind, "unresolved_trait_impl");
            assert_eq!(
                actual.subject.as_deref(),
                Some(format!("{}::{}", arena.string(module), arena.string(spelling)).as_str())
            );
        }
        let gap = ImplGap {
            module,
            spelling: None,
            side,
            impl_site: 42,
            impl_path: path,
            evidence: ImplGapEvidence::Unbound {
                reason: ImplUnboundReason::Incomplete,
                route: None,
            },
        };
        let actual = render_gap(&arena, None, TypedGap::UnresolvedTrait(gap)).unwrap();
        assert!(actual.subject.is_none());
        let detail: serde_json::Value = serde_json::from_str(&actual.detail).unwrap();
        assert_eq!(detail["reason"], "unbound_incomplete");
        assert!(detail["spelling"].is_null());
    }

    #[test]
    fn macro_item_spool_retains_decisions_and_enum_sources() {
        use super::super::arena::{ArenaBudget, ExtraInputCell as Cell, ExtraInputRow, MemberRow};
        use super::super::stage1::{ForeignBridge, Solver};
        use super::super::state::KnownStrings;
        use crate::analyzer::store::cache_budget::StoreCacheBudget;
        use crate::analyzer::store::rust_crates::derivation::{
            binding_authority::{encode_name_level_row, hash_row_set},
            foreign_capture::{LookupKey, Reader},
        };
        use crate::analyzer::store::rust_unit_summaries::staged::owned::OwnedRows;
        use sha2::Digest;
        struct Bridge(crate::CancellationToken);
        impl ForeignBridge for Bridge {
            fn speculative_units(&self) -> Vec<[u8; 32]> {
                Vec::new()
            }
            fn capture(
                &mut self,
                _: Reader,
                _: &[LookupKey],
            ) -> Result<crate::analyzer::store::rust_inmem_solver::stage1::CapturedRead>
            {
                crate::analyzer::store::rust_inmem_solver::stage1::CapturedRead::for_test_result(
                    || Ok(Vec::new()),
                )
            }
            fn promote(&mut self, _: [u8; 32]) -> Result<()> {
                Ok(())
            }
            fn cancellation(&self) -> crate::CancellationToken {
                self.0.clone()
            }
        }
        let budget = RetentionBudget::for_test_capacity(64 * 1024 * 1024);
        let store_budget = StoreCacheBudget::new(&budget).for_rust_request(&budget);
        let mut arena = SolverArena::new(&budget);
        let root = arena.intern_str("crate");
        let type_ = arena.intern_str("type");
        let a = arena.intern_str("A");
        let z = arena.intern_str("Z");
        let public = arena.intern_str("public");
        let private = arena.intern_str("private");
        let relation = arena.intern_str("cr_macro_items");
        let columns = [
            "module_path",
            "namespace",
            "name",
            "visibility",
            "restricted_module_path",
            "blob_id",
            "invocation_occurrence_id",
            "declaration_id",
            "module_item",
        ]
        .into_iter()
        .map(|value| arena.intern_str(value))
        .collect();
        arena.extra_input_columns.insert(relation, columns);
        for (name, visibility, blob, invocation, declaration, module_item) in [
            (z, public, 9, 3, 8, 1),
            (a, private, 7, 1, 2, 1),
            (a, public, 7, 2, 3, 0),
        ] {
            arena.extra_inputs.push(ExtraInputRow {
                relation,
                cells: vec![
                    Cell::Text(root),
                    Cell::Text(type_),
                    Cell::Text(name),
                    Cell::Text(visibility),
                    Cell::Null,
                    Cell::Int(blob),
                    Cell::Int(invocation),
                    Cell::Int(declaration),
                    Cell::Int(module_item),
                ],
            });
        }
        let decisions = arena.intern_str("cr_item_macro_decisions");
        let decision_columns = ["blob_id", "invocation_occurrence_id", "decoration_cfg"]
            .into_iter()
            .map(|value| arena.intern_str(value))
            .collect();
        arena
            .extra_input_columns
            .insert(decisions, decision_columns);
        for (blob, invocation, cfg) in [(9, 1, "gated"), (7, 2, "active"), (7, 1, "inactive")] {
            let cfg = arena.intern_str(cfg);
            arena.extra_inputs.push(ExtraInputRow {
                relation: decisions,
                cells: vec![Cell::Int(blob), Cell::Int(invocation), Cell::Text(cfg)],
            });
        }
        let enum_relation = arena.intern_str("cr_enums");
        let enum_columns = [
            "container_path",
            "blob_id",
            "definition_semantic_key",
            "scope_node_key",
            "rel_path",
            "module_path",
        ]
        .into_iter()
        .map(|value| arena.intern_str(value))
        .collect();
        arena
            .extra_input_columns
            .insert(enum_relation, enum_columns);
        for (path, blob, definition, scope, module) in [
            ("crate::E", 7, 10, 12, "crate"),
            ("crate::E", 9, 11, 13, "crate"),
            ("crate::Other", 8, 20, 21, "crate::nested"),
        ] {
            let path = arena.intern_str(path);
            let module = arena.intern_str(module);
            arena.extra_inputs.push(ExtraInputRow {
                relation: enum_relation,
                cells: vec![
                    Cell::Text(path),
                    Cell::Int(blob),
                    Cell::Int(definition),
                    Cell::Int(scope),
                    Cell::Text(root),
                    Cell::Text(module),
                ],
            });
        }
        for (blob, module, rel_path) in [
            (7, "crate", "src/a.rs"),
            (7, "crate", "src/b.rs"),
            (9, "crate", "src/c.rs"),
            (8, "crate", "src/no.rs"),
        ] {
            let blob_id = arena.intern_blob(blob);
            let module_path = arena.intern_str(module);
            let rel_path = arena.intern_str(rel_path);
            arena.members.push(MemberRow {
                module_path,
                blob_id,
                scope_ordinal: 0,
                rel_path,
                placement: root,
                parent_module_path: None,
                start_byte: 0,
                end_byte: 0,
            });
        }
        let known = KnownStrings::intern(&mut arena);
        let mut bridge = Bridge(crate::CancellationToken::default());
        let solver = Solver::new(&mut arena, known, ArenaBudget::new(&budget), &mut bridge);
        let text = |s: &str| Value::Text(s.to_owned());
        let int = Value::Integer;
        let expected = vec![
            vec![
                text("crate"),
                text("type"),
                text("A"),
                text("private"),
                Value::Null,
                int(7),
                int(1),
                int(2),
                int(1),
            ],
            vec![
                text("crate"),
                text("type"),
                text("A"),
                text("public"),
                Value::Null,
                int(7),
                int(2),
                int(3),
                int(0),
            ],
            vec![
                text("crate"),
                text("type"),
                text("Z"),
                text("public"),
                Value::Null,
                int(9),
                int(3),
                int(8),
                int(1),
            ],
        ];
        let expected_decisions = vec![
            vec![int(7), int(1), text("inactive")],
            vec![int(7), int(2), text("active")],
            vec![int(9), int(1), text("gated")],
        ];
        let expected_containers: Vec<Vec<Value>> = ["crate::E", "crate::Other"]
            .into_iter()
            .map(|path| vec![text(path), text("enum"), text("enum_declaration")])
            .collect();
        let expected_sources: Vec<Vec<Value>> = [
            ("crate::E", 7, "src/a.rs", 12, "crate"),
            ("crate::E", 7, "src/b.rs", 12, "crate"),
            ("crate::E", 9, "src/c.rs", 13, "crate"),
        ]
        .into_iter()
        .map(|(path, blob, rel, scope, module)| {
            vec![
                text(path),
                int(blob),
                Value::Null,
                text(rel),
                text("declared"),
                int(scope),
                text(module),
            ]
        })
        .collect();
        let hash_rows = [
            vec![text("crate"), text("type"), text("A")],
            vec![text("crate"), text("type"), text("Z")],
        ];
        let mut expected_hash = Sha256::new();
        hash_row_set(
            &mut expected_hash,
            "macro-items",
            hash_rows
                .iter()
                .map(|row| encode_name_level_row(row.iter()))
                .collect(),
        );
        let directory = tempfile::tempdir().unwrap();
        let spool = OwnedRows::create_in(
            directory.path(),
            &store_budget,
            &crate::CancellationToken::default(),
        )
        .unwrap();
        spool_macro_items(&solver, &spool).unwrap();
        spool_decided_item_macros(&solver, &spool).unwrap();
        spool_enum_containers(&solver, &spool, &budget).unwrap();
        let mut actual_hash = Sha256::new();
        hash_macro_items(&spool, &mut actual_hash).unwrap();
        assert_eq!(actual_hash.finalize(), expected_hash.finalize());
        spool.seal().unwrap();
        let mut actual = Vec::new();
        spool
            .visit("macro_items", 0, |rows, _| {
                actual.extend_from_slice(rows);
                Ok(())
            })
            .unwrap();
        assert_eq!(actual, expected);
        let mut actual_decisions = Vec::new();
        spool
            .visit("decided_item_macros", 0, |rows, _| {
                actual_decisions.extend_from_slice(rows);
                Ok(())
            })
            .unwrap();
        assert_eq!(actual_decisions, expected_decisions);
        for (family, expected) in [
            ("containers", expected_containers),
            ("container_sources", expected_sources),
        ] {
            let mut actual = Vec::new();
            spool
                .visit(family, 0, |rows, _| {
                    actual.extend_from_slice(rows);
                    Ok(())
                })
                .unwrap();
            assert_eq!(actual, expected, "{family}");
        }

        solver.foreign.cancellation().cancel();
        assert!(
            spool_macro_items(&solver, &spool)
                .unwrap_err()
                .is_cancelled()
        );
    }

    #[test]
    fn glob_reexport_spool_respects_visibility_and_duplicates() {
        use super::super::arena::{
            ArenaBudget, ExtraInputCell as Cell, ExtraInputRow, RestrictionRow,
        };
        use super::super::routes_and_imports::{ProjectedRoute, RouteKind, RouteProducts};
        use super::super::stage1::{ForeignBridge, Solver};
        use super::super::state::KnownStrings;
        use crate::analyzer::store::cache_budget::StoreCacheBudget;
        use crate::analyzer::store::rust_crates::derivation::{
            binding_authority::{encode_name_level_row, hash_row_set},
            foreign_capture::{LookupKey, Reader},
        };
        use crate::analyzer::store::rust_unit_summaries::staged::owned::OwnedRows;
        use sha2::Digest;
        struct Bridge(crate::CancellationToken);
        impl ForeignBridge for Bridge {
            fn speculative_units(&self) -> Vec<[u8; 32]> {
                Vec::new()
            }
            fn capture(
                &mut self,
                _: Reader,
                _: &[LookupKey],
            ) -> Result<crate::analyzer::store::rust_inmem_solver::stage1::CapturedRead>
            {
                crate::analyzer::store::rust_inmem_solver::stage1::CapturedRead::for_test_result(
                    || Ok(Vec::new()),
                )
            }
            fn promote(&mut self, _: [u8; 32]) -> Result<()> {
                Ok(())
            }
            fn cancellation(&self) -> crate::CancellationToken {
                self.0.clone()
            }
        }
        let owner = RetentionBudget::for_test_capacity(64 * 1024 * 1024);
        let store_budget = StoreCacheBudget::new(&owner).for_rust_request(&owner);
        let mut arena = SolverArena::new(&owner);
        let own = arena.intern_key(&[1; 32]);
        arena.identity = Some(own);
        let foreign = arena.intern_key(&[2; 32]);
        let root = arena.intern_str("crate");
        let destination = arena.intern_str("crate::target");
        let restriction_path = arena.intern_str("crate::inner");
        let public = arena.intern_str("public");
        let private = arena.intern_str("private");
        let restricted = arena.intern_str("pub(in crate::inner)");
        let missing = arena.intern_str("pub(in crate::missing)");
        arena.restrictions.push(RestrictionRow {
            module_path: root,
            visibility: restricted,
            restricted_module_path: Some(restriction_path),
        });
        let relation = arena.intern_str("cr_module_imports");
        let columns = [
            "blob_id",
            "import_ordinal",
            "module_path",
            "is_glob",
            "visibility",
        ]
        .into_iter()
        .map(|name| arena.intern_str(name))
        .collect();
        arena.extra_input_columns.insert(relation, columns);
        for (ordinal, is_glob, visibility) in [
            (1, 1, public),
            (1, 1, public),
            (2, 1, private),
            (3, 1, restricted),
            (4, 1, missing),
            (5, 0, public),
        ] {
            arena.extra_inputs.push(ExtraInputRow {
                relation,
                cells: vec![
                    Cell::Int(7),
                    Cell::Int(ordinal),
                    Cell::Text(root),
                    Cell::Int(is_glob),
                    Cell::Text(visibility),
                ],
            });
        }
        let known = KnownStrings::intern(&mut arena);
        let mut bridge = Bridge(crate::CancellationToken::default());
        let solver = Solver::new(&mut arena, known, ArenaBudget::new(&owner), &mut bridge);
        let routes = RouteProducts::from_test_routes(
            (1..=5)
                .map(|source| ProjectedRoute {
                    kind: RouteKind::Import,
                    blob: 7,
                    source,
                    module: root,
                    target_unit: foreign,
                    target_module: destination,
                })
                .collect(),
        );
        type Row = (String, Vec<u8>, String, String, Option<String>);
        let mut expected: Vec<Row> = [
            ("public", None),
            ("public", None),
            ("restricted", Some("crate::inner")),
        ]
        .into_iter()
        .map(|(visibility, restriction)| {
            (
                "crate".into(),
                vec![2; 32],
                "crate::target".into(),
                visibility.into(),
                restriction.map(str::to_owned),
            )
        })
        .collect();
        let hash_rows = [(); 2].map(|_| {
            vec![
                Value::Text("crate".into()),
                Value::Blob(vec![2; 32]),
                Value::Text("crate::target".into()),
            ]
        });
        let mut expected_hash = Sha256::new();
        hash_row_set(
            &mut expected_hash,
            "globs",
            hash_rows
                .iter()
                .map(|row| encode_name_level_row(row.iter()))
                .collect(),
        );
        let directory = tempfile::tempdir().unwrap();
        let spool = OwnedRows::create_in(
            directory.path(),
            &store_budget,
            &crate::CancellationToken::default(),
        )
        .unwrap();
        spool_glob_reexports(&solver, &routes, &spool, &owner).unwrap();
        let mut actual_hash = Sha256::new();
        hash_glob_reexports(&spool, &mut actual_hash).unwrap();
        assert_eq!(actual_hash.finalize(), expected_hash.finalize());
        spool.seal().unwrap();
        let mut actual = Vec::new();
        spool
            .visit("glob_reexports", 0, |rows, _| {
                for row in rows {
                    let [
                        Value::Text(module),
                        Value::Blob(unit),
                        Value::Text(path),
                        Value::Text(visibility),
                        restriction,
                    ] = row.as_slice()
                    else {
                        panic!("invalid glob reexport")
                    };
                    let restriction = match restriction {
                        Value::Null => None,
                        Value::Text(value) => Some(value.clone()),
                        _ => panic!("invalid restriction"),
                    };
                    actual.push((
                        module.clone(),
                        unit.clone(),
                        path.clone(),
                        visibility.clone(),
                        restriction,
                    ));
                }
                Ok(())
            })
            .unwrap();
        actual.sort();
        expected.sort();
        assert_eq!(actual, expected);
        assert_eq!(actual.len(), 3);
        solver.foreign.cancellation().cancel();
        assert!(
            spool_glob_reexports(&solver, &routes, &spool, &owner)
                .unwrap_err()
                .is_cancelled()
        );
    }

    #[test]
    fn reexport_spool_filters_private_and_unproven() {
        use super::super::arena::ArenaBudget;
        use super::super::stage1::{ForeignBridge, Solver};
        use super::super::state::{KnownStrings, TargetKey, TargetValue};
        use crate::analyzer::store::cache_budget::StoreCacheBudget;
        use crate::analyzer::store::rust_crates::derivation::foreign_capture::{LookupKey, Reader};
        use crate::analyzer::store::rust_unit_summaries::staged::owned::OwnedRows;
        struct Bridge(crate::CancellationToken);
        impl ForeignBridge for Bridge {
            fn speculative_units(&self) -> Vec<[u8; 32]> {
                Vec::new()
            }
            fn capture(
                &mut self,
                _: Reader,
                _: &[LookupKey],
            ) -> Result<crate::analyzer::store::rust_inmem_solver::stage1::CapturedRead>
            {
                crate::analyzer::store::rust_inmem_solver::stage1::CapturedRead::for_test_result(
                    || Ok(Vec::new()),
                )
            }
            fn promote(&mut self, _: [u8; 32]) -> Result<()> {
                Ok(())
            }
            fn cancellation(&self) -> crate::CancellationToken {
                self.0.clone()
            }
        }
        let budget = RetentionBudget::for_test_capacity(64 * 1024 * 1024);
        let store_budget = StoreCacheBudget::new(&budget).for_rust_request(&budget);
        let mut arena = SolverArena::new(&budget);
        let own = arena.intern_key(&[1; 32]);
        let foreign = arena.intern_key(&[2; 32]);
        arena.identity = Some(own);
        let root = arena.intern_str("crate");
        let restricted_path = arena.intern_str("crate::inner");
        let named = arena.intern_str("Named");
        let limited = arena.intern_str("Limited");
        let hidden = arena.intern_str("Hidden");
        let glob = arena.intern_str("Glob");
        let wrong_glob = arena.intern_str("WrongGlob");
        let unproven = arena.intern_str("Unproven");
        let local = arena.intern_str("Local");
        let target = arena.intern_str("Target");
        let known = KnownStrings::intern(&mut arena);
        let mut bridge = Bridge(crate::CancellationToken::default());
        let mut solver = Solver::new(&mut arena, known, ArenaBudget::new(&budget), &mut bridge);
        let module_owner = solver.state.insert_owner(own, root, 0, 0, None);
        let local_owner = solver.state.insert_owner(own, root, 7, 1, None);
        for (owner, namespace, name, target_name, origin, visibility, restriction, proven) in [
            (
                module_owner,
                solver.known.type_,
                named,
                target,
                solver.known.reexport,
                solver.known.public,
                None,
                true,
            ),
            (
                module_owner,
                solver.known.value,
                named,
                target,
                solver.known.reexport,
                solver.known.restricted,
                Some(restricted_path),
                true,
            ),
            (
                module_owner,
                solver.known.type_,
                limited,
                target,
                solver.known.reexport,
                solver.known.restricted,
                Some(restricted_path),
                true,
            ),
            (
                module_owner,
                solver.known.type_,
                hidden,
                target,
                solver.known.reexport,
                solver.known.private,
                None,
                true,
            ),
            (
                module_owner,
                solver.known.type_,
                glob,
                solver.known.self_,
                solver.known.glob_reexport,
                solver.known.public,
                None,
                true,
            ),
            (
                module_owner,
                solver.known.type_,
                wrong_glob,
                target,
                solver.known.glob_reexport,
                solver.known.public,
                None,
                true,
            ),
            (
                module_owner,
                solver.known.type_,
                unproven,
                target,
                solver.known.reexport,
                solver.known.public,
                None,
                false,
            ),
            (
                local_owner,
                solver.known.type_,
                local,
                target,
                solver.known.reexport,
                solver.known.public,
                None,
                true,
            ),
        ] {
            let node = solver
                .state
                .insert_node(solver.arena, owner, namespace, name);
            solver
                .state
                .certain
                .insert((node, foreign, root, target_name));
            solver.state.targets.insert(
                TargetKey {
                    owner,
                    namespace,
                    name,
                    target_crate_key: foreign,
                    target_module_path: root,
                    target_name,
                },
                TargetValue {
                    declaration_blob_id: None,
                    declaration_site: None,
                    origin,
                    visibility,
                    restricted_module_path: restriction,
                },
            );
            if !proven {
                solver.state.unproven.insert(node);
            }
        }
        let directory = tempfile::tempdir().unwrap();
        let spool = OwnedRows::create_in(
            directory.path(),
            &store_budget,
            &crate::CancellationToken::default(),
        )
        .unwrap();
        spool_reexports(&solver, &spool).unwrap();
        spool.seal().unwrap();
        let mut actual = Vec::new();
        spool
            .visit("reexports", 0, |rows, _| {
                actual.extend_from_slice(rows);
                Ok(())
            })
            .unwrap();
        assert_eq!(actual.len(), 3);
        let names: std::collections::BTreeSet<_> = actual
            .iter()
            .map(|row| match &row[1] {
                Value::Text(name) => name.as_str(),
                _ => panic!("invalid name"),
            })
            .collect();
        assert_eq!(
            names,
            std::collections::BTreeSet::from(["Glob", "Limited", "Named"])
        );
        solver.foreign.cancellation().cancel();
        assert!(spool_reexports(&solver, &spool).unwrap_err().is_cancelled());
    }

    #[test]
    fn glob_import_spool_keeps_glob_routes_and_scopes() {
        use super::super::arena::SourceImportRow;
        use super::super::routes_and_imports::{ProjectedRoute, RouteKind, RouteProducts};
        use crate::analyzer::store::cache_budget::StoreCacheBudget;
        use crate::analyzer::store::rust_unit_summaries::staged::owned::OwnedRows;
        let owner = RetentionBudget::for_test_capacity(64 * 1024 * 1024);
        let store_budget = StoreCacheBudget::new(&owner).for_rust_request(&owner);
        let mut arena = SolverArena::new(&owner);
        let blob = arena.intern_blob(13);
        let root = arena.intern_str("crate");
        let target_path = arena.intern_str("crate::target");
        let visibility = arena.intern_str("public");
        let target = arena.intern_key(&[2; 32]);
        for (ordinal, is_glob, binder_scope) in
            [(1, true, Some(0)), (2, true, None), (3, false, Some(5))]
        {
            arena.source_imports.push(SourceImportRow {
                blob_id: blob,
                import_ordinal: ordinal,
                module_path: root,
                binder_scope,
                bound_name: None,
                imported_name: None,
                is_glob,
                visibility,
                head_segment: None,
                is_macro_use: false,
                is_extern_crate: false,
            });
        }
        let routes = RouteProducts::from_test_routes(
            [1, 2, 3, 4]
                .into_iter()
                .map(|source| ProjectedRoute {
                    kind: RouteKind::Import,
                    blob: 13,
                    source,
                    module: root,
                    target_unit: target,
                    target_module: target_path,
                })
                .chain(std::iter::once(ProjectedRoute {
                    kind: RouteKind::ImplTrait,
                    blob: 13,
                    source: 1,
                    module: root,
                    target_unit: target,
                    target_module: target_path,
                }))
                .collect(),
        );
        let mut expected = vec![
            (
                "crate".to_owned(),
                13,
                1,
                Some(0),
                vec![2; 32],
                "crate::target".to_owned(),
            ),
            (
                "crate".to_owned(),
                13,
                2,
                None,
                vec![2; 32],
                "crate::target".to_owned(),
            ),
        ];
        let directory = tempfile::tempdir().unwrap();
        let cancel = crate::CancellationToken::default();
        let spool = OwnedRows::create_in(directory.path(), &store_budget, &cancel).unwrap();
        spool_glob_imports(&arena, &routes, &spool, &owner, &cancel).unwrap();
        spool.seal().unwrap();
        let mut actual = Vec::new();
        spool
            .visit("globs", 0, |rows, _| {
                for row in rows {
                    let [
                        Value::Text(module),
                        Value::Integer(blob),
                        Value::Integer(ordinal),
                        scope,
                        Value::Blob(target),
                        Value::Text(path),
                    ] = row.as_slice()
                    else {
                        panic!("invalid glob row")
                    };
                    let scope = match scope {
                        Value::Null => None,
                        Value::Integer(value) => Some(*value),
                        _ => panic!("invalid scope"),
                    };
                    actual.push((
                        module.clone(),
                        *blob,
                        *ordinal,
                        scope,
                        target.clone(),
                        path.clone(),
                    ));
                }
                Ok(())
            })
            .unwrap();
        actual.sort();
        expected.sort();
        assert_eq!(actual, expected);
        assert_eq!(actual.len(), 2);
        cancel.cancel();
        assert!(
            spool_glob_imports(&arena, &routes, &spool, &owner, &cancel)
                .unwrap_err()
                .is_cancelled()
        );
    }

    #[test]
    fn public_export_digest_includes_all_matching_declarations() {
        use super::super::arena::ArenaBudget;
        use super::super::stage1::{ForeignBridge, Solver};
        use super::super::state::{ExportRow, KnownStrings};
        use crate::analyzer::store::cache_budget::StoreCacheBudget;
        use crate::analyzer::store::rust_crates::derivation::binding_authority::{
            encode_name_level_row, hash_row_set,
        };
        use crate::analyzer::store::rust_crates::derivation::foreign_capture::{LookupKey, Reader};
        use crate::analyzer::store::rust_unit_summaries::staged::owned::OwnedRows;
        use sha2::Digest;
        struct NoForeign(crate::CancellationToken);
        impl ForeignBridge for NoForeign {
            fn speculative_units(&self) -> Vec<[u8; 32]> {
                vec![]
            }
            fn capture(
                &mut self,
                _: Reader,
                _: &[LookupKey],
            ) -> Result<crate::analyzer::store::rust_inmem_solver::stage1::CapturedRead>
            {
                crate::analyzer::store::rust_inmem_solver::stage1::CapturedRead::for_test_result(
                    || unreachable!(),
                )
            }
            fn promote(&mut self, _: [u8; 32]) -> Result<()> {
                unreachable!()
            }
            fn cancellation(&self) -> crate::CancellationToken {
                self.0.clone()
            }
        }
        let owner = RetentionBudget::for_test_capacity(64 * 1024 * 1024);
        let store_budget = StoreCacheBudget::new(&owner).for_rust_request(&owner);
        let mut arena = SolverArena::new(&owner);
        let own = arena.intern_key(&[1; 32]);
        let foreign = arena.intern_key(&[2; 32]);
        let root = arena.intern_str("crate");
        let nested = arena.intern_str("crate::nested");
        let z = arena.intern_str("z");
        let a = arena.intern_str("a");
        let hidden = arena.intern_str("hidden");
        arena.identity = Some(own);
        let known = KnownStrings::intern(&mut arena);
        let row = ExportRow {
            crate_key: own,
            module_path: root,
            namespace: known.type_,
            name: z,
            origin: Some(known.declaration),
            visibility: Some(known.public),
            restricted_module_path: None,
            declaration_blob_id: Some(10),
            declaration_site: Some(1),
            target_form: known.local_site,
            target_unit_key: None,
            target_module_path: None,
            target_kind: None,
            target_name: None,
            target_origin: None,
            occurrences: 1,
        };
        let mut bridge = NoForeign(crate::CancellationToken::default());
        let mut solver = Solver::new(&mut arena, known, ArenaBudget::new(&owner), &mut bridge);
        solver.state.exports.insert(row);
        solver.state.exports.insert(ExportRow {
            module_path: nested,
            name: hidden,
            visibility: Some(solver.known.private),
            ..row
        });
        solver.state.exports.insert(ExportRow {
            name: a,
            origin: Some(solver.known.reexport),
            ..row
        });
        solver.state.exports.insert(ExportRow {
            crate_key: foreign,
            ..row
        });

        let text = |s: &str| Value::Text(s.to_owned());
        let rows: Vec<Vec<Value>> = [("a", "reexport"), ("z", "declaration")]
            .into_iter()
            .flat_map(|(name, origin)| {
                [("crate", "z"), ("crate::nested", "hidden")]
                    .into_iter()
                    .map(move |(module, declaration)| (name, origin, module, declaration))
            })
            .map(|(name, origin, module, declaration)| {
                vec![
                    text("crate"),
                    text("type"),
                    text(name),
                    text(origin),
                    text(module),
                    text(declaration),
                ]
            })
            .collect();
        let mut expected = Sha256::new();
        hash_row_set(
            &mut expected,
            "exports",
            rows.iter()
                .map(|row| encode_name_level_row(row.iter()))
                .collect(),
        );
        let directory = tempfile::tempdir().unwrap();
        let spool = OwnedRows::create_in(
            directory.path(),
            &store_budget,
            &crate::CancellationToken::default(),
        )
        .unwrap();
        let mut actual = Sha256::new();
        hash_public_exports(&solver, &spool, &mut actual, &owner).unwrap();
        assert_eq!(actual.finalize(), expected.finalize());
        solver.foreign.cancellation().cancel();
        assert!(
            hash_public_exports(&solver, &spool, &mut Sha256::new(), &owner)
                .unwrap_err()
                .is_cancelled()
        );
    }

    #[test]
    fn exact_export_spool_omits_unproven_and_private_aliases() {
        use super::super::arena::{ArenaBudget, ExtraInputCell, ExtraInputRow, MemberRow};
        use super::super::stage1::{ForeignBridge, Solver};
        use super::super::state::{EndpointKey, KnownStrings, TargetKey, TargetValue};
        use crate::analyzer::store::cache_budget::StoreCacheBudget;
        use crate::analyzer::store::rust_crates::derivation::foreign_capture::{LookupKey, Reader};
        use crate::analyzer::store::rust_unit_summaries::staged::owned::OwnedRows;

        struct NoForeign(crate::CancellationToken);
        impl ForeignBridge for NoForeign {
            fn speculative_units(&self) -> Vec<[u8; 32]> {
                vec![]
            }
            fn capture(
                &mut self,
                _: Reader,
                _: &[LookupKey],
            ) -> Result<crate::analyzer::store::rust_inmem_solver::stage1::CapturedRead>
            {
                crate::analyzer::store::rust_inmem_solver::stage1::CapturedRead::for_test_result(
                    || unreachable!(),
                )
            }
            fn promote(&mut self, _: [u8; 32]) -> Result<()> {
                unreachable!()
            }
            fn cancellation(&self) -> crate::CancellationToken {
                self.0.clone()
            }
        }
        let owner = RetentionBudget::for_test_capacity(64 * 1024 * 1024);
        let store_budget = StoreCacheBudget::new(&owner).for_rust_request(&owner);
        let mut arena = SolverArena::new(&owner);
        let own = arena.intern_key(&[1; 32]);
        let foreign = arena.intern_key(&[2; 32]);
        let root = arena.intern_str("crate");
        let z = arena.intern_str("z");
        let a = arena.intern_str("a");
        let target_name = arena.intern_str("Foreign");
        let hidden = arena.intern_str("hidden");
        let unstable = arena.intern_str("unstable");
        let private_alias = arena.intern_str("private_alias");
        let missing = arena.intern_str("missing");
        let local_path = arena.intern_str("src/lib.rs");
        let other_path = arena.intern_str("src/other.rs");
        let placement = arena.intern_str("root");
        let blob = arena.intern_blob(10);
        for rel_path in [local_path, other_path] {
            arena.members.push(MemberRow {
                module_path: root,
                blob_id: blob,
                scope_ordinal: 0,
                rel_path,
                placement,
                parent_module_path: None,
                start_byte: 0,
                end_byte: 100,
            });
        }
        let bridges = arena.intern_str("main.source_native_declaration_bridges");
        let properties = arena.intern_str("main.source_rust_declaration_properties");
        let blob_col = arena.intern_str("blob_id");
        let declaration_col = arena.intern_str("declaration_id");
        let site_col = arena.intern_str("source_site");
        let kind_col = arena.intern_str("declaration_kind");
        arena
            .extra_input_columns
            .insert(bridges, vec![blob_col, declaration_col, site_col]);
        arena
            .extra_input_columns
            .insert(properties, vec![blob_col, declaration_col, kind_col]);
        arena.extra_inputs.push(ExtraInputRow {
            relation: bridges,
            cells: vec![
                ExtraInputCell::Int(10),
                ExtraInputCell::Int(7),
                ExtraInputCell::Int(1),
            ],
        });
        arena.extra_inputs.push(ExtraInputRow {
            relation: properties,
            cells: vec![
                ExtraInputCell::Int(10),
                ExtraInputCell::Int(7),
                ExtraInputCell::Int(6),
            ],
        });
        arena.identity = Some(own);
        let known = KnownStrings::intern(&mut arena);
        let type_ = known.type_;
        let public = known.public;
        let private = known.private;
        let declaration = known.declaration;
        let reexport = known.reexport;
        let kind = arena.intern_str("struct");
        let mut bridge = NoForeign(crate::CancellationToken::default());
        let mut solver = Solver::new(&mut arena, known, ArenaBudget::new(&owner), &mut bridge);
        let module_owner = solver.state.insert_owner(own, root, 0, 0, None);
        let local_owner = solver.state.insert_owner(own, root, 10, 1, None);
        let add = |solver: &mut Solver<'_>,
                   owner_id,
                   name,
                   unit,
                   target_name,
                   origin,
                   visibility,
                   blob_id,
                   site| {
            let node = solver
                .state
                .insert_node(solver.arena, owner_id, type_, name);
            solver.state.certain.insert((node, unit, root, target_name));
            solver.state.targets.insert(
                TargetKey {
                    owner: owner_id,
                    namespace: type_,
                    name,
                    target_crate_key: unit,
                    target_module_path: root,
                    target_name,
                },
                TargetValue {
                    declaration_blob_id: Some(blob_id),
                    declaration_site: Some(site),
                    origin,
                    visibility,
                    restricted_module_path: None,
                },
            );
            node
        };
        add(
            &mut solver,
            module_owner,
            z,
            own,
            z,
            declaration,
            private,
            10,
            1,
        );
        add(
            &mut solver,
            module_owner,
            a,
            foreign,
            target_name,
            reexport,
            public,
            0,
            0,
        );
        add(
            &mut solver,
            local_owner,
            hidden,
            own,
            hidden,
            declaration,
            public,
            10,
            1,
        );
        add(
            &mut solver,
            module_owner,
            private_alias,
            foreign,
            target_name,
            reexport,
            private,
            0,
            0,
        );
        add(
            &mut solver,
            module_owner,
            missing,
            foreign,
            missing,
            reexport,
            public,
            0,
            0,
        );
        let bad = add(
            &mut solver,
            module_owner,
            unstable,
            own,
            unstable,
            declaration,
            public,
            10,
            1,
        );
        solver.state.unproven.insert(bad);
        solver.state.foreign_endpoints.insert(
            EndpointKey {
                target_crate_key: foreign,
                target_module_path: root,
                namespace: type_,
                target_name,
            },
            (3, kind),
        );

        let directory = tempfile::tempdir().unwrap();
        let spool = OwnedRows::create_in(
            directory.path(),
            &store_budget,
            &crate::CancellationToken::default(),
        )
        .unwrap();
        spool_exact_exports(&solver, &spool, &owner).unwrap();
        spool.seal().unwrap();
        let mut actual = Vec::new();
        spool
            .visit("exports", 0, |rows, _| {
                actual.extend_from_slice(rows);
                Ok(())
            })
            .unwrap();
        assert_eq!(actual.len(), 2);
        assert_eq!(actual[0][2], Value::Text("a".into()));
        assert_eq!(actual[1][2], Value::Text("z".into()));
        assert_eq!(
            actual[0][12],
            Value::Integer(3),
            "foreign multiplicity survives"
        );
        assert_eq!(
            actual[1][12],
            Value::Integer(2),
            "both local placements survive"
        );
        drop(spool);
        solver.state.certain.clear();
        let empty = OwnedRows::create_in(
            directory.path(),
            &store_budget,
            &crate::CancellationToken::default(),
        )
        .unwrap();
        spool_exact_exports(&solver, &empty, &owner).unwrap();
        empty.seal().unwrap();
        let mut count = 0;
        empty
            .visit("exports", 0, |rows, _| {
                count += rows.len();
                Ok(())
            })
            .unwrap();
        assert_eq!(count, 0);
        solver.foreign.cancellation().cancel();
        assert!(
            spool_exact_exports(&solver, &empty, &owner)
                .unwrap_err()
                .is_cancelled()
        );
    }

    #[test]
    fn surface_graph_digest_and_reachability_preserve_edges() {
        use crate::analyzer::store::cache_budget::StoreCacheBudget;
        use crate::analyzer::store::rust_crates::derivation::binding_authority::{
            encode_name_level_row, hash_row_set,
        };
        use crate::analyzer::store::rust_unit_summaries::staged::owned::OwnedRows;
        use sha2::Digest;

        let owner = RetentionBudget::for_test_capacity(64 * 1024 * 1024);
        let store_budget = StoreCacheBudget::new(&owner).for_rust_request(&owner);
        let mut arena = SolverArena::new(&owner);
        let own = arena.intern_key(&[1; 32]);
        let foreign = arena.intern_key(&[2; 32]);
        let root = arena.intern_str("crate");
        let child = arena.intern_str("crate::child");
        let type_ = arena.intern_str("type");
        let name = arena.intern_str("A");
        let mut graph = SurfaceGraph::default();
        graph.facts.insert(SurfaceFact {
            kind: SurfaceFactKind::Node,
            unit: own,
            module: root,
            namespace: None,
            name: None,
            target: None,
        });
        graph.facts.insert(SurfaceFact {
            kind: SurfaceFactKind::Edge,
            unit: own,
            module: root,
            namespace: Some(type_),
            name: Some(name),
            target: Some((foreign, child)),
        });
        graph.facts.insert(SurfaceFact {
            kind: SurfaceFactKind::InventoryUnavailable,
            unit: foreign,
            module: child,
            namespace: None,
            name: None,
            target: None,
        });

        let text = |s: &str| Value::Text(s.to_owned());
        let rows = [
            vec![
                text("public_module_node"),
                Value::Blob(vec![1; 32]),
                text("crate"),
                text(""),
                text(""),
                Value::Blob(vec![]),
                text(""),
            ],
            vec![
                text("public_module_edge"),
                Value::Blob(vec![1; 32]),
                text("crate"),
                text("type"),
                text("A"),
                Value::Blob(vec![2; 32]),
                text("crate::child"),
            ],
            vec![
                text("public_module_inventory_unavailable"),
                Value::Blob(vec![2; 32]),
                text("crate::child"),
                text(""),
                text(""),
                Value::Blob(vec![]),
                text(""),
            ],
        ];
        let mut expected = Sha256::new();
        hash_row_set(
            &mut expected,
            "public-surface",
            rows.iter()
                .map(|row| encode_name_level_row(row.iter()))
                .collect(),
        );

        let directory = tempfile::tempdir().unwrap();
        let spool = OwnedRows::create_in(
            directory.path(),
            &store_budget,
            &crate::CancellationToken::default(),
        )
        .unwrap();
        let mut actual = Sha256::new();
        hash_surface_graph(&arena, &graph, &spool, &mut actual).unwrap();
        assert_eq!(actual.finalize(), expected.finalize());

        let mut empty_actual = Sha256::new();
        hash_surface_graph(&arena, &SurfaceGraph::default(), &spool, &mut empty_actual).unwrap();
        let mut empty_expected = Sha256::new();
        hash_row_set(&mut empty_expected, "public-surface", vec![]);
        assert_eq!(empty_actual.finalize(), empty_expected.finalize());
        let expected_modules = BTreeSet::from([
            (vec![1; 32], "crate".to_owned()),
            (vec![2; 32], "crate::child".to_owned()),
        ]);
        let reachable = super::super::public_surface::proven_reachability(
            &graph,
            (own, root),
            &owner,
            &crate::CancellationToken::default(),
        )
        .unwrap();
        spool_surface_reachability(&arena, &reachable, &spool).unwrap();
        graph.unavailable_units.insert(foreign);
        assert!(
            hash_surface_graph(&arena, &graph, &spool, &mut Sha256::new())
                .unwrap_err()
                .to_string()
                .contains("DemandsChanged")
        );
        spool.seal().unwrap();
        let mut actual_modules = BTreeSet::new();
        spool
            .visit("public_module_reachability", 0, |rows, _| {
                for row in rows {
                    let (Value::Blob(unit), Value::Text(module)) = (&row[0], &row[1]) else {
                        panic!("invalid module row")
                    };
                    actual_modules.insert((unit.clone(), module.clone()));
                }
                Ok(())
            })
            .unwrap();
        assert_eq!(actual_modules, expected_modules);
    }

    #[test]
    fn surface_gap_rendering_preserves_ambiguity_candidates() {
        let budget = RetentionBudget::for_test_capacity(1024 * 1024);
        let mut arena = SolverArena::new(&budget);
        let owner = arena.intern_key(&[9; 32]);
        let high = arena.intern_key(&[2; 32]);
        let low = arena.intern_key(&[1; 32]);
        let root = arena.intern_str("crate");
        let left = arena.intern_str("crate::left");
        let right = arena.intern_str("crate::right");
        let type_ = arena.intern_str("type");
        let name = arena.intern_str("A\"B");
        let mut graph = SurfaceGraph::default();
        for (unit, module) in [(high, right), (low, left)] {
            graph.facts.insert(SurfaceFact {
                kind: SurfaceFactKind::Edge,
                unit: owner,
                module: root,
                namespace: Some(type_),
                name: Some(name),
                target: Some((unit, module)),
            });
        }
        for (kind, namespace, name) in [
            (SurfaceFactKind::Ambiguous, Some(type_), Some(name)),
            (SurfaceFactKind::InventoryUnavailable, None, None),
        ] {
            graph.facts.insert(SurfaceFact {
                kind,
                unit: owner,
                module: root,
                namespace,
                name,
                target: None,
            });
        }
        let before_index = budget.accounted_bytes();
        let mut index_budget = ArenaBudget::new(&budget);
        let index = SurfaceGapIndex::new(
            &arena,
            &graph,
            &mut index_budget,
            &crate::CancellationToken::default(),
        )
        .unwrap();
        assert!(budget.accounted_bytes() > before_index);
        let gaps =
            collect_surface_gaps(&graph, &budget, &crate::CancellationToken::default()).unwrap();
        let gap_charge = gaps._budget.accounted_bytes();
        assert!(gap_charge > 0);
        let actual: BTreeSet<_> = gaps
            .rows()
            .iter()
            .copied()
            .map(|gap| {
                let row = render_gap(&arena, Some(&index), TypedGap::Surface(gap)).unwrap();
                (row.subject.unwrap(), row.detail)
            })
            .collect();
        let before_gap_drop = budget.accounted_bytes();
        drop(gaps);
        assert_eq!(budget.accounted_bytes(), before_gap_drop - gap_charge);
        drop(index);
        drop(index_budget);
        assert_eq!(budget.accounted_bytes(), before_index);
        assert_eq!(actual.len(), 2);
        let details: Vec<serde_json::Value> = actual
            .iter()
            .map(|(_, detail)| serde_json::from_str(detail).unwrap())
            .collect();
        let ambiguous = details
            .iter()
            .find(|detail| detail["reason"] == "public_module_ambiguous")
            .expect("ambiguity gap");
        assert_eq!(ambiguous["subject_level"], "public_surface");
        assert_eq!(ambiguous["name"], "A\"B");
        let candidates = ambiguous["candidates"].as_array().unwrap();
        assert_eq!(candidates.len(), 2);
        assert_eq!(candidates[0]["module_path"], "crate::left");
        assert_eq!(candidates[1]["module_path"], "crate::right");
        assert!(
            details
                .iter()
                .any(|detail| detail["reason"] == "public_module_inventory_unavailable")
        );
        let cancelled = crate::CancellationToken::default();
        cancelled.cancel();
        let mut cancelled_budget = ArenaBudget::new(&budget);
        assert!(
            SurfaceGapIndex::new(&arena, &graph, &mut cancelled_budget, &cancelled)
                .err()
                .unwrap()
                .is_cancelled()
        );
        assert!(
            collect_surface_gaps(&graph, &budget, &cancelled)
                .err()
                .unwrap()
                .is_cancelled()
        );
        graph.unavailable_units.insert(owner);
        assert!(
            collect_surface_gaps(&graph, &budget, &crate::CancellationToken::default())
                .err()
                .unwrap()
                .to_string()
                .contains("DemandsChanged")
        );
    }
}
