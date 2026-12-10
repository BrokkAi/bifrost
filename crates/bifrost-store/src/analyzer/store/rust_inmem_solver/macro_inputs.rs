//! Direct-main structural inputs for item macro replay.

pub(in crate::analyzer::store) const NATIVE_UNLOWERED_DECLARATIONS_SQL: &str =
    "SELECT d.declaration_id,d.start_byte,d.end_byte,p.generated_surface,
        p.macro_exported,p.nearest_declaration_boundary,p.cfg_condition
        FROM main.source_declarations d LEFT JOIN main.source_rust_declaration_properties p
          ON p.blob_id=d.blob_id AND p.declaration_id=d.declaration_id WHERE d.blob_id=?1";
pub(in crate::analyzer::store) const NATIVE_UNLOWERED_BRIDGES_SQL: &str =
    "SELECT DISTINCT b.blob_id,b.declaration_id
         FROM main.source_native_declaration_bridges b
         JOIN main.resolution_semantic_sites s
           ON s.blob_id=b.blob_id AND s.source_site=b.source_site AND s.semantic_role='definition'
         WHERE b.blob_id IN (SELECT value FROM json_each(?1))";
pub(in crate::analyzer::store) const NATIVE_MACRO_GAP_REASONS_SQL: &str = "SELECT blob_id,site FROM main.resolution_gap_reasons WHERE blob_id IN (SELECT value FROM json_each(?1)) AND origin=?2";
pub(in crate::analyzer::store) const NATIVE_MACRO_EXPANSIONS_SQL: &str = "SELECT e.blob_id,e.invocation_occurrence_id,e.context_occurrence_id,e.root_occurrence_id,
                e.expansion_kind,e.source_position,e.invocation_start_byte,e.invocation_end_byte,
                i.native_gap_site,i.invocation_occurrence_id IS NOT NULL,i.cfg_condition,h.macro_name
         FROM main.source_rust_item_macro_expansions e LEFT JOIN main.source_rust_macro_inputs i
           ON i.blob_id=e.blob_id AND i.invocation_occurrence_id=e.invocation_occurrence_id
         LEFT JOIN main.source_rust_macro_invocations h
           ON h.blob_id=e.blob_id AND h.occurrence_id=e.invocation_occurrence_id
         WHERE e.blob_id IN (SELECT value FROM json_each(?1))
         ORDER BY e.blob_id,e.invocation_occurrence_id";
// The span index adds a partial-order sort; the blob primary key bounds the
// input while preserving the established plan for this whole-blob reader.
pub(in crate::analyzer::store) const NATIVE_MACRO_INCLUDE_EDGES_SQL: &str = "SELECT include_start,relative_path FROM main.rust_include_edges INDEXED BY sqlite_autoindex_rust_include_edges_1 WHERE blob_id=?1 ORDER BY include_start,relative_path";
pub(in crate::analyzer::store) const NATIVE_MACRO_CONTEXTS_SQL: &str = "SELECT occurrence_id,parent_occurrence_id,owner_declaration_id,context_kind,start_byte,end_byte
         FROM main.source_rust_item_contexts WHERE blob_id=?1 ORDER BY occurrence_id";
pub(in crate::analyzer::store) const NATIVE_MACRO_DECLARATION_CFG_SQL: &str = "SELECT declaration_id,cfg_condition FROM main.source_rust_declaration_properties WHERE blob_id=?1";
pub(in crate::analyzer::store) const NATIVE_MACRO_MODULE_NAMES_SQL: &str = "SELECT declaration_id,module_name FROM main.source_rust_module_declarations WHERE blob_id=?1 ORDER BY declaration_id";
pub(in crate::analyzer::store) const NATIVE_MACRO_ITEM_SYNTAX_SQL: &str =
    "SELECT occurrence_id FROM main.source_rust_item_syntax WHERE blob_id=?1 AND has_error=0";
pub(in crate::analyzer::store) const NATIVE_MACRO_INVOCATION_NAME_SQL: &str = "SELECT macro_name FROM main.source_rust_macro_invocations WHERE blob_id=?1 AND occurrence_id=?2";

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use rusqlite::Connection;

use super::arena::{ArenaBudget, MemberRow, ScopeRow, SolverArena, SourceDeclarationRow, StrId};
use super::input::MainReadTracker;
use super::interval_index::IntervalIndex;
use crate::analyzer::store::{Result, StoreError};

/// A declaration directly contained in an item context. Several producers may
/// refer to the same declaration, so this is a set rather than a bag.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub(crate) struct ContextItem {
    pub(crate) blob: i64,
    pub(crate) context: i64,
    pub(crate) declaration: i64,
}

// Unary plus prevents the UNION merge from choosing the parent-first index
// across blobs; the primary key seek remains constrained by blob_id.
pub(in crate::analyzer::store) const NATIVE_MACRO_CONTEXT_ITEMS_SQL: &str = "SELECT context_occurrence_id, declaration_id FROM main.source_rust_callable_items WHERE blob_id=?1
         UNION SELECT context_occurrence_id, declaration_id FROM main.source_rust_value_items WHERE blob_id=?1
         UNION SELECT context_occurrence_id, declaration_id FROM main.source_rust_alias_items WHERE blob_id=?1
         UNION SELECT parent_occurrence_id, owner_declaration_id FROM main.source_rust_item_contexts
           WHERE blob_id=?1 AND context_kind IN (1,2,4,7) AND +parent_occurrence_id IS NOT NULL";

/// Read the four structured item producers. Empty probes are witnessed too.
/// The returned order is independent of insertion order and producer choice.
pub(crate) fn load_context_items(
    conn: &Connection,
    blobs: &BTreeSet<i64>,
    witness: &mut MainReadTracker,
    cancellation: &crate::CancellationToken,
    scratch: &mut ArenaBudget,
) -> Result<BTreeSet<ContextItem>> {
    let mut query = conn.prepare_cached(NATIVE_MACRO_CONTEXT_ITEMS_SQL)?;
    let mut items = BTreeSet::new();
    for &blob in blobs {
        if cancellation.is_cancelled() {
            return Err(StoreError::cancelled("loading macro context items"));
        }
        for relation in [
            "main.source_rust_callable_items",
            "main.source_rust_value_items",
            "main.source_rust_alias_items",
            "main.source_rust_item_contexts",
        ] {
            witness.record(blob, relation);
        }
        let mut rows = query.query([blob])?;
        while let Some(row) = rows.next()? {
            if cancellation.is_cancelled() {
                return Err(StoreError::cancelled("loading macro context items"));
            }
            scratch.ensure(128);
            items.insert(ContextItem {
                blob,
                context: row.get(0)?,
                declaration: row.get(1)?,
            });
        }
    }
    Ok(items)
}

/// Find context items whose structured cfg definitely excludes them. Items
/// without a property row, or with unknown activation, cannot close inventory.
fn inactive_context_items(
    conn: &Connection,
    items: &BTreeSet<ContextItem>,
    replay_blobs: &BTreeSet<i64>,
    atoms: &BTreeSet<String>,
    witness: &mut MainReadTracker,
    cancellation: &crate::CancellationToken,
    scratch: &mut ArenaBudget,
) -> Result<BTreeSet<(i64, i64)>> {
    use brokk_bifrost_core::analyzer::rust_facts::decode_rust_cfg_condition;
    use brokk_bifrost_rust::selected_context::RustSelectedActivation;
    let mut query = conn.prepare_cached(NATIVE_MACRO_DECLARATION_CFG_SQL)?;
    let mut candidates = BTreeMap::<i64, BTreeSet<i64>>::new();
    for item in items
        .iter()
        .filter(|item| replay_blobs.contains(&item.blob))
    {
        if cancellation.is_cancelled() {
            return Err(StoreError::cancelled("indexing macro item cfg"));
        }
        scratch.ensure(128);
        candidates
            .entry(item.blob)
            .or_default()
            .insert(item.declaration);
    }
    let mut inactive = BTreeSet::new();
    for (blob, ids) in candidates {
        if cancellation.is_cancelled() {
            return Err(StoreError::cancelled("loading macro item cfg"));
        }
        witness.record(blob, "main.source_rust_declaration_properties");
        let mut seen = BTreeSet::new();
        let mut rows = query.query([blob])?;
        while let Some(row) = rows.next()? {
            if cancellation.is_cancelled() {
                return Err(StoreError::cancelled("loading macro item cfg"));
            }
            let id: i64 = row.get(0)?;
            if !ids.contains(&id) {
                continue;
            }
            scratch.ensure(128);
            if !seen.insert(id) {
                return Err(StoreError::corrupt("duplicate macro item cfg"));
            }
            let cfg: String = row.get(1)?;
            scratch.ensure(cfg.len().saturating_mul(20));
            let condition = decode_rust_cfg_condition(&cfg)
                .ok_or_else(|| StoreError::corrupt("invalid macro item cfg"))?;
            if brokk_bifrost_rust::cfg::crate_activation(atoms, &condition)
                == RustSelectedActivation::Inactive
            {
                scratch.ensure(128);
                inactive.insert((blob, id));
            }
        }
    }
    Ok(inactive)
}

/// Structural item contexts retain parent links and owners so callers can
/// follow inline module bodies without parsing source text.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct ItemContext {
    pub(crate) parent: Option<i64>,
    pub(crate) owner: Option<i64>,
    pub(crate) kind: i64,
    pub(crate) start: i64,
    pub(crate) end: i64,
}

/// Attempt-local indexes preserve the original source and context order.
struct MacroLookup {
    declarations: HashMap<(i64, i64), Vec<SourceDeclarationRow>>,
    scopes: HashMap<i64, IntervalIndex<ScopeRow>>,
    missing_scopes: HashMap<i64, IntervalIndex<()>>,
    members_by_blob: HashMap<i64, Vec<MemberRow>>,
    members_by_blob_path: HashMap<(i64, StrId), Vec<MemberRow>>,
    members_by_blob_module: HashMap<(i64, StrId), Vec<MemberRow>>,
    paths_by_module: HashMap<(i64, StrId), Vec<StrId>>,
    paths_by_scope: HashMap<(i64, StrId, i64), Vec<StrId>>,
    include_targets: HashMap<StrId, HashSet<String>>,
    modules: HashMap<(i64, i64), Vec<StrId>>,
    placed_modules: HashSet<(i64, StrId)>,
    children: HashMap<(i64, i64), Vec<(i64, ItemContext)>>,
    items: HashMap<(i64, i64), Vec<ContextItem>>,
    expansions: HashMap<i64, IntervalIndex<()>>,
}

impl MacroLookup {
    fn new(
        arena: &SolverArena,
        items: &BTreeSet<ContextItem>,
        contexts: &BTreeMap<(i64, i64), ItemContext>,
        expansions: &BTreeMap<(i64, i64), Expansion>,
        cancellation: &crate::CancellationToken,
        budget: &mut ArenaBudget,
        build: &mut ArenaBudget,
    ) -> Result<Self> {
        let mut declarations = HashMap::<_, Vec<_>>::new();
        for (index, row) in arena.source_declarations.iter().enumerate() {
            if index.is_multiple_of(1024) && cancellation.is_cancelled() {
                return Err(StoreError::cancelled("indexing macro declarations"));
            }
            budget.ensure(256);
            declarations
                .entry((arena.blob_store_id(row.blob_id), row.declaration_id))
                .or_default()
                .push(*row);
        }
        let mut scope_rows = HashMap::<i64, Vec<ScopeRow>>::new();
        let mut scope_keys = HashSet::new();
        for (index, scope) in arena.scopes.iter().enumerate() {
            if index.is_multiple_of(1024) && cancellation.is_cancelled() {
                return Err(StoreError::cancelled("indexing macro scopes"));
            }
            build.ensure(256);
            scope_rows
                .entry(arena.blob_store_id(scope.blob_id))
                .or_default()
                .push(*scope);
            scope_keys.insert((scope.blob_id, scope.scope_ordinal));
        }
        let mut scopes = HashMap::new();
        for (blob, rows) in scope_rows {
            let index = IntervalIndex::new(
                rows.into_iter()
                    .map(|row| (row.start_byte, row.end_byte, row)),
                budget,
            );
            scopes.insert(blob, index);
        }
        let mut missing_scope_rows = HashMap::<i64, Vec<(i64, i64, ())>>::new();
        let mut members_by_blob = HashMap::<i64, Vec<MemberRow>>::new();
        let mut members_by_blob_path = HashMap::<(i64, StrId), Vec<MemberRow>>::new();
        let mut members_by_blob_module = HashMap::<(i64, StrId), Vec<MemberRow>>::new();
        let mut paths_by_module = HashMap::<(i64, StrId), Vec<StrId>>::new();
        let mut paths_by_scope = HashMap::<(i64, StrId, i64), Vec<StrId>>::new();
        let mut include_targets = HashMap::<StrId, HashSet<String>>::new();
        let mut modules = HashMap::<_, Vec<StrId>>::new();
        let mut placed_modules = HashSet::new();
        for (index, member) in arena.members.iter().enumerate() {
            if index.is_multiple_of(1024) && cancellation.is_cancelled() {
                return Err(StoreError::cancelled("indexing macro members"));
            }
            let blob = arena.blob_store_id(member.blob_id);
            budget.ensure(384);
            if member.scope_ordinal != 0
                && !scope_keys.contains(&(member.blob_id, member.scope_ordinal))
            {
                build.ensure(128);
                missing_scope_rows.entry(blob).or_default().push((
                    member.start_byte,
                    member.end_byte,
                    (),
                ));
            }
            budget.ensure(256);
            members_by_blob.entry(blob).or_default().push(*member);
            budget.ensure(512);
            members_by_blob_path
                .entry((blob, member.rel_path))
                .or_default()
                .push(*member);
            budget.ensure(256);
            members_by_blob_module
                .entry((blob, member.module_path))
                .or_default()
                .push(*member);
            paths_by_module
                .entry((blob, member.module_path))
                .or_default()
                .push(member.rel_path);
            paths_by_scope
                .entry((blob, member.module_path, member.scope_ordinal))
                .or_default()
                .push(member.rel_path);
            if arena.string(member.placement) == "include" {
                let path = arena.string(member.rel_path);
                budget.ensure(128usize.saturating_add(path.len()));
                include_targets
                    .entry(member.module_path)
                    .or_default()
                    .insert(path.to_owned());
            }
            modules
                .entry((blob, member.scope_ordinal))
                .or_default()
                .push(member.module_path);
            placed_modules.insert((blob, member.module_path));
        }
        let mut missing_scopes = HashMap::new();
        for (blob, rows) in missing_scope_rows {
            missing_scopes.insert(blob, IntervalIndex::new(rows, budget));
        }
        for paths in modules.values_mut() {
            paths.sort_by(|a, b| arena.string(*a).cmp(arena.string(*b)));
            paths.dedup();
        }
        for paths in paths_by_module
            .values_mut()
            .chain(paths_by_scope.values_mut())
        {
            paths.sort_by(|a, b| arena.string(*a).cmp(arena.string(*b)));
        }
        let mut children = HashMap::<_, Vec<_>>::new();
        for (index, (&(blob, id), &context)) in contexts.iter().enumerate() {
            if index.is_multiple_of(1024) && cancellation.is_cancelled() {
                return Err(StoreError::cancelled("indexing macro contexts"));
            }
            if let Some(parent) = context.parent {
                budget.ensure(192);
                children
                    .entry((blob, parent))
                    .or_default()
                    .push((id, context));
            }
        }
        let mut by_context = HashMap::<_, Vec<_>>::new();
        for (index, &item) in items.iter().enumerate() {
            if index.is_multiple_of(1024) && cancellation.is_cancelled() {
                return Err(StoreError::cancelled("indexing macro items"));
            }
            budget.ensure(160);
            by_context
                .entry((item.blob, item.context))
                .or_default()
                .push(item);
        }
        let mut ranges = HashMap::<i64, Vec<(i64, i64, ())>>::new();
        for (index, (&(blob, _), expansion)) in expansions.iter().enumerate() {
            if index.is_multiple_of(1024) && cancellation.is_cancelled() {
                return Err(StoreError::cancelled("indexing macro expansions"));
            }
            build.ensure(128);
            ranges
                .entry(blob)
                .or_default()
                .push((expansion.start, expansion.end, ()));
        }
        let mut by_blob = HashMap::new();
        for (blob, rows) in ranges {
            by_blob.insert(blob, IntervalIndex::new(rows, budget));
        }
        Ok(Self {
            declarations,
            scopes,
            missing_scopes,
            members_by_blob,
            members_by_blob_path,
            members_by_blob_module,
            paths_by_module,
            paths_by_scope,
            include_targets,
            modules,
            placed_modules,
            children,
            items: by_context,
            expansions: by_blob,
        })
    }
}

pub(crate) fn load_contexts(
    conn: &Connection,
    blobs: &BTreeSet<i64>,
    witness: &mut MainReadTracker,
    cancellation: &crate::CancellationToken,
    scratch: &mut ArenaBudget,
) -> Result<BTreeMap<(i64, i64), ItemContext>> {
    let mut query = conn.prepare_cached(NATIVE_MACRO_CONTEXTS_SQL)?;
    let mut contexts = BTreeMap::new();
    for &blob in blobs {
        if cancellation.is_cancelled() {
            return Err(StoreError::cancelled("loading macro contexts"));
        }
        witness.record(blob, "main.source_rust_item_contexts");
        let mut rows = query.query([blob])?;
        while let Some(row) = rows.next()? {
            if cancellation.is_cancelled() {
                return Err(StoreError::cancelled("loading macro contexts"));
            }
            let id = row.get(0)?;
            scratch.ensure(160);
            if contexts
                .insert(
                    (blob, id),
                    ItemContext {
                        parent: row.get(1)?,
                        owner: row.get(2)?,
                        kind: row.get(3)?,
                        start: row.get(4)?,
                        end: row.get(5)?,
                    },
                )
                .is_some()
            {
                return Err(StoreError::corrupt("duplicate macro item context"));
            }
        }
    }
    Ok(contexts)
}

/// One persisted invocation and its optional native frontier. Missing input
/// facts are represented explicitly: they cannot establish coverage.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Expansion {
    pub(crate) context: i64,
    pub(crate) root: Option<i64>,
    pub(crate) kind: i64,
    pub(crate) position: Option<i64>,
    pub(crate) start: i64,
    pub(crate) end: i64,
    pub(crate) native_gap: Option<i64>,
    pub(crate) input_present: bool,
    pub(crate) cfg: Option<StrId>,
    pub(crate) name: Option<StrId>,
    pub(crate) impl_only: bool,
}

pub(crate) fn load_expansions(
    conn: &Connection,
    blobs: &BTreeSet<i64>,
    arena: &mut SolverArena,
    witness: &mut MainReadTracker,
    cancellation: &crate::CancellationToken,
    scratch: &mut ArenaBudget,
) -> Result<BTreeMap<(i64, i64), Expansion>> {
    for &blob in blobs {
        if cancellation.is_cancelled() {
            return Err(StoreError::cancelled("loading macro expansions"));
        }
        witness.record(blob, "main.source_rust_item_macro_expansions");
        witness.record(blob, "main.source_rust_macro_inputs");
        witness.record(blob, "main.source_rust_macro_invocations");
        witness.record(blob, "main.resolution_gap_reasons");
    }
    scratch.ensure(blobs.len().saturating_mul(32));
    let selected = serde_json::to_string(blobs).expect("blob ids serialize");
    let impl_only_origin = crate::analyzer::store::resolution_prepare::resolution_rows::gap_origin_code(
        crate::analyzer::resolution::LoweringGapOrigin::Extracted(
            brokk_bifrost_core::analyzer::resolution_facts::ResolutionGapKind::UnexpandedImplMacro));
    let mut impl_gaps = HashSet::new();
    let mut gap_query = conn.prepare_cached(NATIVE_MACRO_GAP_REASONS_SQL)?;
    let mut gaps = gap_query.query(rusqlite::params![selected, impl_only_origin])?;
    while let Some(row) = gaps.next()? {
        if cancellation.is_cancelled() {
            return Err(StoreError::cancelled("loading macro gap reasons"));
        }
        scratch.ensure(128);
        impl_gaps.insert((row.get::<_, i64>(0)?, row.get::<_, i64>(1)?));
    }
    let mut query = conn.prepare_cached(NATIVE_MACRO_EXPANSIONS_SQL)?;
    let mut expansions = BTreeMap::new();
    let mut rows = query.query([&selected])?;
    while let Some(row) = rows.next()? {
        if cancellation.is_cancelled() {
            return Err(StoreError::cancelled("loading macro expansions"));
        }
        let blob: i64 = row.get(0)?;
        let id = row.get(1)?;
        let cfg = row
            .get_ref(10)?
            .as_str_or_null()
            .map_err(|e| StoreError::corrupt(e.to_string()))?;
        let name = row
            .get_ref(11)?
            .as_str_or_null()
            .map_err(|e| StoreError::corrupt(e.to_string()))?;
        let cfg = arena.intern_str_opt(cfg);
        let name = arena.intern_str_opt(name);
        let native_gap: Option<i64> = row.get(8)?;
        scratch.ensure(192);
        if expansions
            .insert(
                (blob, id),
                Expansion {
                    context: row.get(2)?,
                    root: row.get(3)?,
                    kind: row.get(4)?,
                    position: row.get(5)?,
                    start: row.get(6)?,
                    end: row.get(7)?,
                    native_gap,
                    input_present: row.get(9)?,
                    cfg,
                    name,
                    impl_only: native_gap.is_some_and(|gap| impl_gaps.contains(&(blob, gap))),
                },
            )
            .is_some()
        {
            return Err(StoreError::corrupt("duplicate macro expansion"));
        }
    }
    Ok(expansions)
}

/// Module placements containing an invocation at the deepest lexical scope.
/// Distinct equally deep scope extents are ambiguous and cannot prove coverage.
fn containing_modules(
    lookup: &MacroLookup,
    scratch: &mut ArenaBudget,
    blob: i64,
    start: i64,
    end: i64,
    cancellation: &crate::CancellationToken,
) -> Result<Option<Vec<StrId>>> {
    if cancellation.is_cancelled() {
        return Err(StoreError::cancelled("selecting macro scope"));
    }
    let mut best: Option<(i64, i64, i64)> = None;
    let scopes = lookup
        .scopes
        .get(&blob)
        .map(|index| index.covering(start, end, scratch))
        .unwrap_or_default();
    for (index, scope) in scopes.iter().enumerate() {
        if index.is_multiple_of(1024) && cancellation.is_cancelled() {
            return Err(StoreError::cancelled("selecting macro scope"));
        }
        match best {
            None => best = Some((scope.start_byte, scope.end_byte, scope.scope_ordinal)),
            Some((old_start, old_end, old_id)) => {
                if scope.start_byte == old_start && scope.end_byte == old_end {
                    if scope.scope_ordinal != old_id {
                        return Ok(None);
                    }
                } else if scope.start_byte >= old_start && scope.end_byte <= old_end {
                    best = Some((scope.start_byte, scope.end_byte, scope.scope_ordinal));
                } else if !(old_start >= scope.start_byte && old_end <= scope.end_byte) {
                    return Ok(None);
                }
            }
        }
    }
    if lookup
        .missing_scopes
        .get(&blob)
        .is_some_and(|index| index.any_covering(start, end))
    {
        return Ok(None);
    }
    let ordinal = best.map_or(0, |(_, _, ordinal)| ordinal);
    let found = lookup
        .modules
        .get(&(blob, ordinal))
        .map_or(&[][..], Vec::as_slice);
    scratch.ensure(found.len().saturating_mul(std::mem::size_of::<StrId>()));
    let modules = found.to_vec();
    Ok(if modules.is_empty() {
        None
    } else {
        Some(modules)
    })
}

pub(crate) fn load_module_names(
    conn: &Connection,
    blobs: &BTreeSet<i64>,
    arena: &mut SolverArena,
    witness: &mut MainReadTracker,
    cancellation: &crate::CancellationToken,
    scratch: &mut ArenaBudget,
) -> Result<BTreeMap<(i64, i64), StrId>> {
    let mut query = conn.prepare_cached(NATIVE_MACRO_MODULE_NAMES_SQL)?;
    let mut names = BTreeMap::new();
    for &blob in blobs {
        if cancellation.is_cancelled() {
            return Err(StoreError::cancelled("loading macro module names"));
        }
        witness.record(blob, "main.source_rust_module_declarations");
        let mut rows = query.query([blob])?;
        while let Some(row) = rows.next()? {
            if cancellation.is_cancelled() {
                return Err(StoreError::cancelled("loading macro module names"));
            }
            let name = row
                .get_ref(1)?
                .as_str()
                .map_err(|e| StoreError::corrupt(e.to_string()))?;
            let name = arena.intern_str(name);
            scratch.ensure(128);
            if names.insert((blob, row.get(0)?), name).is_some() {
                return Err(StoreError::corrupt("duplicate module declaration"));
            }
        }
    }
    Ok(names)
}

/// Reachable module-level contexts in an expansion. The boolean is false if
/// any structure needed to prove the traversal is missing or ambiguous.
#[expect(
    clippy::too_many_arguments,
    reason = "traversal borrows independent indexes and a scoped allocation lease"
)]
fn expansion_containers(
    arena: &mut SolverArena,
    lookup: &MacroLookup,
    blob: i64,
    root: i64,
    module: StrId,
    contexts: &BTreeMap<(i64, i64), ItemContext>,
    module_names: &BTreeMap<(i64, i64), StrId>,
    inactive: &BTreeSet<(i64, i64)>,
    decoration: brokk_bifrost_rust::selected_context::RustSelectedActivation,
    cancellation: &crate::CancellationToken,
    scratch: &mut ArenaBudget,
) -> Result<(BTreeSet<(i64, StrId)>, bool)> {
    if !contexts.contains_key(&(blob, root)) {
        return Ok((BTreeSet::new(), false));
    }
    let mut result = BTreeSet::new();
    let mut pending = vec![(root, module)];
    let mut visited = BTreeSet::new();
    let mut complete = contexts.contains_key(&(blob, root));
    while let Some((container, owner)) = pending.pop() {
        if cancellation.is_cancelled() {
            return Err(StoreError::cancelled("walking macro contexts"));
        }
        scratch.ensure(128);
        if !visited.insert(container) {
            complete = false;
            continue;
        }
        result.insert((container, owner));
        for &(context_id, context) in lookup
            .children
            .get(&(blob, container))
            .into_iter()
            .flatten()
        {
            if cancellation.is_cancelled() {
                return Err(StoreError::cancelled("walking macro contexts"));
            }
            if context.kind != 1 {
                continue;
            }
            if decoration == brokk_bifrost_rust::selected_context::RustSelectedActivation::Inactive
                || context
                    .owner
                    .is_some_and(|id| inactive.contains(&(blob, id)))
            {
                continue;
            }
            // An external module has no inline body in this blob. Its own
            // declaration is projected by `items_in_containers`; traversal
            // must not require a same-file child placement for it.
            let mut declarations = context
                .owner
                .and_then(|id| lookup.declarations.get(&(blob, id)))
                .into_iter()
                .flatten()
                .filter(|row| row.module_path == owner);
            let external_module = declarations
                .next()
                .is_some_and(|row| row.declaration_kind == Some(5))
                && declarations.next().is_none();
            if external_module {
                continue;
            }
            let Some(name) = context
                .owner
                .and_then(|id| module_names.get(&(blob, id)))
                .copied()
            else {
                complete = false;
                continue;
            };
            scratch.ensure(
                arena
                    .string(owner)
                    .len()
                    .saturating_add(arena.string(name).len())
                    .saturating_mul(2)
                    + 128,
            );
            let child_path = format!("{}::{}", arena.string(owner), arena.string(name));
            let child = arena.intern_str(&child_path);
            if !lookup.placed_modules.contains(&(blob, child)) {
                complete = false;
                continue;
            }
            let mut bodies = lookup
                .children
                .get(&(blob, context_id))
                .into_iter()
                .flatten()
                .filter_map(|&(id, candidate)| (candidate.kind == 6).then_some(id));
            let Some(body) = bodies.next() else {
                complete = false;
                continue;
            };
            if bodies.next().is_some() {
                complete = false;
                continue;
            }
            scratch.ensure(32);
            pending.push((body, child));
        }
    }
    Ok((result, complete))
}

fn load_include_edges(
    conn: &Connection,
    blobs: &BTreeSet<i64>,
    arena: &mut SolverArena,
    witness: &mut MainReadTracker,
    cancellation: &crate::CancellationToken,
    scratch: &mut ArenaBudget,
) -> Result<BTreeMap<(i64, i64), Vec<StrId>>> {
    let mut query = conn.prepare_cached(NATIVE_MACRO_INCLUDE_EDGES_SQL)?;
    let mut edges = BTreeMap::<(i64, i64), Vec<StrId>>::new();
    for &blob in blobs {
        if cancellation.is_cancelled() {
            return Err(StoreError::cancelled("loading include edges"));
        }
        witness.record(blob, "main.rust_include_edges");
        let mut rows = query.query([blob])?;
        while let Some(row) = rows.next()? {
            if cancellation.is_cancelled() {
                return Err(StoreError::cancelled("loading include edges"));
            }
            let path = row
                .get_ref(1)?
                .as_str()
                .map_err(|e| StoreError::corrupt(e.to_string()))?;
            let path = arena.intern_str(path);
            scratch.ensure(128);
            edges.entry((blob, row.get(0)?)).or_default().push(path);
        }
    }
    Ok(edges)
}

/// Facts that can prevent an expansion from proving complete replay.
#[derive(Default)]
struct CoverageFacts {
    blocked_contexts: BTreeSet<(i64, i64)>,
    clean_syntax: BTreeSet<(i64, i64)>,
}

// UNION ordering can make SQLite choose the context-first foreign-key index
// and scan definitions across all blobs, even with NOT INDEXED. Unary plus
// disqualifies that index for the null test and retains the blob-keyed seek.
pub(in crate::analyzer::store) const NATIVE_MACRO_BLOCKED_CONTEXTS_SQL: &str = "SELECT context_occurrence_id FROM main.source_rust_item_macro_expansions WHERE blob_id=?1
    UNION SELECT context_occurrence_id FROM main.source_rust_item_import_contexts WHERE blob_id=?1
    UNION SELECT context_occurrence_id FROM main.source_rust_macro_definitions WHERE blob_id=?1 AND +context_occurrence_id IS NOT NULL";

fn load_coverage_facts(
    conn: &Connection,
    blobs: &BTreeSet<i64>,
    witness: &mut MainReadTracker,
    cancellation: &crate::CancellationToken,
    scratch: &mut ArenaBudget,
) -> Result<CoverageFacts> {
    let mut blocked = conn.prepare_cached(NATIVE_MACRO_BLOCKED_CONTEXTS_SQL)?;
    let mut syntax = conn.prepare_cached(NATIVE_MACRO_ITEM_SYNTAX_SQL)?;

    let mut facts = CoverageFacts::default();
    for &blob in blobs {
        if cancellation.is_cancelled() {
            return Err(StoreError::cancelled("loading macro coverage"));
        }
        for relation in [
            "main.source_rust_item_macro_expansions",
            "main.source_rust_item_import_contexts",
            "main.source_rust_macro_definitions",
            "main.source_rust_item_syntax",
        ] {
            witness.record(blob, relation);
        }
        let mut rows = blocked.query([blob])?;
        while let Some(row) = rows.next()? {
            if cancellation.is_cancelled() {
                return Err(StoreError::cancelled("loading macro coverage"));
            }
            scratch.ensure(128);
            facts.blocked_contexts.insert((blob, row.get(0)?));
        }
        let mut rows = syntax.query([blob])?;
        while let Some(row) = rows.next()? {
            if cancellation.is_cancelled() {
                return Err(StoreError::cancelled("loading macro coverage"));
            }
            scratch.ensure(128);
            facts.clean_syntax.insert((blob, row.get(0)?));
        }
    }
    Ok(facts)
}

/// A named module binding produced by an admitted macro expansion.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub(crate) struct MacroItem {
    pub(crate) module: StrId,
    pub(crate) namespace: StrId,
    pub(crate) name: StrId,
    pub(crate) visibility: StrId,
    pub(crate) restricted_path: Option<StrId>,
    pub(crate) blob: i64,
    pub(crate) invocation: i64,
    pub(crate) declaration: i64,
    pub(crate) module_item: bool,
}

/// Build only proven active bindings. False means the invocation's inventory
/// must remain open; consumers must never treat that as proof of absence.
#[expect(
    clippy::too_many_arguments,
    reason = "item projection borrows independent facts and a scoped allocation lease"
)]
fn items_in_containers(
    arena: &mut SolverArena,
    lookup: &MacroLookup,
    blob: i64,
    invocation: i64,
    containers: &BTreeSet<(i64, StrId)>,
    inactive: &BTreeSet<(i64, i64)>,
    decoration: brokk_bifrost_rust::selected_context::RustSelectedActivation,
    constructors: &BTreeMap<i64, super::loader::ConstructorFacts>,
    domains: &super::loader::VisibilityDomains,
    cancellation: &crate::CancellationToken,
    scratch: &mut ArenaBudget,
) -> Result<(BTreeSet<MacroItem>, bool)> {
    use brokk_bifrost_rust::selected_context::RustSelectedActivation;
    let mut out = BTreeSet::new();
    let mut complete = decoration != RustSelectedActivation::Unknown;
    let type_ns = arena.intern_str("type");
    let value_ns = arena.intern_str("value");
    for &(context, module) in containers {
        for item in lookup.items.get(&(blob, context)).into_iter().flatten() {
            if cancellation.is_cancelled() {
                return Err(StoreError::cancelled("building macro items"));
            }
            let mut declarations = lookup
                .declarations
                .get(&(blob, item.declaration))
                .into_iter()
                .flatten()
                .copied()
                .filter(|row| row.module_path == module);
            let Some(declaration) = declarations.next() else {
                if decoration != RustSelectedActivation::Inactive
                    && !inactive.contains(&(blob, item.declaration))
                {
                    complete = false;
                }
                continue;
            };
            if declarations.next().is_some() {
                complete = false;
                continue;
            }
            if declaration.activation == 0 || decoration == RustSelectedActivation::Inactive {
                continue;
            }
            if declaration.activation != 1 || decoration != RustSelectedActivation::Active {
                complete = false;
                continue;
            }
            let kind = declaration
                .declaration_kind
                .ok_or_else(|| StoreError::corrupt("Rust declaration missing kind"))?;
            if declaration.nearest_declaration_boundary != Some(0)
                || !matches!(kind, 0..=6 | 10 | 11 | 13)
            {
                complete = false;
                continue;
            }
            let Some((visibility, restricted_path)) =
                domains.visibility(arena, module, declaration.visibility)?
            else {
                complete = false;
                continue;
            };
            let namespace = if matches!(kind, 6 | 10 | 11) {
                value_ns
            } else {
                type_ns
            };
            let row = MacroItem {
                module,
                namespace,
                name: declaration.identifier,
                visibility,
                restricted_path,
                blob,
                invocation,
                declaration: item.declaration,
                module_item: matches!(kind, 4 | 5),
            };
            scratch.ensure(192);
            out.insert(row);
            if kind == 0
                && let Some(facts) = constructors.get(&item.declaration)
            {
                match domains.constructor_visibility(
                    arena,
                    module,
                    declaration.visibility,
                    facts,
                )? {
                    Some((visibility, restricted_path)) => {
                        scratch.ensure(192);
                        out.insert(MacroItem {
                            namespace: value_ns,
                            visibility,
                            restricted_path,
                            module_item: false,
                            ..row
                        });
                    }
                    None => complete = false,
                }
            }
        }
    }
    Ok((out, complete))
}

/// A macro inventory is also a persisted invocation endpoint. Keep its
/// placement and content key so the summary publisher can resolve it locally.
fn macro_inventory_detail(
    crate_key: &[u8; 32],
    module: &str,
    name: Option<&str>,
    blob: i64,
    invocation: i64,
    decided: bool,
) -> String {
    let unit_key = brokk_bifrost_core::analyzer::canonical_hash::lower_hex_string(crate_key)
        .to_ascii_uppercase();
    serde_json::json!({
        "subject_level": "module", "unit_key": unit_key, "module_path": module,
        "kind": "macro_invocation", "namespace": "macro", "origin": "invocation",
        "name": name, "macro": name, "member_blob": blob,
        "invocation_occurrence": invocation, "reason": "UnsupportedMacroGeneratedModule",
        "replay_covered": false, "decided": decided,
    })
    .to_string()
}

/// Load macro replay candidates and close inventory only when replay is proven.
/// Unknown activation and missing or ambiguous structure keep inventory open.
pub(crate) fn load_macro_inputs(
    conn: &Connection,
    request: &super::input::LoaderRequest<'_>,
    arena: &mut SolverArena,
    witness: &mut MainReadTracker,
    cancellation: &crate::CancellationToken,
) -> Result<()> {
    use super::arena::{ExtraInputCell as Cell, GapInputRow};
    use super::input::MacroGateKind;
    use super::loader::{VisibilityDomains, extra_relation, extra_row, load_constructor_facts};
    if cancellation.is_cancelled() {
        return Err(StoreError::cancelled("loading macro inputs"));
    }
    use brokk_bifrost_core::analyzer::rust_facts::decode_rust_cfg_condition;
    use brokk_bifrost_rust::selected_context::RustSelectedActivation;
    let mut scratch = witness.scratch_budget();
    let mut blobs = BTreeSet::new();
    scratch.ensure(arena.members.len().saturating_mul(128));
    for (index, member) in arena.members.iter().enumerate() {
        if index.is_multiple_of(1024) && cancellation.is_cancelled() {
            return Err(StoreError::cancelled("indexing macro blobs"));
        }
        blobs.insert(arena.blob_store_id(member.blob_id));
    }
    let items = load_context_items(conn, &blobs, witness, cancellation, &mut scratch)?;
    let contexts = load_contexts(conn, &blobs, witness, cancellation, &mut scratch)?;
    let expansions = load_expansions(conn, &blobs, arena, witness, cancellation, &mut scratch)?;
    let lookup = {
        let mut build_budget = witness.scratch_budget();
        MacroLookup::new(
            arena,
            &items,
            &contexts,
            &expansions,
            cancellation,
            &mut scratch,
            &mut build_budget,
        )?
    };
    scratch.ensure(request.gates.len().saturating_mul(128));
    let mut replay_blobs = BTreeSet::new();
    for (index, gate) in request.gates.iter().enumerate() {
        if index.is_multiple_of(1024) && cancellation.is_cancelled() {
            return Err(StoreError::cancelled("indexing macro replay blobs"));
        }
        if gate.kind == MacroGateKind::Passthrough
            && expansions
                .get(&(gate.blob_id, gate.invocation_occurrence_id))
                .is_some_and(|expansion| expansion.kind == 0 && expansion.native_gap.is_some())
        {
            replay_blobs.insert(gate.blob_id);
        }
    }
    let mut gates_by_invocation = HashMap::<(i64, i64), Vec<&super::input::MacroGate<'_>>>::new();
    for (index, gate) in request.gates.iter().enumerate() {
        if index.is_multiple_of(1024) && cancellation.is_cancelled() {
            return Err(StoreError::cancelled("indexing macro gates"));
        }
        scratch.ensure(128);
        gates_by_invocation
            .entry((gate.blob_id, gate.invocation_occurrence_id))
            .or_default()
            .push(gate);
    }
    let inactive = inactive_context_items(
        conn,
        &items,
        &replay_blobs,
        request.cfg_atoms,
        witness,
        cancellation,
        &mut scratch,
    )?;
    let names = load_module_names(conn, &blobs, arena, witness, cancellation, &mut scratch)?;
    let coverage = load_coverage_facts(conn, &blobs, witness, cancellation, &mut scratch)?;
    let blocked_modules = {
        let mut build = witness.scratch_budget();
        let mut grouped = HashMap::<i64, Vec<(i64, i64, ())>>::new();
        for &(blob, id) in &coverage.blocked_contexts {
            if cancellation.is_cancelled() {
                return Err(StoreError::cancelled("indexing macro coverage"));
            }
            if let Some(context) = contexts.get(&(blob, id))
                && context.kind == 6
                && context
                    .parent
                    .and_then(|owner| contexts.get(&(blob, owner)))
                    .is_some_and(|owner| owner.kind == 1)
            {
                build.ensure(128);
                grouped
                    .entry(blob)
                    .or_default()
                    .push((context.start, context.end, ()));
            }
        }
        let mut indexes = HashMap::new();
        for (blob, rows) in grouped {
            scratch.ensure(128);
            indexes.insert(blob, IntervalIndex::new(rows, &mut scratch));
        }
        indexes
    };
    let includes = load_include_edges(conn, &blobs, arena, witness, cancellation, &mut scratch)?;
    let domains = VisibilityDomains::new(arena, witness);
    let mut constructor_facts = BTreeMap::new();
    for &blob in &blobs {
        scratch.ensure(128);
        constructor_facts.insert(
            blob,
            load_constructor_facts(conn, blob, arena, witness, cancellation)?,
        );
    }
    let relation = extra_relation(
        arena,
        "cr_macro_items",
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
    );
    let mut output = BTreeSet::new();
    // A gate without its expansion cannot certify any module inventory closed.
    let mut invocation_name = conn.prepare_cached(NATIVE_MACRO_INVOCATION_NAME_SQL)?;
    for gate in request.gates {
        let mut iteration = witness.scratch_budget();
        if cancellation.is_cancelled() {
            return Err(StoreError::cancelled("loading macro items"));
        }
        if expansions.contains_key(&(gate.blob_id, gate.invocation_occurrence_id)) {
            continue;
        }
        witness.record(gate.blob_id, "main.source_rust_macro_invocations");
        let mut names = invocation_name.query(rusqlite::params![
            gate.blob_id,
            gate.invocation_occurrence_id
        ])?;
        let name = if let Some(row) = names.next()? {
            let name = row
                .get_ref(0)?
                .as_str_or_null()
                .map_err(|e| StoreError::corrupt(e.to_string()))?;
            arena.intern_str_opt(name)
        } else {
            None
        };
        if names.next()?.is_some() {
            return Err(StoreError::corrupt("duplicate macro invocation"));
        }
        let owners = lookup
            .members_by_blob
            .get(&gate.blob_id)
            .map_or(&[][..], Vec::as_slice);
        iteration.ensure(owners.len().saturating_mul(128));
        for owner in owners {
            if cancellation.is_cancelled() {
                return Err(StoreError::cancelled("loading macro owners"));
            }
            iteration.ensure(4096);
            let detail = macro_inventory_detail(
                &request.crate_key,
                arena.string(owner.module_path),
                name.map(|name| arena.string(name)),
                gate.blob_id,
                gate.invocation_occurrence_id,
                false,
            );

            let gap_kind = Some(arena.intern_str("open_export_inventory"));
            let detail = Some(arena.intern_str(&detail));
            arena.reserve_gaps(1);
            arena.gaps.push(GapInputRow {
                gap_kind,
                subject: Some(owner.module_path),
                detail,
                inventory_owner_module: Some(owner.module_path),
                inventory_source_module: Some(owner.module_path),
                inventory_source_path: Some(owner.rel_path),
                inventory_namespace: None,
                inventory_secondary_namespace: None,
                inventory_binding_name: None,
                inventory_visibility: None,
                inventory_extra: 0,
                source_gaps: Vec::new(),
            });
        }
    }
    for (&(blob, invocation), expansion) in &expansions {
        let mut iteration = witness.scratch_budget();
        if cancellation.is_cancelled() {
            return Err(StoreError::cancelled("loading macro items"));
        }
        if expansion.position == Some(2) {
            continue;
        }
        let activation = match expansion.cfg {
            Some(cfg) => {
                iteration.ensure(arena.string(cfg).len().saturating_mul(20));
                let condition = decode_rust_cfg_condition(arena.string(cfg))
                    .ok_or_else(|| StoreError::corrupt("invalid invocation cfg"))?;
                brokk_bifrost_rust::cfg::crate_activation(request.cfg_atoms, &condition)
            }
            None => RustSelectedActivation::Unknown,
        };
        if activation == RustSelectedActivation::Inactive {
            continue;
        }
        let gates = gates_by_invocation
            .get(&(blob, invocation))
            .map_or(&[][..], Vec::as_slice);
        iteration.ensure(gates.len().saturating_mul(64));
        if !gates.is_empty() && gates.iter().all(|g| g.kind == MacroGateKind::NoRoute) {
            continue;
        }
        // A proven passthrough of an empty interior cannot introduce an item.
        // Unlike unavailable or unrequested parsing, kind 1 is positive source
        // evidence that the invocation's interior contains nothing to replay.
        if activation == RustSelectedActivation::Active
            && matches!(expansion.position, Some(0 | 1))
            && expansion.kind == 1
            && gates.len() == 1
            && gates[0].kind == MacroGateKind::Passthrough
        {
            continue;
        }
        if activation == RustSelectedActivation::Active
            && gates.is_empty()
            && expansion.kind == 0
            && (expansion.impl_only || (expansion.input_present && expansion.native_gap.is_none()))
        {
            continue;
        }
        let modules = containing_modules(
            &lookup,
            &mut iteration,
            blob,
            expansion.start,
            expansion.end,
            cancellation,
        )?;
        iteration.ensure(modules.as_ref().map_or(0, |m| m.len().saturating_mul(64)));
        let module_set = modules
            .as_ref()
            .map(|m| m.iter().copied().collect::<HashSet<_>>());
        let host = contexts.get(&(blob, expansion.context));
        let is_module = host.is_some_and(|host| {
            (host.kind == 0 && host.parent.is_none())
                || host.kind == 1
                || (host.kind == 6
                    && host
                        .parent
                        .and_then(|parent| contexts.get(&(blob, parent)))
                        .is_some_and(|owner| owner.kind == 1))
        });
        let associated_host = host.is_some_and(|host| {
            matches!(host.kind, 2 | 3)
                || (host.kind == 6
                    && host
                        .parent
                        .and_then(|parent| contexts.get(&(blob, parent)))
                        .is_some_and(|owner| matches!(owner.kind, 2 | 3)))
        });
        if associated_host {
            continue;
        }
        let mut covered = false;
        if is_module
            && activation == RustSelectedActivation::Active
            && expansion.kind == 0
            && expansion.input_present
            && gates.len() == 1
            && gates[0].kind == MacroGateKind::Passthrough
            && let (Some(root), Some(modules)) = (expansion.root, modules.as_ref())
        {
            iteration.ensure(gates[0].decoration_cfg.len().saturating_mul(20));
            let condition = decode_rust_cfg_condition(gates[0].decoration_cfg)
                .ok_or_else(|| StoreError::corrupt("invalid macro decoration cfg"))?;
            let decoration =
                brokk_bifrost_rust::cfg::crate_activation(request.cfg_atoms, &condition);
            if decoration != RustSelectedActivation::Unknown {
                if expansion.native_gap.is_none() {
                    // Persisted lowering has already replayed this invocation.
                    covered = true;
                } else {
                    covered = coverage.clean_syntax.contains(&(blob, root));
                    let blocked_root = contexts.get(&(blob, root)).is_some_and(|context| {
                        context.start >= expansion.start
                            && context.end <= expansion.end
                            && coverage.blocked_contexts.contains(&(blob, root))
                    });
                    if blocked_root
                        || blocked_modules
                            .get(&blob)
                            .is_some_and(|index| index.any_within(expansion.start, expansion.end))
                    {
                        covered = false;
                    }
                    for &module in modules {
                        let (containers, placed) = expansion_containers(
                            arena,
                            &lookup,
                            blob,
                            root,
                            module,
                            &contexts,
                            &names,
                            &inactive,
                            decoration,
                            cancellation,
                            &mut iteration,
                        )?;
                        let (found, complete) = items_in_containers(
                            arena,
                            &lookup,
                            blob,
                            invocation,
                            &containers,
                            &inactive,
                            decoration,
                            &constructor_facts[&blob],
                            &domains,
                            cancellation,
                            &mut iteration,
                        )?;
                        covered &= placed && complete;
                        scratch.ensure(found.len().saturating_mul(192));
                        output.extend(found);
                    }
                }
            }
        }
        if covered {
            continue;
        }
        // Keep every plausible owner, including modules written by the
        // expansion. If the placement is ambiguous, open every member of the
        // blob rather than deciding a false absence.
        let blob_members = lookup
            .members_by_blob
            .get(&blob)
            .map_or(&[][..], Vec::as_slice);
        iteration.ensure(blob_members.len().saturating_mul(128));
        let mut owners = BTreeSet::new();
        for member in blob_members {
            if cancellation.is_cancelled() {
                return Err(StoreError::cancelled("loading macro owners"));
            }
            if modules.is_none()
                || module_set
                    .as_ref()
                    .is_some_and(|m| m.contains(&member.module_path))
                || (member.start_byte >= expansion.start && member.end_byte <= expansion.end)
            {
                owners.insert((member.module_path, member.rel_path));
            }
        }
        iteration.ensure(owners.len().saturating_mul(32));
        let mut owners: Vec<_> = owners.into_iter().collect();
        owners.sort_by(|a, b| {
            (arena.string(a.0), arena.string(a.1)).cmp(&(arena.string(b.0), arena.string(b.1)))
        });
        for (module, path) in owners {
            if cancellation.is_cancelled() {
                return Err(StoreError::cancelled("loading macro inventory"));
            }
            let include_bytes = includes.get(&(blob, expansion.start)).map_or(0, |edges| {
                edges
                    .iter()
                    .map(|edge| arena.string(*edge).len() + arena.string(path).len() + 128)
                    .sum()
            });
            iteration.ensure(include_bytes);
            let resolved_include = activation == RustSelectedActivation::Active
                && includes.get(&(blob, expansion.start)).is_some_and(|edges| {
                    let source_path = std::path::Path::new(arena.string(path));
                    let Some(parent) = source_path.parent().and_then(|p| p.to_str()) else {
                        return false;
                    };
                    edges.iter().any(|edge| {
                        let Some(target) = crate::analyzer::store::rust_crates::join_relative(
                            parent,
                            arena.string(*edge),
                        ) else {
                            return false;
                        };
                        lookup
                            .include_targets
                            .get(&module)
                            .is_some_and(|paths| paths.contains(&target))
                    })
                });
            if resolved_include {
                continue;
            }
            iteration.ensure(
                4096 + expansion
                    .name
                    .map_or(0, |name| arena.string(name).len().saturating_mul(8)),
            );
            let detail = macro_inventory_detail(
                &request.crate_key,
                arena.string(module),
                expansion.name.map(|name| arena.string(name)),
                blob,
                invocation,
                gates.iter().any(|g| g.kind == MacroGateKind::Passthrough),
            );

            // The inventory can belong to a module written by the expansion,
            // while its source occurrence belongs to the enclosing invocation.
            let source_members = lookup
                .members_by_blob_path
                .get(&(blob, path))
                .map_or(&[][..], Vec::as_slice);
            let mut source_module = None;
            for (index, member) in source_members.iter().enumerate() {
                if index.is_multiple_of(1024) && cancellation.is_cancelled() {
                    return Err(StoreError::cancelled("selecting macro source owner"));
                }
                if member.start_byte <= expansion.start
                    && member.end_byte >= expansion.end
                    && super::state::module_path_prefix(
                        arena.string(member.module_path),
                        arena.string(module),
                    )
                    && source_module.is_none_or(|current| {
                        arena.string(member.module_path).len() >= arena.string(current).len()
                    })
                {
                    // max_by_key chooses the last member on equal-length ties.
                    source_module = Some(member.module_path);
                }
            }
            let source_module = source_module.unwrap_or_else(|| arena.intern_str(""));
            let gap_kind = Some(arena.intern_str("open_export_inventory"));
            let detail = Some(arena.intern_str(&detail));
            arena.reserve_gaps(1);
            arena.gaps.push(GapInputRow {
                gap_kind,
                subject: Some(module),
                detail,
                inventory_owner_module: Some(module),
                inventory_source_module: Some(source_module),
                inventory_source_path: Some(path),
                inventory_namespace: None,
                inventory_secondary_namespace: None,
                inventory_binding_name: None,
                inventory_visibility: None,
                inventory_extra: 0,
                source_gaps: Vec::new(),
            });
        }
    }
    {
        let _timing = request.timing("unlowered_inventory");
        load_unlowered_inventory(conn, request, arena, &lookup, witness, cancellation)?;
    }
    let mut by_identity = BTreeMap::new();
    for row in output {
        if cancellation.is_cancelled() {
            return Err(StoreError::cancelled("indexing macro output"));
        }
        let key = (
            row.module,
            row.namespace,
            row.name,
            row.blob,
            row.declaration,
        );
        scratch.ensure(192);
        by_identity
            .entry(key)
            .and_modify(|previous: &mut Option<MacroItem>| {
                if *previous != Some(row) {
                    *previous = None;
                }
            })
            .or_insert(Some(row));
    }
    // If the same declaration key has conflicting replay evidence, do not
    // select one row by iteration order or leave the inventory closed.
    for (&(module, _, _, blob, declaration), row) in &by_identity {
        if cancellation.is_cancelled() {
            return Err(StoreError::cancelled("loading macro inventory"));
        }
        if row.is_some() {
            continue;
        }
        let mut iteration = witness.scratch_budget();
        let paths = lookup
            .paths_by_module
            .get(&(blob, module))
            .map_or(&[][..], Vec::as_slice);
        iteration.ensure(paths.len().saturating_mul(64));
        if paths.is_empty() {
            iteration.ensure(4096);
            let detail = serde_json::json!({"subject_level":"module", "member_blob":blob,
                "declaration_id":declaration, "reason":"AmbiguousGeneratedDeclaration"})
            .to_string();
            let kind = arena.intern_str("open_export_inventory");
            let detail = arena.intern_str(&detail);
            arena.reserve_gaps(1);
            arena.gaps.push(GapInputRow {
                gap_kind: Some(kind),
                subject: Some(module),
                detail: Some(detail),
                inventory_owner_module: Some(module),
                inventory_source_module: Some(module),
                inventory_source_path: None,
                inventory_namespace: None,
                inventory_secondary_namespace: None,
                inventory_binding_name: None,
                inventory_visibility: None,
                inventory_extra: 0,
                source_gaps: Vec::new(),
            });
        } else {
            for &path in paths {
                if cancellation.is_cancelled() {
                    return Err(StoreError::cancelled("loading macro inventory"));
                }
                iteration.ensure(4096);
                let detail = serde_json::json!({"subject_level":"module", "member_blob":blob,
                    "declaration_id":declaration, "reason":"AmbiguousGeneratedDeclaration"})
                .to_string();
                let kind = arena.intern_str("open_export_inventory");
                let detail = arena.intern_str(&detail);
                arena.reserve_gaps(1);
                arena.gaps.push(GapInputRow {
                    gap_kind: Some(kind),
                    subject: Some(module),
                    detail: Some(detail),
                    inventory_owner_module: Some(module),
                    inventory_source_module: Some(module),
                    inventory_source_path: Some(path),
                    inventory_namespace: None,
                    inventory_secondary_namespace: None,
                    inventory_binding_name: None,
                    inventory_visibility: None,
                    inventory_extra: 0,
                    source_gaps: Vec::new(),
                });
            }
        }
    }
    scratch.ensure(by_identity.len().saturating_mul(128));
    let mut ordered: Vec<_> = by_identity.into_values().flatten().collect();
    ordered.sort_by(|a, b| {
        (
            arena.string(a.module),
            arena.string(a.namespace),
            arena.string(a.name),
            a.blob,
            a.declaration,
            a.invocation,
        )
            .cmp(&(
                arena.string(b.module),
                arena.string(b.namespace),
                arena.string(b.name),
                b.blob,
                b.declaration,
                b.invocation,
            ))
    });
    for row in ordered {
        if cancellation.is_cancelled() {
            return Err(StoreError::cancelled("publishing macro output"));
        }
        extra_row(
            arena,
            relation,
            [
                Cell::Text(row.module),
                Cell::Text(row.namespace),
                Cell::Text(row.name),
                Cell::Text(row.visibility),
                row.restricted_path.map_or(Cell::Null, Cell::Text),
                Cell::Int(row.blob),
                Cell::Int(row.invocation),
                Cell::Int(row.declaration),
                Cell::Int(i64::from(row.module_item)),
            ],
        );
    }
    Ok(())
}

/// Open inventory for active declarations withheld from native lowering and
/// for body-local exported macros with no native name.
fn load_unlowered_inventory(
    conn: &Connection,
    request: &super::input::LoaderRequest<'_>,
    arena: &mut SolverArena,
    lookup: &MacroLookup,
    witness: &mut MainReadTracker,
    cancellation: &crate::CancellationToken,
) -> Result<()> {
    use super::arena::GapInputRow;
    if cancellation.is_cancelled() {
        return Err(StoreError::cancelled("loading unlowered inventory"));
    }
    use brokk_bifrost_core::analyzer::rust_facts::decode_rust_cfg_condition;
    use brokk_bifrost_rust::selected_context::RustSelectedActivation;
    let mut scratch = witness.scratch_budget();
    let mut query = conn.prepare_cached(NATIVE_UNLOWERED_DECLARATIONS_SQL)?;
    scratch.ensure(lookup.members_by_blob.len().saturating_mul(128));
    let mut blobs = BTreeSet::new();
    for (index, &blob) in lookup.members_by_blob.keys().enumerate() {
        if index.is_multiple_of(1024) && cancellation.is_cancelled() {
            return Err(StoreError::cancelled("indexing unlowered inventory blobs"));
        }
        blobs.insert(blob);
    }
    for &blob in &blobs {
        if cancellation.is_cancelled() {
            return Err(StoreError::cancelled("loading unlowered inventory"));
        }
        for relation in [
            "main.source_declarations",
            "main.source_rust_declaration_properties",
            "main.source_native_declaration_bridges",
            "main.resolution_semantic_sites",
            "main.source_rust_item_macro_expansions",
        ] {
            witness.record(blob, relation);
        }
    }
    scratch.ensure(blobs.len().saturating_mul(32));
    let selected = serde_json::to_string(&blobs).expect("blob ids serialize");
    let mut bridges = HashSet::new();
    let mut bridge_query = conn.prepare_cached(NATIVE_UNLOWERED_BRIDGES_SQL)?;
    let mut rows = bridge_query.query([&selected])?;
    while let Some(row) = rows.next()? {
        if cancellation.is_cancelled() {
            return Err(StoreError::cancelled("loading declaration bridges"));
        }
        scratch.ensure(128);
        bridges.insert((row.get::<_, i64>(0)?, row.get::<_, i64>(1)?));
    }
    let root = arena.intern_str("crate");
    let macro_ns = arena.intern_str("macro");
    for blob in blobs {
        if cancellation.is_cancelled() {
            return Err(StoreError::cancelled("loading unlowered inventory"));
        }
        let mut rows = query.query([blob])?;
        while let Some(row) = rows.next()? {
            let mut iteration = witness.scratch_budget();
            if cancellation.is_cancelled() {
                return Err(StoreError::cancelled("loading unlowered inventory"));
            }
            let id: i64 = row.get(0)?;
            let start: i64 = row.get(1)?;
            let end: i64 = row.get(2)?;
            let generated: Option<i64> = row.get(3)?;
            let exported: Option<i64> = row.get(4)?;
            let boundary: Option<i64> = row.get(5)?;
            let cfg = row
                .get_ref(6)?
                .as_str_or_null()
                .map_err(|e| StoreError::corrupt(e.to_string()))?;
            iteration.ensure(cfg.map_or(0, |cfg| cfg.len().saturating_mul(20)));
            let bridged = bridges.contains(&(blob, id));
            let in_macro = lookup
                .expansions
                .get(&blob)
                .is_some_and(|index| index.any_covering(start, end));
            if exported == Some(1) && boundary.is_some_and(|b| b != 0) {
                let activation = cfg
                    .and_then(decode_rust_cfg_condition)
                    .map(|c| brokk_bifrost_rust::cfg::crate_activation(request.cfg_atoms, &c))
                    .unwrap_or(RustSelectedActivation::Unknown);
                if activation != RustSelectedActivation::Inactive {
                    let modules =
                        containing_modules(lookup, &mut iteration, blob, start, end, cancellation)?;
                    let mut sources = Vec::new();
                    if let Some(modules) = &modules {
                        for &module in modules {
                            if cancellation.is_cancelled() {
                                return Err(StoreError::cancelled("loading unlowered inventory"));
                            }
                            let members = lookup
                                .members_by_blob_module
                                .get(&(blob, module))
                                .map_or(&[][..], Vec::as_slice);
                            iteration.ensure(members.len().saturating_mul(128));
                            sources.extend_from_slice(members);
                        }
                    } else {
                        let members = lookup
                            .members_by_blob
                            .get(&blob)
                            .map_or(&[][..], Vec::as_slice);
                        iteration.ensure(members.len().saturating_mul(128));
                        sources.extend_from_slice(members);
                    }
                    sources.sort_by(|a, b| {
                        (arena.string(a.module_path), arena.string(a.rel_path))
                            .cmp(&(arena.string(b.module_path), arena.string(b.rel_path)))
                    });
                    for (index, member) in sources.into_iter().enumerate() {
                        if cancellation.is_cancelled() {
                            return Err(StoreError::cancelled("loading unlowered inventory"));
                        }
                        iteration.ensure(4096);
                        let detail = serde_json::json!({"subject_level":"binding","namespace":"macro","member_blob":blob,
                            "declaration_id":id,"reason":"UnloweredDeclaration"}).to_string();

                        let kind = arena.intern_str("open_export_inventory");
                        let detail = arena.intern_str(&detail);
                        arena.reserve_gaps(1);
                        arena.gaps.push(GapInputRow {
                            gap_kind: Some(kind),
                            subject: Some(root),
                            detail: Some(detail),
                            inventory_owner_module: Some(root),
                            inventory_source_module: Some(member.module_path),
                            inventory_source_path: Some(member.rel_path),
                            inventory_namespace: Some(macro_ns),
                            inventory_secondary_namespace: None,
                            inventory_binding_name: None,
                            inventory_visibility: None,
                            inventory_extra: i64::from(index > 0),
                            source_gaps: Vec::new(),
                        });
                    }
                }
            }
            let declarations = lookup
                .declarations
                .get(&(blob, id))
                .map_or(&[][..], Vec::as_slice);
            if declarations.iter().any(|d| d.declaration_kind.is_none()) {
                return Err(StoreError::corrupt("Rust declaration missing kind"));
            }
            if in_macro {
                continue;
            }
            iteration.ensure(declarations.len().saturating_mul(128));
            let declarations: Vec<_> = declarations
                .iter()
                .copied()
                .filter(|d| {
                    d.activation == 1
                        && (d.nearest_declaration_boundary.is_none()
                            || d.nearest_declaration_boundary == Some(0))
                        && (d.nearest_declaration_boundary.is_none()
                            || (!bridged
                                && d.declaration_kind
                                    .is_some_and(|kind| !matches!(kind, 8 | 9 | 14))))
                })
                .collect();
            for declaration in declarations {
                if cancellation.is_cancelled() {
                    return Err(StoreError::cancelled("loading unlowered inventory"));
                }
                let paths = lookup
                    .paths_by_scope
                    .get(&(
                        blob,
                        declaration.module_path,
                        declaration.module_scope_ordinal,
                    ))
                    .map_or(&[][..], Vec::as_slice);
                iteration.ensure(paths.len().saturating_mul(64));
                iteration.ensure(paths.len().saturating_add(1).saturating_mul(16));
                let paths: Vec<_> = if paths.is_empty() {
                    vec![None]
                } else {
                    paths.iter().copied().map(Some).collect()
                };
                for (index, path) in paths.into_iter().enumerate() {
                    if cancellation.is_cancelled() {
                        return Err(StoreError::cancelled("loading unlowered inventory"));
                    }
                    iteration.ensure(4096);
                    let detail = serde_json::json!({"subject_level":"module","member_blob":blob,"declaration_id":id,
                        "reason":if generated == Some(1) {"GeneratedItemSurface"} else {"UnloweredDeclaration"}}).to_string();

                    let kind = arena.intern_str("open_export_inventory");
                    let detail = arena.intern_str(&detail);
                    arena.reserve_gaps(1);
                    arena.gaps.push(GapInputRow {
                        gap_kind: Some(kind),
                        subject: Some(declaration.module_path),
                        detail: Some(detail),
                        inventory_owner_module: Some(declaration.module_path),
                        inventory_source_module: Some(declaration.module_path),
                        inventory_source_path: path,
                        inventory_namespace: None,
                        inventory_secondary_namespace: None,
                        inventory_binding_name: None,
                        inventory_visibility: None,
                        inventory_extra: i64::from(index > 0),
                        source_gaps: Vec::new(),
                    });
                }
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocked_context_query_matches_original() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch("CREATE TABLE source_rust_item_macro_expansions(blob_id INTEGER, context_occurrence_id INTEGER);
            CREATE TABLE source_rust_item_import_contexts(blob_id INTEGER, context_occurrence_id INTEGER);
            CREATE TABLE source_rust_macro_definitions(blob_id INTEGER NOT NULL, declaration_id INTEGER NOT NULL, context_occurrence_id INTEGER, PRIMARY KEY(blob_id,declaration_id)) WITHOUT ROWID;
            CREATE INDEX context_index ON source_rust_macro_definitions(context_occurrence_id,blob_id);
            INSERT INTO source_rust_item_macro_expansions VALUES(9,5),(9,7),(10,99);
            INSERT INTO source_rust_item_import_contexts VALUES(9,5),(9,8);").unwrap();
        for i in 0..128_i64 {
            conn.execute(
                "INSERT INTO source_rust_macro_definitions VALUES(9,?1,?2)",
                [i, i % 9],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO source_rust_macro_definitions VALUES(10,?1,?2)",
                [i, i + 100],
            )
            .unwrap();
        }
        conn.execute(
            "INSERT INTO source_rust_macro_definitions VALUES(9,128,NULL)",
            [],
        )
        .unwrap();
        let original = "SELECT context_occurrence_id FROM main.source_rust_item_macro_expansions WHERE blob_id=?1
            UNION SELECT context_occurrence_id FROM main.source_rust_item_import_contexts WHERE blob_id=?1
            UNION SELECT context_occurrence_id FROM main.source_rust_macro_definitions WHERE blob_id=?1 AND context_occurrence_id IS NOT NULL";
        let read = |sql| -> Vec<i64> {
            conn.prepare(sql)
                .unwrap()
                .query_map([9], |row| row.get(0))
                .unwrap()
                .map(|r| r.unwrap())
                .collect()
        };
        let expected = read(original);
        assert_eq!(expected, (0..9).collect::<Vec<_>>());
        assert_eq!(read(NATIVE_MACRO_BLOCKED_CONTEXTS_SQL), expected);
    }

    use brokk_bifrost_core::retention_budget::RetentionBudget;

    /// Exercise the real summary publisher with a nested inventory, the form
    /// emitted when a lookup is blocked by an open macro invocation.
    fn assert_inventory_publishes(detail: &str, expected_name: &str, coordinate: i64) {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch("CREATE TABLE resolution_unit_summaries(summary_id INTEGER,unit_key BLOB);
            CREATE TABLE resolution_unit_summary_members(summary_id INTEGER,member_ordinal INTEGER,blob_id INTEGER);
            CREATE TABLE resolution_unit_summary_placements(summary_id INTEGER,member_ordinal INTEGER,container_path TEXT);
            CREATE TABLE rust_resolution_unit_summary_gaps(summary_id INTEGER,gap_kind TEXT,subject TEXT,detail BLOB);
            CREATE TABLE rust_resolution_unit_summary_gap_references(
              summary_id INTEGER,gap_kind TEXT,subject TEXT,evidence_ordinal INTEGER,ref_role TEXT,ref_ordinal INTEGER,ref_form TEXT,
              member_ordinal INTEGER,coordinate_kind TEXT,coordinate INTEGER,unit_key BLOB NOT NULL,module_path TEXT NOT NULL,
              kind TEXT NOT NULL,namespace TEXT NOT NULL,name TEXT NOT NULL,origin TEXT NOT NULL,macro_name TEXT NOT NULL,
              reason TEXT NOT NULL,replay_covered INTEGER NOT NULL,decided INTEGER NOT NULL,occurrences INTEGER,
              CHECK(ref_form <> 'local' OR (member_ordinal IS NOT NULL AND coordinate IS NOT NULL AND occurrences IS NOT NULL)));
            INSERT INTO resolution_unit_summaries VALUES(1,unhex(replace(printf('%064d',0),'0','A')));
            INSERT INTO resolution_unit_summary_members VALUES(1,0,9);
            INSERT INTO resolution_unit_summary_placements VALUES(1,0,'crate');").unwrap();
        let inventory: serde_json::Value = serde_json::from_str(detail).unwrap();
        let gap = serde_json::json!({"evidence":[{"inventory":inventory}]}).to_string();
        conn.execute("INSERT INTO rust_resolution_unit_summary_gaps VALUES(1,'unknown_activation','crate',jsonb(?1))", [&gap]).unwrap();
        conn.execute(include_str!("../rust_unit_summary_gap_references.sql"), [1])
            .unwrap();
        let row: (String, i64, i64, Vec<u8>, String, String, String, String, String) = conn.query_row(
            "SELECT ref_form,member_ordinal,coordinate,unit_key,module_path,kind,namespace,name,origin FROM rust_resolution_unit_summary_gap_references", [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?, r.get(6)?, r.get(7)?, r.get(8)?))).unwrap();
        assert_eq!(
            row,
            (
                "local".into(),
                0,
                coordinate,
                vec![0xaa; 32],
                "crate".into(),
                "macro_invocation".into(),
                "macro".into(),
                expected_name.into(),
                "invocation".into()
            )
        );
    }

    #[test]
    fn context_items_are_deduplicated_and_sorted() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch("CREATE TABLE source_rust_callable_items(blob_id INTEGER, context_occurrence_id INTEGER, declaration_id INTEGER);
            CREATE TABLE source_rust_value_items(blob_id INTEGER, context_occurrence_id INTEGER, declaration_id INTEGER);
            CREATE TABLE source_rust_alias_items(blob_id INTEGER, context_occurrence_id INTEGER, declaration_id INTEGER);
            CREATE TABLE source_rust_item_contexts(blob_id INTEGER, parent_occurrence_id INTEGER, owner_declaration_id INTEGER, context_kind INTEGER);
            INSERT INTO source_rust_callable_items VALUES (1, 3, 9), (1, 3, 2);
            INSERT INTO source_rust_value_items VALUES (1, 3, 9);
            INSERT INTO source_rust_alias_items VALUES (1, 4, 7);
            INSERT INTO source_rust_item_contexts VALUES (1, 3, 5, 1), (1, 3, 8, 3);").unwrap();
        for i in 0..128_i64 {
            conn.execute(
                "INSERT INTO source_rust_item_contexts VALUES(1,?1,?2,1),(2,?1,?2,1)",
                [i, i + 100],
            )
            .unwrap();
        }
        conn.execute_batch("INSERT INTO source_rust_item_contexts VALUES(1,NULL,200,1),(1,3,9,1);")
            .unwrap();
        let original = "SELECT context_occurrence_id, declaration_id FROM main.source_rust_callable_items WHERE blob_id=?1
         UNION SELECT context_occurrence_id, declaration_id FROM main.source_rust_value_items WHERE blob_id=?1
         UNION SELECT context_occurrence_id, declaration_id FROM main.source_rust_alias_items WHERE blob_id=?1
         UNION SELECT parent_occurrence_id, owner_declaration_id FROM main.source_rust_item_contexts
           WHERE blob_id=?1 AND context_kind IN (1,2,4,7) AND parent_occurrence_id IS NOT NULL";
        let read = |sql| -> Vec<(i64, i64)> {
            conn.prepare(sql)
                .unwrap()
                .query_map([1], |r| Ok((r.get(0)?, r.get(1)?)))
                .unwrap()
                .map(|r| r.unwrap())
                .collect()
        };
        let expected = read(original);
        assert_eq!(expected.len(), 132);
        assert_eq!(read(NATIVE_MACRO_CONTEXT_ITEMS_SQL), expected);
        conn.execute_batch("DELETE FROM source_rust_item_contexts WHERE owner_declaration_id>=100 OR blob_id=2 OR parent_occurrence_id IS NULL OR owner_declaration_id=9;").unwrap();
        let owner = RetentionBudget::for_test_capacity(1024 * 1024);
        let mut tracker = MainReadTracker::new(&owner);
        let mut scratch = tracker.scratch_budget();
        let items = load_context_items(
            &conn,
            &BTreeSet::from([1]),
            &mut tracker,
            &crate::CancellationToken::default(),
            &mut scratch,
        )
        .unwrap();
        assert_eq!(
            items
                .into_iter()
                .map(|i| (i.context, i.declaration))
                .collect::<Vec<_>>(),
            vec![(3, 2), (3, 5), (3, 9), (4, 7)]
        );
        let with_scratch = owner.accounted_bytes();
        drop(scratch);
        assert!(
            with_scratch > owner.accounted_bytes(),
            "temporary index charge must be released"
        );
    }
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#17224: macro inventory scans must be bounded by the owning blob"
    )]
    fn macro_member_indexes_preserve_order_and_bound_iteration_charge() {
        let owner = RetentionBudget::for_test_capacity(16 * 1024 * 1024);
        let mut arena = SolverArena::new(&owner);
        let wanted = arena.intern_blob(1);
        let other = arena.intern_blob(2);
        let module = arena.intern_str("crate");
        let path = arena.intern_str("src/lib.rs");
        let placement = arena.intern_str("file");
        let member = |blob_id, start_byte| MemberRow {
            module_path: module,
            blob_id,
            scope_ordinal: 0,
            rel_path: path,
            placement,
            parent_module_path: None,
            start_byte,
            end_byte: 100,
        };
        arena.members.push(member(wanted, 7));
        for index in 0..2048 {
            arena.members.push(member(other, index));
        }
        arena.members.push(member(wanted, 9));
        let mut scratch = ArenaBudget::new(&owner);
        let mut build = ArenaBudget::new(&owner);
        let lookup = MacroLookup::new(
            &arena,
            &BTreeSet::new(),
            &BTreeMap::new(),
            &BTreeMap::new(),
            &crate::CancellationToken::default(),
            &mut scratch,
            &mut build,
        )
        .unwrap();
        let relevant = &lookup.members_by_blob[&1];
        assert_eq!(
            relevant.iter().map(|m| m.start_byte).collect::<Vec<_>>(),
            [7, 9]
        );
        assert_eq!(lookup.members_by_blob_path[&(1, path)], *relevant);
        assert_eq!(lookup.members_by_blob_module[&(1, module)], *relevant);
        let mut iteration = ArenaBudget::new(&owner);
        iteration.ensure(relevant.len().saturating_mul(128));
        assert!(
            iteration.accounted_bytes() <= super::super::arena::CHARGE_CHUNK_BYTES as u64,
            "iteration charge must not scale with the 2048 unrelated placements"
        );
    }

    #[test]
    fn scope_placement_fails_closed_on_overlapping_scopes() {
        use super::super::arena::{MemberRow, ScopeRow};
        let owner = RetentionBudget::for_test_capacity(1024 * 1024);
        let mut arena = SolverArena::new(&owner);
        let tracker = MainReadTracker::new(&owner);
        let mut scratch = tracker.scratch_budget();
        let blob = arena.intern_blob(1);
        let path = arena.intern_str("crate::inner");
        let file = arena.intern_str("src/lib.rs");
        let placement = arena.intern_str("inline");
        arena.members.push(MemberRow {
            module_path: path,
            blob_id: blob,
            scope_ordinal: 1,
            rel_path: file,
            placement,
            parent_module_path: None,
            start_byte: 10,
            end_byte: 90,
        });
        arena.scopes.push(ScopeRow {
            blob_id: blob,
            scope_ordinal: 1,
            start_byte: 10,
            end_byte: 90,
        });
        let mut build_budget = ArenaBudget::new(&owner);
        let lookup = MacroLookup::new(
            &arena,
            &BTreeSet::new(),
            &BTreeMap::new(),
            &BTreeMap::new(),
            &crate::CancellationToken::default(),
            &mut scratch,
            &mut build_budget,
        )
        .unwrap();
        assert_eq!(
            containing_modules(
                &lookup,
                &mut scratch,
                1,
                30,
                40,
                &crate::CancellationToken::default()
            )
            .unwrap(),
            Some(vec![path])
        );
        arena.scopes.push(ScopeRow {
            blob_id: blob,
            scope_ordinal: 2,
            start_byte: 20,
            end_byte: 100,
        });
        let mut build_budget = ArenaBudget::new(&owner);
        let lookup = MacroLookup::new(
            &arena,
            &BTreeSet::new(),
            &BTreeMap::new(),
            &BTreeMap::new(),
            &crate::CancellationToken::default(),
            &mut scratch,
            &mut build_budget,
        )
        .unwrap();
        assert_eq!(
            containing_modules(
                &lookup,
                &mut scratch,
                1,
                30,
                40,
                &crate::CancellationToken::default()
            )
            .unwrap(),
            None
        );
        let cancelled = crate::CancellationToken::default();
        cancelled.cancel();
        assert!(
            containing_modules(&lookup, &mut scratch, 1, 30, 40, &cancelled)
                .unwrap_err()
                .is_cancelled()
        );
    }
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#15657: a macro item without a code unit must leave its invocation uncovered"
    )]
    fn active_item_is_emitted_and_unknown_or_missing_is_open() {
        use super::super::arena::SourceDeclarationRow;
        use super::super::loader::VisibilityDomains;
        use brokk_bifrost_rust::selected_context::RustSelectedActivation as Activation;
        let owner = RetentionBudget::for_test_capacity(1024 * 1024);
        let mut arena = SolverArena::new(&owner);
        let blob = arena.intern_blob(9);
        let module = arena.intern_str("crate");
        let visibility = arena.intern_str("public");
        let cfg = arena.intern_str("always");
        let name = arena.intern_str("f");
        arena.source_declarations.push(SourceDeclarationRow {
            module_path: module,
            blob_id: blob,
            module_scope_ordinal: 0,
            declaration_id: 7,
            visibility,
            cfg_condition: cfg,
            activation: 1,
            declaration_kind: Some(6),
            macro_exported: Some(false),
            nearest_declaration_boundary: Some(0),
            identifier: name,
        });
        let tracker = MainReadTracker::new(&owner);
        let mut scratch = tracker.scratch_budget();
        let domains = VisibilityDomains::new(&mut arena, &tracker);
        let containers = BTreeSet::from([(1, module)]);
        let items = BTreeSet::from([ContextItem {
            blob: 9,
            context: 1,
            declaration: 7,
        }]);
        let cancel = crate::CancellationToken::default();
        let mut build_budget = ArenaBudget::new(&owner);
        let lookup = MacroLookup::new(
            &arena,
            &items,
            &BTreeMap::new(),
            &BTreeMap::new(),
            &cancel,
            &mut scratch,
            &mut build_budget,
        )
        .unwrap();
        let (rows, complete) = items_in_containers(
            &mut arena,
            &lookup,
            9,
            2,
            &containers,
            &BTreeSet::new(),
            Activation::Active,
            &BTreeMap::new(),
            &domains,
            &cancel,
            &mut scratch,
        )
        .unwrap();
        assert!(complete);
        assert_eq!(rows.len(), 1);
        assert_eq!(arena.string(rows.first().unwrap().namespace), "value");
        let (rows, complete) = items_in_containers(
            &mut arena,
            &lookup,
            9,
            2,
            &containers,
            &BTreeSet::new(),
            Activation::Unknown,
            &BTreeMap::new(),
            &domains,
            &cancel,
            &mut scratch,
        )
        .unwrap();
        assert!(!complete && rows.is_empty());
        let missing = BTreeSet::from([ContextItem {
            blob: 9,
            context: 1,
            declaration: 8,
        }]);
        let mut build_budget = ArenaBudget::new(&owner);
        let missing_lookup = MacroLookup::new(
            &arena,
            &missing,
            &BTreeMap::new(),
            &BTreeMap::new(),
            &cancel,
            &mut scratch,
            &mut build_budget,
        )
        .unwrap();
        let (rows, complete) = items_in_containers(
            &mut arena,
            &missing_lookup,
            9,
            2,
            &containers,
            &BTreeSet::new(),
            Activation::Active,
            &BTreeMap::new(),
            &domains,
            &cancel,
            &mut scratch,
        )
        .unwrap();
        assert!(!complete && rows.is_empty());
        // Keep both invocations in the same indexed source: the named item is
        // covered, while the item without a declaration unit remains open.
        let both = BTreeSet::from([
            ContextItem {
                blob: 9,
                context: 1,
                declaration: 7,
            },
            ContextItem {
                blob: 9,
                context: 2,
                declaration: 8,
            },
        ]);
        let mut combined_budget = ArenaBudget::new(&owner);
        let combined = MacroLookup::new(
            &arena,
            &both,
            &BTreeMap::new(),
            &BTreeMap::new(),
            &cancel,
            &mut scratch,
            &mut combined_budget,
        )
        .unwrap();
        let (named, named_complete) = items_in_containers(
            &mut arena,
            &combined,
            9,
            7,
            &BTreeSet::from([(1, module)]),
            &BTreeSet::new(),
            Activation::Active,
            &BTreeMap::new(),
            &domains,
            &cancel,
            &mut scratch,
        )
        .unwrap();
        let (unnamed, unnamed_complete) = items_in_containers(
            &mut arena,
            &combined,
            9,
            8,
            &BTreeSet::from([(2, module)]),
            &BTreeSet::new(),
            Activation::Active,
            &BTreeMap::new(),
            &domains,
            &cancel,
            &mut scratch,
        )
        .unwrap();
        assert!(named_complete && named.len() == 1);
        assert!(!unnamed_complete && unnamed.is_empty());
        let (rows, complete) = items_in_containers(
            &mut arena,
            &missing_lookup,
            9,
            2,
            &containers,
            &BTreeSet::from([(9, 8)]),
            Activation::Active,
            &BTreeMap::new(),
            &domains,
            &cancel,
            &mut scratch,
        )
        .unwrap();
        assert!(
            complete && rows.is_empty(),
            "definitely inactive missing item is covered"
        );
        let (rows, complete) = items_in_containers(
            &mut arena,
            &missing_lookup,
            9,
            2,
            &containers,
            &BTreeSet::new(),
            Activation::Inactive,
            &BTreeMap::new(),
            &domains,
            &cancel,
            &mut scratch,
        )
        .unwrap();
        assert!(
            complete && rows.is_empty(),
            "inactive decoration excludes the item"
        );
    }

    #[test]
    fn external_macro_module_does_not_require_an_inline_placement() {
        use super::super::arena::SourceDeclarationRow;
        use brokk_bifrost_rust::selected_context::RustSelectedActivation as Activation;
        let owner = RetentionBudget::for_test_capacity(1024 * 1024);
        let mut arena = SolverArena::new(&owner);
        let blob = arena.intern_blob(9);
        let module = arena.intern_str("crate");
        let name = arena.intern_str("external");
        let visibility = arena.intern_str("public");
        let cfg = arena.intern_str("always");
        arena.source_declarations.push(SourceDeclarationRow {
            module_path: module,
            blob_id: blob,
            module_scope_ordinal: 0,
            declaration_id: 7,
            visibility,
            cfg_condition: cfg,
            activation: 1,
            declaration_kind: Some(5),
            macro_exported: Some(false),
            nearest_declaration_boundary: Some(0),
            identifier: name,
        });
        let contexts = BTreeMap::from([
            (
                (9, 1),
                ItemContext {
                    parent: None,
                    owner: None,
                    kind: 0,
                    start: 0,
                    end: 100,
                },
            ),
            (
                (9, 2),
                ItemContext {
                    parent: Some(1),
                    owner: Some(7),
                    kind: 1,
                    start: 10,
                    end: 30,
                },
            ),
        ]);
        let names = BTreeMap::from([((9, 7), name)]);
        let tracker = MainReadTracker::new(&owner);
        let mut scratch = tracker.scratch_budget();
        let cancel = crate::CancellationToken::default();
        let mut build_budget = ArenaBudget::new(&owner);
        let lookup = MacroLookup::new(
            &arena,
            &BTreeSet::new(),
            &contexts,
            &BTreeMap::new(),
            &cancel,
            &mut scratch,
            &mut build_budget,
        )
        .unwrap();
        let (containers, complete) = expansion_containers(
            &mut arena,
            &lookup,
            9,
            1,
            module,
            &contexts,
            &names,
            &BTreeSet::new(),
            Activation::Active,
            &cancel,
            &mut scratch,
        )
        .unwrap();
        assert!(complete);
        assert_eq!(containers, BTreeSet::from([(1, module)]));
        arena.source_declarations.clear();
        let mut build_budget = ArenaBudget::new(&owner);
        let lookup = MacroLookup::new(
            &arena,
            &BTreeSet::new(),
            &contexts,
            &BTreeMap::new(),
            &cancel,
            &mut scratch,
            &mut build_budget,
        )
        .unwrap();
        let (_, complete) = expansion_containers(
            &mut arena,
            &lookup,
            9,
            1,
            module,
            &contexts,
            &names,
            &BTreeSet::new(),
            Activation::Active,
            &cancel,
            &mut scratch,
        )
        .unwrap();
        assert!(!complete, "missing active declaration remains open");
        let (_, complete) = expansion_containers(
            &mut arena,
            &lookup,
            9,
            1,
            module,
            &contexts,
            &names,
            &BTreeSet::from([(9, 7)]),
            Activation::Active,
            &cancel,
            &mut scratch,
        )
        .unwrap();
        assert!(complete, "proven inactive declaration needs no placement");
    }

    #[test]
    fn missing_macro_items_use_structured_cfg_and_keep_unknown_open() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            r#"CREATE TABLE source_rust_declaration_properties(
            blob_id INTEGER, declaration_id INTEGER, cfg_condition TEXT);
            INSERT INTO source_rust_declaration_properties VALUES
                (9,7,'atom feature = "extra"'),(9,8,'unknown');"#,
        )
        .unwrap();
        let items = BTreeSet::from([
            ContextItem {
                blob: 9,
                context: 1,
                declaration: 7,
            },
            ContextItem {
                blob: 9,
                context: 1,
                declaration: 8,
            },
            ContextItem {
                blob: 9,
                context: 1,
                declaration: 10,
            },
        ]);
        let owner = RetentionBudget::for_test_capacity(1024 * 1024);
        let mut tracker = MainReadTracker::new(&owner);
        let mut scratch = tracker.scratch_budget();
        let token = crate::CancellationToken::default();
        let inactive = inactive_context_items(
            &conn,
            &items,
            &BTreeSet::from([9]),
            &BTreeSet::new(),
            &mut tracker,
            &token,
            &mut scratch,
        )
        .unwrap();
        assert_eq!(inactive, BTreeSet::from([(9, 7)]));
        let atoms = BTreeSet::from(["feature = \"extra\"".to_owned()]);
        assert!(
            inactive_context_items(
                &conn,
                &items,
                &BTreeSet::from([9]),
                &atoms,
                &mut tracker,
                &token,
                &mut scratch
            )
            .unwrap()
            .is_empty()
        );
    }

    #[test]
    fn direct_reader_keeps_unknown_open_and_records_reads() {
        use super::super::arena::{ExtraInputCell, MemberRow, SourceDeclarationRow};
        use super::super::input::{LoaderRequest, MacroGate, MacroGateKind};
        use crate::analyzer::store::{GenerationId, WorkspaceId, WorkspaceSnapshotId};
        let conn = Connection::open_in_memory().unwrap();
        // The other tables are minimal reader fixtures, not a full FK graph.
        conn.execute_batch("PRAGMA foreign_keys=OFF").unwrap();
        // Keep the loader's indexed table identical to the production schema.
        let schema = include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../bifrost-core/migrations/cache/current-schema.sql"
        ));
        let (_, table) = schema
            .split_once("CREATE TABLE \"rust_include_edges\"(")
            .unwrap();
        let (columns, _) = table.split_once(" WITHOUT ROWID, STRICT;").unwrap();
        conn.execute_batch(&format!(
            "CREATE TABLE \"rust_include_edges\"({columns} WITHOUT ROWID, STRICT;"
        ))
        .unwrap();
        conn.execute_batch("CREATE TABLE blobs(id INTEGER,blob_oid TEXT,lang TEXT,parse_variant BLOB);
          INSERT INTO blobs VALUES(9,'oid','rust',x'00');
          CREATE TABLE source_rust_callable_items(blob_id INTEGER,context_occurrence_id INTEGER,declaration_id INTEGER);
          CREATE TABLE source_rust_value_items(blob_id INTEGER,context_occurrence_id INTEGER,declaration_id INTEGER);
          CREATE TABLE source_rust_alias_items(blob_id INTEGER,context_occurrence_id INTEGER,declaration_id INTEGER);
          CREATE TABLE source_rust_item_contexts(blob_id INTEGER,occurrence_id INTEGER,parent_occurrence_id INTEGER,owner_declaration_id INTEGER,context_kind INTEGER,start_byte INTEGER,end_byte INTEGER);
          CREATE TABLE source_rust_item_macro_expansions(blob_id INTEGER,invocation_occurrence_id INTEGER,context_occurrence_id INTEGER,root_occurrence_id INTEGER,expansion_kind INTEGER,source_position INTEGER,invocation_start_byte INTEGER,invocation_end_byte INTEGER);
          CREATE TABLE source_rust_macro_inputs(blob_id INTEGER,invocation_occurrence_id INTEGER,native_gap_site INTEGER,cfg_condition TEXT,macro_name TEXT);
          CREATE TABLE source_rust_macro_invocations(blob_id INTEGER,occurrence_id INTEGER,macro_name TEXT);
          CREATE TABLE source_rust_module_declarations(blob_id INTEGER,declaration_id INTEGER,module_name TEXT);
          CREATE TABLE resolution_gap_reasons(blob_id INTEGER,site INTEGER,origin INTEGER);
          CREATE TABLE source_rust_item_import_contexts(blob_id INTEGER,context_occurrence_id INTEGER);
          CREATE TABLE source_rust_macro_definitions(blob_id INTEGER,context_occurrence_id INTEGER);
          CREATE TABLE source_rust_item_syntax(blob_id INTEGER,occurrence_id INTEGER,has_error INTEGER);
          CREATE TABLE source_rust_declaration_properties(blob_id INTEGER,declaration_id INTEGER,constructor_non_exhaustive INTEGER,generated_surface INTEGER,macro_exported INTEGER,nearest_declaration_boundary INTEGER,cfg_condition TEXT);
          CREATE TABLE source_rust_constructor_fields(blob_id INTEGER,declaration_id INTEGER,visibility TEXT);
          CREATE TABLE source_declarations(blob_id INTEGER,declaration_id INTEGER,start_byte INTEGER,end_byte INTEGER);
          CREATE TABLE source_native_declaration_bridges(blob_id INTEGER,declaration_id INTEGER,source_site INTEGER);
          CREATE TABLE resolution_semantic_sites(blob_id INTEGER,source_site INTEGER,semantic_role TEXT);
          INSERT INTO source_rust_item_contexts VALUES(9,1,NULL,NULL,0,0,100),(9,2,1,NULL,5,10,50);
          INSERT INTO source_rust_callable_items VALUES(9,2,7);
          INSERT INTO source_rust_item_syntax VALUES(9,2,0);
          INSERT INTO source_rust_item_macro_expansions VALUES(9,3,1,2,0,0,10,50);
          INSERT INTO source_rust_macro_inputs VALUES(9,3,1,'always','m');
          INSERT INTO source_rust_macro_invocations VALUES(9,3,'m');
          INSERT INTO source_declarations VALUES(9,7,15,30);
          INSERT INTO source_rust_declaration_properties VALUES(9,7,NULL,0,0,0,'always');").unwrap();
        let owner = RetentionBudget::for_test_capacity(1024 * 1024);
        let mut arena = SolverArena::new(&owner);
        let blob = arena.intern_blob(9);
        let module = arena.intern_str("crate");
        let path = arena.intern_str("lib.rs");
        let placement = arena.intern_str("file");
        arena.members.push(MemberRow {
            module_path: module,
            blob_id: blob,
            scope_ordinal: 0,
            rel_path: path,
            placement,
            parent_module_path: None,
            start_byte: 0,
            end_byte: 100,
        });
        let visibility = arena.intern_str("public");
        let cfg = arena.intern_str("always");
        let name = arena.intern_str("f");
        arena.source_declarations.push(SourceDeclarationRow {
            module_path: module,
            blob_id: blob,
            module_scope_ordinal: 0,
            declaration_id: 7,
            visibility,
            cfg_condition: cfg,
            activation: 1,
            declaration_kind: Some(6),
            macro_exported: Some(false),
            nearest_declaration_boundary: Some(0),
            identifier: name,
        });
        let snapshot = WorkspaceSnapshotId {
            workspace_id: WorkspaceId("test".into()),
            lang: "rust".into(),
            generation: GenerationId(1),
            revision: 0,
        };
        let atoms = BTreeSet::new();
        let gates = [MacroGate {
            blob_id: 9,
            invocation_occurrence_id: 3,
            decoration_cfg: "always",
            kind: MacroGateKind::Passthrough,
        }];
        let request = LoaderRequest {
            crate_key: [0xaa; 32],
            profile: ("test", "lib"),
            cfg_atoms: &atoms,
            _edition: "2021",
            members: &[],
            placement_gaps: &[],
            gates: &gates,
            dependencies: &[],
            foreign: &[],
            speculative_keys: &[],
            _snapshot: &snapshot,
        };
        let mut witness = MainReadTracker::new(&owner);
        let token = crate::CancellationToken::default();
        load_macro_inputs(&conn, &request, &mut arena, &mut witness, &token).unwrap();
        let relation = arena.find_str("cr_macro_items").unwrap();
        assert!(
            arena
                .extra_inputs
                .iter()
                .any(|r| r.relation == relation && r.cells[2] == ExtraInputCell::Text(name))
        );
        assert!(
            arena.gaps.is_empty(),
            "fully replayed expansion closes inventory"
        );
        conn.execute(
            "UPDATE source_rust_item_macro_expansions SET expansion_kind=1,root_occurrence_id=NULL WHERE blob_id=9",
            [],
        )
        .unwrap();
        load_macro_inputs(&conn, &request, &mut arena, &mut witness, &token).unwrap();
        assert!(arena.gaps.is_empty(), "empty passthrough closes inventory");
        // A single passthrough can close the empty expansion. Multiple mounts
        // for the same invocation cannot choose one decision by index order.
        let mixed_gates = [
            MacroGate {
                kind: MacroGateKind::NoRoute,
                ..gates[0]
            },
            MacroGate {
                kind: MacroGateKind::Passthrough,
                ..gates[0]
            },
        ];
        let mixed = LoaderRequest {
            gates: &mixed_gates,
            ..request
        };
        load_macro_inputs(&conn, &mixed, &mut arena, &mut witness, &token).unwrap();
        let mixed_details: Vec<_> = arena
            .gaps
            .iter()
            .map(|gap| {
                (
                    gap.subject,
                    gap.inventory_source_module,
                    gap.inventory_source_path,
                    arena.string_opt(gap.detail).map(str::to_owned),
                )
            })
            .collect();
        assert!(
            !mixed_details.is_empty(),
            "mixed mount decisions must remain open"
        );
        arena.gaps.clear();
        let reverse_gates = [mixed_gates[1], mixed_gates[0]];
        let reversed = LoaderRequest {
            gates: &reverse_gates,
            ..request
        };
        load_macro_inputs(&conn, &reversed, &mut arena, &mut witness, &token).unwrap();
        let reverse_details: Vec<_> = arena
            .gaps
            .iter()
            .map(|gap| {
                (
                    gap.subject,
                    gap.inventory_source_module,
                    gap.inventory_source_path,
                    arena.string_opt(gap.detail).map(str::to_owned),
                )
            })
            .collect();
        assert_eq!(
            mixed_details, reverse_details,
            "mount ordering must not choose a decision"
        );
        arena.gaps.clear();
        let two_passthroughs = [gates[0], gates[0]];
        let ambiguous = LoaderRequest {
            gates: &two_passthroughs,
            ..request
        };
        load_macro_inputs(&conn, &ambiguous, &mut arena, &mut witness, &token).unwrap();
        assert!(
            !arena.gaps.is_empty(),
            "two passthrough mounts must not use the single-mount shortcut"
        );
        arena.gaps.clear();
        conn.execute(
            "UPDATE source_rust_item_macro_expansions SET expansion_kind=2 WHERE blob_id=9",
            [],
        )
        .unwrap();
        load_macro_inputs(&conn, &request, &mut arena, &mut witness, &token).unwrap();
        assert!(!arena.gaps.is_empty(), "unavailable input remains open");
        arena.gaps.clear();
        conn.execute(
            "UPDATE source_rust_item_macro_expansions SET expansion_kind=0,root_occurrence_id=2 WHERE blob_id=9",
            [],
        )
        .unwrap();
        conn.execute(
            "UPDATE source_rust_macro_inputs SET cfg_condition='unknown' WHERE blob_id=9",
            [],
        )
        .unwrap();
        let before = arena.extra_inputs.len();
        load_macro_inputs(&conn, &request, &mut arena, &mut witness, &token).unwrap();
        assert!(!arena.gaps.is_empty(), "unknown cfg leaves inventory open");
        let detail = arena
            .gaps
            .iter()
            .filter_map(|gap| arena.string_opt(gap.detail))
            .find(|detail| detail.contains("UnsupportedMacroGeneratedModule"))
            .unwrap();
        assert_inventory_publishes(detail, "m", 3);
        assert_eq!(
            before,
            arena.extra_inputs.len(),
            "unknown cfg emits no active item"
        );
        arena.gaps.clear();
        conn.execute(
            "INSERT INTO source_rust_macro_invocations VALUES(9,4,'missing')",
            [],
        )
        .unwrap();
        let missing_gate = [MacroGate {
            blob_id: 9,
            invocation_occurrence_id: 4,
            decoration_cfg: "always",
            kind: MacroGateKind::UnprovenActivation,
        }];
        let missing = LoaderRequest {
            gates: &missing_gate,
            ..request
        };
        load_macro_inputs(&conn, &missing, &mut arena, &mut witness, &token).unwrap();
        let detail = arena
            .gaps
            .iter()
            .filter_map(|gap| arena.string_opt(gap.detail))
            .find(|detail| detail.contains("\"invocation_occurrence\":4"))
            .unwrap();
        assert_inventory_publishes(detail, "missing", 4);
        arena.gaps.clear();
        conn.execute(
            "UPDATE source_rust_macro_inputs SET cfg_condition='always' WHERE blob_id=9",
            [],
        )
        .unwrap();
        let unknown_gate = [MacroGate {
            blob_id: 9,
            invocation_occurrence_id: 3,
            decoration_cfg: "always",
            kind: MacroGateKind::UnprovenActivation,
        }];
        let uncertain = LoaderRequest {
            crate_key: [0xaa; 32],
            profile: ("test", "lib"),
            cfg_atoms: &atoms,
            _edition: "2021",
            members: &[],
            placement_gaps: &[],
            gates: &unknown_gate,
            dependencies: &[],
            foreign: &[],
            speculative_keys: &[],
            _snapshot: &snapshot,
        };
        load_macro_inputs(&conn, &uncertain, &mut arena, &mut witness, &token).unwrap();
        assert!(
            !arena.gaps.is_empty(),
            "unproven gate leaves inventory open"
        );
        arena.gaps.clear();
        let nested = arena.intern_str("crate::nested");
        arena.members.push(MemberRow {
            module_path: nested,
            blob_id: blob,
            scope_ordinal: 1,
            rel_path: path,
            placement,
            parent_module_path: Some(module),
            start_byte: 15,
            end_byte: 30,
        });
        load_macro_inputs(&conn, &uncertain, &mut arena, &mut witness, &token).unwrap();
        let nested_gap = arena
            .gaps
            .iter()
            .find(|gap| gap.subject == Some(nested))
            .unwrap();
        assert_eq!(
            nested_gap.inventory_source_module,
            Some(module),
            "a generated module's inventory points to its invoking owner"
        );
        arena.members.pop();
        arena.gaps.clear();
        let outer = arena.intern_str("crate::outer");
        let inner = arena.intern_str("crate::outer::inner");
        for (owner, start, end) in [(outer, 0, 100), (outer, 0, 100), (inner, 15, 30)] {
            arena.members.push(MemberRow {
                module_path: owner,
                blob_id: blob,
                scope_ordinal: 1,
                rel_path: path,
                placement,
                parent_module_path: Some(module),
                start_byte: start,
                end_byte: end,
            });
        }
        load_macro_inputs(&conn, &uncertain, &mut arena, &mut witness, &token).unwrap();
        let inner_gap = arena
            .gaps
            .iter()
            .find(|gap| gap.subject == Some(inner))
            .unwrap();
        assert_eq!(
            inner_gap.inventory_source_module,
            Some(outer),
            "the deepest enclosing prefix must win with tied placements"
        );
        arena.members.truncate(arena.members.len() - 3);
        arena.gaps.clear();
        conn.execute("DELETE FROM source_rust_item_syntax WHERE blob_id=9", [])
            .unwrap();
        load_macro_inputs(&conn, &request, &mut arena, &mut witness, &token).unwrap();
        assert!(
            !arena.gaps.is_empty(),
            "missing syntax leaves inventory open"
        );
        arena.gaps.clear();
        conn.execute("INSERT INTO source_rust_item_syntax VALUES(9,2,0)", [])
            .unwrap();
        conn.execute(
            "INSERT INTO source_rust_item_import_contexts VALUES(9,2)",
            [],
        )
        .unwrap();
        load_macro_inputs(&conn, &request, &mut arena, &mut witness, &token).unwrap();
        assert!(
            !arena.gaps.is_empty(),
            "unaccounted import leaves inventory open"
        );
        arena.gaps.clear();
        conn.execute_batch(
            "INSERT INTO blobs VALUES(10,'included','rust',x'00');
            INSERT INTO rust_include_edges(blob_id,lang,ordinal,relative_path,file_name,include_start)
              VALUES(9,'rust',0,'other.rs','other.rs',10);",
        )
        .unwrap();
        let included_blob = arena.intern_blob(10);
        let included_path = arena.intern_str("other.rs");
        let include = arena.intern_str("include");
        arena.members.push(MemberRow {
            module_path: module,
            blob_id: included_blob,
            scope_ordinal: 0,
            rel_path: included_path,
            placement: include,
            parent_module_path: None,
            start_byte: 0,
            end_byte: 100,
        });
        load_macro_inputs(&conn, &request, &mut arena, &mut witness, &token).unwrap();
        assert!(
            arena.gaps.is_empty(),
            "resolved include is already accounted for by its placement"
        );
        conn.execute_batch("INSERT INTO blobs VALUES(11,'other','rust',x'00'); INSERT INTO source_rust_macro_invocations VALUES(11,4,'other_missing');").unwrap();
        let other_blob = arena.intern_blob(11);
        let other_module = arena.intern_str("crate::other");
        let other_path = arena.intern_str("src/other.rs");
        arena.members.push(MemberRow {
            module_path: other_module,
            blob_id: other_blob,
            scope_ordinal: 0,
            rel_path: other_path,
            placement,
            parent_module_path: Some(module),
            start_byte: 0,
            end_byte: 100,
        });
        let other_gates = [MacroGate {
            blob_id: 11,
            invocation_occurrence_id: 4,
            decoration_cfg: "always",
            kind: MacroGateKind::UnprovenActivation,
        }];
        let other_request = LoaderRequest {
            gates: &other_gates,
            ..request
        };
        load_macro_inputs(&conn, &other_request, &mut arena, &mut witness, &token).unwrap();
        assert_eq!(
            arena.gaps.len(),
            1,
            "a missing invocation opens only its own blob"
        );
        assert_eq!(arena.gaps[0].inventory_source_module, Some(other_module));
        assert_eq!(arena.gaps[0].inventory_source_path, Some(other_path));
        arena.gaps.clear();
        arena.members.pop();
        conn.execute_batch(
            "INSERT INTO source_declarations VALUES(9,8,60,70);
            INSERT INTO source_rust_declaration_properties VALUES(9,8,NULL,0,0,0,'always');
            INSERT INTO source_native_declaration_bridges VALUES(9,8,20);
            INSERT INTO resolution_semantic_sites VALUES(9,20,'definition');",
        )
        .unwrap();
        arena.source_declarations.push(SourceDeclarationRow {
            module_path: module,
            blob_id: blob,
            module_scope_ordinal: 0,
            declaration_id: 8,
            visibility,
            cfg_condition: cfg,
            activation: 1,
            declaration_kind: None,
            macro_exported: Some(false),
            nearest_declaration_boundary: Some(0),
            identifier: name,
        });
        let mut index_budget = witness.scratch_budget();
        let expansions = load_expansions(
            &conn,
            &BTreeSet::from([9, 10]),
            &mut arena,
            &mut witness,
            &token,
            &mut index_budget,
        )
        .unwrap();
        let mut build_budget = ArenaBudget::new(&owner);
        let lookup = MacroLookup::new(
            &arena,
            &BTreeSet::new(),
            &BTreeMap::new(),
            &expansions,
            &token,
            &mut index_budget,
            &mut build_budget,
        )
        .unwrap();
        let error =
            load_unlowered_inventory(&conn, &request, &mut arena, &lookup, &mut witness, &token)
                .unwrap_err();
        assert!(error.to_string().contains("Rust declaration missing kind"));
        witness.finish(&conn, &token).unwrap();
        let cancelled = crate::CancellationToken::default();
        cancelled.cancel();
        let mut witness = MainReadTracker::new(&owner);
        assert!(load_macro_inputs(&conn, &request, &mut arena, &mut witness, &cancelled).is_err());
    }
}
