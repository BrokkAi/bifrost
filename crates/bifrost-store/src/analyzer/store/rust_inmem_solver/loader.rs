//! Direct-main input readers for the in-memory crate solver.

pub(in crate::analyzer::store) const NATIVE_SOURCE_DECLARATIONS_SQL: &str = "SELECT d.declaration_id,d.start_byte,d.end_byte,p.visibility,p.cfg_condition,
                p.declaration_kind,p.macro_exported,p.nearest_declaration_boundary,u.identifier
         FROM main.source_declarations d
         JOIN main.source_declaration_visibilities v ON v.blob_id=d.blob_id AND v.declaration_id=d.declaration_id
         JOIN main.source_rust_declaration_properties p ON p.blob_id=d.blob_id AND p.declaration_id=d.declaration_id
         JOIN main.source_declaration_units m ON m.blob_id=d.blob_id AND m.declaration_id=d.declaration_id
         JOIN main.code_units u ON u.blob_id=m.blob_id AND u.unit_key=m.unit_key
         WHERE d.blob_id=?1";
pub(in crate::analyzer::store) const NATIVE_ENUM_CONTAINERS_SQL: &str = "SELECT b.declaration_id,s.semantic_key,m.scope_head_node_key
        FROM main.source_native_declaration_bridges b
        JOIN main.resolution_semantic_sites s ON s.blob_id=b.blob_id AND s.source_site=b.source_site AND s.semantic_role='definition'
        JOIN main.resolution_member_scope_properties m ON m.blob_id=s.blob_id AND m.definition_semantic_key=s.semantic_key AND m.scope_kind='type_body'
        WHERE b.blob_id=?1";
pub(in crate::analyzer::store) const NATIVE_ENUM_SCOPE_CENSUS_SQL: &str = "SELECT ids.surface_ordinal FROM main.resolution_node_catalog node
        LEFT JOIN main.surface_sets sets ON sets.blob_id=node.blob_id AND sets.list_digest=?3
        LEFT JOIN main.surface_ids ids ON ids.set_id=sets.set_id AND ids.id_space=5 AND ids.dense_id=node.source_scope
        WHERE node.blob_id=?1 AND node.local_key=?2";
pub(in crate::analyzer::store) const NATIVE_BRIDGED_ENUM_VARIANTS_SQL: &str = "SELECT owner.owner_definition_semantic_key,b.declaration_id,s.source_site,n.namespace
         FROM main.resolution_member_owner_properties owner
         JOIN main.resolution_semantic_sites s ON s.blob_id=owner.blob_id AND s.semantic_key=owner.definition_semantic_key AND s.semantic_role='definition'
         JOIN main.source_native_declaration_bridges b ON b.blob_id=s.blob_id AND b.source_site=s.source_site
         LEFT JOIN main.resolution_additional_definition_namespaces n ON n.blob_id=s.blob_id AND n.definition_semantic_key=s.semantic_key
         WHERE owner.blob_id=?1";
pub(in crate::analyzer::store) const NATIVE_EXTERN_ALIAS_IMPORTS_SQL: &str =
    "SELECT imported_name,bound_name,cfg_condition FROM main.source_rust_import_targets
         WHERE blob_id=?1 AND is_extern_crate=1 AND local_start IS NULL
           AND COALESCE(owner_module,'')='' AND bound_name<>imported_name
         ORDER BY ordinal,imported_name,bound_name";
pub(in crate::analyzer::store) const NATIVE_MEMBER_IMPORTS_SQL: &str =
    "SELECT i.ordinal,i.native_scope,i.bound_name,i.imported_name,i.is_glob,i.visibility,
         i.cfg_condition,i.is_macro_use,i.local_start,i.is_extern_crate,i.macro_use_scope,
         json(i.macro_use_names),d.declaration_start_byte,d.declaration_end_byte
         FROM main.source_rust_import_targets i JOIN main.source_imports d
           ON d.blob_id=i.blob_id AND d.import_id=i.source_import_id
         WHERE i.blob_id=?1 AND i.native_scope IS NOT NULL
           AND d.declaration_start_byte>=?2 AND d.declaration_end_byte<=?3";
pub(in crate::analyzer::store) const NATIVE_IMPORT_MODULE_FIRST_SEGMENT_SQL: &str = "SELECT segment FROM main.source_rust_import_module_segments WHERE blob_id=?1 AND import_ordinal=?2 AND ordinal=0";
pub(in crate::analyzer::store) const NATIVE_MODULE_INVENTORY_SQL: &str =
    "SELECT d.module_name FROM main.source_rust_module_inventory i
         JOIN main.source_rust_module_declarations d
           ON d.blob_id=i.blob_id AND d.declaration_id=i.declaration_id
         WHERE i.blob_id=?1 AND i.parent_scope_ordinal=?2";
pub(in crate::analyzer::store) const NATIVE_CATALOG_SHARED_IDS_SQL: &str = "SELECT DISTINCT catalog.shared_identity FROM json_each(?1) blobs CROSS JOIN main.resolution_semantic_catalog catalog WHERE catalog.blob_id=blobs.value AND catalog.shared_identity IS NOT NULL";
pub(in crate::analyzer::store) const NATIVE_SHARED_IDENTITY_SQL: &str =
    "SELECT identity_digest,namespace,spelling FROM main.resolution_identities WHERE id=?1";
pub(in crate::analyzer::store) const NATIVE_MEMBER_EXTENT_SQL: &str = "SELECT COALESCE(d.body_start_byte,0),COALESCE(d.body_end_byte,m.source_bytes)
         FROM main.source_fact_manifests m
         LEFT JOIN main.source_rust_module_scopes s ON s.blob_id=m.blob_id AND s.ordinal=?2
         LEFT JOIN main.source_rust_module_declarations d ON d.blob_id=s.blob_id AND d.declaration_id=s.declaration_id
         WHERE m.blob_id=?1";
pub(in crate::analyzer::store) const NATIVE_MODULE_SCOPES_SQL: &str =
    "SELECT s.ordinal,d.body_start_byte,d.body_end_byte
        FROM main.source_rust_module_scopes s JOIN main.source_rust_module_declarations d
          ON d.blob_id=s.blob_id AND d.declaration_id=s.declaration_id
        WHERE s.blob_id=?1 AND d.body_start_byte IS NOT NULL";
pub(in crate::analyzer::store) const NATIVE_IMPL_SEGMENTS_SQL: &str = "SELECT 0 AS side,relation_key,position,segment FROM main.resolution_trait_implementations
         WHERE blob_id=?1 AND side='subject' AND segment IS NOT NULL
         UNION ALL SELECT 0,relation_key,position,segment FROM main.resolution_inherent_implementations
         WHERE blob_id=?1 AND segment IS NOT NULL
         UNION ALL SELECT 1,relation_key,position,segment FROM main.resolution_trait_implementations
         WHERE blob_id=?1 AND side='trait' AND segment IS NOT NULL
         ORDER BY 1,2,3,4";
pub(in crate::analyzer::store) const NATIVE_UNBRIDGED_ENUM_VARIANTS_SQL: &str =
    "SELECT value.declaration_id,context.owner_declaration_id
         FROM main.source_rust_value_items value JOIN main.source_rust_item_contexts context
           ON context.blob_id=value.blob_id AND context.occurrence_id=value.context_occurrence_id
         WHERE value.blob_id=?1 AND context.owner_declaration_id IS NOT NULL";
pub(in crate::analyzer::store) const NATIVE_MODULE_RESOLUTION_SCOPE_SQL: &str =
    "SELECT resolution_scope FROM main.source_rust_module_scopes WHERE blob_id=?1 AND ordinal=?2";
pub(in crate::analyzer::store) const NATIVE_DECLARATION_EXPORT_SITES_SQL: &str = "SELECT b.declaration_id,s.source_site,s.semantic_key,s.namespace FROM main.source_native_declaration_bridges b JOIN main.resolution_semantic_sites s ON s.blob_id=b.blob_id AND s.source_site=b.source_site AND s.semantic_role='definition' WHERE b.blob_id=?1";
pub(in crate::analyzer::store) const NATIVE_ADDITIONAL_DEFINITION_NAMESPACES_SQL: &str = "SELECT definition_semantic_key,namespace FROM main.resolution_additional_definition_namespaces WHERE blob_id=?1";
pub(in crate::analyzer::store) const NATIVE_CONSTRUCTOR_EXHAUSTIVENESS_SQL: &str = "SELECT constructor_non_exhaustive FROM main.source_rust_declaration_properties WHERE blob_id=?1 AND declaration_id=?2";
pub(in crate::analyzer::store) const NATIVE_CONSTRUCTOR_FIELDS_SQL: &str = "SELECT visibility FROM main.source_rust_constructor_fields WHERE blob_id=?1 AND declaration_id=?2";
pub(in crate::analyzer::store) const NATIVE_CONSTRUCTOR_FACTS_SQL: &str = "SELECT p.declaration_id,p.constructor_non_exhaustive,f.visibility FROM main.source_rust_declaration_properties p LEFT JOIN main.source_rust_constructor_fields f ON f.blob_id=p.blob_id AND f.declaration_id=p.declaration_id WHERE p.blob_id=?1 AND p.constructor_non_exhaustive IS NOT NULL";

pub(in crate::analyzer::store) const NATIVE_GAP_BLOB_IDENTITIES_SQL: &str =
    "SELECT DISTINCT b.id, b.blob_oid, b.lang, b.parse_variant
         FROM json_tree(?1) tree
         JOIN main.blobs b ON b.id = tree.atom
         WHERE tree.key IN ('blob', 'member_blob') AND tree.type = 'integer'";

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use rusqlite::Connection;

use super::arena::{
    ArenaBudget, ContainerRow, DependencyRow, ExportSeedRow, ExtraInputCell, ExtraInputRow,
    ForeignUnit, GapInputRow, MemberRow, RestrictionRow, ScopeRow, SolverArena,
    SourceDeclarationRow, SourceImportRow, StrId,
};
use super::binding_invariants::{
    BindingInvariant, InvariantGapSink, InvariantViolation, fail_closed,
};
use super::input::{
    EnumContainer, EnumScopeCensus, ForeignContainerReader, ImplSegment, ImplSegments, ImplSource,
    LoaderRequest, MacroGateKind, MainReadTracker, MainReadWitness, MemberImport,
    ModuleDeclaration, ScopedRows,
};
use crate::analyzer::store::rust_crates::Member;
use crate::analyzer::store::rust_crates::derivation_verify::input_spec;
use crate::analyzer::store::{Result, StoreError};

/// Add the walk's unresolved placements before deriving any enum census.
fn load_placement_gaps(request: &LoaderRequest<'_>, arena: &mut SolverArena) {
    arena.charge_table::<GapInputRow>(request.placement_gaps.len());
    let mut gaps = Vec::with_capacity(request.placement_gaps.len());
    for gap in request.placement_gaps {
        let gap_kind = Some(arena.intern_str(gap.kind));
        let subject = Some(arena.intern_str(gap.subject));
        let detail = Some(arena.intern_str(gap.detail));
        let inventory_owner_module = arena.intern_str_opt(gap.inventory_owner_module);
        let inventory_namespace = gap.inventory_owner_module.map(|_| arena.intern_str("type"));
        gaps.push(GapInputRow {
            gap_kind,
            subject,
            detail,
            inventory_owner_module,
            inventory_source_module: None,
            inventory_source_path: None,
            inventory_namespace,
            inventory_secondary_namespace: None,
            inventory_binding_name: None,
            inventory_visibility: None,
            inventory_extra: 0,
            source_gaps: Vec::new(),
        });
    }
    arena.gaps = gaps;
    arena.mark_loaded_input("cr_gaps");
}

/// Initialize the attempt from the pinned walk and already admitted frontier.
pub(crate) fn seed_attempt(
    request: &LoaderRequest<'_>,
    arena: &mut SolverArena,
    witness: &MainReadTracker,
) -> Result<()> {
    let mut scratch = witness.scratch_budget();
    let own_key = arena.intern_key(&request.crate_key);
    arena.identity = Some(own_key);
    arena.mark_loaded_input("cr_identity");
    let empty_name = arena.intern_str("");
    let mut seen = BTreeSet::new();
    arena.charge_table::<ForeignUnit>(request.foreign.len());
    let mut foreign = Vec::with_capacity(request.foreign.len());
    for selected in request.foreign {
        scratch.ensure(128);
        if !seen.insert(selected.key) {
            return Err(StoreError::corrupt("duplicate admitted foreign unit"));
        }
        let crate_key = arena.intern_key(&selected.key);
        foreign.push(ForeignUnit {
            crate_key,
            pass_unit_id: selected.pass_unit_id,
            crate_name: empty_name,
        });
    }
    arena.foreign = foreign;
    arena.mark_loaded_input("cr_foreign");
    arena.charge_table::<u32>(request.speculative_keys.len());
    let mut speculative = Vec::with_capacity(request.speculative_keys.len());
    let mut speculative_seen = BTreeSet::new();
    for key in request.speculative_keys {
        scratch.ensure(128);
        if speculative_seen.insert(key) {
            speculative.push(arena.intern_key(key));
        }
    }
    arena.speculative_foreign = speculative;
    arena.mark_loaded_input("cr_speculative_foreign");
    let mut dependencies = BTreeMap::new();
    for input in request.dependencies {
        let name = arena.intern_str(input.extern_name);
        let key = input.key.map(|key| arena.intern_key(&key));
        let row = DependencyRow {
            extern_name: name,
            dependency_key: key,
            pass_unit_id: input.pass_unit_id,
        };
        scratch.ensure(128);
        if let Some(previous) = dependencies.insert(input.extern_name, row)
            && previous != row
        {
            return Err(StoreError::corrupt(
                "conflicting dependencies with the same extern name",
            ));
        }
    }
    arena.charge_table::<DependencyRow>(dependencies.len());
    arena.dependencies = dependencies.values().copied().collect();
    arena.mark_loaded_input("cr_dependencies");
    let self_name = arena.intern_str("self");
    arena.charge_table::<DependencyRow>(arena.dependencies.len() + 1);
    let mut inventory = Vec::with_capacity(arena.dependencies.len() + 1);
    inventory.extend(
        arena
            .dependencies
            .iter()
            .copied()
            .filter(|row| row.extern_name != self_name),
    );
    inventory.push(DependencyRow {
        extern_name: self_name,
        dependency_key: Some(own_key),
        pass_unit_id: None,
    });
    arena.extern_inventory = inventory;
    arena.mark_loaded_input("cr_extern_inventory");
    load_placement_gaps(request, arena);
    let relation = extra_relation(
        arena,
        "cr_item_macro_decisions",
        &["blob_id", "invocation_occurrence_id", "decoration_cfg"],
    );
    for gate in request.gates {
        if gate.kind == MacroGateKind::Passthrough {
            let cfg = arena.intern_str(gate.decoration_cfg);
            extra_row(
                arena,
                relation,
                [
                    ExtraInputCell::Int(gate.blob_id),
                    ExtraInputCell::Int(gate.invocation_occurrence_id),
                    ExtraInputCell::Text(cfg),
                ],
            );
        }
    }
    Ok(())
}

/// Crate-root extern aliases extend the dependency prelude, but they do not
/// change the original extern inventory used to resolve extern declarations.
fn load_extern_alias_dependencies(
    conn: &Connection,
    cfg_atoms: &BTreeSet<String>,
    arena: &mut SolverArena,
    witness: &mut MainReadTracker,
    cancellation: &crate::CancellationToken,
) -> Result<()> {
    use brokk_bifrost_core::analyzer::rust_facts::decode_rust_cfg_condition;
    use brokk_bifrost_rust::selected_context::RustSelectedActivation;

    let mut scratch = witness.scratch_budget();
    scratch.ensure(
        arena
            .members
            .len()
            .saturating_add(arena.extern_inventory.len())
            .saturating_mul(128),
    );
    // Stable root order makes competing alias replacement deterministic.
    let root_blobs = arena
        .members
        .iter()
        .filter(|member| arena.string(member.module_path) == "crate")
        .map(|member| arena.blob_store_id(member.blob_id))
        .collect::<BTreeSet<_>>();
    let inventory = arena
        .extern_inventory
        .iter()
        .map(|row| (row.extern_name, *row))
        .collect::<std::collections::HashMap<_, _>>();
    let mut statement = conn.prepare_cached(NATIVE_EXTERN_ALIAS_IMPORTS_SQL)?;
    let mut aliases = Vec::new();
    for blob in root_blobs {
        if cancellation.is_cancelled() {
            return Err(StoreError::cancelled("loading root extern aliases"));
        }
        witness.record(blob, "main.source_rust_import_targets");
        let mut rows = statement.query([blob])?;
        while let Some(row) = rows.next()? {
            if cancellation.is_cancelled() {
                return Err(StoreError::cancelled("loading root extern aliases"));
            }
            let payload = (0..3).try_fold(256usize, |total, column| {
                let value = row.get_ref(column)?;
                Ok::<_, rusqlite::Error>(total.saturating_add(match value {
                    rusqlite::types::ValueRef::Text(bytes) => bytes.len().saturating_mul(20),
                    _ => 0,
                }))
            })?;
            scratch.ensure(payload);
            let imported: String = row.get(0)?;
            let bound: String = row.get(1)?;
            let cfg: String = row.get(2)?;
            let condition = decode_rust_cfg_condition(&cfg)
                .ok_or_else(|| StoreError::corrupt("invalid extern alias cfg condition"))?;
            if brokk_bifrost_rust::cfg::crate_activation(cfg_atoms, &condition)
                != RustSelectedActivation::Active
            {
                continue;
            }
            let Some(source) = arena
                .find_str(&imported)
                .and_then(|name| inventory.get(&name))
            else {
                continue;
            };
            let source = *source;
            aliases.push(DependencyRow {
                extern_name: arena.intern_str(&bound),
                dependency_key: source.dependency_key,
                pass_unit_id: source.pass_unit_id,
            });
        }
    }
    if aliases.is_empty() {
        return Ok(());
    }
    scratch.ensure((arena.dependencies.len() + aliases.len()).saturating_mul(128));
    let mut merged = arena
        .dependencies
        .iter()
        .map(|row| (row.extern_name, *row))
        .collect::<std::collections::HashMap<_, _>>();
    for row in aliases {
        merged.insert(row.extern_name, row);
    }
    arena.charge_table::<DependencyRow>(merged.len());
    let mut dependencies = merged.into_values().collect::<Vec<_>>();
    dependencies.sort_by(|a, b| arena.string(a.extern_name).cmp(arena.string(b.extern_name)));
    arena.dependencies = dependencies;
    Ok(())
}

/// Load the member rows and prove that every derived super parent is unique.
/// A duplicated physical declaration of the same parent is not an ambiguity.
pub(crate) fn load_members<S: InvariantGapSink>(
    conn: &Connection,
    members: &[Member],
    arena: &mut SolverArena,
    sink: &mut S,
    witness: &mut MainReadTracker,
    cancellation: &crate::CancellationToken,
) -> Result<()> {
    let mut scratch = witness.scratch_budget();
    let mut extent = conn.prepare_cached(NATIVE_MEMBER_EXTENT_SQL)?;
    let mut declarations = conn.prepare_cached(NATIVE_MODULE_INVENTORY_SQL)?;
    arena.charge_table::<MemberRow>(members.len());
    let mut rows = Vec::with_capacity(members.len());
    scratch.ensure(members.len().saturating_mul(std::mem::size_of::<usize>()));
    let mut included = Vec::with_capacity(members.len());
    let mut physical_keys = BTreeSet::new();
    for (index, member) in members.iter().enumerate() {
        if cancellation.is_cancelled() {
            return Err(StoreError::cancelled("loading crate members"));
        }
        for relation in [
            "main.source_fact_manifests",
            "main.source_rust_module_scopes",
            "main.source_rust_module_declarations",
        ] {
            witness.record(member.blob_id, relation);
        }
        let mut query = extent.query(rusqlite::params![member.blob_id, member.scope])?;
        let Some(row) = query.next()? else {
            continue;
        };
        let start_byte = row.get(0)?;
        let end_byte = row.get(1)?;
        if query.next()?.is_some() {
            return Err(StoreError::corrupt("duplicate member extent"));
        }
        scratch.ensure(128);
        if !physical_keys.insert((&member.module_path, member.blob_id, &member.rel_path)) {
            return Err(StoreError::corrupt("duplicate crate member key"));
        }
        let module_path = arena.intern_str(&member.module_path);
        let blob_id = arena.intern_blob(member.blob_id);
        let rel_path = arena.intern_str(&member.rel_path);
        let placement = arena.intern_str(&member.placement);
        rows.push(MemberRow {
            module_path,
            blob_id,
            scope_ordinal: member.scope,
            rel_path,
            placement,
            parent_module_path: None,
            start_byte,
            end_byte,
        });
        included.push(index);
    }
    let mut candidates: BTreeMap<String, BTreeSet<&str>> = BTreeMap::new();
    for &index in &included {
        if cancellation.is_cancelled() {
            return Err(StoreError::cancelled("loading crate parents"));
        }
        let parent = &members[index];
        witness.record(parent.blob_id, "main.source_rust_module_inventory");
        let mut query = declarations.query(rusqlite::params![parent.blob_id, parent.scope])?;
        while let Some(row) = query.next()? {
            if cancellation.is_cancelled() {
                return Err(StoreError::cancelled("loading crate parents"));
            }
            let name = row
                .get_ref(0)?
                .as_str()
                .map_err(|e| StoreError::corrupt(e.to_string()))?;
            scratch.ensure(256 + parent.module_path.len() + name.len());
            candidates
                .entry(format!("{}::{name}", parent.module_path))
                .or_default()
                .insert(&parent.module_path);
        }
    }
    for (row, &index) in rows.iter_mut().zip(&included) {
        let child = &members[index].module_path;
        if child == "crate" {
            continue;
        }
        if let Some(parents) = candidates.get(child) {
            if parents.len() > 1 {
                fail_closed(
                    sink,
                    InvariantViolation::new(
                        BindingInvariant::SuperParentUnique,
                        parents
                            .iter()
                            .map(|parent| format!("{child}: {parent}"))
                            .collect(),
                    ),
                );
            } else if let Some(parent) = parents.first() {
                row.parent_module_path = Some(arena.intern_str(parent));
            }
        }
    }
    arena.members = rows;
    arena.mark_loaded_input("cr_members");
    Ok(())
}

/// Compute implicit-prelude state across all placements and their ancestors.
fn load_prelude(
    conn: &Connection,
    request: &LoaderRequest<'_>,
    arena: &mut SolverArena,
    witness: &mut MainReadTracker,
    cancellation: &crate::CancellationToken,
) -> Result<()> {
    use brokk_bifrost_core::analyzer::rust_facts::{
        RustImplicitPrelude, decode_rust_cfg_condition,
    };
    use brokk_bifrost_rust::selected_context::RustSelectedActivation;
    use std::collections::{HashMap, HashSet};
    let mut scratch = witness.scratch_budget();
    scratch.ensure(arena.members.len().saturating_mul(512));
    let blobs: BTreeSet<_> = arena
        .members
        .iter()
        .map(|member| arena.blob_store_id(member.blob_id))
        .collect();
    scratch.ensure(blobs.len().saturating_mul(64));
    let encoded = serde_json::to_string(&blobs).expect("blob IDs serialize");
    for &blob in &blobs {
        if cancellation.is_cancelled() {
            return Err(StoreError::cancelled("loading implicit prelude"));
        }
        for relation in [
            "main.source_rust_inner_attributes",
            "main.source_rust_module_declarations",
            "main.source_rust_module_inventory",
            "main.source_rust_declaration_properties",
            "main.source_rust_module_scopes",
        ] {
            witness.record(blob, relation);
        }
    }
    // One statement per attempt: all branches are driven by the same member
    // blob set, including empty relations, so source reads scale with changes.
    let mut statement = conn.prepare_cached("SELECT 0,d.blob_id,NULL,NULL,d.implicit_prelude,NULL FROM json_each(?1) blobs CROSS JOIN main.source_rust_module_declarations d ON d.blob_id=blobs.value WHERE d.implicit_prelude IS NOT NULL AND d.implicit_prelude NOT IN (0,1,2)
        UNION ALL SELECT 1,a.blob_id,NULL,a.name,CASE WHEN a.name='cfg_attr' THEN EXISTS(SELECT 1 FROM json_each(a.arguments) arg WHERE arg.value IN ('no_implicit_prelude','cfg_attr')) ELSE 0 END,NULL FROM json_each(?1) blobs CROSS JOIN main.source_rust_inner_attributes a ON a.blob_id=blobs.value WHERE a.name IN ('no_implicit_prelude','cfg_attr')
        UNION ALL SELECT 2,s.blob_id,s.ordinal,NULL,s.declaration_id,d.implicit_prelude FROM json_each(?1) blobs CROSS JOIN main.source_rust_module_scopes s ON s.blob_id=blobs.value LEFT JOIN main.source_rust_module_declarations d ON d.blob_id=s.blob_id AND d.declaration_id=s.declaration_id
        UNION ALL SELECT 3,i.blob_id,i.parent_scope_ordinal,d.module_name,d.implicit_prelude,p.cfg_condition FROM json_each(?1) blobs CROSS JOIN main.source_rust_module_inventory i ON i.blob_id=blobs.value JOIN main.source_rust_module_declarations d ON d.blob_id=i.blob_id AND d.declaration_id=i.declaration_id JOIN main.source_rust_declaration_properties p ON p.blob_id=d.blob_id AND p.declaration_id=d.declaration_id")?;
    let mut attributes: HashMap<i64, (bool, bool)> = HashMap::new();
    let mut scopes: HashMap<(i64, i64), (Option<i64>, Option<i64>)> = HashMap::new();
    type PreludeEdge = (String, Option<i64>, String);
    let mut parent_edges: HashMap<(i64, i64), Vec<PreludeEdge>> = HashMap::new();
    let mut rows = statement.query([&encoded])?;
    while let Some(row) = rows.next()? {
        if cancellation.is_cancelled() {
            return Err(StoreError::cancelled("loading implicit prelude inputs"));
        }
        let kind: i64 = row.get(0)?;
        let blob: i64 = row.get(1)?;
        match kind {
            0 => {
                let value: i64 = row.get(4)?;
                return Err(StoreError::corrupt(format!(
                    "invalid Rust implicit-prelude state {value}"
                )));
            }
            1 => {
                let name: String = row.get(3)?;
                let relevant: bool = row.get(4)?;
                scratch.ensure(128 + name.len());
                let flags = attributes.entry(blob).or_default();
                flags.0 |= name == "no_implicit_prelude";
                flags.1 |= name == "cfg_attr" && relevant;
            }
            2 => {
                scratch.ensure(128);
                scopes.insert((blob, row.get(2)?), (row.get(4)?, row.get(5)?));
            }
            3 => {
                let ordinal = row.get(2)?;
                let name: String = row.get(3)?;
                let state = row.get(4)?;
                let cfg: String = row.get(5)?;
                scratch.ensure(256 + name.len() + cfg.len().saturating_mul(20));
                parent_edges
                    .entry((blob, ordinal))
                    .or_default()
                    .push((name, state, cfg));
            }
            _ => unreachable!("fixed prelude input branch"),
        }
    }
    drop(rows);
    // Index each physical parent edge once per parent placement path. Keep
    // the parent identity so malformed/ambiguous placement graphs retain the
    // same parent matching as the source relation.
    let mut placements: HashMap<_, Vec<_>> = HashMap::new();
    let mut child_parents = HashSet::new();
    for member in &arena.members {
        if cancellation.is_cancelled() {
            return Err(StoreError::cancelled(
                "indexing implicit prelude placements",
            ));
        }
        placements
            .entry((arena.blob_store_id(member.blob_id), member.scope_ordinal))
            .or_default()
            .push(member.module_path);
        if let Some(parent) = member.parent_module_path {
            child_parents.insert((member.module_path, parent));
        }
    }
    let mut edges_by_child: HashMap<_, Vec<(u32, Option<i64>, i32)>> = HashMap::new();
    for (placement, edges) in &parent_edges {
        for &parent in placements.get(placement).into_iter().flatten() {
            for (name, state, cfg) in edges {
                if cancellation.is_cancelled() {
                    return Err(StoreError::cancelled("indexing implicit prelude edges"));
                }
                scratch.ensure(128 + arena.string(parent).len() + name.len());
                let child_path = format!("{}::{name}", arena.string(parent));
                let Some(child) = arena.find_str(&child_path) else {
                    continue;
                };
                if !child_parents.contains(&(child, parent)) {
                    continue;
                }
                let condition = decode_rust_cfg_condition(cfg)
                    .filter(|condition| match condition {
                        brokk_bifrost_core::analyzer::rust_facts::RustCfgCondition::Expression(program) => brokk_bifrost_core::analyzer::rust_facts::RustCfgInstruction::is_complete_program(program),
                        _ => true,
                    })
                    .ok_or_else(|| StoreError::corrupt(format!("stored Rust cfg condition {cfg:?} is malformed")))?;
                let cfg = match brokk_bifrost_rust::cfg::crate_activation(
                    request.cfg_atoms,
                    &condition,
                ) {
                    RustSelectedActivation::Active => 1,
                    RustSelectedActivation::Inactive => 0,
                    RustSelectedActivation::Unknown => -1,
                };
                edges_by_child
                    .entry(child)
                    .or_default()
                    .push((parent, *state, cfg));
            }
        }
    }
    let mut nodes: HashMap<_, (bool, bool, bool, Vec<_>)> = HashMap::new();
    for member in &arena.members {
        if cancellation.is_cancelled() {
            return Err(StoreError::cancelled("computing implicit prelude"));
        }
        let blob = arena.blob_store_id(member.blob_id);
        let (attr_disabled, attr_unknown) = attributes.get(&blob).copied().unwrap_or_default();
        let scope_state = scopes.get(&(blob, member.scope_ordinal)).copied();
        let mut e1 = false;
        let mut e2 = false;
        let mut active = false;
        let mut uncertain = false;
        if let Some(parent) = member.parent_module_path {
            for &(edge_parent, state, cfg) in edges_by_child
                .get(&member.module_path)
                .into_iter()
                .flatten()
            {
                if edge_parent != parent {
                    continue;
                }
                active |= cfg == 1;
                e1 |= cfg == 1 && state == Some(1);
                e2 |= cfg != 0 && (state.is_none() || state != Some(1) || cfg == -1);
                uncertain |= cfg == -1 || (cfg == 1 && (state.is_none() || state == Some(2)));
            }
        }
        let disabled =
            attr_disabled || scope_state.is_some_and(|(_, state)| state == Some(1)) || (e1 && !e2);
        let unknown = scope_state.is_none()
            || scope_state
                .is_some_and(|(id, state)| id.is_some() && (state.is_none() || state == Some(2)))
            || attr_unknown
            || (member.parent_module_path.is_some() && !active)
            || uncertain
            || (e1 && e2);
        let entry = nodes
            .entry(member.module_path)
            .or_insert((true, false, false, Vec::new()));
        entry.0 &= disabled;
        entry.1 |= disabled;
        entry.2 |= unknown;
        if let Some(parent) = member.parent_module_path {
            entry.3.push(parent);
        }
    }
    arena.charge_table::<(u32, RustImplicitPrelude)>(nodes.len().saturating_mul(4));
    scratch.ensure(nodes.len().saturating_mul(256));
    let mut children: HashMap<_, HashSet<_>> = HashMap::new();
    let mut disabled = HashSet::new();
    let mut unknown = HashSet::new();
    for (&path, (all, any, uncertain, _)) in &nodes {
        if cancellation.is_cancelled() {
            return Err(StoreError::cancelled("indexing implicit prelude ancestors"));
        }
        if *all {
            disabled.insert(path);
        }
        if *uncertain || *all != *any {
            unknown.insert(path);
        }
    }
    if !disabled.is_empty() || !unknown.is_empty() {
        for (&path, (_, _, _, parents)) in &nodes {
            if cancellation.is_cancelled() {
                return Err(StoreError::cancelled("indexing implicit prelude ancestors"));
            }
            for &parent in parents {
                // A missing node stops the old ancestor walk, so it has no edge.
                if nodes.contains_key(&parent) {
                    scratch.ensure(64);
                    children.entry(parent).or_default().insert(path);
                }
            }
        }
    }
    for marked in [&mut disabled, &mut unknown] {
        if marked.is_empty() {
            continue;
        }
        let mut stack: Vec<_> = marked.iter().copied().collect();
        while let Some(parent) = stack.pop() {
            if cancellation.is_cancelled() {
                return Err(StoreError::cancelled("propagating implicit prelude"));
            }
            for &child in children.get(&parent).into_iter().flatten() {
                if marked.insert(child) {
                    stack.push(child);
                }
            }
        }
    }
    for &path in nodes.keys() {
        if cancellation.is_cancelled() {
            return Err(StoreError::cancelled("aggregating implicit prelude"));
        }
        arena.prelude.insert(
            path,
            if disabled.contains(&path) {
                RustImplicitPrelude::Disabled
            } else if unknown.contains(&path) {
                RustImplicitPrelude::Unknown
            } else {
                RustImplicitPrelude::Enabled
            },
        );
    }
    arena.edition_2015 = request._edition == "2015";
    Ok(())
}

/// Read module scope extents for the blobs retained by `load_members`.
pub(crate) fn load_scopes(
    conn: &Connection,
    arena: &mut SolverArena,
    witness: &mut MainReadTracker,
    cancellation: &crate::CancellationToken,
) -> Result<()> {
    let mut scratch = witness.scratch_budget();
    scratch.ensure(arena.members.len().saturating_mul(128));
    let blob_ids: BTreeSet<i64> = arena
        .members
        .iter()
        .map(|member| arena.blob_store_id(member.blob_id))
        .collect();
    let mut statement = conn.prepare_cached(NATIVE_MODULE_SCOPES_SQL)?;
    let mut result = Vec::new();
    let mut seen = BTreeSet::new();
    for id in blob_ids {
        if cancellation.is_cancelled() {
            return Err(StoreError::cancelled("loading crate scopes"));
        }
        witness.record(id, "main.source_rust_module_scopes");
        witness.record(id, "main.source_rust_module_declarations");
        let mut rows = statement.query([id])?;
        while let Some(row) = rows.next()? {
            if cancellation.is_cancelled() {
                return Err(StoreError::cancelled("loading crate scopes"));
            }
            let ordinal: i64 = row.get(0)?;
            scratch.ensure(128);
            if !seen.insert((id, ordinal)) {
                continue;
            }
            let blob_id = arena.intern_blob(id);
            arena.reserve_table(&mut result, 1);
            result.push(ScopeRow {
                blob_id,
                scope_ordinal: ordinal,
                start_byte: row.get(1)?,
                end_byte: row.get(2)?,
            });
        }
    }
    arena.scopes = result;
    arena.mark_loaded_input("cr_scopes");
    Ok(())
}

/// Build the placed module declarations, preserving the SQL primary-key
/// failure when two distinct declarations map one module path differently.
pub(crate) fn load_module_declarations(
    conn: &Connection,
    arena: &mut SolverArena,
    witness: &mut MainReadTracker,
    cancellation: &crate::CancellationToken,
) -> Result<ScopedRows<ModuleDeclaration>> {
    let mut scratch = witness.scratch_budget();
    let mut output_budget = witness.scratch_budget();
    let mut statement = conn.prepare_cached(NATIVE_MODULE_INVENTORY_SQL)?;
    let mut declarations = BTreeSet::new();
    for index in 0..arena.members.len() {
        if cancellation.is_cancelled() {
            return Err(StoreError::cancelled("loading module declarations"));
        }
        let member = arena.members[index];
        let blob = arena.blob_store_id(member.blob_id);
        witness.record(blob, "main.source_rust_module_inventory");
        witness.record(blob, "main.source_rust_module_declarations");
        let mut rows = statement.query(rusqlite::params![blob, member.scope_ordinal])?;
        while let Some(row) = rows.next()? {
            if cancellation.is_cancelled() {
                return Err(StoreError::cancelled("loading module declarations"));
            }
            let name = row
                .get_ref(0)?
                .as_str()
                .map_err(|e| StoreError::corrupt(e.to_string()))?;
            let parent_len = arena.string(member.module_path).len();
            scratch.ensure(256 + 2 * parent_len + 2 * name.len());
            let parent = arena.string(member.module_path);
            declarations.insert((
                format!("{parent}::{name}"),
                parent.to_owned(),
                name.to_owned(),
            ));
        }
    }
    output_budget.ensure(
        declarations
            .len()
            .saturating_mul(std::mem::size_of::<ModuleDeclaration>()),
    );
    let mut result = Vec::with_capacity(declarations.len());
    let mut last_path: Option<String> = None;
    for (path, parent, name) in declarations {
        if last_path.as_deref() == Some(&path) {
            return Err(StoreError::corrupt(format!(
                "duplicate module declaration path {path}"
            )));
        }
        let module_path = arena.intern_str(&path);
        let parent_module_path = arena.intern_str(&parent);
        let module_name = arena.intern_str(&name);
        result.push(ModuleDeclaration {
            module_path,
            parent_module_path,
            module_name,
        });
        last_path = Some(path);
    }
    Ok(ScopedRows {
        rows: result,
        _budget: output_budget,
    })
}

/// Port both live segment views, scoped to blobs with placed impl sources.
pub(crate) fn load_impl_segments(
    conn: &Connection,
    source_blobs: &[i64],
    arena: &mut SolverArena,
    witness: &mut MainReadTracker,
    cancellation: &crate::CancellationToken,
) -> Result<ImplSegments> {
    let mut scratch = witness.scratch_budget();
    let mut statement = conn.prepare_cached(NATIVE_IMPL_SEGMENTS_SQL)?;
    scratch.ensure(source_blobs.len().saturating_mul(128));
    let blobs: BTreeSet<_> = source_blobs.iter().copied().collect();
    let mut result = ImplSegments::new(witness);
    for blob in blobs {
        if cancellation.is_cancelled() {
            return Err(StoreError::cancelled("loading impl segments"));
        }
        witness.record(blob, "main.resolution_trait_implementations");
        witness.record(blob, "main.resolution_inherent_implementations");
        let mut rows = statement.query([blob])?;
        while let Some(row) = rows.next()? {
            if cancellation.is_cancelled() {
                return Err(StoreError::cancelled("loading impl segments"));
            }
            let side: i64 = row.get(0)?;
            let relation_key = row.get(1)?;
            let ordinal = row.get(2)?;
            let segment = row
                .get_ref(3)?
                .as_str()
                .map_err(|e| StoreError::corrupt(e.to_string()))?;
            let segment = arena.intern_str(segment);
            let blob_id = arena.intern_blob(blob);
            let target = if side == 0 {
                &mut result.subject
            } else {
                &mut result.trait_
            };
            result.budget.reserve_vec(target, 1);
            target.push(ImplSegment {
                blob_id,
                relation_key,
                ordinal,
                segment,
            });
        }
    }
    Ok(result)
}

pub(in crate::analyzer::store) const NATIVE_IMPL_DECLARATIONS_SQL: &str = "
    SELECT segment.occurrence_id,CASE WHEN count(DISTINCT item.declaration_id)=1 THEN min(item.declaration_id) END
    FROM main.source_rust_impl_items item JOIN main.source_rust_type_segments segment
      ON segment.blob_id=item.blob_id AND segment.type_occurrence_id=item.target_type_occurrence_id
    WHERE item.blob_id=?1 GROUP BY segment.occurrence_id";

pub(in crate::analyzer::store) const NATIVE_IMPL_SOURCES_SQL: &str = "
    SELECT subject.relation_key,subject.impl_site,subject.terminal_spelling,subject.position,
           implemented.terminal_spelling,implemented.position,context.source_occurrence,subject.impl_start_byte,subject.impl_end_byte,1
    FROM main.resolution_trait_implementations subject
    JOIN main.resolution_trait_implementations implemented ON implemented.blob_id=subject.blob_id AND implemented.relation_key=subject.relation_key AND implemented.side='trait' AND implemented.terminal_spelling IS NOT NULL
    LEFT JOIN main.resolution_rust_reference_contexts context ON context.blob_id=subject.blob_id AND context.semantic_key=subject.impl_site
    WHERE subject.blob_id=?1 AND subject.side='subject' AND subject.terminal_spelling IS NOT NULL
    UNION ALL
    SELECT relation_key,impl_site,terminal_spelling,position,NULL,NULL,impl_declaration_id,impl_start_byte,impl_end_byte,0
    FROM main.resolution_inherent_implementations WHERE blob_id=?1 AND segment IS NULL";

/// Load trait and inherent impl headers, placing them in their containing
/// member modules and retaining an impl declaration only when uniquely linked.
pub(crate) fn load_impl_sources(
    conn: &Connection,
    arena: &mut SolverArena,
    witness: &mut MainReadTracker,
    cancellation: &crate::CancellationToken,
) -> Result<ScopedRows<i64>> {
    let mut scratch = witness.scratch_budget();
    let mut output_budget = witness.scratch_budget();
    let mut declarations_query = conn.prepare_cached(NATIVE_IMPL_DECLARATIONS_SQL)?;
    let mut query = conn.prepare_cached(NATIVE_IMPL_SOURCES_SQL)?;
    let mut members = BTreeMap::<i64, Vec<MemberRow>>::new();
    scratch.ensure(arena.members.len().saturating_mul(192));
    for member in &arena.members {
        members
            .entry(arena.blob_store_id(member.blob_id))
            .or_default()
            .push(*member);
    }
    let mut scopes = BTreeMap::<i64, Vec<ScopeRow>>::new();
    scratch.ensure(arena.scopes.len().saturating_mul(192));
    for scope in &arena.scopes {
        scopes
            .entry(arena.blob_store_id(scope.blob_id))
            .or_default()
            .push(*scope);
    }
    let mut scope_owners = BTreeMap::<(i64, i64), BTreeSet<StrId>>::new();
    scratch.ensure(arena.members.len().saturating_mul(256));
    for member in &arena.members {
        scope_owners
            .entry((arena.blob_store_id(member.blob_id), member.scope_ordinal))
            .or_default()
            .insert(member.module_path);
    }
    let mut sources = BTreeMap::<(u32, i64, StrId), ImplSource>::new();
    for (blob, placed_members) in members {
        if cancellation.is_cancelled() {
            return Err(StoreError::cancelled("loading impl sources"));
        }
        for relation in [
            "main.source_rust_impl_items",
            "main.source_rust_type_segments",
            "main.resolution_rust_reference_contexts",
            "main.resolution_trait_implementations",
            "main.resolution_inherent_implementations",
        ] {
            witness.record(blob, relation);
        }
        let mut index_budget = witness.scratch_budget();
        let member_index = super::interval_index::IntervalIndex::new(
            placed_members
                .into_iter()
                .map(|row| (row.start_byte, row.end_byte, row)),
            &mut index_budget,
        );
        let scope_index = super::interval_index::IntervalIndex::new(
            scopes
                .remove(&blob)
                .unwrap_or_default()
                .into_iter()
                .map(|row| (row.start_byte, row.end_byte, row)),
            &mut index_budget,
        );
        let mut declarations_budget = witness.scratch_budget();
        let mut declarations = BTreeMap::new();
        let mut declarations_loaded = false;
        let mut rows = query.query([blob])?;
        while let Some(row) = rows.next()? {
            if cancellation.is_cancelled() {
                return Err(StoreError::cancelled("loading impl sources"));
            }
            let relation_key: i64 = row.get(0)?;
            let impl_site: i64 = row.get(1)?;
            let subject_name = match row.get_ref(2)? {
                rusqlite::types::ValueRef::Null => None,
                rusqlite::types::ValueRef::Text(value) => Some(arena.intern_str(
                    std::str::from_utf8(value).map_err(|e| StoreError::corrupt(e.to_string()))?,
                )),
                _ => return Err(StoreError::corrupt("invalid impl subject name")),
            };
            let subject_segments = row.get(3)?;
            let trait_name = match row.get_ref(4)? {
                rusqlite::types::ValueRef::Null => None,
                rusqlite::types::ValueRef::Text(value) => Some(arena.intern_str(
                    std::str::from_utf8(value).map_err(|e| StoreError::corrupt(e.to_string()))?,
                )),
                _ => return Err(StoreError::corrupt("invalid impl trait name")),
            };
            let trait_segments = row.get(5)?;
            let source_or_declaration: Option<i64> = row.get(6)?;
            let is_trait: bool = row.get(9)?;
            let impl_declaration_id = if is_trait {
                if !declarations_loaded {
                    let mut declaration_rows = declarations_query.query([blob])?;
                    while let Some(row) = declaration_rows.next()? {
                        if cancellation.is_cancelled() {
                            return Err(StoreError::cancelled("loading impl declarations"));
                        }
                        let occurrence: i64 = row.get(0)?;
                        let declaration: Option<i64> = row.get(1)?;
                        declarations_budget.ensure(192);
                        declarations.insert(occurrence, declaration);
                    }
                    declarations_loaded = true;
                }
                source_or_declaration
                    .and_then(|occurrence| declarations.get(&occurrence).copied().flatten())
            } else {
                source_or_declaration
            };
            let start: i64 = row.get(7)?;
            let end: i64 = row.get(8)?;
            let mut row_budget = witness.scratch_budget();
            let placed_members = member_index.covering(start, end, &mut row_budget);
            let containing_scopes = scope_index.covering(start, end, &mut row_budget);
            for member in &placed_members {
                let mut inside_inner = false;
                for scope in &containing_scopes {
                    if scope.scope_ordinal == member.scope_ordinal
                        || scope.start_byte < member.start_byte
                        || scope.end_byte > member.end_byte
                        || start < scope.start_byte
                        || end > scope.end_byte
                    {
                        continue;
                    }
                    if scope.start_byte == member.start_byte && scope.end_byte == member.end_byte {
                        if scope_owners
                            .get(&(blob, scope.scope_ordinal))
                            .is_some_and(|owners| {
                                owners.iter().any(|&owner| owner != member.module_path)
                            })
                        {
                            return Err(StoreError::corrupt(
                                "ambiguous implementation module extent",
                            ));
                        }
                    } else {
                        inside_inner = true;
                        break;
                    }
                }
                if inside_inner {
                    continue;
                }
                let source = ImplSource {
                    blob_id: member.blob_id,
                    relation_key,
                    module_path: member.module_path,
                    impl_site,
                    subject_name,
                    subject_segments,
                    trait_name,
                    trait_segments,
                    impl_declaration_id,
                };
                scratch.ensure(256);
                if let Some(previous) =
                    sources.insert((member.blob_id, relation_key, member.module_path), source)
                    && previous != source
                {
                    return Err(StoreError::corrupt("conflicting implementation source"));
                }
            }
        }
    }
    let relation = extra_relation(
        arena,
        "cr_impl_sources",
        &[
            "blob_id",
            "relation_key",
            "module_path",
            "impl_site",
            "subject_name",
            "subject_segments",
            "trait_name",
            "trait_segments",
            "impl_declaration_id",
        ],
    );
    let mut selected_blobs = BTreeSet::new();
    for source in sources.into_values() {
        let blob = arena.blob_store_id(source.blob_id);
        scratch.ensure(128);
        selected_blobs.insert(blob);
        extra_row(
            arena,
            relation,
            [
                ExtraInputCell::Int(blob),
                ExtraInputCell::Int(source.relation_key),
                ExtraInputCell::Text(source.module_path),
                ExtraInputCell::Int(source.impl_site),
                optional_text(source.subject_name),
                ExtraInputCell::Int(source.subject_segments),
                optional_text(source.trait_name),
                optional_int(source.trait_segments),
                optional_int(source.impl_declaration_id),
            ],
        );
    }
    output_budget.ensure(
        selected_blobs
            .len()
            .saturating_mul(std::mem::size_of::<i64>()),
    );
    Ok(ScopedRows {
        rows: selected_blobs.into_iter().collect(),
        _budget: output_budget,
    })
}

/// Port `cr_module_imports` by joining source imports to the resolution scope
/// of each placed member. Equal matches remain separate view occurrences.
pub(crate) fn load_module_imports(
    conn: &Connection,
    arena: &mut SolverArena,
    witness: &mut MainReadTracker,
    cancellation: &crate::CancellationToken,
) -> Result<ScopedRows<SourceImportRow>> {
    let mut scratch = witness.scratch_budget();
    let mut output_budget = witness.scratch_budget();
    let mut statement = conn.prepare_cached(NATIVE_MODULE_RESOLUTION_SCOPE_SQL)?;
    let mut imports = Vec::new();
    let mut by_owner: BTreeMap<_, Vec<SourceImportRow>> = BTreeMap::new();
    for index in 0..arena.source_imports.len() {
        let import = arena.source_imports[index];
        if let Some(scope) = import.binder_scope {
            scratch.ensure(128 + std::mem::size_of::<SourceImportRow>());
            by_owner
                .entry((import.blob_id, import.module_path, scope))
                .or_default()
                .push(import);
        }
    }
    for index in 0..arena.members.len() {
        if cancellation.is_cancelled() {
            return Err(StoreError::cancelled("loading module imports"));
        }
        let member = arena.members[index];
        let blob = arena.blob_store_id(member.blob_id);
        witness.record(blob, "main.source_rust_module_scopes");
        let mut scopes = statement.query(rusqlite::params![blob, member.scope_ordinal])?;
        while let Some(scope) = scopes.next()? {
            let resolution_scope: Option<i64> = scope.get(0)?;
            let Some(resolution_scope) = resolution_scope else {
                continue;
            };
            for &import in by_owner
                .get(&(member.blob_id, member.module_path, resolution_scope))
                .into_iter()
                .flatten()
            {
                if cancellation.is_cancelled() {
                    return Err(StoreError::cancelled("loading module imports"));
                }
                output_budget.reserve_vec(&mut imports, 1);
                imports.push(import);
            }
        }
    }
    Ok(ScopedRows {
        rows: imports,
        _budget: output_budget,
    })
}

/// Port `cr_member_imports` using placed member extents and nested scopes.
pub(crate) fn load_member_imports(
    conn: &Connection,
    arena: &mut SolverArena,
    witness: &mut MainReadTracker,
    cancellation: &crate::CancellationToken,
) -> Result<ScopedRows<MemberImport>> {
    let mut scratch = witness.scratch_budget();
    let mut output_budget = witness.scratch_budget();
    // A member can only be shadowed by a scope in its own blob. Index once
    // so imports do not repeatedly scan every scope in the crate.
    let mut scopes_by_blob = HashMap::<_, Vec<(i64, i64, i64)>>::new();
    for scope in &arena.scopes {
        if cancellation.is_cancelled() {
            return Err(StoreError::cancelled("indexing member import scopes"));
        }
        scratch.ensure(128);
        scopes_by_blob.entry(scope.blob_id).or_default().push((
            scope.start_byte,
            scope.end_byte,
            scope.scope_ordinal,
        ));
    }
    for scopes in scopes_by_blob.values_mut() {
        scopes.sort_unstable();
    }
    let mut statement = conn.prepare_cached(NATIVE_MEMBER_IMPORTS_SQL)?;
    let mut result = Vec::new();
    for index in 0..arena.members.len() {
        if cancellation.is_cancelled() {
            return Err(StoreError::cancelled("loading member imports"));
        }
        let member = arena.members[index];
        let blob = arena.blob_store_id(member.blob_id);
        witness.record(blob, "main.source_rust_import_targets");
        witness.record(blob, "main.source_imports");
        let mut rows =
            statement.query(rusqlite::params![blob, member.start_byte, member.end_byte])?;
        while let Some(row) = rows.next()? {
            if cancellation.is_cancelled() {
                return Err(StoreError::cancelled("loading member imports"));
            }
            let start: i64 = row.get(12)?;
            let end: i64 = row.get(13)?;
            let nested = scopes_by_blob.get(&member.blob_id).is_some_and(|scopes| {
                let limit = scopes.partition_point(|&(scope_start, _, _)| scope_start <= start);
                scopes[..limit]
                    .iter()
                    .any(|&(scope_start, scope_end, ordinal)| {
                        ordinal != member.scope_ordinal
                            && scope_start >= member.start_byte
                            && scope_end <= member.end_byte
                            && end <= scope_end
                    })
            });
            if nested {
                continue;
            }
            let mut payload_bytes = 0usize;
            for column in [2, 3, 5, 6, 11] {
                if let rusqlite::types::ValueRef::Text(text) = row.get_ref(column)? {
                    payload_bytes = payload_bytes.saturating_add(text.len().saturating_mul(10));
                }
            }
            scratch.ensure(payload_bytes);
            let bound_name: Option<String> = row.get(2)?;
            let imported_name: Option<String> = row.get(3)?;
            let visibility: Option<String> = row.get(5)?;
            let cfg_condition: Option<String> = row.get(6)?;
            let names: Option<String> = row.get(11)?;
            let macro_use_names = names
                .map(|json| -> Result<Vec<_>> {
                    let parsed: Vec<String> = serde_json::from_str(&json)
                        .map_err(|e| StoreError::corrupt(e.to_string()))?;
                    output_budget.ensure(parsed.len().saturating_mul(std::mem::size_of::<u32>()));
                    Ok(parsed.iter().map(|name| arena.intern_str(name)).collect())
                })
                .transpose()?;
            let bound_name = arena.intern_str_opt(bound_name.as_deref());
            let imported_name = arena.intern_str_opt(imported_name.as_deref());
            let visibility = arena.intern_str_opt(visibility.as_deref());
            let cfg_condition = arena.intern_str_opt(cfg_condition.as_deref());
            output_budget.reserve_vec(&mut result, 1);
            result.push(MemberImport {
                blob_id: member.blob_id,
                import_ordinal: row.get(0)?,
                module_path: member.module_path,
                binder_scope: row.get(1)?,
                bound_name,
                imported_name,
                is_glob: row.get::<_, Option<i64>>(4)?.map(|v| v != 0),
                visibility,
                cfg_condition,
                is_macro_use: row.get::<_, Option<i64>>(7)?.map(|v| v != 0),
                local_start: row.get(8)?,
                is_extern_crate: row.get::<_, Option<i64>>(9)?.map(|v| v != 0),
                macro_use_scope: row.get(10)?,
                macro_use_names,
                rel_path: member.rel_path,
            });
        }
    }
    Ok(ScopedRows {
        rows: result,
        _budget: output_budget,
    })
}

/// Admit cfg-active placed imports and retain their structured first path
/// segment. Unknown activations are left to the open-inventory input.
pub(crate) fn load_source_imports(
    conn: &Connection,
    member_imports: &[MemberImport],
    cfg_atoms: &BTreeSet<String>,
    arena: &mut SolverArena,
    witness: &mut MainReadTracker,
    cancellation: &crate::CancellationToken,
) -> Result<()> {
    let mut scratch = witness.scratch_budget();
    use brokk_bifrost_core::analyzer::rust_facts::decode_rust_cfg_condition;
    use brokk_bifrost_rust::selected_context::RustSelectedActivation;
    let mut statement = conn.prepare_cached(NATIVE_IMPORT_MODULE_FIRST_SEGMENT_SQL)?;
    let mut unique = BTreeSet::new();
    for member in member_imports {
        if cancellation.is_cancelled() {
            return Err(StoreError::cancelled("loading source imports"));
        }
        let cfg = member
            .cfg_condition
            .ok_or_else(|| StoreError::corrupt("import has no cfg condition"))?;
        scratch.ensure(arena.string(cfg).len().saturating_mul(20));
        let condition = decode_rust_cfg_condition(arena.string(cfg))
            .ok_or_else(|| StoreError::corrupt("invalid import cfg condition"))?;
        if brokk_bifrost_rust::cfg::crate_activation(cfg_atoms, &condition)
            != RustSelectedActivation::Active
        {
            continue;
        }
        let blob = arena.blob_store_id(member.blob_id);
        witness.record(blob, "main.source_rust_import_module_segments");
        let mut rows = statement.query(rusqlite::params![blob, member.import_ordinal])?;
        let head_segment = if let Some(row) = rows.next()? {
            match row.get_ref(0)? {
                rusqlite::types::ValueRef::Null => None,
                rusqlite::types::ValueRef::Text(bytes) => Some(arena.intern_str(
                    std::str::from_utf8(bytes).map_err(|e| StoreError::corrupt(e.to_string()))?,
                )),
                _ => return Err(StoreError::corrupt("invalid import path segment")),
            }
        } else {
            None
        };
        if rows.next()?.is_some() {
            return Err(StoreError::corrupt("multiple first import path segments"));
        }
        let import = SourceImportRow {
            blob_id: member.blob_id,
            import_ordinal: member.import_ordinal,
            module_path: member.module_path,
            binder_scope: Some(member.binder_scope),
            bound_name: member.bound_name,
            imported_name: member.imported_name,
            is_glob: member
                .is_glob
                .ok_or_else(|| StoreError::corrupt("active import has no glob flag"))?,
            visibility: member
                .visibility
                .ok_or_else(|| StoreError::corrupt("active import has no visibility"))?,
            head_segment,
            is_macro_use: member
                .is_macro_use
                .ok_or_else(|| StoreError::corrupt("active import has no macro-use flag"))?,
            is_extern_crate: member
                .is_extern_crate
                .ok_or_else(|| StoreError::corrupt("active import has no extern flag"))?,
        };
        scratch.ensure(128);
        unique.insert(import);
    }
    arena.charge_table::<SourceImportRow>(unique.len());
    arena.source_imports = unique.into_iter().collect();
    arena.mark_loaded_input("cr_source_imports");
    Ok(())
}

/// Keep cfg-unknown imports open at the affected module/name and namespace.
/// Physical placements share one primary diagnostic, chosen by logical path.
pub(crate) fn add_unknown_import_gaps(
    imports: &[MemberImport],
    cfg_atoms: &BTreeSet<String>,
    arena: &mut SolverArena,
    witness: &MainReadTracker,
    cancellation: &crate::CancellationToken,
) -> Result<()> {
    let mut scratch = witness.scratch_budget();
    use brokk_bifrost_core::analyzer::rust_facts::decode_rust_cfg_condition;
    use brokk_bifrost_rust::selected_context::RustSelectedActivation;
    type Group = (StrId, u32, i64, Option<StrId>, Option<StrId>);
    let mut pending: BTreeMap<Group, Vec<(StrId, GapInputRow)>> = BTreeMap::new();
    for import in imports {
        if cancellation.is_cancelled() {
            return Err(StoreError::cancelled("building unknown import gaps"));
        }
        let cfg = import
            .cfg_condition
            .ok_or_else(|| StoreError::corrupt("import has no cfg condition"))?;
        scratch.ensure(arena.string(cfg).len().saturating_mul(20));
        let condition = decode_rust_cfg_condition(arena.string(cfg))
            .ok_or_else(|| StoreError::corrupt("invalid import cfg condition"))?;
        if brokk_bifrost_rust::cfg::crate_activation(cfg_atoms, &condition)
            != RustSelectedActivation::Unknown
        {
            continue;
        }
        let glob = import
            .is_glob
            .ok_or_else(|| StoreError::corrupt("unknown import has no glob flag"))?;
        let extern_crate = import
            .is_extern_crate
            .ok_or_else(|| StoreError::corrupt("unknown import has no extern flag"))?;
        let macro_use = import
            .is_macro_use
            .ok_or_else(|| StoreError::corrupt("unknown import has no macro-use flag"))?;
        let mut targets = Vec::<(Option<&str>, Option<StrId>, bool)>::new();
        scratch.ensure(
            256 + import
                .macro_use_names
                .as_ref()
                .map_or(0, |names| names.len().saturating_mul(64)),
        );
        if !extern_crate {
            if (import.local_start.is_none() || (import.bound_name.is_some() && !glob))
                && (import.bound_name.is_some() || glob)
            {
                targets.push((None, if glob { None } else { import.bound_name }, glob));
            }
        } else if import.local_start.is_none() {
            if let Some(name) = import.bound_name {
                targets.push((Some("type"), Some(name), false));
            }
            match import.macro_use_scope {
                None | Some(2) => targets.push((Some("macro"), None, false)),
                Some(0) if macro_use => targets.push((Some("macro"), None, false)),
                Some(0) => {}
                Some(1)
                    if macro_use || import.macro_use_names.as_ref().is_none_or(Vec::is_empty) =>
                {
                    targets.push((Some("macro"), None, false))
                }
                Some(1) => {
                    for &name in import.macro_use_names.as_ref().unwrap() {
                        targets.push((Some("macro"), Some(name), false));
                    }
                }
                Some(_) => return Err(StoreError::corrupt("invalid extern macro-use scope")),
            }
        }
        let blob = arena.blob_store_id(import.blob_id);
        for (namespace, name, module_level) in targets {
            let namespace = namespace.map(|value| arena.intern_str(value));
            let owner = arena.string(import.module_path);
            let suffix = name.map(|name| arena.string(name));
            let subject_len = owner.len() + suffix.map_or(0, |name| name.len() + 2);
            let cfg_len = arena.string(cfg).len();
            scratch.ensure(subject_len.saturating_mul(8) + cfg_len.saturating_mul(8) + 512);
            let subject = match name {
                Some(name) => format!(
                    "{}::{}",
                    arena.string(import.module_path),
                    arena.string(name)
                ),
                None => arena.string(import.module_path).to_owned(),
            };
            let mut detail = serde_json::json!({"subject_level":if module_level {"module"} else {"binding"}, "member_blob":blob,"import_ordinal":import.import_ordinal,"cfg_condition":arena.string(cfg)});
            if let Some(namespace) = namespace {
                detail["namespace"] = serde_json::Value::String(arena.string(namespace).to_owned());
            }
            if !extern_crate && import.local_start.is_some() {
                detail["binder_scope"] = serde_json::json!(import.binder_scope);
            }
            let gap_kind = Some(arena.intern_str("unknown_activation"));
            let subject = Some(arena.intern_str(&subject));
            let detail = Some(arena.intern_str(&detail.to_string()));
            let gap = GapInputRow {
                gap_kind,
                subject,
                detail,
                inventory_owner_module: Some(import.module_path),
                inventory_source_module: Some(import.module_path),
                inventory_source_path: Some(import.rel_path),
                inventory_namespace: namespace,
                inventory_secondary_namespace: None,
                inventory_binding_name: None,
                inventory_visibility: import.visibility,
                inventory_extra: 0,
                source_gaps: Vec::new(),
            };
            scratch.ensure(256 + std::mem::size_of::<GapInputRow>());
            pending
                .entry((
                    import.module_path,
                    import.blob_id,
                    import.import_ordinal,
                    namespace,
                    name,
                ))
                .or_default()
                .push((import.rel_path, gap));
        }
    }
    for (_, mut group) in pending {
        group.sort_by(|a, b| arena.string(a.0).cmp(arena.string(b.0)));
        for (index, (_, mut gap)) in group.into_iter().enumerate() {
            gap.inventory_extra = i64::from(index > 0);
            arena.reserve_gaps(1);
            arena.gaps.push(gap);
        }
    }
    Ok(())
}

/// Retain unknown cfg declarations as scoped uncertainty; never infer absence
/// from a declaration that did not become an active export.
pub(crate) fn add_unknown_declaration_gaps(
    conn: &Connection,
    arena: &mut SolverArena,
    witness: &mut MainReadTracker,
    cancellation: &crate::CancellationToken,
) -> Result<()> {
    let mut scratch = witness.scratch_budget();
    use crate::analyzer::store::source_facts::decode_rust_declaration_kind;
    use brokk_bifrost_core::analyzer::rust_facts::RustDeclarationKind as Kind;
    let mut constructors = conn.prepare_cached(NATIVE_CONSTRUCTOR_EXHAUSTIVENESS_SQL)?;
    scratch.ensure(arena.members.len().saturating_mul(256));
    let mut paths = BTreeMap::<(u32, StrId, i64), Vec<StrId>>::new();
    for member in &arena.members {
        paths
            .entry((member.blob_id, member.module_path, member.scope_ordinal))
            .or_default()
            .push(member.rel_path);
    }
    let root = arena.intern_str("crate");
    let mut pending = Vec::<GapInputRow>::new();
    for index in 0..arena.source_declarations.len() {
        if cancellation.is_cancelled() {
            return Err(StoreError::cancelled("building unknown declaration gaps"));
        }
        let declaration = arena.source_declarations[index];
        if declaration.activation != -1 || declaration.nearest_declaration_boundary != Some(0) {
            continue;
        }
        let kind = declaration
            .declaration_kind
            .map(decode_rust_declaration_kind)
            .transpose()?;
        let namespace = match kind {
            Some(
                Kind::Struct
                | Kind::Enum
                | Kind::Union
                | Kind::Trait
                | Kind::InlineModule
                | Kind::ExternalModule
                | Kind::TypeAlias,
            ) => Some("type"),
            Some(Kind::Function | Kind::FunctionSignature | Kind::Const | Kind::Static) => {
                Some("value")
            }
            Some(Kind::Macro) => Some("macro"),
            Some(Kind::Field | Kind::AssociatedType) => continue,
            // Enum variants open their owning enum and are handled with enum inputs.
            Some(Kind::EnumVariant) => continue,
            None => None,
        };
        let blob = arena.blob_store_id(declaration.blob_id);
        let has_constructor = if kind == Some(Kind::Struct) {
            witness.record(blob, "main.source_rust_declaration_properties");
            let mut rows =
                constructors.query(rusqlite::params![blob, declaration.declaration_id])?;
            rows.next()?
                .map(|row| row.get::<_, Option<i64>>(0))
                .transpose()?
                .flatten()
                .is_some()
        } else {
            false
        };
        let namespace = namespace.map(|name| arena.intern_str(name));
        let secondary = has_constructor.then(|| arena.intern_str("value"));
        let exported_macro = declaration.macro_exported == Some(true);
        let owner = if exported_macro {
            root
        } else {
            declaration.module_path
        };
        let binding_name =
            (exported_macro && owner != declaration.module_path).then_some(declaration.identifier);
        let visibility = if exported_macro {
            arena.intern_str("public")
        } else {
            declaration.visibility
        };
        let module = arena.string(declaration.module_path);
        let identifier = arena.string(declaration.identifier);
        scratch.ensure(
            module
                .len()
                .saturating_add(identifier.len())
                .saturating_add(arena.string(declaration.cfg_condition).len())
                .saturating_mul(10)
                + 512,
        );
        let subject = format!(
            "{}::{}",
            arena.string(declaration.module_path),
            arena.string(declaration.identifier)
        );
        let detail = serde_json::json!({"subject_level":"binding","member_blob":blob,"declaration_id":declaration.declaration_id,"cfg_condition":arena.string(declaration.cfg_condition)}).to_string();
        let kind = Some(arena.intern_str("unknown_activation"));
        let subject = Some(arena.intern_str(&subject));
        let detail = Some(arena.intern_str(&detail));
        let candidate_paths = paths.get(&(
            declaration.blob_id,
            declaration.module_path,
            declaration.module_scope_ordinal,
        ));
        scratch.ensure(
            candidate_paths
                .map_or(0, Vec::len)
                .saturating_mul(std::mem::size_of::<StrId>()),
        );
        let mut placements = candidate_paths.cloned().unwrap_or_default();
        if placements.is_empty() {
            return Err(StoreError::corrupt(
                "unknown declaration has no placed member",
            ));
        }
        placements.sort_by(|a, b| arena.string(*a).cmp(arena.string(*b)));
        for (index, path) in placements.into_iter().enumerate() {
            scratch.reserve_vec(&mut pending, 1);
            pending.push(GapInputRow {
                gap_kind: kind,
                subject,
                detail,
                inventory_owner_module: Some(owner),
                inventory_source_module: Some(declaration.module_path),
                inventory_source_path: Some(path),
                inventory_namespace: namespace,
                inventory_secondary_namespace: secondary,
                inventory_binding_name: binding_name,
                inventory_visibility: Some(visibility),
                inventory_extra: i64::from(index > 0),
                source_gaps: Vec::new(),
            });
        }
    }
    arena.reserve_gaps(pending.len());
    arena.gaps.extend(pending);
    Ok(())
}

/// Place declarations in their innermost containing module and evaluate cfg.
/// Ambiguous equal extents are rejected instead of choosing a module by id.
pub(crate) fn load_source_declarations(
    conn: &Connection,
    cfg_atoms: &BTreeSet<String>,
    arena: &mut SolverArena,
    witness: &mut MainReadTracker,
    cancellation: &crate::CancellationToken,
) -> Result<()> {
    let mut scratch = witness.scratch_budget();
    use brokk_bifrost_core::analyzer::rust_facts::decode_rust_cfg_condition;
    use brokk_bifrost_rust::selected_context::RustSelectedActivation;
    let mut statement = conn.prepare_cached(NATIVE_SOURCE_DECLARATIONS_SQL)?;
    scratch.ensure(arena.members.len().saturating_mul(128));
    let blob_ids: BTreeSet<_> = arena
        .members
        .iter()
        .map(|member| arena.blob_store_id(member.blob_id))
        .collect();
    let mut scopes_by_blob: BTreeMap<i64, Vec<ScopeRow>> = BTreeMap::new();
    for index in 0..arena.scopes.len() {
        let scope = arena.scopes[index];
        let blob = arena.blob_store_id(scope.blob_id);
        scratch.ensure(128 + std::mem::size_of::<ScopeRow>());
        scopes_by_blob.entry(blob).or_default().push(scope);
    }
    let mut members_by_scope: BTreeMap<(i64, i64), Vec<MemberRow>> = BTreeMap::new();
    for index in 0..arena.members.len() {
        let member = arena.members[index];
        let blob = arena.blob_store_id(member.blob_id);
        scratch.ensure(128 + std::mem::size_of::<MemberRow>());
        members_by_scope
            .entry((blob, member.scope_ordinal))
            .or_default()
            .push(member);
    }
    let mut declarations = BTreeSet::new();
    for blob in blob_ids {
        if cancellation.is_cancelled() {
            return Err(StoreError::cancelled("loading Rust declarations"));
        }
        for relation in [
            "main.source_declarations",
            "main.source_declaration_visibilities",
            "main.source_rust_declaration_properties",
            "main.source_declaration_units",
            "main.code_units",
        ] {
            witness.record(blob, relation);
        }
        let mut rows = statement.query([blob])?;
        while let Some(row) = rows.next()? {
            if cancellation.is_cancelled() {
                return Err(StoreError::cancelled("loading Rust declarations"));
            }
            let declaration_id = row.get(0)?;
            let start: i64 = row.get(1)?;
            let end: i64 = row.get(2)?;
            let mut scope: Option<ScopeRow> = None;
            for candidate in scopes_by_blob
                .get(&blob)
                .into_iter()
                .flatten()
                .copied()
                .filter(|scope| start >= scope.start_byte && end <= scope.end_byte)
            {
                match scope {
                    None => scope = Some(candidate),
                    Some(old)
                        if (candidate.start_byte, -candidate.end_byte)
                            > (old.start_byte, -old.end_byte) =>
                    {
                        scope = Some(candidate)
                    }
                    Some(old)
                        if candidate.start_byte == old.start_byte
                            && candidate.end_byte == old.end_byte
                            && candidate.scope_ordinal != old.scope_ordinal =>
                    {
                        scratch.ensure(
                            (members_by_scope
                                .get(&(blob, old.scope_ordinal))
                                .map_or(0, Vec::len)
                                + members_by_scope
                                    .get(&(blob, candidate.scope_ordinal))
                                    .map_or(0, Vec::len))
                            .saturating_mul(128),
                        );
                        let owners = |ordinal| -> BTreeSet<_> {
                            members_by_scope
                                .get(&(blob, ordinal))
                                .into_iter()
                                .flatten()
                                .map(|member| member.module_path)
                                .collect()
                        };
                        let old_owners = owners(old.scope_ordinal);
                        let new_owners = owners(candidate.scope_ordinal);
                        if old_owners.is_empty() && !new_owners.is_empty() {
                            scope = Some(candidate);
                        } else if !old_owners.is_empty()
                            && !new_owners.is_empty()
                            && old_owners != new_owners
                        {
                            return Err(StoreError::corrupt("ambiguous containing module extent"));
                        }
                    }
                    _ => {}
                }
            }
            let ordinal = scope.map_or(0, |scope| scope.scope_ordinal);
            let visibility = row
                .get_ref(3)?
                .as_str()
                .map_err(|e| StoreError::corrupt(e.to_string()))?;
            let cfg = row
                .get_ref(4)?
                .as_str()
                .map_err(|e| StoreError::corrupt(e.to_string()))?;
            scratch.ensure(cfg.len().saturating_mul(20));
            let condition = decode_rust_cfg_condition(cfg)
                .ok_or_else(|| StoreError::corrupt("invalid declaration cfg"))?;
            let activation = match brokk_bifrost_rust::cfg::crate_activation(cfg_atoms, &condition)
            {
                RustSelectedActivation::Active => 1,
                RustSelectedActivation::Inactive => 0,
                RustSelectedActivation::Unknown => -1,
            };
            let visibility = arena.intern_str(visibility);
            let cfg_condition = arena.intern_str(cfg);
            let identifier = row
                .get_ref(8)?
                .as_str()
                .map_err(|e| StoreError::corrupt(e.to_string()))?;
            let identifier = arena.intern_str(identifier);
            let declaration_kind: Option<i64> = row.get(5)?;
            let macro_exported = row.get::<_, Option<i64>>(6)?.map(|value| value != 0);
            let boundary = row.get(7)?;
            for &member in members_by_scope.get(&(blob, ordinal)).into_iter().flatten() {
                scratch.ensure(192);
                declarations.insert(SourceDeclarationRow {
                    module_path: member.module_path,
                    blob_id: member.blob_id,
                    module_scope_ordinal: ordinal,
                    declaration_id,
                    visibility,
                    cfg_condition,
                    activation,
                    declaration_kind,
                    macro_exported,
                    nearest_declaration_boundary: boundary,
                    identifier,
                });
            }
        }
    }
    // A duplicate-placement gap can make a container declaration ambiguous.
    // Keep the gap but do not publish a definite declaration for that name.
    let mut conflicts = BTreeMap::<(StrId, StrId), BTreeSet<(u32, i64)>>::new();
    for declaration in &declarations {
        if matches!(declaration.declaration_kind, Some(1 | 4 | 5)) {
            scratch.ensure(256);
            conflicts
                .entry((declaration.module_path, declaration.identifier))
                .or_default()
                .insert((declaration.blob_id, declaration.declaration_id));
        }
    }
    scratch.ensure(arena.gaps.len().saturating_mul(128));
    let duplicate_subjects: HashSet<_> = arena
        .gaps
        .iter()
        .filter(|gap| {
            gap.gap_kind
                .is_some_and(|kind| arena.string(kind) == "duplicate_placement")
        })
        .filter_map(|gap| gap.subject)
        .collect();
    arena.charge_table::<SourceDeclarationRow>(declarations.len());
    let mut retained = Vec::with_capacity(declarations.len());
    for declaration in declarations {
        if matches!(declaration.declaration_kind, Some(1 | 4 | 5)) {
            let path = arena.string(declaration.module_path);
            let name = arena.string(declaration.identifier);
            let duplicate = arena
                .find_str(&format!("{path}::{name}"))
                .is_some_and(|subject| duplicate_subjects.contains(&subject));
            if duplicate
                && (declaration.declaration_kind == Some(1)
                    || conflicts
                        .get(&(declaration.module_path, declaration.identifier))
                        .is_some_and(|group| group.len() > 1))
            {
                continue;
            }
        }
        retained.push(declaration);
    }
    arena.source_declarations = retained;
    arena.mark_loaded_input("cr_source_declarations");
    Ok(())
}

/// Resolve structured visibility paths through the placed module graph.
pub(crate) fn load_restrictions(
    conn: &Connection,
    module_declarations: &[ModuleDeclaration],
    member_imports: &[MemberImport],
    arena: &mut SolverArena,
    witness: &mut MainReadTracker,
    cancellation: &crate::CancellationToken,
) -> Result<()> {
    let mut scratch = witness.scratch_budget();
    use brokk_bifrost_core::analyzer::rust_facts::{RustVisibility, decode_rust_visibility};
    let mut inputs = BTreeSet::new();
    let mut declarations = BTreeMap::<(i64, i64), BTreeSet<StrId>>::new();
    for index in 0..arena.source_declarations.len() {
        let row = arena.source_declarations[index];
        let blob = arena.blob_store_id(row.blob_id);
        scratch.ensure(256);
        inputs.insert((row.module_path, row.visibility));
        declarations
            .entry((blob, row.declaration_id))
            .or_default()
            .insert(row.module_path);
    }
    for row in member_imports {
        if let Some(visibility) = row.visibility {
            scratch.ensure(128);
            inputs.insert((row.module_path, visibility));
        }
    }
    let mut fields = conn.prepare_cached(NATIVE_CONSTRUCTOR_FIELDS_SQL)?;
    for ((blob, declaration), modules) in declarations {
        if cancellation.is_cancelled() {
            return Err(StoreError::cancelled("loading visibility restrictions"));
        }
        witness.record(blob, "main.source_rust_constructor_fields");
        let mut rows = fields.query(rusqlite::params![blob, declaration])?;
        while let Some(row) = rows.next()? {
            if cancellation.is_cancelled() {
                return Err(StoreError::cancelled("loading visibility restrictions"));
            }
            let visibility = row
                .get_ref(0)?
                .as_str()
                .map_err(|e| StoreError::corrupt(e.to_string()))?;
            let visibility = arena.intern_str(visibility);
            for &module in &modules {
                scratch.ensure(128);
                inputs.insert((module, visibility));
            }
        }
    }
    scratch.ensure(arena.members.len().saturating_mul(256));
    let mut parents = BTreeMap::new();
    let mut placed = BTreeSet::new();
    for member in &arena.members {
        placed.insert(member.module_path);
        if arena.string(member.placement) != "include"
            && let Some(parent) = member.parent_module_path
        {
            parents.insert(member.module_path, parent);
        }
    }
    let mut children = BTreeMap::new();
    scratch.ensure(module_declarations.len().saturating_mul(128));
    for declaration in module_declarations {
        if placed.contains(&declaration.module_path) {
            children.insert(
                (declaration.parent_module_path, declaration.module_name),
                declaration.module_path,
            );
        }
    }
    let crate_root = arena.intern_str("crate");
    let mut restrictions = Vec::new();
    for (owner, visibility) in inputs {
        if cancellation.is_cancelled() {
            return Err(StoreError::cancelled("resolving visibility restrictions"));
        }
        scratch.ensure(arena.string(visibility).len().saturating_mul(20));
        let decoded = decode_rust_visibility(arena.string(visibility))
            .ok_or_else(|| StoreError::corrupt("invalid Rust visibility"))?;
        let segments = match decoded {
            RustVisibility::Private | RustVisibility::Public | RustVisibility::Crate => continue,
            RustVisibility::SelfModule => vec!["self".to_owned()],
            RustVisibility::SuperModule => vec!["super".to_owned()],
            RustVisibility::InPath(segments) => segments,
        };
        let mut target = if segments
            .first()
            .is_some_and(|first| matches!(first.as_str(), "self" | "super" | "crate"))
        {
            Some(owner)
        } else {
            Some(crate_root)
        };
        for (position, segment) in segments.iter().enumerate() {
            let Some(current) = target else {
                break;
            };
            target = match segment.as_str() {
                "crate" if position == 0 => Some(crate_root),
                "self" => Some(current),
                "super" => parents.get(&current).copied(),
                _ => arena
                    .find_str(segment)
                    .and_then(|name| children.get(&(current, name)).copied()),
            };
        }
        if target.is_some_and(|path| {
            !super::state::module_path_prefix(arena.string(path), arena.string(owner))
        }) {
            target = None;
        }
        arena.reserve_table(&mut restrictions, 1);
        restrictions.push(RestrictionRow {
            module_path: owner,
            visibility,
            restricted_module_path: target,
        });
        if target.is_none() {
            let encoded = arena.string(visibility);
            scratch.ensure(encoded.len().saturating_mul(12) + 128);
            let detail = serde_json::json!({"visibility":arena.string(visibility),"reason":"UnresolvedVisibility"}).to_string();
            let gap_kind = Some(arena.intern_str("unresolved_visibility"));
            let detail = Some(arena.intern_str(&detail));
            arena.reserve_gaps(1);
            arena.gaps.push(GapInputRow {
                gap_kind,
                subject: Some(owner),
                detail,
                inventory_owner_module: None,
                inventory_source_module: None,
                inventory_source_path: None,
                inventory_namespace: None,
                inventory_secondary_namespace: None,
                inventory_binding_name: None,
                inventory_visibility: None,
                inventory_extra: 0,
                source_gaps: Vec::new(),
            });
        }
    }
    arena.restrictions = restrictions;
    arena.mark_loaded_input("cr_restrictions");
    Ok(())
}

/// Discover active enum containers from definition and member-scope facts.
/// Keep the least placed source path as their representative; all member paths
/// remain available independently for navigation.
pub(crate) fn load_enum_containers(
    conn: &Connection,
    arena: &mut SolverArena,
    witness: &mut MainReadTracker,
    cancellation: &crate::CancellationToken,
) -> Result<ScopedRows<EnumContainer>> {
    let mut scratch = witness.scratch_budget();
    let mut output_budget = witness.scratch_budget();
    use brokk_bifrost_core::analyzer::rust_facts::{RustVisibility, decode_rust_visibility};
    let identity = arena
        .identity
        .ok_or_else(|| StoreError::corrupt("missing crate identity"))?;
    let mut query = conn.prepare_cached(NATIVE_ENUM_CONTAINERS_SQL)?;
    let mut facts = BTreeMap::<(i64, i64), Vec<(i64, i64)>>::new();
    scratch.ensure(arena.source_declarations.len().saturating_mul(128));
    let blobs: BTreeSet<_> = arena
        .source_declarations
        .iter()
        .map(|row| arena.blob_store_id(row.blob_id))
        .collect();
    for blob in blobs {
        if cancellation.is_cancelled() {
            return Err(StoreError::cancelled("loading enum containers"));
        }
        for relation in [
            "main.source_native_declaration_bridges",
            "main.resolution_semantic_sites",
            "main.resolution_member_scope_properties",
        ] {
            witness.record(blob, relation);
        }
        let mut rows = query.query([blob])?;
        while let Some(row) = rows.next()? {
            if cancellation.is_cancelled() {
                return Err(StoreError::cancelled("loading enum containers"));
            }
            scratch.ensure(160);
            facts
                .entry((blob, row.get(0)?))
                .or_default()
                .push((row.get(1)?, row.get(2)?));
        }
    }
    scratch.ensure(arena.members.len().saturating_mul(128));
    let mut members = BTreeMap::<(u32, StrId), StrId>::new();
    for member in &arena.members {
        let key = (member.blob_id, member.module_path);
        let replace = members
            .get(&key)
            .is_none_or(|&old| arena.string(member.rel_path) < arena.string(old));
        if replace {
            members.insert(key, member.rel_path);
        }
    }
    let mut selected = BTreeMap::new();
    scratch.ensure((arena.restrictions.len() + arena.gaps.len()).saturating_mul(128));
    let restricted: HashSet<_> = arena
        .restrictions
        .iter()
        .filter(|row| row.restricted_module_path.is_some())
        .map(|row| (row.module_path, row.visibility))
        .collect();
    let duplicate_subjects: HashSet<_> = arena
        .gaps
        .iter()
        .filter(|gap| {
            gap.gap_kind
                .is_some_and(|kind| arena.string(kind) == "duplicate_placement")
        })
        .filter_map(|gap| gap.subject)
        .collect();
    for index in 0..arena.source_declarations.len() {
        if cancellation.is_cancelled() {
            return Err(StoreError::cancelled("building enum containers"));
        }
        let declaration = arena.source_declarations[index];
        if declaration.declaration_kind != Some(1)
            || declaration.activation != 1
            || declaration.nearest_declaration_boundary != Some(0)
        {
            continue;
        }
        let visibility = decode_rust_visibility(arena.string(declaration.visibility))
            .ok_or_else(|| StoreError::corrupt("invalid enum visibility"))?;
        if !matches!(
            visibility,
            RustVisibility::Public | RustVisibility::Private | RustVisibility::Crate
        ) && !restricted.contains(&(declaration.module_path, declaration.visibility))
        {
            continue;
        }
        let module = arena.string(declaration.module_path);
        let name = arena.string(declaration.identifier);
        scratch.ensure(module.len() + name.len() + 2);
        let path = format!(
            "{}::{}",
            arena.string(declaration.module_path),
            arena.string(declaration.identifier)
        );
        let blocked = arena
            .find_str(&path)
            .is_some_and(|subject| duplicate_subjects.contains(&subject));
        if blocked {
            continue;
        }
        let container_path = arena.intern_str(&path);
        let Some(&rel_path) = members.get(&(declaration.blob_id, declaration.module_path)) else {
            return Err(StoreError::corrupt("enum declaration has no member"));
        };
        let blob = arena.blob_store_id(declaration.blob_id);
        for &(semantic, scope) in facts
            .get(&(blob, declaration.declaration_id))
            .into_iter()
            .flatten()
        {
            let row = EnumContainer {
                container_path,
                blob_id: declaration.blob_id,
                declaration_id: declaration.declaration_id,
                definition_semantic_key: semantic,
                scope_node_key: scope,
                rel_path,
                module_path: declaration.module_path,
            };
            let key = (container_path, declaration.blob_id, semantic);
            scratch.ensure(256);
            if let Some(previous) = selected.insert(key, row)
                && previous != row
            {
                return Err(StoreError::corrupt("ambiguous enum scope"));
            }
        }
    }
    output_budget.ensure(
        selected
            .len()
            .saturating_mul(std::mem::size_of::<EnumContainer>()),
    );
    let enums: Vec<_> = selected.into_values().collect();
    let mut containers = BTreeSet::new();
    scratch.ensure((arena.members.len() + enums.len()).saturating_mul(128));
    for member in &arena.members {
        containers.insert(member.module_path);
    }
    for item in &enums {
        containers.insert(item.container_path);
    }
    arena.reserve_containers(containers.len());
    for container_path in containers {
        arena.containers.push(ContainerRow {
            crate_key: identity,
            container_path,
        });
    }
    arena.mark_loaded_input("cr_containers_all");
    let relation = extra_relation(
        arena,
        "cr_enums",
        &[
            "container_path",
            "blob_id",
            "definition_semantic_key",
            "scope_node_key",
            "rel_path",
            "module_path",
        ],
    );
    for item in &enums {
        let blob = arena.blob_store_id(item.blob_id);
        extra_row(
            arena,
            relation,
            [
                ExtraInputCell::Text(item.container_path),
                ExtraInputCell::Int(blob),
                ExtraInputCell::Int(item.definition_semantic_key),
                ExtraInputCell::Int(item.scope_node_key),
                ExtraInputCell::Text(item.rel_path),
                ExtraInputCell::Text(item.module_path),
            ],
        );
    }
    Ok(ScopedRows {
        rows: enums,
        _budget: output_budget,
    })
}

/// Direct-main enum scope census for walk evidence. A missing surface mapping
/// stays None so the caller can refuse incomplete evidence.
pub(crate) enum LoadedEnumCensus {
    Skipped,
    ExceededLimit,
    MissingSurfaceMapping,
    Rows(ScopedRows<EnumScopeCensus>),
}

pub(crate) fn load_enum_scope_census(
    conn: &Connection,
    enums: &[EnumContainer],
    arena: &mut SolverArena,
    witness: &mut MainReadTracker,
    cancellation: &crate::CancellationToken,
    enum_receipt_limit: Option<usize>,
) -> Result<LoadedEnumCensus> {
    let Some(limit) = enum_receipt_limit else {
        return Ok(LoadedEnumCensus::Skipped);
    };
    let mut scratch = witness.scratch_budget();
    let mut output_budget = witness.scratch_budget();
    if enums.is_empty() {
        return Ok(LoadedEnumCensus::Rows(ScopedRows {
            rows: Vec::new(),
            _budget: output_budget,
        }));
    }
    let mut statement = conn.prepare_cached(NATIVE_ENUM_SCOPE_CENSUS_SQL)?;
    scratch.ensure(arena.members.len().saturating_mul(256));
    let mut members = BTreeMap::<(u32, StrId), Vec<StrId>>::new();
    let mut placed = BTreeSet::<(u32, StrId, StrId)>::new();
    for member in &arena.members {
        members
            .entry((member.blob_id, member.module_path))
            .or_default()
            .push(member.rel_path);
        placed.insert((member.blob_id, member.module_path, member.rel_path));
    }
    for paths in members.values_mut() {
        paths.sort_by(|a, b| arena.string(*a).cmp(arena.string(*b)));
    }
    let mut ordered: Vec<&EnumContainer> = Vec::new();
    scratch.reserve_vec(&mut ordered, enums.len());
    ordered.extend(enums.iter().filter(|item| {
        members
            .get(&(item.blob_id, item.module_path))
            .is_some_and(|paths| !paths.is_empty())
    }));
    scratch.ensure(
        ordered
            .len()
            .saturating_mul(std::mem::size_of::<&EnumContainer>()),
    );
    ordered.sort_by(|a, b| {
        let first_path = |item: &EnumContainer| {
            members
                .get(&(item.blob_id, item.module_path))
                .and_then(|paths| paths.first())
                .map(|path| arena.string(*path))
        };
        arena
            .string(a.container_path)
            .cmp(arena.string(b.container_path))
            .then_with(|| arena.string(a.module_path).cmp(arena.string(b.module_path)))
            .then_with(|| first_path(a).cmp(&first_path(b)))
            .then_with(|| a.scope_node_key.cmp(&b.scope_node_key))
            .then_with(|| {
                arena
                    .blob_store_id(a.blob_id)
                    .cmp(&arena.blob_store_id(b.blob_id))
            })
    });
    let digest = crate::analyzer::store::surface_relations::surface_list_digest("rust");
    let mut result = Vec::new();
    let mut visited = 0usize;
    for item in ordered {
        if cancellation.is_cancelled() {
            return Err(StoreError::cancelled("loading enum scope evidence"));
        }
        let blob = arena.blob_store_id(item.blob_id);
        for relation in [
            "main.resolution_node_catalog",
            "main.surface_sets",
            "main.surface_ids",
        ] {
            witness.record(blob, relation);
        }
        let mut rows = statement.query(rusqlite::params![
            blob,
            item.scope_node_key,
            digest.as_slice()
        ])?;
        let ordinal = if let Some(row) = rows.next()? {
            row.get(0)?
        } else {
            None
        };
        if rows.next()?.is_some() {
            return Err(StoreError::corrupt("ambiguous enum scope surface mapping"));
        }
        for &rel_path in members
            .get(&(item.blob_id, item.module_path))
            .into_iter()
            .flatten()
        {
            visited += 1;
            if visited.is_multiple_of(256) && cancellation.is_cancelled() {
                return Err(StoreError::cancelled("loading enum scope evidence"));
            }
            if placed.contains(&(item.blob_id, item.container_path, rel_path)) {
                continue;
            }
            if ordinal.is_none() {
                return Ok(LoadedEnumCensus::MissingSurfaceMapping);
            }
            // Every retained row contributes at least one receipt scope.
            if result.len() == limit {
                return Ok(LoadedEnumCensus::ExceededLimit);
            }
            output_budget.reserve_vec(&mut result, 1);
            result.push(EnumScopeCensus {
                container_path: item.container_path,
                module_path: item.module_path,
                rel_path,
                surface_ordinal: ordinal,
            });
        }
    }
    scratch.ensure(
        result
            .len()
            .saturating_mul(std::mem::size_of::<EnumScopeCensus>()),
    );
    result.sort_by(|a, b| {
        arena
            .string(a.container_path)
            .cmp(arena.string(b.container_path))
            .then_with(|| arena.string(a.rel_path).cmp(arena.string(b.rel_path)))
            .then_with(|| arena.string(a.module_path).cmp(arena.string(b.module_path)))
    });
    Ok(LoadedEnumCensus::Rows(ScopedRows {
        rows: result,
        _budget: output_budget,
    }))
}

/// Fetch foreign container facts only from admitted, resolved providers. The
/// reader records both hits and empty lookups as part of its foreign witness.
pub(crate) fn load_foreign_containers(
    request: &LoaderRequest<'_>,
    arena: &mut SolverArena,
    witness: &MainReadTracker,
    reader: &mut impl ForeignContainerReader,
    cancellation: &crate::CancellationToken,
) -> Result<()> {
    let mut scratch = witness.scratch_budget();
    let mut containers = BTreeSet::new();
    scratch.ensure(arena.containers.len().saturating_mul(128));
    for item in &arena.containers {
        containers.insert((item.crate_key, item.container_path));
    }
    for (index, selection) in request.foreign.iter().enumerate() {
        if cancellation.is_cancelled() {
            return Err(StoreError::cancelled("loading foreign containers"));
        }
        let key = arena.intern_key(&selection.key);
        let mut name = None;
        reader.visit_crate_name(selection, &mut |captured| {
            if captured.is_empty() || name.is_some() {
                return Err(StoreError::corrupt(
                    "invalid or ambiguous Rust foreign crate name",
                ));
            }
            name = Some(arena.intern_str(captured));
            Ok(())
        })?;
        let name = name.ok_or_else(|| StoreError::corrupt("missing Rust foreign crate name"))?;
        let selected = arena
            .foreign
            .get_mut(index)
            .filter(|row| row.crate_key == key && row.pass_unit_id == selection.pass_unit_id)
            .ok_or_else(|| StoreError::corrupt("Rust foreign name has no admitted unit"))?;
        selected.crate_name = name;
        reader.visit_containers(selection, &mut |path| {
            if cancellation.is_cancelled() {
                return Err(StoreError::cancelled("loading foreign containers"));
            }
            let path = arena.intern_str(path);
            scratch.ensure(128);
            if containers.insert((key, path)) {
                arena.reserve_containers(1);
                arena.containers.push(ContainerRow {
                    crate_key: key,
                    container_path: path,
                });
            }
            Ok(())
        })?;
    }
    Ok(())
}

/// Populate enum variant names and keep conditional variants open.
pub(crate) fn load_enum_variants(
    conn: &Connection,
    enums: &[EnumContainer],
    arena: &mut SolverArena,
    witness: &mut MainReadTracker,
    cancellation: &crate::CancellationToken,
) -> Result<()> {
    let mut scratch = witness.scratch_budget();
    let identity = arena
        .identity
        .ok_or_else(|| StoreError::corrupt("missing crate identity"))?;
    let origin = arena.intern_str("declaration");
    let local_site = arena.intern_str("local_site");
    let public = arena.intern_str("public");
    let type_ns = arena.intern_str("type");
    let value_ns = arena.intern_str("value");
    let mut containers = BTreeMap::<(i64, i64), Vec<EnumContainer>>::new();
    let mut owner_declarations = BTreeMap::<(i64, i64), Vec<EnumContainer>>::new();
    scratch.ensure(enums.len().saturating_mul(512));
    for &item in enums {
        let blob = arena.blob_store_id(item.blob_id);
        containers
            .entry((blob, item.definition_semantic_key))
            .or_default()
            .push(item);
        owner_declarations
            .entry((blob, item.declaration_id))
            .or_default()
            .push(item);
    }
    let mut variants = BTreeMap::<(i64, i64, StrId), Vec<SourceDeclarationRow>>::new();
    scratch.ensure(arena.source_declarations.len().saturating_mul(256));
    for row in &arena.source_declarations {
        if row.declaration_kind == Some(9) {
            variants
                .entry((
                    arena.blob_store_id(row.blob_id),
                    row.declaration_id,
                    row.module_path,
                ))
                .or_default()
                .push(*row);
        }
    }
    scratch.ensure(enums.len().saturating_mul(128));
    let blobs: BTreeSet<_> = enums
        .iter()
        .map(|item| arena.blob_store_id(item.blob_id))
        .collect();
    let mut bridged = conn.prepare_cached(NATIVE_BRIDGED_ENUM_VARIANTS_SQL)?;
    let mut unbridged = conn.prepare_cached(NATIVE_UNBRIDGED_ENUM_VARIANTS_SQL)?;
    let mut new_exports = BTreeSet::new();
    let mut unknown = BTreeMap::<(StrId, u32, i64), (EnumContainer, SourceDeclarationRow)>::new();
    let mut possible_open =
        BTreeMap::<(StrId, u32, i64), (EnumContainer, SourceDeclarationRow)>::new();
    let mut supported = BTreeSet::new();
    for blob in blobs {
        if cancellation.is_cancelled() {
            return Err(StoreError::cancelled("loading enum variants"));
        }
        for relation in [
            "main.resolution_member_owner_properties",
            "main.resolution_semantic_sites",
            "main.source_native_declaration_bridges",
            "main.resolution_additional_definition_namespaces",
            "main.source_rust_value_items",
            "main.source_rust_item_contexts",
        ] {
            witness.record(blob, relation);
        }
        let mut rows = bridged.query([blob])?;
        while let Some(row) = rows.next()? {
            if cancellation.is_cancelled() {
                return Err(StoreError::cancelled("loading enum variants"));
            }
            let owner: i64 = row.get(0)?;
            let declaration: i64 = row.get(1)?;
            let site: i64 = row.get(2)?;
            let ns = match row.get_ref(3)? {
                rusqlite::types::ValueRef::Null => None,
                rusqlite::types::ValueRef::Text(bytes) => Some(arena.intern_str(
                    std::str::from_utf8(bytes).map_err(|e| StoreError::corrupt(e.to_string()))?,
                )),
                _ => return Err(StoreError::corrupt("invalid variant namespace")),
            };
            for container in containers.get(&(blob, owner)).into_iter().flatten() {
                for candidate in variants
                    .get(&(blob, declaration, container.module_path))
                    .into_iter()
                    .flatten()
                {
                    if candidate.activation == -1 {
                        scratch.ensure(256);
                        unknown.insert(
                            (container.container_path, container.blob_id, declaration),
                            (*container, *candidate),
                        );
                    } else if candidate.activation == 1
                        && ns.is_some_and(|namespace| namespace == type_ns || namespace == value_ns)
                    {
                        let namespace = ns.unwrap();
                        scratch.ensure(256);
                        supported.insert((
                            container.container_path,
                            container.blob_id,
                            declaration,
                        ));
                        new_exports.insert(ExportSeedRow {
                            crate_key: identity,
                            module_path: container.container_path,
                            namespace,
                            name: candidate.identifier,
                            origin: Some(origin),
                            visibility: Some(public),
                            restricted_module_path: None,
                            declaration_blob_id: Some(container.blob_id),
                            declaration_site: Some(site),
                            target_form: local_site,
                            target_unit_key: None,
                            target_module_path: None,
                            target_kind: None,
                            target_name: None,
                            target_origin: None,
                            occurrences: 1,
                        });
                    } else if candidate.activation == 1 {
                        scratch.ensure(256);
                        possible_open.insert(
                            (container.container_path, container.blob_id, declaration),
                            (*container, *candidate),
                        );
                    }
                }
            }
        }
        let mut rows = unbridged.query([blob])?;
        while let Some(row) = rows.next()? {
            if cancellation.is_cancelled() {
                return Err(StoreError::cancelled("loading enum variants"));
            }
            let declaration: i64 = row.get(0)?;
            let owner: i64 = row.get(1)?;
            for container in owner_declarations.get(&(blob, owner)).into_iter().flatten() {
                for candidate in variants
                    .get(&(blob, declaration, container.module_path))
                    .into_iter()
                    .flatten()
                {
                    if candidate.activation == -1 {
                        scratch.ensure(256);
                        unknown.insert(
                            (container.container_path, container.blob_id, declaration),
                            (*container, *candidate),
                        );
                    } else if candidate.activation == 1 {
                        scratch.ensure(256);
                        possible_open.insert(
                            (container.container_path, container.blob_id, declaration),
                            (*container, *candidate),
                        );
                    }
                }
            }
        }
    }
    arena.reserve_table_exports(new_exports.len());
    arena.exports.extend(new_exports);
    for (_, (container, candidate)) in unknown {
        let blob = arena.blob_store_id(container.blob_id);
        scratch.ensure(
            arena
                .string(candidate.cfg_condition)
                .len()
                .saturating_mul(10)
                + 512,
        );
        let detail=serde_json::json!({"subject_level":"module","member_blob":blob,"declaration_id":candidate.declaration_id,"cfg_condition":arena.string(candidate.cfg_condition)}).to_string();
        let gap_kind = Some(arena.intern_str("unknown_activation"));
        let detail = Some(arena.intern_str(&detail));
        arena.reserve_gaps(1);
        arena.gaps.push(GapInputRow {
            gap_kind,
            subject: Some(container.container_path),
            detail,
            inventory_owner_module: Some(container.container_path),
            inventory_source_module: Some(container.module_path),
            inventory_source_path: Some(container.rel_path),
            inventory_namespace: None,
            inventory_secondary_namespace: None,
            inventory_binding_name: None,
            inventory_visibility: Some(public),
            inventory_extra: 0,
            source_gaps: Vec::new(),
        });
    }
    for (key, (container, candidate)) in possible_open {
        if supported.contains(&key) {
            continue;
        }
        let blob = arena.blob_store_id(container.blob_id);
        scratch.ensure(512);
        let detail=serde_json::json!({"subject_level":"module","reason":"MissingVariantDefinition","member_blob":blob,"declaration_id":candidate.declaration_id}).to_string();
        let gap_kind = Some(arena.intern_str("open_export_inventory"));
        let detail = Some(arena.intern_str(&detail));
        arena.reserve_gaps(1);
        arena.gaps.push(GapInputRow {
            gap_kind,
            subject: Some(container.container_path),
            detail,
            inventory_owner_module: Some(container.container_path),
            inventory_source_module: Some(container.module_path),
            inventory_source_path: Some(container.rel_path),
            inventory_namespace: None,
            inventory_secondary_namespace: None,
            inventory_binding_name: None,
            inventory_visibility: Some(public),
            inventory_extra: 0,
            source_gaps: Vec::new(),
        });
    }
    Ok(())
}

/// Constructor constraints captured once per source blob.
#[derive(Default)]
pub(super) struct ConstructorFacts {
    non_exhaustive: bool,
    fields: Vec<StrId>,
}

pub(super) struct ConstructorBatch {
    facts: BTreeMap<i64, ConstructorFacts>,
    _budget: ArenaBudget,
}

impl std::ops::Deref for ConstructorBatch {
    type Target = BTreeMap<i64, ConstructorFacts>;
    fn deref(&self) -> &Self::Target {
        &self.facts
    }
}

pub(super) fn load_constructor_facts(
    conn: &Connection,
    blob: i64,
    arena: &mut SolverArena,
    witness: &mut MainReadTracker,
    cancellation: &crate::CancellationToken,
) -> Result<ConstructorBatch> {
    let mut budget = witness.scratch_budget();
    witness.record(blob, "main.source_rust_declaration_properties");
    witness.record(blob, "main.source_rust_constructor_fields");
    let mut query = conn.prepare_cached(NATIVE_CONSTRUCTOR_FACTS_SQL)?;
    let mut rows = query.query([blob])?;
    let mut facts = BTreeMap::<i64, ConstructorFacts>::new();
    while let Some(row) = rows.next()? {
        if cancellation.is_cancelled() {
            return Err(StoreError::cancelled("loading constructor visibility"));
        }
        let declaration: i64 = row.get(0)?;
        let non_exhaustive = row.get::<_, i64>(1)? != 0;
        let visibility = match row.get_ref(2)? {
            rusqlite::types::ValueRef::Null => None,
            rusqlite::types::ValueRef::Text(bytes) => Some(arena.intern_str(
                std::str::from_utf8(bytes).map_err(|e| StoreError::corrupt(e.to_string()))?,
            )),
            _ => return Err(StoreError::corrupt("invalid constructor field visibility")),
        };
        budget.ensure(192);
        let constructor = facts.entry(declaration).or_default();
        constructor.non_exhaustive = non_exhaustive;
        if let Some(visibility) = visibility {
            constructor.fields.push(visibility);
        }
    }
    Ok(ConstructorBatch {
        facts,
        _budget: budget,
    })
}

/// A shared index for resolving declaration and constructor visibility.
pub(super) struct VisibilityDomains {
    restrictions: BTreeMap<(StrId, StrId), Option<StrId>>,
    root: StrId,
    public: StrId,
    private: StrId,
    crate_vis: StrId,
    restricted: StrId,
    _budget: ArenaBudget,
}

impl VisibilityDomains {
    pub(super) fn new(arena: &mut SolverArena, witness: &MainReadTracker) -> Self {
        let mut budget = witness.scratch_budget();
        let root = arena.intern_str("crate");
        let public = arena.intern_str("public");
        let private = arena.intern_str("private");
        let crate_vis = arena.intern_str("crate");
        let restricted = arena.intern_str("restricted");
        budget.ensure(arena.restrictions.len().saturating_mul(128));
        let restrictions = arena
            .restrictions
            .iter()
            .map(|row| {
                (
                    (row.module_path, row.visibility),
                    row.restricted_module_path,
                )
            })
            .collect();
        Self {
            restrictions,
            root,
            public,
            private,
            crate_vis,
            restricted,
            _budget: budget,
        }
    }

    // Some(None) is public; None is an unresolved restriction.
    fn domain(
        &self,
        arena: &SolverArena,
        owner: StrId,
        visibility: StrId,
    ) -> Result<Option<Option<StrId>>> {
        use brokk_bifrost_core::analyzer::rust_facts::{RustVisibility, decode_rust_visibility};
        Ok(
            match decode_rust_visibility(arena.string(visibility))
                .ok_or_else(|| StoreError::corrupt("invalid declaration visibility"))?
            {
                RustVisibility::Public => Some(None),
                RustVisibility::Private => Some(Some(owner)),
                RustVisibility::Crate => Some(Some(self.root)),
                _ => self
                    .restrictions
                    .get(&(owner, visibility))
                    .copied()
                    .flatten()
                    .map(Some),
            },
        )
    }

    pub(super) fn visibility(
        &self,
        arena: &SolverArena,
        owner: StrId,
        visibility: StrId,
    ) -> Result<Option<(StrId, Option<StrId>)>> {
        use brokk_bifrost_core::analyzer::rust_facts::{RustVisibility, decode_rust_visibility};
        let Some(domain) = self.domain(arena, owner, visibility)? else {
            return Ok(None);
        };
        let class = match decode_rust_visibility(arena.string(visibility))
            .ok_or_else(|| StoreError::corrupt("invalid declaration visibility"))?
        {
            RustVisibility::Public => self.public,
            RustVisibility::Private => self.private,
            RustVisibility::Crate => self.crate_vis,
            _ => self.restricted,
        };
        Ok(Some((
            class,
            if class == self.restricted {
                domain
            } else {
                None
            },
        )))
    }

    /// None means a required restriction was unresolved.
    pub(super) fn constructor_visibility(
        &self,
        arena: &SolverArena,
        owner: StrId,
        visibility: StrId,
        facts: &ConstructorFacts,
    ) -> Result<Option<(StrId, Option<StrId>)>> {
        let Some(mut domain) = self.domain(arena, owner, visibility)? else {
            return Ok(None);
        };
        for field in facts
            .fields
            .iter()
            .copied()
            .chain(facts.non_exhaustive.then_some(self.crate_vis))
        {
            let Some(next) = self.domain(arena, owner, field)? else {
                return Ok(None);
            };
            domain = match (domain, next) {
                (None, other) | (other, None) => other,
                (Some(a), Some(b))
                    if super::state::module_path_prefix(arena.string(a), arena.string(b)) =>
                {
                    Some(b)
                }
                (Some(a), Some(b))
                    if super::state::module_path_prefix(arena.string(b), arena.string(a)) =>
                {
                    Some(a)
                }
                _ => {
                    return Err(StoreError::corrupt(
                        "incomparable constructor visibility domains",
                    ));
                }
            };
        }
        Ok(Some(match domain {
            None => (self.public, None),
            Some(path) if path == self.root => (self.crate_vis, None),
            Some(path) if path == owner => (self.private, None),
            Some(path) => (self.restricted, Some(path)),
        }))
    }
}

/// Seed active module declarations and their additional namespaces. Constructor
/// values get the intersection of their declaration and field visibility.
pub(crate) fn load_declaration_exports(
    conn: &Connection,
    arena: &mut SolverArena,
    witness: &mut MainReadTracker,
    cancellation: &crate::CancellationToken,
) -> Result<()> {
    let mut scratch = witness.scratch_budget();
    #[derive(Clone, Copy)]
    struct Site {
        site: i64,
        semantic: i64,
        namespace: StrId,
    }
    let mut sites = BTreeMap::<(i64, i64), Vec<Site>>::new();
    let mut namespaces = BTreeMap::<(i64, i64), Vec<StrId>>::new();
    let mut constructors = BTreeMap::<i64, ConstructorBatch>::new();
    scratch.ensure(arena.source_declarations.len().saturating_mul(128));
    let blobs: BTreeSet<_> = arena
        .source_declarations
        .iter()
        .map(|row| arena.blob_store_id(row.blob_id))
        .collect();
    let mut site_query = conn.prepare_cached(NATIVE_DECLARATION_EXPORT_SITES_SQL)?;
    let mut namespace_query = conn.prepare_cached(NATIVE_ADDITIONAL_DEFINITION_NAMESPACES_SQL)?;
    for blob in blobs {
        if cancellation.is_cancelled() {
            return Err(StoreError::cancelled("loading declaration exports"));
        }
        for relation in [
            "main.source_native_declaration_bridges",
            "main.resolution_semantic_sites",
            "main.resolution_additional_definition_namespaces",
            "main.source_rust_declaration_properties",
            "main.source_rust_constructor_fields",
        ] {
            witness.record(blob, relation);
        }
        let mut rows = site_query.query([blob])?;
        while let Some(row) = rows.next()? {
            if cancellation.is_cancelled() {
                return Err(StoreError::cancelled("loading declaration exports"));
            }
            let namespace = row
                .get_ref(3)?
                .as_str()
                .map_err(|e| StoreError::corrupt(e.to_string()))?;
            let namespace = arena.intern_str(namespace);
            scratch.ensure(192);
            sites.entry((blob, row.get(0)?)).or_default().push(Site {
                site: row.get(1)?,
                semantic: row.get(2)?,
                namespace,
            });
        }
        let mut rows = namespace_query.query([blob])?;
        while let Some(row) = rows.next()? {
            if cancellation.is_cancelled() {
                return Err(StoreError::cancelled("loading declaration exports"));
            }
            let namespace = row
                .get_ref(1)?
                .as_str()
                .map_err(|e| StoreError::corrupt(e.to_string()))?;
            let namespace = arena.intern_str(namespace);
            scratch.ensure(128);
            namespaces
                .entry((blob, row.get(0)?))
                .or_default()
                .push(namespace);
        }
        scratch.ensure(128);
        constructors.insert(
            blob,
            load_constructor_facts(conn, blob, arena, witness, cancellation)?,
        );
    }
    let identity = arena
        .identity
        .ok_or_else(|| StoreError::corrupt("missing crate identity"))?;
    let domains = VisibilityDomains::new(arena, witness);
    let root = domains.root;
    let public = domains.public;
    let origin = arena.intern_str("declaration");
    let local_site = arena.intern_str("local_site");
    let type_ns = arena.intern_str("type");
    let value_ns = arena.intern_str("value");
    let macro_ns = arena.intern_str("macro");
    let namespace_ns = arena.intern_str("namespace");
    let mut exports = BTreeMap::new();
    for index in 0..arena.source_declarations.len() {
        if cancellation.is_cancelled() {
            return Err(StoreError::cancelled("building declaration exports"));
        }
        let declaration = arena.source_declarations[index];
        if declaration.activation != 1
            || declaration.nearest_declaration_boundary != Some(0)
            || declaration
                .declaration_kind
                .is_none_or(|kind| matches!(kind, 8 | 9 | 14))
        {
            continue;
        }
        let blob = arena.blob_store_id(declaration.blob_id);
        let macro_export = declaration.macro_exported == Some(true);
        let Some((base_visibility, base_restricted)) = (if macro_export {
            Some((public, None))
        } else {
            domains.visibility(arena, declaration.module_path, declaration.visibility)?
        }) else {
            continue;
        };
        let owner = if macro_export {
            root
        } else {
            declaration.module_path
        };
        let constructor = constructors
            .get(&blob)
            .and_then(|batch| batch.get(&declaration.declaration_id));
        let ctor_visibility = constructor
            .map(|facts| {
                domains.constructor_visibility(
                    arena,
                    declaration.module_path,
                    declaration.visibility,
                    facts,
                )
            })
            .transpose()?
            .flatten();
        for site in sites
            .get(&(blob, declaration.declaration_id))
            .into_iter()
            .flatten()
        {
            let base_ns = if site.namespace == type_ns || site.namespace == namespace_ns {
                type_ns
            } else if site.namespace == macro_ns {
                macro_ns
            } else {
                value_ns
            };
            let choices = std::iter::once((base_ns, false)).chain(
                namespaces
                    .get(&(blob, site.semantic))
                    .into_iter()
                    .flatten()
                    .map(|&additional| {
                        (
                            if additional == macro_ns {
                                macro_ns
                            } else if additional == type_ns {
                                type_ns
                            } else {
                                value_ns
                            },
                            true,
                        )
                    }),
            );
            for (namespace, additional) in choices {
                let (visibility, restricted_path) =
                    if additional && namespace == value_ns && constructor.is_some() {
                        let Some(visibility) = ctor_visibility else {
                            continue;
                        };
                        visibility
                    } else {
                        (base_visibility, base_restricted)
                    };
                let row = ExportSeedRow {
                    crate_key: identity,
                    module_path: owner,
                    namespace,
                    name: declaration.identifier,
                    origin: Some(origin),
                    visibility: Some(visibility),
                    restricted_module_path: restricted_path,
                    declaration_blob_id: Some(declaration.blob_id),
                    declaration_site: Some(site.site),
                    target_form: local_site,
                    target_unit_key: None,
                    target_module_path: None,
                    target_kind: None,
                    target_name: None,
                    target_origin: None,
                    occurrences: 1,
                };
                scratch.ensure(256);
                exports
                    .entry((
                        owner,
                        namespace,
                        declaration.identifier,
                        declaration.blob_id,
                        site.site,
                    ))
                    .or_insert(row);
            }
        }
    }
    arena.charge_table::<ExportSeedRow>(exports.len());
    arena.exports = exports.into_values().collect();
    arena.mark_loaded_input("cr_exports");
    Ok(())
}

pub(super) fn extra_relation(
    arena: &mut SolverArena,
    name: &'static str,
    columns: &[&str],
) -> StrId {
    let relation = arena.intern_str(name);
    arena.charge_table::<StrId>(columns.len());
    arena.charge_bytes(128);
    let columns = columns
        .iter()
        .map(|column| arena.intern_str(column))
        .collect();
    arena.extra_input_columns.insert(relation, columns);
    arena.mark_loaded_input(name);
    relation
}

pub(super) fn extra_row<const N: usize>(
    arena: &mut SolverArena,
    relation: StrId,
    cells: [ExtraInputCell; N],
) {
    arena.reserve_extra_inputs(1);
    extra_row_reserved(arena, relation, cells);
}

fn extra_row_reserved<const N: usize>(
    arena: &mut SolverArena,
    relation: StrId,
    cells: [ExtraInputCell; N],
) {
    debug_assert!(arena.extra_inputs.len() < arena.extra_inputs.capacity());
    arena.charge_table::<ExtraInputCell>(N);
    arena.extra_inputs.push(ExtraInputRow {
        relation,
        cells: Vec::from(cells),
    });
}

// Input receipts remain whole-relation; this only limits attempt-local storage.
fn native_blob_columns(table: &str, spec: &'static input_spec::Relation) -> Vec<&'static str> {
    let selected: Option<&[&str]> = match table {
        "resolution_paths" => Some(&[
            "start_node",
            "start_lead_local",
            "start_lead_identity",
            "end_node",
            "end_lead_local",
            "end_lead_identity",
            "root_terminal",
        ]),
        "resolution_node_catalog" => Some(&[
            "local_key",
            "identity_digest",
            "source_scope",
            "kind",
            "semantic_local_key",
            "semantic_shared_identity",
        ]),
        "resolution_semantic_sites" => Some(&["source_site", "semantic_role", "semantic_key"]),
        _ => None,
    };
    if let Some(selected) = selected {
        for name in selected {
            assert!(
                spec.column(name).is_some(),
                "unregistered native projection column {table}.{name}"
            );
        }
    }
    spec.blob_key
        .iter()
        .copied()
        .chain(
            spec.columns
                .iter()
                .filter(|c| selected.is_none_or(|selected| selected.contains(&c.name)))
                .map(|c| c.name),
        )
        .collect()
}

fn main_blob_projection_sql(table_name: &str, columns: &[&str]) -> String {
    let expressions = columns
        .iter()
        .map(|column| {
            let quoted = format!("\"{column}\"");
            if (table_name == "resolution_rust_declaration_authorities"
                && matches!(*column, "visibility" | "cfg_condition"))
                || (table_name == "source_rust_import_targets" && *column == "macro_use_names")
                || (table_name == "resolution_paths" && *column == "body")
                || (table_name == "source_rust_declaration_properties"
                    && matches!(*column, "derive_helper_attributes" | "builtin_derives"))
                || (table_name == "source_rust_item_contexts"
                    && *column == "expanding_attribute_starts")
            {
                format!("json({quoted}) AS {quoted}")
            } else {
                quoted
            }
        })
        .collect::<Vec<_>>()
        .join(",");
    format!("SELECT {expressions} FROM main.\"{table_name}\" WHERE blob_id=?1")
}

/// Load certified per-blob facts directly, including empty-result probes.
pub(crate) fn load_main_blob_relation(
    conn: &Connection,
    name: &'static str,
    blob_ids: &[i64],
    arena: &mut SolverArena,
    witness: &mut MainReadTracker,
    cancellation: &crate::CancellationToken,
) -> Result<()> {
    let mut scratch = witness.scratch_budget();
    let table_name = name
        .strip_prefix("main.")
        .ok_or_else(|| StoreError::corrupt("main input must name main schema"))?;
    let spec = input_spec::relation(table_name)
        .ok_or_else(|| StoreError::corrupt(format!("uncertified input relation {name}")))?;
    if spec.blob_key != ["blob_id"] {
        return Err(StoreError::corrupt(format!(
            "input {name} is not keyed by blob_id"
        )));
    }
    scratch.ensure(512 + spec.columns.len().saturating_mul(128));
    let columns = native_blob_columns(table_name, spec);
    let sql = main_blob_projection_sql(table_name, &columns);
    let mut statement = conn.prepare_cached(&sql)?;
    let relation = extra_relation(arena, name, &columns);
    let mut isolated = matches!(
        name,
        "main.resolution_paths" | "main.resolution_node_catalog"
    )
    .then(|| super::arena::IsolatedExtraRows {
        rows: Vec::new(),
        budget: arena.isolated_budget(),
    });
    scratch.ensure(blob_ids.len().saturating_mul(128));
    let blobs: BTreeSet<_> = blob_ids.iter().copied().collect();
    // Buffer only this relation, in bounded chunks. This avoids reallocating
    // the shared arena for every row while keeping its retained capacity exact.
    const ROW_CHUNK: usize = 1024;
    let mut chunks: Vec<Vec<ExtraInputRow>> = Vec::new();
    let mut row_count = 0usize;
    for blob in blobs {
        if cancellation.is_cancelled() {
            return Err(StoreError::cancelled("loading Rust source inputs"));
        }
        witness.record(blob, name);
        let mut rows = statement.query([blob])?;
        while let Some(row) = rows.next()? {
            if cancellation.is_cancelled() {
                return Err(StoreError::cancelled("loading Rust source inputs"));
            }
            if let Some(isolated) = &mut isolated {
                isolated.budget.ensure(
                    columns
                        .len()
                        .saturating_mul(std::mem::size_of::<ExtraInputCell>()),
                );
            } else {
                arena.charge_table::<ExtraInputCell>(columns.len());
            }
            let mut cells = Vec::with_capacity(columns.len());
            for index in 0..columns.len() {
                let cell = match row.get_ref(index)? {
                    rusqlite::types::ValueRef::Null => ExtraInputCell::Null,
                    rusqlite::types::ValueRef::Integer(value) => ExtraInputCell::Int(value),
                    rusqlite::types::ValueRef::Real(value) => ExtraInputCell::Real(value.to_bits()),
                    rusqlite::types::ValueRef::Text(value) => {
                        let text = std::str::from_utf8(value)
                            .map_err(|e| StoreError::corrupt(e.to_string()))?;
                        ExtraInputCell::Text(arena.intern_str(text))
                    }
                    rusqlite::types::ValueRef::Blob(value) => {
                        if let Some(isolated) = &mut isolated {
                            isolated.budget.ensure(value.len());
                        } else {
                            arena.charge_bytes(value.len());
                        }
                        ExtraInputCell::Blob(value.to_vec())
                    }
                };
                cells.push(cell);
            }
            if chunks.last().is_none_or(|chunk| chunk.len() == ROW_CHUNK) {
                if chunks.len() == chunks.capacity() {
                    let additional = chunks.capacity().max(4);
                    scratch.ensure(
                        additional.saturating_mul(std::mem::size_of::<Vec<ExtraInputRow>>()),
                    );
                    chunks.reserve_exact(additional);
                }
                scratch.ensure(ROW_CHUNK.saturating_mul(std::mem::size_of::<ExtraInputRow>()));
                chunks.push(Vec::with_capacity(ROW_CHUNK));
            }
            chunks
                .last_mut()
                .expect("a row chunk was just allocated")
                .push(ExtraInputRow { relation, cells });
            row_count += 1;
        }
    }
    if let Some(mut isolated) = isolated {
        isolated.budget.reserve_vec(&mut isolated.rows, row_count);
        for chunk in chunks {
            if cancellation.is_cancelled() {
                return Err(StoreError::cancelled("loading Rust source inputs"));
            }
            isolated.rows.extend(chunk);
        }
        assert!(
            arena.isolated_inputs.insert(relation, isolated).is_none(),
            "input relation loaded twice"
        );
    } else {
        arena.reserve_extra_inputs(row_count);
        for chunk in chunks {
            if cancellation.is_cancelled() {
                return Err(StoreError::cancelled("loading Rust source inputs"));
            }
            arena.extra_inputs.extend(chunk);
        }
    }
    Ok(())
}

/// Resolve shared identities referenced by already loaded source facts. A
/// missing catalog row is corruption, never an empty name or absence proof.
pub(crate) fn load_shared_identities(
    conn: &Connection,
    arena: &mut SolverArena,
    witness: &mut MainReadTracker,
    blob_ids: &[i64],
    cancellation: &crate::CancellationToken,
) -> Result<()> {
    let mut scratch = witness.scratch_budget();
    let mut ids = BTreeSet::new();
    scratch.ensure(blob_ids.len().saturating_mul(32));
    let encoded = serde_json::to_string(blob_ids).expect("blob IDs serialize");
    for &blob in blob_ids {
        witness.record(blob, "main.resolution_semantic_catalog");
    }
    arena.mark_loaded_input("main.resolution_semantic_catalog");
    let mut catalog = conn.prepare_cached(NATIVE_CATALOG_SHARED_IDS_SQL)?;
    let mut rows = catalog.query([encoded])?;
    while let Some(row) = rows.next()? {
        if cancellation.is_cancelled() {
            return Err(StoreError::cancelled(
                "collecting catalog shared identities",
            ));
        }
        let id: i64 = row.get(0)?;
        if !ids.contains(&id) {
            scratch.ensure(128);
            ids.insert(id);
        }
    }
    for (name, fields) in [
        (
            "main.resolution_node_catalog",
            &["semantic_shared_identity"][..],
        ),
        (
            "main.resolution_paths",
            &["start_lead_identity", "end_lead_identity", "root_terminal"][..],
        ),
    ] {
        let relation = arena
            .find_str(name)
            .ok_or_else(|| StoreError::corrupt(format!("missing source input {name}")))?;
        let columns = arena
            .extra_input_columns
            .get(&relation)
            .ok_or_else(|| StoreError::corrupt(format!("missing source columns {name}")))?;
        let mut relation_budget = witness.scratch_budget();
        relation_budget.ensure(fields.len().saturating_mul(std::mem::size_of::<usize>()));
        let positions: Vec<_> = fields
            .iter()
            .map(|field| {
                columns
                    .iter()
                    .position(|&id| arena.string(id) == *field)
                    .ok_or_else(|| {
                        StoreError::corrupt(format!("missing source column {name}.{field}"))
                    })
            })
            .collect::<Result<_>>()?;
        for row in arena
            .extra_inputs
            .iter()
            .filter(|row| row.relation == relation)
            .chain(
                arena
                    .isolated_inputs
                    .get(&relation)
                    .into_iter()
                    .flat_map(|rows| rows.rows.iter()),
            )
        {
            if cancellation.is_cancelled() {
                return Err(StoreError::cancelled("collecting shared identities"));
            }
            for &position in &positions {
                let id = match row.cells.get(position) {
                    Some(ExtraInputCell::Null) => continue,
                    Some(ExtraInputCell::Int(value)) => *value,
                    _ => return Err(StoreError::corrupt("invalid shared identity reference")),
                };
                if !ids.contains(&id) {
                    scratch.ensure(128);
                    ids.insert(id);
                }
            }
        }
    }
    let mut statement = conn.prepare_cached(NATIVE_SHARED_IDENTITY_SQL)?;
    let relation = extra_relation(
        arena,
        "main.resolution_identities",
        &["id", "identity_digest", "namespace", "spelling"],
    );
    // Each selected identity produces exactly one row, or the attempt fails.
    arena.reserve_extra_inputs(ids.len());
    for id in ids {
        if cancellation.is_cancelled() {
            return Err(StoreError::cancelled("loading shared identities"));
        }
        let mut rows = statement.query([id])?;
        let row = rows
            .next()?
            .ok_or_else(|| StoreError::corrupt(format!("shared identity {id} is missing")))?;
        let digest = row
            .get_ref(0)?
            .as_blob()
            .map_err(|e| StoreError::corrupt(e.to_string()))?;
        let digest: [u8; 32] = digest
            .try_into()
            .map_err(|_| StoreError::corrupt("invalid shared identity digest"))?;
        let namespace: Option<i64> = row.get(1)?;
        let spelling = match row.get_ref(2)? {
            rusqlite::types::ValueRef::Null => None,
            rusqlite::types::ValueRef::Text(value) => Some(arena.intern_str(
                std::str::from_utf8(value).map_err(|e| StoreError::corrupt(e.to_string()))?,
            )),
            _ => return Err(StoreError::corrupt("invalid shared identity spelling")),
        };
        witness.record_shared_identity(digest, namespace, spelling.map(|id| arena.string(id)))?;
        arena.charge_bytes(digest.len());
        extra_row_reserved(
            arena,
            relation,
            [
                ExtraInputCell::Int(id),
                ExtraInputCell::Blob(digest.to_vec()),
                optional_int(namespace),
                optional_text(spelling),
            ],
        );
    }
    Ok(())
}

/// Per-blob source families consumed by the in-memory solver and publisher.
/// These are actual worker inputs; each projection is checked by input_spec.
const MAIN_BLOB_INPUTS: &[&str] = &[
    "main.code_units",
    "main.resolution_member_scope_properties",
    "main.resolution_node_catalog",
    "main.resolution_paths",
    "main.resolution_rust_declaration_authorities",
    "main.resolution_semantic_sites",
    "main.source_declaration_units",
    "main.source_declarations",
    "main.source_native_declaration_bridges",
    "main.source_rust_declaration_properties",
    "main.source_rust_impl_items",
    "main.source_rust_import_module_segments",
    "main.source_rust_import_targets",
    "main.source_rust_item_contexts",
    "main.source_rust_item_generic_parameters",
    "main.source_rust_macro_arms",
    "main.source_rust_macro_definitions",
    "main.source_rust_module_scopes",
    "main.source_rust_types",
];

#[cfg(any(test, feature = "test-support"))]
pub(in crate::analyzer::store) fn planner_main_blob_inputs() -> Vec<(&'static str, String)> {
    MAIN_BLOB_INPUTS
        .iter()
        .map(|&name| {
            let table = name.strip_prefix("main.").expect("main input schema");
            let spec = input_spec::relation(table).expect("certified input relation");
            let columns = native_blob_columns(table, spec);
            (name, main_blob_projection_sql(table, &columns))
        })
        .collect()
}

pub(crate) fn load_generic_source_inputs(
    conn: &Connection,
    blob_ids: &[i64],
    arena: &mut SolverArena,
    witness: &mut MainReadTracker,
    cancellation: &crate::CancellationToken,
) -> Result<()> {
    for &relation in MAIN_BLOB_INPUTS {
        load_main_blob_relation(conn, relation, blob_ids, arena, witness, cancellation)?;
    }
    load_shared_identities(conn, arena, witness, blob_ids, cancellation)
}

fn optional_text(value: Option<StrId>) -> ExtraInputCell {
    value.map_or(ExtraInputCell::Null, ExtraInputCell::Text)
}

fn optional_int(value: Option<i64>) -> ExtraInputCell {
    value.map_or(ExtraInputCell::Null, ExtraInputCell::Int)
}

/// Feed the worker's current arena input boundary from typed direct readers.
pub(crate) fn add_placed_views(
    arena: &mut SolverArena,
    modules: &[ModuleDeclaration],
    member_imports: &[MemberImport],
    module_imports: &[SourceImportRow],
    segments: &ImplSegments,
) {
    use ExtraInputCell::{Int, Text};
    let relation = extra_relation(
        arena,
        "cr_module_declarations",
        &["module_path", "parent_module_path", "module_name"],
    );
    for row in modules {
        extra_row(
            arena,
            relation,
            [
                Text(row.module_path),
                Text(row.parent_module_path),
                Text(row.module_name),
            ],
        );
    }
    for (name, rows) in [
        ("cr_impl_subject_segments", &segments.subject),
        ("cr_impl_trait_segments", &segments.trait_),
    ] {
        let relation = extra_relation(
            arena,
            name,
            &["blob_id", "relation_key", "ordinal", "segment"],
        );
        for row in rows {
            let blob = arena.blob_store_id(row.blob_id);
            extra_row(
                arena,
                relation,
                [
                    Int(blob),
                    Int(row.relation_key),
                    Int(row.ordinal),
                    Text(row.segment),
                ],
            );
        }
    }
    let relation = extra_relation(
        arena,
        "cr_module_imports",
        &[
            "blob_id",
            "import_ordinal",
            "module_path",
            "binder_scope",
            "bound_name",
            "imported_name",
            "is_glob",
            "visibility",
            "head_segment",
            "is_macro_use",
            "is_extern_crate",
        ],
    );
    for row in module_imports {
        let blob = arena.blob_store_id(row.blob_id);
        extra_row(
            arena,
            relation,
            [
                Int(blob),
                Int(row.import_ordinal),
                Text(row.module_path),
                optional_int(row.binder_scope),
                optional_text(row.bound_name),
                optional_text(row.imported_name),
                Int(i64::from(row.is_glob)),
                Text(row.visibility),
                optional_text(row.head_segment),
                Int(i64::from(row.is_macro_use)),
                Int(i64::from(row.is_extern_crate)),
            ],
        );
    }
    let relation = extra_relation(
        arena,
        "cr_member_imports",
        &[
            "blob_id",
            "import_ordinal",
            "module_path",
            "binder_scope",
            "bound_name",
            "imported_name",
            "is_glob",
            "visibility",
            "cfg_condition",
            "is_macro_use",
            "local_start",
            "is_extern_crate",
            "macro_use_scope",
            "rel_path",
        ],
    );
    for row in member_imports {
        let blob = arena.blob_store_id(row.blob_id);
        extra_row(
            arena,
            relation,
            [
                Int(blob),
                Int(row.import_ordinal),
                Text(row.module_path),
                Int(row.binder_scope),
                optional_text(row.bound_name),
                optional_text(row.imported_name),
                optional_int(row.is_glob.map(i64::from)),
                optional_text(row.visibility),
                optional_text(row.cfg_condition),
                optional_int(row.is_macro_use.map(i64::from)),
                optional_int(row.local_start),
                optional_int(row.is_extern_crate.map(i64::from)),
                optional_int(row.macro_use_scope),
                Text(row.rel_path),
            ],
        );
    }
    extra_relation(
        arena,
        "cr_routes",
        &[
            "blob_id",
            "import_ordinal",
            "module_path",
            "target_crate_key",
            "target_module_path",
        ],
    );
}

/// Populate the local member set consumed by authority analysis.
fn add_member_blobs(arena: &mut SolverArena, witness: &MainReadTracker) {
    let mut scratch = witness.scratch_budget();
    scratch.ensure(arena.members.len().saturating_mul(128));
    let blobs: BTreeSet<_> = arena
        .members
        .iter()
        .map(|member| arena.blob_store_id(member.blob_id))
        .collect();
    let relation = extra_relation(arena, "cr_member_blobs", &["blob_id"]);
    for blob in blobs {
        extra_row(arena, relation, [ExtraInputCell::Int(blob)]);
    }
}

/// Collect invariant gaps while the member reader borrows the arena.
struct MemberInvariantSink {
    modules: Vec<String>,
    gaps: Vec<(String, String)>,
    budget: ArenaBudget,
}

impl MemberInvariantSink {
    fn new(members: &[Member], witness: &MainReadTracker) -> Self {
        let mut budget = witness.scratch_budget();
        let mut modules = BTreeSet::new();
        for member in members {
            budget.ensure(128 + member.module_path.len());
            modules.insert(member.module_path.clone());
        }
        Self {
            modules: modules.into_iter().collect(),
            gaps: Vec::new(),
            budget,
        }
    }

    fn append(self, arena: &mut SolverArena) {
        for (module, detail) in &self.gaps {
            let subject = arena.intern_str(module);
            let detail = arena.intern_str(detail);
            let gap_kind = arena.intern_str("open_export_inventory");
            arena.reserve_gaps(1);
            arena.gaps.push(GapInputRow {
                gap_kind: Some(gap_kind),
                subject: Some(subject),
                detail: Some(detail),
                inventory_owner_module: Some(subject),
                inventory_source_module: Some(subject),
                inventory_source_path: None,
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

impl InvariantGapSink for MemberInvariantSink {
    fn own_modules(&self) -> &[String] {
        &self.modules
    }
    fn publish_open_boundary_gap(
        &mut self,
        module_path: &str,
        invariant: BindingInvariant,
        details: &[String],
    ) {
        let detail = serde_json::json!({"subject_level": "module", "reason": "OpenBoundary", "invariant": invariant.name(), "violations": details}).to_string();
        self.budget.ensure(128 + module_path.len() + detail.len());
        self.gaps.push((module_path.to_owned(), detail));
    }
}

/// Shared scope and visibility inputs required by both a full attempt and its
/// preflight enum census. They must see identical placement and restriction facts.
fn load_census_inputs(
    conn: &Connection,
    request: &LoaderRequest<'_>,
    arena: &mut SolverArena,
    witness: &mut MainReadTracker,
    cancellation: &crate::CancellationToken,
) -> Result<(ScopedRows<ModuleDeclaration>, ScopedRows<MemberImport>)> {
    load_scopes(conn, arena, witness, cancellation)?;
    let modules = load_module_declarations(conn, arena, witness, cancellation)?;
    let imports = load_member_imports(conn, arena, witness, cancellation)?;
    load_source_declarations(conn, request.cfg_atoms, arena, witness, cancellation)?;
    load_restrictions(conn, &modules, &imports, arena, witness, cancellation)?;
    Ok((modules, imports))
}

/// Local inputs prepared before macro inventory and final witness construction.
pub(crate) struct PreparedAttempt {
    pub(crate) arena: SolverArena,
    pub(crate) witness: MainReadTracker,
    pub(crate) enum_census: LoadedEnumCensus,
    pub(crate) census_valid: bool,
}

pub(crate) fn prepare_attempt(
    conn: &Connection,
    request: &LoaderRequest<'_>,
    enum_receipt_limit: Option<usize>,
    owner: &brokk_bifrost_core::retention_budget::RetentionBudget,
    cancellation: &crate::CancellationToken,
    foreign: &mut impl ForeignContainerReader,
) -> Result<PreparedAttempt> {
    let mut arena = SolverArena::new(owner);
    let mut witness = MainReadTracker::new(owner);
    for member in request.members {
        witness.include_selector_blob(member.blob_id);
    }
    for gate in request.gates {
        witness.include_selector_blob(gate.blob_id);
    }
    seed_attempt(request, &mut arena, &witness)?;
    let mut sink = MemberInvariantSink::new(request.members, &witness);
    load_members(
        conn,
        request.members,
        &mut arena,
        &mut sink,
        &mut witness,
        cancellation,
    )?;
    let census_valid = sink.gaps.is_empty();
    sink.append(&mut arena);
    load_extern_alias_dependencies(
        conn,
        request.cfg_atoms,
        &mut arena,
        &mut witness,
        cancellation,
    )?;
    add_member_blobs(&mut arena, &witness);
    let (modules, imports) =
        load_census_inputs(conn, request, &mut arena, &mut witness, cancellation)?;
    load_prelude(conn, request, &mut arena, &mut witness, cancellation)?;
    load_declaration_exports(conn, &mut arena, &mut witness, cancellation)?;
    let enums = load_enum_containers(conn, &mut arena, &mut witness, cancellation)?;
    load_enum_variants(conn, &enums, &mut arena, &mut witness, cancellation)?;
    let enum_census = load_enum_scope_census(
        conn,
        &enums,
        &mut arena,
        &mut witness,
        cancellation,
        if census_valid {
            enum_receipt_limit
        } else {
            None
        },
    )?;
    load_foreign_containers(request, &mut arena, &witness, foreign, cancellation)?;
    load_source_imports(
        conn,
        &imports,
        request.cfg_atoms,
        &mut arena,
        &mut witness,
        cancellation,
    )?;
    add_unknown_import_gaps(
        &imports,
        request.cfg_atoms,
        &mut arena,
        &witness,
        cancellation,
    )?;
    add_unknown_declaration_gaps(conn, &mut arena, &mut witness, cancellation)?;
    let impl_blobs = load_impl_sources(conn, &mut arena, &mut witness, cancellation)?;
    let segments = load_impl_segments(conn, &impl_blobs, &mut arena, &mut witness, cancellation)?;
    let module_imports = load_module_imports(conn, &mut arena, &mut witness, cancellation)?;
    add_placed_views(&mut arena, &modules, &imports, &module_imports, &segments);
    Ok(PreparedAttempt {
        arena,
        witness,
        enum_census,
        census_valid,
    })
}

/// Load a solver attempt directly from the selected main facts and admitted
/// foreign summaries. No derivation staging tables or views are created.
pub(crate) fn load_attempt(
    conn: &Connection,
    request: &LoaderRequest<'_>,
    enum_receipt_limit: Option<usize>,
    owner: &brokk_bifrost_core::retention_budget::RetentionBudget,
    cancellation: &crate::CancellationToken,
    foreign: &mut impl ForeignContainerReader,
) -> Result<LoadedAttempt> {
    let _timing = request.timing("load_attempt");
    let mut prepared = {
        let _timing = request.timing("main_loader");
        prepare_attempt(
            conn,
            request,
            enum_receipt_limit,
            owner,
            cancellation,
            foreign,
        )?
    };
    {
        let _timing = request.timing("macro_inputs");
        super::macro_inputs::load_macro_inputs(
            conn,
            request,
            &mut prepared.arena,
            &mut prepared.witness,
            cancellation,
        )?;
    }
    finish_attempt(conn, request, prepared, cancellation)
}

/// Minimal direct census for reuse paths that do not run the solver.
pub(crate) struct EnumCensusAttempt {
    pub(crate) arena: SolverArena,
    pub(crate) _witness: MainReadWitness,
    pub(crate) enum_census: LoadedEnumCensus,
}

/// Return None on an invariant violation so reuse is refused and the full
/// solve can publish its open-boundary gaps.
pub(crate) fn load_attempt_enum_census(
    conn: &Connection,
    request: &LoaderRequest<'_>,
    enum_receipt_limit: Option<usize>,
    owner: &brokk_bifrost_core::retention_budget::RetentionBudget,
    cancellation: &crate::CancellationToken,
) -> Result<Option<EnumCensusAttempt>> {
    let _timing = request.timing("enum_census_loader");
    let mut arena = SolverArena::new(owner);
    arena.identity = Some(arena.intern_key(&request.crate_key));
    load_placement_gaps(request, &mut arena);
    let mut witness = MainReadTracker::new(owner);
    for member in request.members {
        witness.include_selector_blob(member.blob_id);
    }
    for gate in request.gates {
        witness.include_selector_blob(gate.blob_id);
    }
    let mut sink = MemberInvariantSink::new(request.members, &witness);
    load_members(
        conn,
        request.members,
        &mut arena,
        &mut sink,
        &mut witness,
        cancellation,
    )?;
    if !sink.gaps.is_empty() {
        return Ok(None);
    }
    drop(sink);
    if enum_receipt_limit.is_none() {
        let mut witness = witness.finish(conn, cancellation)?;
        witness.attach_selectors(request)?;
        return Ok(Some(EnumCensusAttempt {
            arena,
            _witness: witness,
            enum_census: LoadedEnumCensus::Skipped,
        }));
    }
    drop(load_census_inputs(
        conn,
        request,
        &mut arena,
        &mut witness,
        cancellation,
    )?);
    let enums = load_enum_containers(conn, &mut arena, &mut witness, cancellation)?;
    let enum_census = load_enum_scope_census(
        conn,
        &enums,
        &mut arena,
        &mut witness,
        cancellation,
        enum_receipt_limit,
    )?;
    drop(enums);
    let mut witness = witness.finish(conn, cancellation)?;
    witness.attach_selectors(request)?;
    Ok(Some(EnumCensusAttempt {
        arena,
        _witness: witness,
        enum_census,
    }))
}

/// Identity sidecar retained with the attempt and extendable for solver gaps.
pub(crate) struct GapBlobIdentities {
    pub(crate) rows: BTreeMap<i64, GapBlobIdentity>,
    budget: ArenaBudget,
}

impl GapBlobIdentities {
    pub(crate) fn extend<'a>(
        &mut self,
        conn: &Connection,
        details: impl IntoIterator<Item = &'a str>,
        cancellation: &crate::CancellationToken,
    ) -> Result<()> {
        append_gap_blob_identities(
            conn,
            details,
            &mut self.rows,
            &mut self.budget,
            cancellation,
        )
    }
}

/// Complete native input and evidence, with independently owned memory leases.
pub(crate) struct LoadedAttempt {
    pub(crate) arena: SolverArena,
    pub(crate) _witness: MainReadWitness,
    pub(crate) enum_census: LoadedEnumCensus,
    pub(crate) census_valid: bool,
    pub(crate) gap_blob_identities: GapBlobIdentities,
}

/// Finish after macro inventory has added all of its inputs and gaps.
pub(crate) fn finish_attempt(
    conn: &Connection,
    request: &LoaderRequest<'_>,
    prepared: PreparedAttempt,
    cancellation: &crate::CancellationToken,
) -> Result<LoadedAttempt> {
    let PreparedAttempt {
        mut arena,
        mut witness,
        enum_census,
        census_valid,
    } = prepared;
    let mut identity_budget = witness.scratch_budget();
    let identities = load_gap_blob_identities(
        conn,
        arena
            .gaps
            .iter()
            .filter_map(|gap| arena.string_opt(gap.detail)),
        &mut identity_budget,
        cancellation,
    )?;
    let mut scratch = witness.scratch_budget();
    scratch
        .ensure((arena.members.len() + request.gates.len() + identities.len()).saturating_mul(128));
    let mut blobs = BTreeSet::new();
    blobs.extend(
        arena
            .members
            .iter()
            .map(|member| arena.blob_store_id(member.blob_id)),
    );
    blobs.extend(request.gates.iter().map(|gate| gate.blob_id));
    blobs.extend(identities.keys().copied());
    scratch.ensure(blobs.len().saturating_mul(std::mem::size_of::<i64>()));
    let blobs: Vec<_> = blobs.into_iter().collect();
    load_generic_source_inputs(conn, &blobs, &mut arena, &mut witness, cancellation)?;
    drop(blobs);
    drop(scratch);
    let mut witness = witness.finish(conn, cancellation)?;
    witness.attach_selectors(request)?;
    Ok(LoadedAttempt {
        arena,
        _witness: witness,
        enum_census,
        census_valid,
        gap_blob_identities: GapBlobIdentities {
            rows: identities,
            budget: identity_budget,
        },
    })
}

/// Stable content identity used to order gap evidence. Integer blob ids are
/// local to a store and cannot be used as an ordering key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct GapBlobIdentity {
    pub(crate) oid: String,
    pub(crate) language: String,
    pub(crate) parse_variant: Vec<u8>,
}

/// Load the identities referenced anywhere in gap detail JSON, without a TEMP
/// staging relation. Missing ids are deliberately absent: the SQL oracle orders
/// those by their explicitly tagged integer, including the sentinel zero.
pub(crate) fn load_gap_blob_identities<'a>(
    conn: &Connection,
    details: impl IntoIterator<Item = &'a str>,
    budget: &mut ArenaBudget,
    cancellation: &crate::CancellationToken,
) -> Result<BTreeMap<i64, GapBlobIdentity>> {
    let mut identities = BTreeMap::new();
    append_gap_blob_identities(conn, details, &mut identities, budget, cancellation)?;
    Ok(identities)
}

fn append_gap_blob_identities<'a>(
    conn: &Connection,
    details: impl IntoIterator<Item = &'a str>,
    identities: &mut BTreeMap<i64, GapBlobIdentity>,
    budget: &mut ArenaBudget,
    cancellation: &crate::CancellationToken,
) -> Result<()> {
    let mut statement = conn.prepare_cached(NATIVE_GAP_BLOB_IDENTITIES_SQL)?;
    for detail in details {
        if cancellation.is_cancelled() {
            return Err(StoreError::cancelled("loading gap blob identities"));
        }
        let mut rows = statement.query([detail])?;
        while let Some(row) = rows.next()? {
            if cancellation.is_cancelled() {
                return Err(StoreError::cancelled("loading gap blob identities"));
            }
            let id = row.get(0)?;
            if identities.contains_key(&id) {
                continue;
            }
            // Charge before copying SQLite's values and allocating a tree node.
            let oid = row
                .get_ref(1)?
                .as_str()
                .map_err(|e| StoreError::corrupt(e.to_string()))?;
            let language = row
                .get_ref(2)?
                .as_str()
                .map_err(|e| StoreError::corrupt(e.to_string()))?;
            let variant = row
                .get_ref(3)?
                .as_blob()
                .map_err(|e| StoreError::corrupt(e.to_string()))?;
            budget.ensure(128 + oid.len() + language.len() + variant.len());
            identities.insert(
                id,
                GapBlobIdentity {
                    oid: oid.to_owned(),
                    language: language.to_owned(),
                    parse_variant: variant.to_vec(),
                },
            );
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prelude_inventory_and_selected_read_agree_on_alternative_routes() {
        use crate::analyzer::store::{GenerationId, WorkspaceId, WorkspaceSnapshotId};
        use brokk_bifrost_core::analyzer::rust_facts::RustImplicitPrelude::{
            Disabled, Enabled, Unknown,
        };
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch("CREATE TABLE source_rust_module_scopes(blob_id INTEGER,ordinal INTEGER,declaration_id INTEGER);
          CREATE TABLE source_rust_module_declarations(blob_id INTEGER,declaration_id INTEGER,module_name TEXT,implicit_prelude INTEGER);
          CREATE TABLE source_rust_module_inventory(blob_id INTEGER,parent_scope_ordinal INTEGER,declaration_id INTEGER);
          CREATE TABLE source_rust_declaration_properties(blob_id INTEGER,declaration_id INTEGER,cfg_condition TEXT);
          CREATE TABLE source_rust_inner_attributes(blob_id INTEGER,name TEXT,arguments TEXT);
          INSERT INTO source_rust_module_scopes VALUES(1,0,NULL),(2,0,NULL);
          INSERT INTO source_rust_module_declarations VALUES(1,1,'shared',0),(1,2,'shared',0);
          INSERT INTO source_rust_module_inventory VALUES(1,0,1),(1,0,2);
          INSERT INTO source_rust_declaration_properties VALUES(1,1,'always'),(1,2,'always');").unwrap();
        let snapshot = WorkspaceSnapshotId {
            workspace_id: WorkspaceId("test".into()),
            lang: "rust".into(),
            generation: GenerationId(1),
            revision: 0,
        };
        let atoms = BTreeSet::new();
        let request = LoaderRequest {
            crate_key: [1; 32],
            profile: ("test", "lib"),
            cfg_atoms: &atoms,
            _edition: "2021",
            members: &[],
            placement_gaps: &[],
            gates: &[],
            dependencies: &[],
            foreign: &[],
            speculative_keys: &[],
            _snapshot: &snapshot,
        };
        for (left, right, expected) in [
            (0, 0, Enabled),
            (1, 1, Disabled),
            (0, 1, Unknown),
            (1, 2, Unknown),
            (0, 2, Unknown),
        ] {
            conn.execute("UPDATE source_rust_module_declarations SET implicit_prelude=CASE declaration_id WHEN 1 THEN ?1 ELSE ?2 END", rusqlite::params![left,right]).unwrap();
            let owner = brokk_bifrost_core::retention_budget::RetentionBudget::for_test_capacity(
                1024 * 1024,
            );
            let mut arena = SolverArena::new(&owner);
            let root = arena.intern_str("crate");
            let child = arena.intern_str("crate::shared");
            let empty = arena.intern_str("");
            for (path, blob, parent) in [(root, 1, None), (child, 2, Some(root))] {
                let blob_id = arena.intern_blob(blob);
                arena.members.push(MemberRow {
                    module_path: path,
                    blob_id,
                    scope_ordinal: 0,
                    rel_path: empty,
                    placement: empty,
                    parent_module_path: parent,
                    start_byte: 0,
                    end_byte: 0,
                });
            }
            let mut witness = MainReadTracker::new(&owner);
            load_prelude(
                &conn,
                &request,
                &mut arena,
                &mut witness,
                &crate::CancellationToken::default(),
            )
            .unwrap();
            let group = |state| (true, state == 1, state == 2);
            let selected = crate::analyzer::store::selected_read::combine_implicit_prelude_routes(
                BTreeMap::from([((1, 1), group(left)), ((2, 2), group(right))]),
            );
            assert_eq!(selected, expected, "selected routes {left},{right}");
            assert_eq!(
                arena.prelude[&child], expected,
                "inventory routes {left},{right}"
            );
        }
        conn.execute_batch(
            "UPDATE source_rust_module_declarations SET implicit_prelude=1 WHERE blob_id=1;
          INSERT INTO source_rust_module_scopes VALUES(3,0,NULL);
          INSERT INTO source_rust_module_declarations VALUES(2,3,'leaf',0);
          INSERT INTO source_rust_module_inventory VALUES(2,0,3);
          INSERT INTO source_rust_declaration_properties VALUES(2,3,'always');",
        )
        .unwrap();
        let owner =
            brokk_bifrost_core::retention_budget::RetentionBudget::for_test_capacity(1024 * 1024);
        let mut arena = SolverArena::new(&owner);
        let root = arena.intern_str("crate");
        let middle = arena.intern_str("crate::shared");
        let leaf = arena.intern_str("crate::shared::leaf");
        let empty = arena.intern_str("");
        for (path, blob, parent) in [
            (root, 1, None),
            (middle, 2, Some(root)),
            (leaf, 3, Some(middle)),
        ] {
            let blob_id = arena.intern_blob(blob);
            arena.members.push(MemberRow {
                module_path: path,
                blob_id,
                scope_ordinal: 0,
                rel_path: empty,
                placement: empty,
                parent_module_path: parent,
                start_byte: 0,
                end_byte: 0,
            });
        }
        let mut witness = MainReadTracker::new(&owner);
        load_prelude(
            &conn,
            &request,
            &mut arena,
            &mut witness,
            &crate::CancellationToken::default(),
        )
        .unwrap();
        assert_eq!(arena.prelude[&middle], Disabled);
        assert_eq!(arena.prelude[&leaf], Disabled);
    }

    #[test]
    fn temporary_index_charge_releases_while_arena_remains_live() {
        let owner =
            brokk_bifrost_core::retention_budget::RetentionBudget::for_test_capacity(1024 * 1024);
        let tracker = MainReadTracker::new(&owner);
        let mut arena = SolverArena::new(&owner);
        arena.intern_str("retained");
        let baseline = owner.accounted_bytes();
        owner.reset_accounted_peak();
        {
            let mut scratch = tracker.scratch_budget();
            scratch.ensure(128 * 1024);
            let mut index = BTreeMap::new();
            for value in 0..1000 {
                index.insert(value, value);
            }
            assert_eq!(index.len(), 1000);
            assert!(owner.accounted_bytes() > baseline);
        }
        assert_eq!(owner.accounted_bytes(), baseline);
        assert!(owner.accounted_peak_bytes() > baseline);
        assert!(arena.find_str("retained").is_some());
    }

    #[test]
    fn prepared_attempt_uses_real_schema_without_temp_tables() {
        use crate::analyzer::store::rust_crates::derivation_verify::recorder::{
            AttemptRecorder, ReadSet,
        };
        use crate::analyzer::store::{
            AnalyzerStore, GenerationId, WorkspaceId, WorkspaceSnapshotId,
        };
        struct EmptyForeign;
        impl ForeignContainerReader for EmptyForeign {
            fn visit_crate_name(
                &mut self,
                _: &super::super::input::ForeignSelection,
                _: &mut dyn FnMut(&str) -> Result<()>,
            ) -> Result<()> {
                panic!("no foreign selections")
            }
            fn visit_containers(
                &mut self,
                _: &super::super::input::ForeignSelection,
                _: &mut dyn FnMut(&str) -> Result<()>,
            ) -> Result<()> {
                panic!("no foreign selections")
            }
        }
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("cache.sqlite");
        let _store = AnalyzerStore::open_persistent(&path).unwrap();
        let conn = Connection::open(&path).unwrap();
        let before: i64 = conn
            .query_row("SELECT count(*) FROM temp.sqlite_schema", [], |row| {
                row.get(0)
            })
            .unwrap();
        let snapshot = WorkspaceSnapshotId {
            workspace_id: WorkspaceId("workspace".into()),
            lang: "rust".into(),
            generation: GenerationId(1),
            revision: 0,
        };
        let atoms = BTreeSet::new();
        let request = LoaderRequest {
            crate_key: [1; 32],
            profile: ("test", "lib"),
            cfg_atoms: &atoms,
            _edition: "2021",
            members: &[],
            placement_gaps: &[],
            gates: &[],
            dependencies: &[],
            foreign: &[],
            speculative_keys: &[],
            _snapshot: &snapshot,
        };
        let owner =
            brokk_bifrost_core::retention_budget::RetentionBudget::for_test_capacity(1024 * 1024);
        let recorder = AttemptRecorder::install(&conn).unwrap();
        let census = load_attempt_enum_census(
            &conn,
            &request,
            Some(65536),
            &owner,
            &crate::CancellationToken::default(),
        )
        .unwrap()
        .unwrap();
        assert!(matches!(&census.enum_census, LoadedEnumCensus::Rows(rows) if rows.is_empty()));
        assert!(census._witness.selectors.is_some());
        assert!(census.arena.identity.is_some());
        let mut loaded = load_attempt(
            &conn,
            &request,
            Some(65536),
            &owner,
            &crate::CancellationToken::default(),
            &mut EmptyForeign,
        )
        .unwrap();
        assert!(loaded.arena.find_str("cr_member_blobs").is_some());
        assert!(loaded.arena.find_str("cr_macro_items").is_some());
        assert!(loaded.census_valid);
        assert!(matches!(&loaded.enum_census, LoadedEnumCensus::Rows(rows) if rows.is_empty()));
        assert!(loaded._witness.selectors.is_some());
        assert!(loaded.gap_blob_identities.rows.is_empty());
        loaded
            .gap_blob_identities
            .extend(&conn, ["{}"], &crate::CancellationToken::default())
            .unwrap();
        recorder.finish(&ReadSet::default()).unwrap();
        let count: i64 = conn
            .query_row("SELECT count(*) FROM temp.sqlite_schema", [], |row| {
                row.get(0)
            })
            .unwrap();
        assert_eq!(before, 0);
        assert_eq!(count, 0);
    }

    #[test]
    fn member_invariant_report_opens_every_own_module() {
        let owner =
            brokk_bifrost_core::retention_budget::RetentionBudget::for_test_capacity(1024 * 1024);
        let tracker = MainReadTracker::new(&owner);
        let mut sink =
            MemberInvariantSink::new(&[member("crate", 1), member("crate::inner", 2)], &tracker);
        super::super::binding_invariants::report(
            &mut sink,
            InvariantViolation::new(
                BindingInvariant::SuperParentUnique,
                vec!["two parents".into()],
            ),
        );
        let mut arena = SolverArena::new(&owner);
        sink.append(&mut arena);
        assert_eq!(arena.gaps.len(), 2);
        for gap in &arena.gaps {
            assert_eq!(arena.string(gap.gap_kind.unwrap()), "open_export_inventory");
            assert_eq!(gap.subject, gap.inventory_owner_module);
            let detail: serde_json::Value =
                serde_json::from_str(arena.string(gap.detail.unwrap())).unwrap();
            assert_eq!(detail["invariant"], "super_parent_unique");
            assert_eq!(detail["reason"], "OpenBoundary");
        }
    }

    #[test]
    fn attempt_seed_retains_uncertainty_and_never_seeds_speculative_units() {
        use super::super::input::{
            DependencyAvailability, DependencyInput, ForeignSelection, PlacementGap,
        };
        use crate::analyzer::store::{GenerationId, WorkspaceId, WorkspaceSnapshotId};
        let snapshot = WorkspaceSnapshotId {
            workspace_id: WorkspaceId("workspace".into()),
            lang: "rust".into(),
            generation: GenerationId(1),
            revision: 3,
        };
        let atoms = BTreeSet::new();
        let gaps = [PlacementGap {
            kind: "unplaced_module",
            subject: "crate::lost",
            detail: "{}",
            inventory_owner_module: Some("crate"),
        }];
        let dependencies = [DependencyInput {
            extern_name: "dep",
            _availability: DependencyAvailability::Published,
            key: Some([2; 32]),
            pass_unit_id: Some(5),
        }];
        let foreign = [ForeignSelection {
            key: [2; 32],
            pass_unit_id: 5,
            summary_id: 6,
        }];
        let speculative = [[3; 32]];
        let request = LoaderRequest {
            crate_key: [1; 32],
            profile: ("test", "lib"),
            cfg_atoms: &atoms,
            _edition: "2021",
            members: &[],
            placement_gaps: &gaps,
            gates: &[],
            dependencies: &dependencies,
            foreign: &foreign,
            speculative_keys: &speculative,
            _snapshot: &snapshot,
        };
        let owner =
            brokk_bifrost_core::retention_budget::RetentionBudget::for_test_capacity(1024 * 1024);
        let mut arena = SolverArena::new(&owner);
        let witness = MainReadTracker::new(&owner);
        seed_attempt(&request, &mut arena, &witness).unwrap();
        #[derive(Default)]
        struct Reader(Vec<[u8; 32]>, u8);
        impl ForeignContainerReader for Reader {
            fn visit_crate_name(
                &mut self,
                _: &super::super::input::ForeignSelection,
                emit: &mut dyn FnMut(&str) -> Result<()>,
            ) -> Result<()> {
                match self.1 {
                    0 => emit("provider"),
                    1 => Ok(()),
                    2 => {
                        emit("provider")?;
                        emit("other")
                    }
                    _ => emit(""),
                }
            }
            fn visit_containers(
                &mut self,
                selection: &super::super::input::ForeignSelection,
                emit: &mut dyn FnMut(&str) -> Result<()>,
            ) -> Result<()> {
                self.0.push(selection.key);
                emit("crate::dep_module")
            }
        }
        let mut reader = Reader::default();
        load_foreign_containers(
            &request,
            &mut arena,
            &witness,
            &mut reader,
            &crate::CancellationToken::default(),
        )
        .unwrap();
        assert_eq!(reader.0, vec![[2; 32]]);
        assert!(
            arena
                .containers
                .iter()
                .any(|row| arena.string(row.container_path) == "crate::dep_module")
        );
        assert_eq!(arena.foreign.len(), 1);
        assert_eq!(arena.string(arena.foreign[0].crate_name), "provider");
        for mode in 1..=3 {
            let mut invalid_arena = SolverArena::new(&owner);
            seed_attempt(&request, &mut invalid_arena, &witness).unwrap();
            assert!(
                load_foreign_containers(
                    &request,
                    &mut invalid_arena,
                    &witness,
                    &mut Reader(Vec::new(), mode),
                    &crate::CancellationToken::default(),
                )
                .is_err(),
                "missing, ambiguous, and empty names fail closed"
            );
        }
        assert_eq!(arena.speculative_foreign.len(), 1);
        assert_eq!(arena.gaps.len(), 1);
        assert_eq!(arena.string(arena.gaps[0].subject.unwrap()), "crate::lost");
        let self_name = arena.find_str("self").unwrap();
        assert!(
            arena
                .extern_inventory
                .iter()
                .any(|entry| entry.extern_name == self_name
                    && entry.dependency_key == arena.identity)
        );
        let overlapping = [[2; 32]];
        let request = LoaderRequest {
            speculative_keys: &overlapping,
            ..request
        };
        let mut overlapping_arena = SolverArena::new(&owner);
        seed_attempt(&request, &mut overlapping_arena, &witness).unwrap();
        assert_eq!(
            overlapping_arena.speculative_foreign,
            vec![overlapping_arena.foreign[0].crate_key]
        );
    }

    #[test]
    fn root_extern_aliases_extend_only_the_active_dependency_prelude() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE source_rust_import_targets(
                blob_id INTEGER, ordinal INTEGER, imported_name TEXT, bound_name TEXT,
                cfg_condition TEXT, is_extern_crate INTEGER, local_start INTEGER, owner_module TEXT
             );
             INSERT INTO source_rust_import_targets VALUES
                (1,1,'self','std','always',1,NULL,NULL),
                (1,2,'dep','alias','atom feature=example',1,NULL,''),
                (1,3,'self','inactive','atom feature=missing',1,NULL,NULL),
                (1,4,'self','unknown','unknown',1,NULL,NULL),
                (1,5,'self','nested','always',1,NULL,'inner'),
                (1,6,'self','local','always',1,10,NULL),
                (1,7,'dep','overwrite','always',1,NULL,NULL),
                (1,8,'self','self','always',1,NULL,NULL),
                (1,9,'missing','absent','always',1,NULL,NULL),
                (2,1,'self','nonroot','always',1,NULL,NULL);",
        )
        .unwrap();
        let owner =
            brokk_bifrost_core::retention_budget::RetentionBudget::for_test_capacity(1024 * 1024);
        let mut witness = MainReadTracker::new(&owner);
        let mut arena = SolverArena::new(&owner);
        let own = arena.intern_key(&[1; 32]);
        let dep = arena.intern_key(&[2; 32]);
        let replaced = arena.intern_key(&[3; 32]);
        arena.identity = Some(own);
        let self_name = arena.intern_str("self");
        let dep_name = arena.intern_str("dep");
        let overwrite = arena.intern_str("overwrite");
        arena.extern_inventory = vec![
            DependencyRow {
                extern_name: self_name,
                dependency_key: Some(own),
                pass_unit_id: None,
            },
            DependencyRow {
                extern_name: dep_name,
                dependency_key: Some(dep),
                pass_unit_id: Some(5),
            },
            DependencyRow {
                extern_name: overwrite,
                dependency_key: Some(replaced),
                pass_unit_id: Some(6),
            },
        ];
        arena.dependencies = arena.extern_inventory[1..].to_vec();
        let inventory = arena.extern_inventory.clone();
        for (path, blob) in [("crate", 1), ("crate::nested", 2)] {
            let module_path = arena.intern_str(path);
            let rel_path = arena.intern_str("src/lib.rs");
            let placement = arena.intern_str("file");
            let blob_id = arena.intern_blob(blob);
            arena.members.push(MemberRow {
                module_path,
                blob_id,
                scope_ordinal: 0,
                rel_path,
                placement,
                parent_module_path: None,
                start_byte: 0,
                end_byte: 100,
            });
        }
        load_extern_alias_dependencies(
            &conn,
            &BTreeSet::from(["feature=example".to_owned()]),
            &mut arena,
            &mut witness,
            &crate::CancellationToken::default(),
        )
        .unwrap();
        let dependencies = arena
            .dependencies
            .iter()
            .map(|row| {
                (
                    arena.string(row.extern_name),
                    row.dependency_key,
                    row.pass_unit_id,
                )
            })
            .collect::<Vec<_>>();
        assert_eq!(
            dependencies,
            vec![
                ("alias", Some(dep), Some(5)),
                ("dep", Some(dep), Some(5)),
                ("overwrite", Some(dep), Some(5)),
                ("std", Some(own), None),
            ]
        );
        assert_eq!(arena.extern_inventory, inventory);
    }

    #[test]
    fn witness_keeps_selected_empty_reads_and_non_blob_selectors() {
        use super::super::input::{MacroGate, MacroGateKind};
        use crate::analyzer::store::{GenerationId, WorkspaceId, WorkspaceSnapshotId};
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE blobs(id INTEGER PRIMARY KEY,blob_oid TEXT,lang TEXT,parse_variant BLOB);
          INSERT INTO blobs VALUES(9,'oid-nine','rust',x'');",
        )
        .unwrap();
        let owner =
            brokk_bifrost_core::retention_budget::RetentionBudget::for_test_capacity(1024 * 1024);
        let snapshot = WorkspaceSnapshotId {
            workspace_id: WorkspaceId("workspace".into()),
            lang: "rust".into(),
            generation: GenerationId(1),
            revision: 3,
        };
        let atoms = BTreeSet::from(["feature=example".to_owned()]);
        let members = [member("crate", 9)];
        let gates = [MacroGate {
            blob_id: 9,
            invocation_occurrence_id: 7,
            decoration_cfg: "always",
            kind: MacroGateKind::NoRoute,
        }];
        let request = LoaderRequest {
            crate_key: [1; 32],
            profile: ("test", "lib"),
            cfg_atoms: &atoms,
            _edition: "2021",
            members: &members,
            placement_gaps: &[],
            gates: &gates,
            dependencies: &[],
            foreign: &[],
            speculative_keys: &[],
            _snapshot: &snapshot,
        };
        let mut tracker = MainReadTracker::new(&owner);
        tracker.include_selector_blob(9);
        tracker.record(9, "main.source_declarations");
        let mut witness = tracker
            .finish(&conn, &crate::CancellationToken::default())
            .unwrap();
        witness.attach_selectors(&request).unwrap();
        let selectors = witness.selectors.as_ref().unwrap();
        assert_eq!(selectors.placements[0].blob, 0);
        assert_eq!(selectors.gates[0].blob, 0);
        assert_eq!(selectors.gates[0].kind, MacroGateKind::NoRoute);
        assert_eq!(selectors.cfg_atoms, vec!["feature=example"]);
    }

    struct Sink;
    impl InvariantGapSink for Sink {
        fn own_modules(&self) -> &[String] {
            &[]
        }
        fn publish_open_boundary_gap(&mut self, _: &str, _: BindingInvariant, _: &[String]) {}
    }

    fn member(path: &str, blob_id: i64) -> Member {
        Member {
            module_path: path.into(),
            blob_id,
            scope: 0,
            rel_path: format!("{blob_id}.rs"),
            placement: "file".into(),
            parent_path: None,
        }
    }

    #[test]
    fn generic_input_chunks_keep_order_and_release_scratch_capacity() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE source_native_declaration_bridges(blob_id INTEGER, source_site INTEGER, declaration_id INTEGER);",
        )
        .unwrap();
        {
            let mut insert = conn
                .prepare("INSERT INTO source_native_declaration_bridges VALUES (1, ?1, ?2)")
                .unwrap();
            for site in 0..2051_i64 {
                insert.execute([site, site + 10]).unwrap();
            }
        }
        let owner =
            brokk_bifrost_core::retention_budget::RetentionBudget::for_test_capacity(1024 * 1024);
        let baseline = owner.accounted_bytes();
        let mut arena = SolverArena::new(&owner);
        let mut witness = MainReadTracker::new(&owner);
        load_main_blob_relation(
            &conn,
            "main.source_native_declaration_bridges",
            &[1],
            &mut arena,
            &mut witness,
            &crate::CancellationToken::default(),
        )
        .unwrap();
        assert_eq!(arena.extra_inputs.len(), 2051);
        assert_eq!(arena.extra_inputs.capacity(), arena.extra_inputs.len());
        for (site, row) in arena.extra_inputs.iter().enumerate() {
            assert_eq!(
                row.cells,
                vec![
                    ExtraInputCell::Int(1),
                    ExtraInputCell::Int(site as i64),
                    ExtraInputCell::Int(site as i64 + 10),
                ]
            );
        }
        drop(witness);
        assert_eq!(owner.accounted_bytes(), arena.accounted_bytes());
        drop(arena);
        assert_eq!(owner.accounted_bytes(), baseline);
    }

    #[test]
    fn direct_main_blob_input_is_scoped_and_certified() {
        use crate::analyzer::store::rust_crates::derivation_verify::recorder::{
            AttemptRecorder, ReadSet,
        };
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch("CREATE TABLE blobs(id INTEGER PRIMARY KEY,blob_oid TEXT,lang TEXT,parse_variant BLOB);
            INSERT INTO blobs VALUES(1,'one','rust',x''),(9,'nine','rust',x'');
            CREATE TABLE source_native_declaration_bridges(blob_id INTEGER, source_site INTEGER, declaration_id INTEGER);
            INSERT INTO source_native_declaration_bridges VALUES(1,12,14),(2,22,24);
            CREATE TABLE resolution_rust_declaration_authorities(blob_id INTEGER,semantic_key INTEGER,source_site INTEGER,declaration INTEGER,visibility BLOB,module_context INTEGER,module_declaration INTEGER,cfg_condition BLOB,activation_reason INTEGER);
            INSERT INTO resolution_rust_declaration_authorities VALUES(1,1,2,3,jsonb('[1]'),4,5,jsonb('[2]'),NULL);").unwrap();
        let owner =
            brokk_bifrost_core::retention_budget::RetentionBudget::for_test_capacity(1024 * 1024);
        let mut arena = SolverArena::new(&owner);
        let mut witness = MainReadTracker::new(&owner);
        let recorder = AttemptRecorder::install(&conn).unwrap();
        load_main_blob_relation(
            &conn,
            "main.source_native_declaration_bridges",
            &[1, 9],
            &mut arena,
            &mut witness,
            &crate::CancellationToken::default(),
        )
        .unwrap();
        load_main_blob_relation(
            &conn,
            "main.resolution_rust_declaration_authorities",
            &[1],
            &mut arena,
            &mut witness,
            &crate::CancellationToken::default(),
        )
        .unwrap();
        let log = ReadSet::default();
        recorder.finish(&log).unwrap();
        assert!(
            log.lock()
                .unwrap()
                .iter()
                .any(|event| event.relation == "source_native_declaration_bridges")
        );
        let relation = arena
            .find_str("main.source_native_declaration_bridges")
            .unwrap();
        let rows: Vec<_> = arena
            .extra_inputs
            .iter()
            .filter(|row| row.relation == relation)
            .collect();
        assert_eq!(rows.len(), 1);
        assert!(rows[0].cells.contains(&ExtraInputCell::Int(12)));
        let authority = arena
            .find_str("main.resolution_rust_declaration_authorities")
            .unwrap();
        let columns = &arena.extra_input_columns[&authority];
        let visibility = columns
            .iter()
            .position(|&column| arena.string(column) == "visibility")
            .unwrap();
        let row = arena
            .extra_inputs
            .iter()
            .find(|row| row.relation == authority)
            .unwrap();
        let ExtraInputCell::Text(value) = &row.cells[visibility] else {
            panic!("expected decoded JSON text")
        };
        assert_eq!(arena.string(*value), "[1]");
        assert!(
            load_main_blob_relation(
                &conn,
                "main.not_certified",
                &[],
                &mut arena,
                &mut witness,
                &crate::CancellationToken::default()
            )
            .is_err()
        );
        witness
            .finish(&conn, &crate::CancellationToken::default())
            .unwrap();
    }

    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "schema certification test, not an answer path"
    )]
    fn all_generic_source_projections_prepare_on_the_real_schema() {
        use crate::analyzer::store::rust_crates::derivation_verify::recorder::{
            AttemptRecorder, ReadSet,
        };
        use crate::analyzer::store::{AnalyzerStore, WorkspaceSnapshots};
        let dir = tempfile::tempdir().unwrap();
        let store = AnalyzerStore::open_persistent(&dir.path().join("cache.sqlite")).unwrap();
        let conn = store
            .read_conn_for_workspace(&WorkspaceSnapshots::default())
            .unwrap();
        let before: i64 = conn
            .query_row("SELECT count(*) FROM temp.sqlite_schema", [], |row| {
                row.get(0)
            })
            .unwrap();
        let owner =
            brokk_bifrost_core::retention_budget::RetentionBudget::for_test_capacity(1024 * 1024);
        let mut arena = SolverArena::new(&owner);
        let mut witness = MainReadTracker::new(&owner);
        let recorder = AttemptRecorder::install(&conn).unwrap();
        load_generic_source_inputs(
            &conn,
            &[],
            &mut arena,
            &mut witness,
            &crate::CancellationToken::default(),
        )
        .unwrap();
        recorder.finish(&ReadSet::default()).unwrap();
        let after: i64 = conn
            .query_row("SELECT count(*) FROM temp.sqlite_schema", [], |row| {
                row.get(0)
            })
            .unwrap();
        assert_eq!(before, after);
        assert!(arena.find_str("main.resolution_identities").is_some());
    }

    #[test]
    fn shared_identity_reads_are_content_keyed_and_missing_rows_fail_closed() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch("CREATE TABLE blobs(id INTEGER,blob_oid TEXT,lang TEXT,parse_variant BLOB);
          CREATE TABLE resolution_identities(id INTEGER PRIMARY KEY,identity_digest BLOB,namespace INTEGER,spelling TEXT);
          CREATE TABLE resolution_semantic_catalog(blob_id INTEGER, shared_identity INTEGER);
          INSERT INTO blobs VALUES(1,'oid-one','rust',x'');
          INSERT INTO resolution_semantic_catalog VALUES(1,17);
          INSERT INTO resolution_identities VALUES(17,zeroblob(32),NULL,NULL),(18,unhex('0101010101010101010101010101010101010101010101010101010101010101'),NULL,NULL);").unwrap();
        let owner =
            brokk_bifrost_core::retention_budget::RetentionBudget::for_test_capacity(1024 * 1024);
        let mut arena = SolverArena::new(&owner);
        let paths = extra_relation(
            &mut arena,
            "main.resolution_paths",
            &["start_lead_identity", "end_lead_identity", "root_terminal"],
        );
        extra_row(
            &mut arena,
            paths,
            [
                ExtraInputCell::Int(17),
                ExtraInputCell::Null,
                ExtraInputCell::Null,
            ],
        );
        let nodes = extra_relation(
            &mut arena,
            "main.resolution_node_catalog",
            &["semantic_shared_identity"],
        );
        extra_row(&mut arena, nodes, [ExtraInputCell::Int(18)]);
        let mut witness = MainReadTracker::new(&owner);
        load_shared_identities(
            &conn,
            &mut arena,
            &mut witness,
            &[1],
            &crate::CancellationToken::default(),
        )
        .unwrap();
        witness
            .finish(&conn, &crate::CancellationToken::default())
            .unwrap();
        let identity = arena.find_str("main.resolution_identities").unwrap();
        assert_eq!(
            arena
                .extra_inputs
                .iter()
                .filter(|row| row.relation == identity)
                .count(),
            2
        );
        conn.execute(
            "UPDATE resolution_identities SET namespace=1,spelling='Thing' WHERE id=17",
            [],
        )
        .unwrap();
        let mut updated = MainReadTracker::new(&owner);
        load_shared_identities(
            &conn,
            &mut arena,
            &mut updated,
            &[1],
            &crate::CancellationToken::default(),
        )
        .unwrap();
        updated
            .finish(&conn, &crate::CancellationToken::default())
            .unwrap();
        assert!(arena.extra_inputs.iter().any(|row| {
            row.relation == identity
                && row.cells.first() == Some(&ExtraInputCell::Int(17))
                && row.cells.get(2) == Some(&ExtraInputCell::Int(1))
                && matches!(row.cells.get(3), Some(ExtraInputCell::Text(value)) if arena.string(*value) == "Thing")
        }));
        conn.execute("INSERT INTO resolution_semantic_catalog VALUES(1,99)", [])
            .unwrap();
        assert!(
            load_shared_identities(
                &conn,
                &mut arena,
                &mut MainReadTracker::new(&owner),
                &[1],
                &crate::CancellationToken::default()
            )
            .is_err()
        );
    }

    #[test]
    fn impl_segment_views_include_both_sources_and_only_selected_blobs() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch("CREATE TABLE resolution_trait_implementations(blob_id INTEGER,relation_key INTEGER,side TEXT,position INTEGER,segment TEXT);
            CREATE TABLE resolution_inherent_implementations(blob_id INTEGER,relation_key INTEGER,position INTEGER,segment TEXT);
            INSERT INTO resolution_trait_implementations VALUES(1,4,'subject',0,'types'),(1,4,'trait',0,'traits'),(2,9,'subject',0,'other'),(1,4,'subject',1,NULL);
            INSERT INTO resolution_inherent_implementations VALUES(1,8,0,'inherent');").unwrap();
        let owner =
            brokk_bifrost_core::retention_budget::RetentionBudget::for_test_capacity(1024 * 1024);
        let mut arena = SolverArena::new(&owner);
        let mut witness = MainReadTracker::new(&owner);
        let segments = load_impl_segments(
            &conn,
            &[1, 1],
            &mut arena,
            &mut witness,
            &crate::CancellationToken::default(),
        )
        .unwrap();
        assert_eq!(segments.subject.len(), 2);
        assert_eq!(segments.trait_.len(), 1);
        assert_eq!(arena.string(segments.subject[0].segment), "types");
        assert_eq!(arena.string(segments.subject[1].segment), "inherent");
        assert_eq!(arena.string(segments.trait_[0].segment), "traits");
        let temp_count: i64 = conn
            .query_row("SELECT count(*) FROM temp.sqlite_schema", [], |row| {
                row.get(0)
            })
            .unwrap();
        assert_eq!(temp_count, 0);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#15455: trait endpoint placement visited impl items in trait-free files (5fae6a435189)"
    )]
    fn trait_endpoint_sources_skip_inherent_only_members() {
        use std::sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        };
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch("CREATE TABLE source_rust_items(blob_id INTEGER,item_kind TEXT,declaration_id INTEGER,target_type_occurrence_id INTEGER,PRIMARY KEY(blob_id,item_kind,declaration_id)) WITHOUT ROWID;
            CREATE VIEW source_rust_impl_items AS SELECT blob_id,declaration_id,target_type_occurrence_id FROM source_rust_items WHERE item_kind='impl';
            CREATE TABLE source_rust_type_segments(blob_id INTEGER,type_occurrence_id INTEGER,occurrence_id INTEGER,PRIMARY KEY(blob_id,type_occurrence_id)) WITHOUT ROWID;
            CREATE TABLE resolution_rust_reference_contexts(blob_id INTEGER,semantic_key INTEGER,source_occurrence INTEGER);
            CREATE TABLE resolution_trait_implementations(blob_id INTEGER,relation_key INTEGER,side TEXT,terminal_spelling TEXT,position INTEGER,impl_site INTEGER,impl_start_byte INTEGER,impl_end_byte INTEGER);
            CREATE INDEX trait_blob ON resolution_trait_implementations(blob_id,relation_key,side);
            CREATE TABLE resolution_inherent_implementations(blob_id INTEGER,relation_key INTEGER,terminal_spelling TEXT,position INTEGER,impl_site INTEGER,impl_start_byte INTEGER,impl_end_byte INTEGER,impl_declaration_id INTEGER,segment TEXT);
            CREATE INDEX inherent_blob ON resolution_inherent_implementations(blob_id);
            INSERT INTO source_rust_items VALUES(9,'impl',12,100),(10,'impl',0,0);
            INSERT INTO source_rust_type_segments VALUES(9,100,200),(10,0,0);
            INSERT INTO resolution_rust_reference_contexts VALUES(9,20,200);
            INSERT INTO resolution_trait_implementations VALUES(9,1,'subject','Thing',0,20,40,50),(9,1,'trait','Trait',0,20,40,50);
            INSERT INTO resolution_inherent_implementations VALUES(10,2,'Local',0,21,12,15,13,NULL);").unwrap();
        let owner = brokk_bifrost_core::retention_budget::RetentionBudget::for_test_capacity(
            64 * 1024 * 1024,
        );
        let run = || {
            let mut arena = SolverArena::new(&owner);
            let root = arena.intern_str("crate");
            let path = arena.intern_str("src/lib.rs");
            let placement = arena.intern_str("file");
            for id in [9, 10] {
                let blob_id = arena.intern_blob(id);
                arena.members.push(MemberRow {
                    module_path: root,
                    blob_id,
                    scope_ordinal: 0,
                    rel_path: path,
                    placement,
                    parent_module_path: None,
                    start_byte: 0,
                    end_byte: 100,
                });
            }
            let mut witness = MainReadTracker::new(&owner);
            let steps = Arc::new(AtomicUsize::new(0));
            let counter = steps.clone();
            conn.progress_handler(
                1,
                Some(move || {
                    counter.fetch_add(1, Ordering::Relaxed);
                    false
                }),
            )
            .unwrap();
            let blobs = load_impl_sources(
                &conn,
                &mut arena,
                &mut witness,
                &crate::CancellationToken::default(),
            )
            .unwrap();
            conn.progress_handler(0, None::<fn() -> bool>).unwrap();
            assert_eq!(&*blobs, &[9, 10]);
            let relation = arena.find_str("cr_impl_sources").unwrap();
            let rows: Vec<_> = arena
                .extra_inputs
                .iter()
                .filter(|row| row.relation == relation)
                .map(|row| row.cells.clone())
                .collect();
            assert_eq!(rows.len(), 2);
            (steps.load(Ordering::Relaxed), rows)
        };
        for analyzed in [false, true] {
            if analyzed {
                conn.execute_batch("ANALYZE").unwrap();
            }
            let _ = run(); // Populate the statement cache before measuring.
            let (before, expected) = run();
            let eager_trait: i64 = conn
                .query_row(NATIVE_IMPL_DECLARATIONS_SQL, [9], |row| row.get(1))
                .unwrap();
            let eager_inherent: i64 = conn.query_row("SELECT impl_declaration_id FROM resolution_inherent_implementations WHERE blob_id=10", [], |row| row.get(0)).unwrap();
            assert_eq!((eager_trait, eager_inherent), (12, 13));
            assert!(
                expected.iter().any(
                    |row| row[1] == ExtraInputCell::Int(1) && row[8] == ExtraInputCell::Int(12)
                )
            );
            assert!(
                expected.iter().any(
                    |row| row[1] == ExtraInputCell::Int(2) && row[8] == ExtraInputCell::Int(13)
                )
            );
            conn.execute_batch("WITH RECURSIVE n(value) AS (VALUES(1) UNION ALL SELECT value+1 FROM n WHERE value<4095)
            INSERT INTO source_rust_items SELECT 10,'impl',value,value FROM n;
            INSERT INTO source_rust_type_segments SELECT 10,target_type_occurrence_id,target_type_occurrence_id FROM source_rust_impl_items WHERE blob_id=10 AND target_type_occurrence_id>0;").unwrap();
            let (after, actual) = run();
            assert_eq!(
                actual, expected,
                "trait and inherent source rows remain identical"
            );
            assert!(before > 0);
            assert_eq!(
                after, before,
                "trait-free impl items must add no census work"
            );
            conn.execute_batch("DELETE FROM source_rust_type_segments WHERE blob_id=10 AND type_occurrence_id>0; DELETE FROM source_rust_items WHERE blob_id=10 AND target_type_occurrence_id>0;").unwrap();
        }
    }

    #[test]
    fn impl_headers_follow_their_containing_module_and_unique_declaration() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch("CREATE TABLE source_rust_impl_items(blob_id INTEGER,declaration_id INTEGER,target_type_occurrence_id INTEGER);
          CREATE TABLE source_rust_type_segments(blob_id INTEGER,type_occurrence_id INTEGER,occurrence_id INTEGER);
          CREATE TABLE resolution_rust_reference_contexts(blob_id INTEGER,semantic_key INTEGER,source_occurrence INTEGER);
          CREATE TABLE resolution_trait_implementations(blob_id INTEGER,relation_key INTEGER,side TEXT,terminal_spelling TEXT,position INTEGER,impl_site INTEGER,impl_start_byte INTEGER,impl_end_byte INTEGER);
          CREATE TABLE resolution_inherent_implementations(blob_id INTEGER,relation_key INTEGER,terminal_spelling TEXT,position INTEGER,impl_site INTEGER,impl_start_byte INTEGER,impl_end_byte INTEGER,impl_declaration_id INTEGER,segment TEXT);
          INSERT INTO source_rust_impl_items VALUES(9,12,100);
          INSERT INTO source_rust_type_segments VALUES(9,100,200);
          INSERT INTO resolution_rust_reference_contexts VALUES(9,20,200);
          INSERT INTO resolution_trait_implementations VALUES(9,1,'subject','Thing',0,20,40,50),(9,1,'trait','Trait',0,20,40,50);
          INSERT INTO resolution_inherent_implementations VALUES(9,2,'Local',0,21,12,15,13,NULL);").unwrap();
        // Compare the original single statement with the two-query lookup on
        // populated, ambiguous and missing occurrences, including row order.
        for i in 0..128_i64 {
            conn.execute(
                "INSERT INTO source_rust_impl_items VALUES(9,?1,?2)",
                [i + 1000, i + 1000],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO source_rust_type_segments VALUES(9,?1,?2)",
                [i + 1000, i + 2000],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO resolution_rust_reference_contexts VALUES(9,?1,?2)",
                [i + 1000, i + 2000],
            )
            .unwrap();
            conn.execute("INSERT INTO resolution_trait_implementations VALUES(9,?1,'subject','Thing',0,?1,40,50),(9,?1,'trait','Trait',0,?1,40,50)", [i + 1000]).unwrap();
        }
        conn.execute_batch("INSERT INTO source_rust_impl_items VALUES(9,999,1000);
            INSERT INTO resolution_trait_implementations VALUES(9,2000,'subject','Missing',0,2000,40,50),(9,2000,'trait','Trait',0,2000,40,50);").unwrap();
        let original = "WITH declarations AS (
          SELECT segment.occurrence_id,CASE WHEN count(DISTINCT item.declaration_id)=1 THEN min(item.declaration_id) END AS declaration_id
          FROM main.source_rust_impl_items item JOIN main.source_rust_type_segments segment
          ON segment.blob_id=item.blob_id AND segment.type_occurrence_id=item.target_type_occurrence_id
          WHERE item.blob_id=?1 GROUP BY segment.occurrence_id)
          SELECT subject.relation_key,subject.impl_site,subject.terminal_spelling,subject.position,
          implemented.terminal_spelling,implemented.position,declarations.declaration_id,subject.impl_start_byte,subject.impl_end_byte
          FROM main.resolution_trait_implementations subject JOIN main.resolution_trait_implementations implemented
          ON implemented.blob_id=subject.blob_id AND implemented.relation_key=subject.relation_key AND implemented.side='trait' AND implemented.terminal_spelling IS NOT NULL
          LEFT JOIN main.resolution_rust_reference_contexts context ON context.blob_id=subject.blob_id AND context.semantic_key=subject.impl_site
          LEFT JOIN declarations ON declarations.occurrence_id=context.source_occurrence
          WHERE subject.blob_id=?1 AND subject.side='subject' AND subject.terminal_spelling IS NOT NULL
          UNION ALL SELECT relation_key,impl_site,terminal_spelling,position,NULL,NULL,impl_declaration_id,impl_start_byte,impl_end_byte
          FROM main.resolution_inherent_implementations WHERE blob_id=?1 AND segment IS NULL";
        let read = |sql: &str, width: usize| -> Vec<Vec<rusqlite::types::Value>> {
            conn.prepare(sql)
                .unwrap()
                .query_map([9], |row| (0..width).map(|i| row.get(i)).collect())
                .unwrap()
                .map(|r| r.unwrap())
                .collect()
        };
        let declarations: BTreeMap<i64, Option<i64>> = conn
            .prepare(NATIVE_IMPL_DECLARATIONS_SQL)
            .unwrap()
            .query_map([9], |row| Ok((row.get(0)?, row.get(1)?)))
            .unwrap()
            .map(|r| r.unwrap())
            .collect();
        let mut actual = read(NATIVE_IMPL_SOURCES_SQL, 10);
        for row in &mut actual {
            let is_trait = row.pop().unwrap() == rusqlite::types::Value::Integer(1);
            if is_trait {
                row[6] = match row[6] {
                    rusqlite::types::Value::Integer(occurrence) => {
                        declarations.get(&occurrence).copied().flatten().map_or(
                            rusqlite::types::Value::Null,
                            rusqlite::types::Value::Integer,
                        )
                    }
                    _ => rusqlite::types::Value::Null,
                };
            }
        }
        let expected = read(original, 9);
        assert_eq!(expected.len(), 131);
        assert_eq!(actual, expected);
        // Remove extra oracle inputs before testing the arena placement below.
        conn.execute_batch(
            "DELETE FROM source_rust_impl_items WHERE declaration_id>=999;
            DELETE FROM source_rust_type_segments WHERE type_occurrence_id>=1000;
            DELETE FROM resolution_rust_reference_contexts WHERE semantic_key>=1000;
            DELETE FROM resolution_trait_implementations WHERE relation_key>=1000;",
        )
        .unwrap();
        let owner =
            brokk_bifrost_core::retention_budget::RetentionBudget::for_test_capacity(1024 * 1024);
        let mut arena = SolverArena::new(&owner);
        let blob = arena.intern_blob(9);
        let root = arena.intern_str("crate");
        let inner = arena.intern_str("crate::inner");
        let path = arena.intern_str("src/lib.rs");
        let placement = arena.intern_str("file");
        arena.members.push(MemberRow {
            module_path: root,
            blob_id: blob,
            scope_ordinal: 0,
            rel_path: path,
            placement,
            parent_module_path: None,
            start_byte: 0,
            end_byte: 100,
        });
        arena.members.push(MemberRow {
            module_path: inner,
            blob_id: blob,
            scope_ordinal: 1,
            rel_path: path,
            placement,
            parent_module_path: Some(root),
            start_byte: 10,
            end_byte: 30,
        });
        arena.scopes.push(ScopeRow {
            blob_id: blob,
            scope_ordinal: 1,
            start_byte: 10,
            end_byte: 30,
        });
        let mut witness = MainReadTracker::new(&owner);
        let blobs = load_impl_sources(
            &conn,
            &mut arena,
            &mut witness,
            &crate::CancellationToken::default(),
        )
        .unwrap();
        assert_eq!(&*blobs, &[9]);
        let relation = arena.find_str("cr_impl_sources").unwrap();
        let rows: Vec<_> = arena
            .extra_inputs
            .iter()
            .filter(|row| row.relation == relation)
            .collect();
        assert_eq!(rows.len(), 2);
        let trait_row = rows
            .iter()
            .find(|row| row.cells[1] == ExtraInputCell::Int(1))
            .unwrap();
        assert_eq!(trait_row.cells[2], ExtraInputCell::Text(root));
        assert_eq!(trait_row.cells[8], ExtraInputCell::Int(12));
        let inherent = rows
            .iter()
            .find(|row| row.cells[1] == ExtraInputCell::Int(2))
            .unwrap();
        assert_eq!(inherent.cells[2], ExtraInputCell::Text(inner));
        assert_eq!(inherent.cells[8], ExtraInputCell::Int(13));
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#17224: enum receipt census must stop before materializing the enum/path product"
    )]
    fn active_enum_adds_a_type_container_and_keeps_a_stable_source_path() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch("CREATE TABLE source_native_declaration_bridges(blob_id INTEGER,declaration_id INTEGER,source_site INTEGER);
          CREATE TABLE resolution_semantic_sites(blob_id INTEGER,source_site INTEGER,semantic_key INTEGER,semantic_role TEXT);
          CREATE TABLE resolution_member_scope_properties(blob_id INTEGER,definition_semantic_key INTEGER,scope_head_node_key INTEGER,scope_kind TEXT);
          CREATE TABLE resolution_member_owner_properties(blob_id INTEGER,definition_semantic_key INTEGER,owner_definition_semantic_key INTEGER);
          CREATE TABLE resolution_additional_definition_namespaces(blob_id INTEGER,definition_semantic_key INTEGER,namespace TEXT);
          CREATE TABLE source_rust_value_items(blob_id INTEGER,declaration_id INTEGER,context_occurrence_id INTEGER);
          CREATE TABLE source_rust_item_contexts(blob_id INTEGER,occurrence_id INTEGER,owner_declaration_id INTEGER);
          CREATE TABLE resolution_node_catalog(blob_id INTEGER,local_key INTEGER,source_scope INTEGER);
          CREATE TABLE surface_sets(set_id INTEGER,blob_id INTEGER,list_digest BLOB);
          CREATE TABLE surface_ids(set_id INTEGER,id_space INTEGER,dense_id INTEGER,surface_ordinal INTEGER);
          INSERT INTO source_native_declaration_bridges VALUES(9,4,5),(9,20,10),(9,21,12);
          INSERT INTO resolution_semantic_sites VALUES(9,5,6,'definition'),(9,10,8,'definition'),(9,12,11,'definition');
          INSERT INTO resolution_member_scope_properties VALUES(9,6,7,'type_body');
          INSERT INTO resolution_member_owner_properties VALUES(9,8,6),(9,11,6);
          INSERT INTO resolution_additional_definition_namespaces VALUES(9,8,'value'),(9,11,'type');
          INSERT INTO source_rust_value_items VALUES(9,22,23),(9,24,23);
          INSERT INTO source_rust_item_contexts VALUES(9,23,4);").unwrap();
        let surface_digest = crate::analyzer::store::surface_relations::surface_list_digest("rust");
        conn.execute(
            "INSERT INTO surface_sets VALUES(1,9,?1)",
            [surface_digest.as_slice()],
        )
        .unwrap();
        conn.execute_batch("INSERT INTO resolution_node_catalog VALUES(9,7,11); INSERT INTO surface_ids VALUES(1,5,11,12);").unwrap();
        let owner =
            brokk_bifrost_core::retention_budget::RetentionBudget::for_test_capacity(1024 * 1024);
        let mut arena = SolverArena::new(&owner);
        let identity = arena.intern_key(&[1; 32]);
        arena.identity = Some(identity);
        let module_path = arena.intern_str("crate");
        let blob_id = arena.intern_blob(9);
        let rel_path = arena.intern_str("src/lib.rs");
        let placement = arena.intern_str("file");
        arena.members.push(MemberRow {
            module_path,
            blob_id,
            scope_ordinal: 0,
            rel_path,
            placement,
            parent_module_path: None,
            start_byte: 0,
            end_byte: 100,
        });
        let visibility = arena.intern_str("public");
        let cfg_condition = arena.intern_str("always");
        let identifier = arena.intern_str("E");
        arena.source_declarations.push(SourceDeclarationRow {
            module_path,
            blob_id,
            module_scope_ordinal: 0,
            declaration_id: 4,
            visibility,
            cfg_condition,
            activation: 1,
            declaration_kind: Some(1),
            macro_exported: Some(false),
            nearest_declaration_boundary: Some(0),
            identifier,
        });
        let mut witness = MainReadTracker::new(&owner);
        let enums = load_enum_containers(
            &conn,
            &mut arena,
            &mut witness,
            &crate::CancellationToken::default(),
        )
        .unwrap();
        assert_eq!(enums.len(), 1);
        assert_eq!(arena.string(enums[0].container_path), "crate::E");
        assert!(
            arena
                .containers
                .iter()
                .any(|container| container.crate_key == identity
                    && arena.string(container.container_path) == "crate::E")
        );
        assert_eq!(arena.string(enums[0].rel_path), "src/lib.rs");
        let census = load_enum_scope_census(
            &conn,
            &enums,
            &mut arena,
            &mut witness,
            &crate::CancellationToken::default(),
            Some(65536),
        )
        .unwrap();
        let LoadedEnumCensus::Rows(census) = census else {
            panic!("expected rows");
        };
        assert_eq!(census.len(), 1);
        assert_eq!(census[0].surface_ordinal, Some(12));
        let empty_conn = Connection::open_in_memory().unwrap();
        let skipped = load_enum_scope_census(
            &empty_conn,
            &enums,
            &mut arena,
            &mut witness,
            &crate::CancellationToken::default(),
            None,
        )
        .unwrap();
        assert!(
            matches!(skipped, LoadedEnumCensus::Skipped),
            "no census SQL may be prepared without receipt evidence"
        );
        for index in 0..12 {
            let path = arena.intern_str(&format!("src/generated{index}.rs"));
            arena.members.push(MemberRow {
                rel_path: path,
                ..arena.members[0]
            });
        }
        let before = owner.accounted_bytes();
        let mut repeated = vec![enums[0]; 8];
        // Later entries have no surface mapping; reaching them would return
        // MissingSurfaceMapping instead of the early limit refusal.
        for item in &mut repeated[1..] {
            item.scope_node_key = i64::MAX;
        }
        repeated.reverse();
        let exceeded = load_enum_scope_census(
            &conn,
            &repeated,
            &mut arena,
            &mut witness,
            &crate::CancellationToken::default(),
            Some(3),
        )
        .unwrap();
        assert!(matches!(exceeded, LoadedEnumCensus::ExceededLimit));
        assert_eq!(
            owner.accounted_bytes(),
            before,
            "temporary census allocations must be released on refusal"
        );
        arena.members.truncate(1);
        conn.execute("DELETE FROM surface_ids", []).unwrap();
        let missing = load_enum_scope_census(
            &conn,
            &enums,
            &mut arena,
            &mut witness,
            &crate::CancellationToken::default(),
            Some(65536),
        )
        .unwrap();
        assert!(matches!(missing, LoadedEnumCensus::MissingSurfaceMapping));
        let mut variant = arena.source_declarations[0];
        variant.declaration_kind = Some(9);
        variant.declaration_id = 20;
        variant.identifier = arena.intern_str("V");
        arena.source_declarations.push(variant);
        variant.activation = -1;
        variant.declaration_id = 21;
        variant.identifier = arena.intern_str("Conditional");
        arena.source_declarations.push(variant);
        variant.declaration_id = 22;
        variant.identifier = arena.intern_str("Unbridged");
        arena.source_declarations.push(variant);
        variant.activation = 1;
        variant.declaration_id = 24;
        variant.identifier = arena.intern_str("MissingBridge");
        arena.source_declarations.push(variant);
        load_enum_variants(
            &conn,
            &enums,
            &mut arena,
            &mut witness,
            &crate::CancellationToken::default(),
        )
        .unwrap();
        assert_eq!(arena.exports.len(), 1);
        assert_eq!(arena.string(arena.exports[0].name), "V");
        assert_eq!(arena.string(arena.exports[0].namespace), "value");
        assert_eq!(
            arena
                .gaps
                .iter()
                .filter(|gap| gap
                    .gap_kind
                    .is_some_and(|kind| arena.string(kind) == "unknown_activation"))
                .count(),
            2
        );
        assert!(arena.gaps.iter().any(|gap| {
            gap.gap_kind
                .is_some_and(|kind| arena.string(kind) == "open_export_inventory")
        }));
    }

    #[test]
    fn member_and_scope_extents_load_without_temp_tables() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch("CREATE TABLE source_fact_manifests(blob_id INTEGER, source_bytes INTEGER);
          CREATE TABLE source_rust_module_scopes(blob_id INTEGER, ordinal INTEGER, declaration_id INTEGER, resolution_scope INTEGER);
          CREATE TABLE source_rust_module_declarations(blob_id INTEGER, declaration_id INTEGER, module_name TEXT, body_start_byte INTEGER, body_end_byte INTEGER);
          CREATE TABLE source_rust_module_inventory(blob_id INTEGER, declaration_id INTEGER, parent_scope_ordinal INTEGER);
          CREATE TABLE source_imports(blob_id INTEGER,import_id INTEGER,declaration_start_byte INTEGER,declaration_end_byte INTEGER);
          CREATE TABLE source_rust_import_targets(blob_id INTEGER,source_import_id INTEGER,ordinal INTEGER,native_scope INTEGER,bound_name TEXT,imported_name TEXT,is_glob INTEGER,visibility TEXT,cfg_condition TEXT,is_macro_use INTEGER,local_start INTEGER,is_extern_crate INTEGER,macro_use_scope INTEGER,macro_use_names TEXT);
          CREATE TABLE source_rust_import_module_segments(blob_id INTEGER,import_ordinal INTEGER,ordinal INTEGER,segment TEXT);
          CREATE TABLE source_declarations(blob_id INTEGER,declaration_id INTEGER,start_byte INTEGER,end_byte INTEGER);
          CREATE TABLE source_declaration_visibilities(blob_id INTEGER,declaration_id INTEGER);
          CREATE TABLE source_rust_declaration_properties(blob_id INTEGER,declaration_id INTEGER,visibility TEXT,cfg_condition TEXT,declaration_kind INTEGER,macro_exported INTEGER,nearest_declaration_boundary INTEGER,constructor_non_exhaustive INTEGER);
          CREATE TABLE source_rust_constructor_fields(blob_id INTEGER,declaration_id INTEGER,ordinal INTEGER,visibility TEXT);
          CREATE TABLE source_native_declaration_bridges(blob_id INTEGER,declaration_id INTEGER,source_site INTEGER);
          CREATE TABLE resolution_semantic_sites(blob_id INTEGER,source_site INTEGER,semantic_key INTEGER,namespace TEXT,semantic_role TEXT);
          CREATE TABLE resolution_additional_definition_namespaces(blob_id INTEGER,definition_semantic_key INTEGER,namespace TEXT);
          CREATE TABLE source_declaration_units(blob_id INTEGER,declaration_id INTEGER,unit_key INTEGER);
          CREATE TABLE code_units(blob_id INTEGER,unit_key INTEGER,identifier TEXT);
          INSERT INTO source_fact_manifests VALUES(1,100);
          INSERT INTO source_rust_module_scopes VALUES(1,1,5,42),(1,2,6,43);
          INSERT INTO source_rust_module_declarations VALUES(1,5,'nested',10,30),(1,6,'inner',12,18);
          INSERT INTO source_imports VALUES(1,7,10,11),(1,8,13,14);
          INSERT INTO source_rust_import_targets VALUES(1,7,7,42,'x','x',0,'private','always',1,NULL,0,1,'[\"macro_a\"]'),(1,8,8,43,'y','y',0,'private','always',0,NULL,0,NULL,NULL);
          INSERT INTO source_rust_import_module_segments VALUES(1,7,0,'crate');
          INSERT INTO source_declarations VALUES(1,11,20,22),(1,12,13,14);
          INSERT INTO source_declaration_visibilities VALUES(1,11),(1,12);
          INSERT INTO source_rust_declaration_properties VALUES(1,11,'super','always',0,0,0,0),(1,12,'private','always',0,0,0,NULL);
          INSERT INTO source_rust_constructor_fields VALUES(1,11,0,'in crate::missing');
          INSERT INTO source_native_declaration_bridges VALUES(1,11,9);
          INSERT INTO resolution_semantic_sites VALUES(1,9,77,'type','definition');
          INSERT INTO resolution_additional_definition_namespaces VALUES(1,77,'value');
          INSERT INTO source_declaration_units VALUES(1,11,1),(1,12,2);
          INSERT INTO code_units VALUES(1,1,'Outer'),(1,2,'Inner');
          INSERT INTO source_rust_module_inventory VALUES(1,5,1);").unwrap();
        let owner =
            brokk_bifrost_core::retention_budget::RetentionBudget::for_test_capacity(1024 * 1024);
        let mut arena = SolverArena::new(&owner);
        let mut witness = MainReadTracker::new(&owner);
        let mut nested = member("crate::nested", 1);
        nested.scope = 1;
        let cancellation = crate::CancellationToken::default();
        load_members(
            &conn,
            &[nested],
            &mut arena,
            &mut Sink,
            &mut witness,
            &cancellation,
        )
        .unwrap();
        load_scopes(&conn, &mut arena, &mut witness, &cancellation).unwrap();
        load_source_declarations(
            &conn,
            &BTreeSet::new(),
            &mut arena,
            &mut witness,
            &cancellation,
        )
        .unwrap();
        assert_eq!(arena.source_declarations.len(), 1);
        assert_eq!(
            arena.string(arena.source_declarations[0].identifier),
            "Outer"
        );
        let placed_imports =
            load_member_imports(&conn, &mut arena, &mut witness, &cancellation).unwrap();
        assert_eq!(placed_imports.len(), 1);
        load_source_imports(
            &conn,
            &placed_imports,
            &BTreeSet::new(),
            &mut arena,
            &mut witness,
            &cancellation,
        )
        .unwrap();
        assert_eq!(arena.source_imports.len(), 1);
        assert_eq!(
            arena.string(arena.source_imports[0].head_segment.unwrap()),
            "crate"
        );
        let mut unmatched = arena.source_imports[0];
        unmatched.binder_scope = Some(99);
        arena.source_imports.push(unmatched);
        let module_imports =
            load_module_imports(&conn, &mut arena, &mut witness, &cancellation).unwrap();
        assert_eq!(module_imports.len(), 1);
        assert_eq!(module_imports[0].import_ordinal, 7);
        assert_eq!(placed_imports[0].import_ordinal, 7);
        assert_eq!(
            arena.string(placed_imports[0].macro_use_names.as_ref().unwrap()[0]),
            "macro_a"
        );
        let declarations =
            load_module_declarations(&conn, &mut arena, &mut witness, &cancellation).unwrap();
        assert_eq!(declarations.len(), 1);
        assert_eq!(
            arena.string(declarations[0].module_path),
            "crate::nested::nested"
        );
        let root = arena.intern_str("crate");
        arena.members[0].parent_module_path = Some(root);
        load_restrictions(
            &conn,
            &declarations,
            &placed_imports,
            &mut arena,
            &mut witness,
            &cancellation,
        )
        .unwrap();
        assert!(arena.restrictions.iter().any(
            |r| arena.string(r.visibility) == "super" && r.restricted_module_path == Some(root)
        ));
        assert!(
            arena
                .restrictions
                .iter()
                .any(|r| arena.string(r.visibility) == "in crate::missing"
                    && r.restricted_module_path.is_none())
        );
        assert!(arena.gaps.iter().any(|g| {
            g.gap_kind
                .is_some_and(|kind| arena.string(kind) == "unresolved_visibility")
        }));
        arena.identity = Some(arena.intern_key(&[1; 32]));
        load_declaration_exports(&conn, &mut arena, &mut witness, &cancellation).unwrap();
        assert_eq!(arena.exports.len(), 1);
        assert_eq!(arena.string(arena.exports[0].namespace), "type");
        assert_eq!(
            arena.string(arena.exports[0].visibility.unwrap()),
            "restricted"
        );
        let unknown = arena.intern_str("unknown");
        let first_path = arena.intern_str("a.rs");
        let second_path = arena.intern_str("z.rs");
        let mut first = placed_imports[0].clone();
        first.cfg_condition = Some(unknown);
        first.rel_path = first_path;
        let mut second = first.clone();
        second.rel_path = second_path;
        add_unknown_import_gaps(
            &[second, first],
            &BTreeSet::new(),
            &mut arena,
            &witness,
            &cancellation,
        )
        .unwrap();
        let unknowns: Vec<_> = arena
            .gaps
            .iter()
            .filter(|gap| {
                gap.gap_kind
                    .is_some_and(|kind| arena.string(kind) == "unknown_activation")
            })
            .collect();
        assert_eq!(unknowns.len(), 2);
        assert_eq!(unknowns[0].inventory_extra, 0);
        assert_eq!(
            arena.string(unknowns[0].inventory_source_path.unwrap()),
            "a.rs"
        );
        assert_eq!(unknowns[1].inventory_extra, 1);
        arena.source_declarations[0].activation = -1;
        arena.source_declarations[0].cfg_condition = unknown;
        add_unknown_declaration_gaps(&conn, &mut arena, &mut witness, &cancellation).unwrap();
        let gap = arena
            .gaps
            .iter()
            .find(|gap| {
                gap.subject
                    .is_some_and(|subject| arena.string(subject) == "crate::nested::Outer")
            })
            .unwrap();
        assert_eq!(arena.string(gap.inventory_namespace.unwrap()), "type");
        assert_eq!(
            arena.string(gap.inventory_secondary_namespace.unwrap()),
            "value"
        );
        add_placed_views(
            &mut arena,
            &declarations,
            &placed_imports,
            &module_imports,
            &ImplSegments::new(&witness),
        );
        let relation = arena.find_str("cr_member_imports").unwrap();
        let row = arena
            .extra_inputs
            .iter()
            .find(|row| row.relation == relation)
            .unwrap();
        assert_eq!(row.cells[1], ExtraInputCell::Int(7));
        assert_eq!(
            (arena.members[0].start_byte, arena.members[0].end_byte),
            (10, 30)
        );
        assert_eq!(
            (
                arena.scopes[0].scope_ordinal,
                arena.scopes[0].start_byte,
                arena.scopes[0].end_byte
            ),
            (1, 10, 30)
        );
        let temp_count: i64 = conn
            .query_row("SELECT count(*) FROM temp.sqlite_schema", [], |row| {
                row.get(0)
            })
            .unwrap();
        assert_eq!(temp_count, 0);
    }

    #[test]
    #[should_panic(expected = "super_parent_unique")]
    fn member_loader_rejects_distinct_parent_paths() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch("CREATE TABLE source_fact_manifests(blob_id INTEGER, source_bytes INTEGER);
          CREATE TABLE source_rust_module_scopes(blob_id INTEGER, ordinal INTEGER, declaration_id INTEGER);
          CREATE TABLE source_rust_module_declarations(blob_id INTEGER, declaration_id INTEGER, module_name TEXT, body_start_byte INTEGER, body_end_byte INTEGER);
          CREATE TABLE source_rust_module_inventory(blob_id INTEGER, declaration_id INTEGER, parent_scope_ordinal INTEGER);
          INSERT INTO source_fact_manifests VALUES(1,100),(2,100),(3,100);
          INSERT INTO source_rust_module_declarations VALUES(1,1,'b::c',NULL,NULL),(2,1,'c',NULL,NULL);
          INSERT INTO source_rust_module_inventory VALUES(1,1,0),(2,1,0);").unwrap();
        let owner =
            brokk_bifrost_core::retention_budget::RetentionBudget::for_test_capacity(1024 * 1024);
        let mut arena = SolverArena::new(&owner);
        let mut witness = MainReadTracker::new(&owner);
        load_members(
            &conn,
            &[
                member("crate::a", 1),
                member("crate::a::b", 2),
                member("crate::a::b::c", 3),
            ],
            &mut arena,
            &mut Sink,
            &mut witness,
            &crate::CancellationToken::default(),
        )
        .unwrap();
    }

    #[test]
    fn gap_blob_identities_cover_nested_integer_references_without_temp_tables() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE blobs(id INTEGER PRIMARY KEY, blob_oid TEXT NOT NULL, \
             lang TEXT NOT NULL, parse_variant BLOB NOT NULL);
             INSERT INTO blobs VALUES(4,'oid-four','rust',x'0102'),(7,'oid-seven','rust',x'');",
        )
        .unwrap();
        let details = [
            r#"{"member_blob":4,"nested":[{"binding":{"blob":7}},{"blob":0}],"other":{"blob":"4"}}"#.to_owned(),
            r#"{"member_blob":4}"#.to_owned(),
        ];
        let owner =
            brokk_bifrost_core::retention_budget::RetentionBudget::for_test_capacity(1024 * 1024);
        let mut budget = ArenaBudget::new(&owner);
        let rows = load_gap_blob_identities(
            &conn,
            details.iter().map(String::as_str),
            &mut budget,
            &crate::CancellationToken::default(),
        )
        .unwrap();
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[&4].oid, "oid-four");
        assert_eq!(rows[&4].parse_variant, [1, 2]);
        assert_eq!(rows[&7].oid, "oid-seven");
        let mut sidecar = GapBlobIdentities { rows, budget };
        let accounted = owner.accounted_bytes();
        for _ in 0..100 {
            sidecar
                .extend(
                    &conn,
                    details.iter().map(String::as_str),
                    &crate::CancellationToken::default(),
                )
                .unwrap();
        }
        assert_eq!(owner.accounted_bytes(), accounted);
        let temp_count: i64 = conn
            .query_row("SELECT count(*) FROM temp.sqlite_schema", [], |row| {
                row.get(0)
            })
            .unwrap();
        assert_eq!(temp_count, 0);
        let cancelled = crate::CancellationToken::default();
        cancelled.cancel();
        assert!(
            sidecar
                .extend(&conn, details.iter().map(String::as_str), &cancelled)
                .is_err()
        );
    }
}
