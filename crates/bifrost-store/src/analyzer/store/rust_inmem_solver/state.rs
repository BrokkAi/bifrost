//! In-memory relation state of the Rust crate binding solver.
//!
//! The solver reproduces `rust_crate_binding_relation.rs` over the staged
//! [`SolverArena`] instead of the staged `TEMP` tables. Every surrogate id the
//! SQL derivation allocates (`cr_binding_owners.owner`,
//! `cr_binding_nodes.node`, `cr_binding_components.component`) is a dense
//! `u32` index into a flat vector here. Logical keys name interned strings and
//! crate keys, so no rule depends on a physical row id or on insertion order.
//!
//! The state is also the write-back source for the differential harness: the
//! harness compares natural keys through the Step 1a adapters, so the solver
//! materializes its relations in the same `TEMP` tables inside the attempt
//! savepoint. Production never calls that path.

use std::collections::{BTreeMap, BTreeSet};

use super::arena::{KeyId, SolverArena, StrId};

pub(in crate::analyzer::store) type OwnerId = u32;
pub(in crate::analyzer::store) type NodeId = u32;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(in crate::analyzer::store) struct Owner {
    pub(in crate::analyzer::store) crate_key: KeyId,
    pub(in crate::analyzer::store) module_path: StrId,
    pub(in crate::analyzer::store) blob_id: i64,
    pub(in crate::analyzer::store) binder_scope: i64,
    pub(in crate::analyzer::store) parent_owner: Option<OwnerId>,
    pub(in crate::analyzer::store) open: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(in crate::analyzer::store) struct BindingImport {
    pub(in crate::analyzer::store) blob_id: i64,
    pub(in crate::analyzer::store) import_ordinal: i64,
    pub(in crate::analyzer::store) module_path: StrId,
    pub(in crate::analyzer::store) owner: OwnerId,
    pub(in crate::analyzer::store) is_glob: bool,
    pub(in crate::analyzer::store) bound_name: Option<StrId>,
    pub(in crate::analyzer::store) imported_name: Option<StrId>,
    pub(in crate::analyzer::store) visibility: StrId,
    pub(in crate::analyzer::store) restricted_module_path: Option<StrId>,
    pub(in crate::analyzer::store) segments: i64,
    pub(in crate::analyzer::store) is_extern_crate: bool,
}

/// The identity of one import row. `blob_id` is the store blob row id, kept
/// because the staged input and the harness adapters both name it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(in crate::analyzer::store) struct ImportKey {
    pub(in crate::analyzer::store) blob_id: i64,
    pub(in crate::analyzer::store) import_ordinal: i64,
    pub(in crate::analyzer::store) module_path: StrId,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(in crate::analyzer::store) struct TargetKey {
    pub(in crate::analyzer::store) owner: OwnerId,
    pub(in crate::analyzer::store) namespace: StrId,
    pub(in crate::analyzer::store) name: StrId,
    pub(in crate::analyzer::store) target_crate_key: KeyId,
    pub(in crate::analyzer::store) target_module_path: StrId,
    pub(in crate::analyzer::store) target_name: StrId,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(in crate::analyzer::store) struct TargetValue {
    /// A store blob row id, `Some(0)` for a witness-less seed, or `None`.
    pub(in crate::analyzer::store) declaration_blob_id: Option<i64>,
    pub(in crate::analyzer::store) declaration_site: Option<i64>,
    pub(in crate::analyzer::store) origin: StrId,
    pub(in crate::analyzer::store) visibility: StrId,
    pub(in crate::analyzer::store) restricted_module_path: Option<StrId>,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(in crate::analyzer::store) struct ForeignSymbolKey {
    pub(in crate::analyzer::store) crate_key: KeyId,
    pub(in crate::analyzer::store) module_path: StrId,
    pub(in crate::analyzer::store) namespace: StrId,
    pub(in crate::analyzer::store) name: StrId,
    pub(in crate::analyzer::store) target_crate_key: KeyId,
    pub(in crate::analyzer::store) target_module_path: StrId,
    pub(in crate::analyzer::store) target_name: StrId,
    pub(in crate::analyzer::store) declaration_kind: StrId,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(in crate::analyzer::store) struct ForeignSymbolValue {
    pub(in crate::analyzer::store) origin: StrId,
    pub(in crate::analyzer::store) visibility: StrId,
    pub(in crate::analyzer::store) restricted_module_path: Option<StrId>,
    pub(in crate::analyzer::store) occurrences: i64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(in crate::analyzer::store) struct EndpointKey {
    pub(in crate::analyzer::store) target_crate_key: KeyId,
    pub(in crate::analyzer::store) target_module_path: StrId,
    pub(in crate::analyzer::store) namespace: StrId,
    pub(in crate::analyzer::store) target_name: StrId,
}

/// One output row of `cr_exports`. Own-crate rows carry a declaration witness
/// and foreign rows carry a target identity, exactly like the SQL writer.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(in crate::analyzer::store) struct ExportRow {
    pub(in crate::analyzer::store) crate_key: KeyId,
    pub(in crate::analyzer::store) module_path: StrId,
    pub(in crate::analyzer::store) namespace: StrId,
    pub(in crate::analyzer::store) name: StrId,
    pub(in crate::analyzer::store) origin: Option<StrId>,
    pub(in crate::analyzer::store) visibility: Option<StrId>,
    pub(in crate::analyzer::store) restricted_module_path: Option<StrId>,
    pub(in crate::analyzer::store) declaration_blob_id: Option<i64>,
    pub(in crate::analyzer::store) declaration_site: Option<i64>,
    pub(in crate::analyzer::store) target_form: StrId,
    pub(in crate::analyzer::store) target_unit_key: Option<KeyId>,
    pub(in crate::analyzer::store) target_module_path: Option<StrId>,
    pub(in crate::analyzer::store) target_kind: Option<StrId>,
    pub(in crate::analyzer::store) target_name: Option<StrId>,
    pub(in crate::analyzer::store) target_origin: Option<StrId>,
    pub(in crate::analyzer::store) occurrences: i64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(in crate::analyzer::store) struct RouteRow {
    pub(in crate::analyzer::store) blob_id: i64,
    pub(in crate::analyzer::store) import_ordinal: i64,
    pub(in crate::analyzer::store) module_path: StrId,
    pub(in crate::analyzer::store) target_crate_key: KeyId,
    pub(in crate::analyzer::store) target_module_path: StrId,
}

/// The captured primary ambiguity rows: subject hits and the declaration
/// count of every demanded rankless endpoint. Stage 4's DiagnosticMacro
/// secondary demands are replayed from these rows, never from the rankless
/// frontier alone.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(in crate::analyzer::store) struct AmbiguityPrimary {
    pub(in crate::analyzer::store) subject_hits: BTreeSet<NodeId>,
    pub(in crate::analyzer::store) rankless_counts: BTreeMap<EndpointKey, i64>,
}

/// One logical `cr_gaps` occurrence. `sources` are indices into the combined
/// input-then-derived gap vector; the write-back resolves them to rowids and
/// rewrites the link array, so no rule depends on the physical rowid.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(in crate::analyzer::store) struct GapRow {
    pub(in crate::analyzer::store) gap_kind: Option<StrId>,
    pub(in crate::analyzer::store) subject: Option<StrId>,
    pub(in crate::analyzer::store) detail: Option<String>,
    pub(in crate::analyzer::store) inventory_owner_module: Option<StrId>,
    pub(in crate::analyzer::store) inventory_source_module: Option<StrId>,
    pub(in crate::analyzer::store) inventory_source_path: Option<StrId>,
    pub(in crate::analyzer::store) inventory_namespace: Option<StrId>,
    pub(in crate::analyzer::store) inventory_secondary_namespace: Option<StrId>,
    pub(in crate::analyzer::store) inventory_binding_name: Option<StrId>,
    pub(in crate::analyzer::store) inventory_visibility: Option<StrId>,
    pub(in crate::analyzer::store) inventory_extra: i64,
    pub(in crate::analyzer::store) sources: Vec<usize>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(in crate::analyzer::store) struct ComponentRow {
    pub(in crate::analyzer::store) node: NodeId,
    pub(in crate::analyzer::store) component: u32,
}

/// Every relation the binding solver computes. Inputs are loaded from
/// [`SolverArena`]; the tables below start empty and are filled by the stages.
#[derive(Default)]
pub(in crate::analyzer::store) struct SolverState {
    pub(in crate::analyzer::store) owners: Vec<Owner>,
    pub(in crate::analyzer::store) owner_ids: BTreeMap<(KeyId, StrId, i64, i64), OwnerId>,
    pub(in crate::analyzer::store) imports: BTreeMap<ImportKey, BindingImport>,
    pub(in crate::analyzer::store) segments: BTreeMap<(ImportKey, i64), StrId>,
    pub(in crate::analyzer::store) absolute_sources: BTreeSet<ImportKey>,
    pub(in crate::analyzer::store) names: BTreeSet<(OwnerId, StrId, StrId)>,
    pub(in crate::analyzer::store) targets: BTreeMap<TargetKey, TargetValue>,
    pub(in crate::analyzer::store) globs: BTreeSet<(OwnerId, OwnerId)>,
    pub(in crate::analyzer::store) masks: BTreeMap<OwnerId, MaskRow>,
    pub(in crate::analyzer::store) mask_of_import: BTreeMap<ImportKey, OwnerId>,
    pub(in crate::analyzer::store) destinations: BTreeSet<(ImportKey, OwnerId)>,
    pub(in crate::analyzer::store) lookups: BTreeSet<(ImportKey, i64, OwnerId, StrId, StrId)>,
    pub(in crate::analyzer::store) paths: BTreeSet<(ImportKey, i64, OwnerId)>,
    pub(in crate::analyzer::store) path_complete: BTreeSet<(ImportKey, i64)>,
    pub(in crate::analyzer::store) import_complete: BTreeSet<(ImportKey, StrId)>,
    pub(in crate::analyzer::store) import_present: BTreeSet<(ImportKey, StrId)>,
    pub(in crate::analyzer::store) open_sources: BTreeSet<(ImportKey, StrId)>,
    pub(in crate::analyzer::store) open_names: BTreeSet<OpenName>,
    pub(in crate::analyzer::store) captured_openness:
        BTreeSet<(OwnerId, Option<StrId>, Option<StrId>)>,
    pub(in crate::analyzer::store) complete: BTreeSet<(OwnerId, StrId, StrId)>,
    pub(in crate::analyzer::store) fallback: BTreeSet<(OwnerId, StrId, StrId)>,
    pub(in crate::analyzer::store) foreign_symbols: BTreeMap<ForeignSymbolKey, ForeignSymbolValue>,
    pub(in crate::analyzer::store) foreign_endpoints: BTreeMap<EndpointKey, (i64, StrId)>,
    pub(in crate::analyzer::store) foreign_classes: BTreeMap<(EndpointKey, StrId), i64>,
    pub(in crate::analyzer::store) nodes: Vec<NodeRow>,
    pub(in crate::analyzer::store) node_ids: BTreeMap<(OwnerId, StrId, StrId), NodeId>,
    pub(in crate::analyzer::store) edges: BTreeSet<(NodeId, NodeId, bool, bool)>,
    pub(in crate::analyzer::store) components: Vec<ComponentRow>,
    pub(in crate::analyzer::store) certain: BTreeSet<(NodeId, KeyId, StrId, StrId)>,
    pub(in crate::analyzer::store) uncertain: BTreeSet<(NodeId, KeyId, StrId, StrId)>,
    pub(in crate::analyzer::store) unproven: BTreeSet<NodeId>,
    pub(in crate::analyzer::store) unproven_paths: BTreeSet<ImportKey>,
    pub(in crate::analyzer::store) unproven_endpoints: BTreeSet<(NodeId, KeyId, StrId, StrId)>,
    pub(in crate::analyzer::store) exports: BTreeSet<ExportRow>,
    pub(in crate::analyzer::store) route_sources: BTreeSet<(StrId, ImportKey, i64)>,
    pub(in crate::analyzer::store) input_routes: Vec<RouteRow>,
    /// `(declaration_blob_id, declaration_site)` pairs of the local authority
    /// seeds. `PATHS`, `PRESENT` and `SOURCE_OPEN` exclude bindings that match
    /// one of these witnesses.
    pub(in crate::analyzer::store) local_seed_witnesses: BTreeSet<(i64, i64)>,
    pub(in crate::analyzer::store) routes: BTreeSet<RouteRow>,
    pub(in crate::analyzer::store) gaps: Vec<GapRow>,
    pub(in crate::analyzer::store) input_gap_count: usize,
    pub(in crate::analyzer::store) promoted_units: BTreeSet<KeyId>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(in crate::analyzer::store) struct MaskRow {
    pub(in crate::analyzer::store) base_owner: OwnerId,
    pub(in crate::analyzer::store) blob_id: i64,
    pub(in crate::analyzer::store) import_ordinal: i64,
    pub(in crate::analyzer::store) module_path: StrId,
    pub(in crate::analyzer::store) name: StrId,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(in crate::analyzer::store) struct NodeRow {
    pub(in crate::analyzer::store) owner: OwnerId,
    pub(in crate::analyzer::store) namespace: StrId,
    pub(in crate::analyzer::store) name: StrId,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(in crate::analyzer::store) struct OpenName {
    pub(in crate::analyzer::store) owner: OwnerId,
    pub(in crate::analyzer::store) namespace: StrId,
    pub(in crate::analyzer::store) name: StrId,
    pub(in crate::analyzer::store) reason: StrId,
    pub(in crate::analyzer::store) boundary: StrId,
    pub(in crate::analyzer::store) inventory: StrId,
}

impl SolverState {
    pub(in crate::analyzer::store) fn insert_owner(
        &mut self,
        crate_key: KeyId,
        module_path: StrId,
        blob_id: i64,
        binder_scope: i64,
        parent_owner: Option<OwnerId>,
    ) -> OwnerId {
        let key = (crate_key, module_path, blob_id, binder_scope);
        if let Some(&owner) = self.owner_ids.get(&key) {
            if self.owners[owner as usize].parent_owner.is_none() {
                self.owners[owner as usize].parent_owner = parent_owner;
            }
            return owner;
        }
        let owner = OwnerId::try_from(self.owners.len()).expect("solver owner handles fit u32");
        self.owners.push(Owner {
            crate_key,
            module_path,
            blob_id,
            binder_scope,
            parent_owner,
            open: false,
        });
        self.owner_ids.insert(key, owner);
        owner
    }

    pub(in crate::analyzer::store) fn owner(&self, owner: OwnerId) -> &Owner {
        &self.owners[owner as usize]
    }

    pub(in crate::analyzer::store) fn owner_by_key(
        &self,
        crate_key: KeyId,
        module_path: StrId,
        blob_id: i64,
        binder_scope: i64,
    ) -> Option<OwnerId> {
        self.owner_ids
            .get(&(crate_key, module_path, blob_id, binder_scope))
            .copied()
    }

    pub(in crate::analyzer::store) fn node(&self, node: NodeId) -> &NodeRow {
        &self.nodes[node as usize]
    }

    pub(in crate::analyzer::store) fn node_id(
        &self,
        owner: OwnerId,
        namespace: StrId,
        name: StrId,
    ) -> Option<NodeId> {
        self.node_ids.get(&(owner, namespace, name)).copied()
    }

    pub(in crate::analyzer::store) fn insert_node(
        &mut self,
        arena: &mut SolverArena,
        owner: OwnerId,
        namespace: StrId,
        name: StrId,
    ) -> NodeId {
        if let Some(&node) = self.node_ids.get(&(owner, namespace, name)) {
            return node;
        }
        arena.reserve_table(&mut self.nodes, 1);
        let node = NodeId::try_from(self.nodes.len()).expect("solver node handles fit u32");
        self.nodes.push(NodeRow {
            owner,
            namespace,
            name,
        });
        self.node_ids.insert((owner, namespace, name), node);
        node
    }

    pub(in crate::analyzer::store) fn insert_export(&mut self, row: ExportRow) -> bool {
        self.exports.insert(row)
    }

    pub(in crate::analyzer::store) fn insert_complete(
        &mut self,
        owner: OwnerId,
        namespace: StrId,
        name: StrId,
    ) -> bool {
        self.complete.insert((owner, namespace, name))
    }

    pub(in crate::analyzer::store) fn insert_name(
        &mut self,
        owner: OwnerId,
        namespace: StrId,
        name: StrId,
    ) -> bool {
        self.names.insert((owner, namespace, name))
    }

    pub(in crate::analyzer::store) fn insert_import(
        &mut self,
        key: ImportKey,
        row: BindingImport,
    ) -> bool {
        self.imports.insert(key, row).is_none()
    }

    pub(in crate::analyzer::store) fn insert_glob(
        &mut self,
        owner: OwnerId,
        target_owner: OwnerId,
    ) -> bool {
        self.globs.insert((owner, target_owner))
    }

    pub(in crate::analyzer::store) fn insert_path(
        &mut self,
        key: ImportKey,
        position: i64,
        owner: OwnerId,
    ) -> bool {
        self.paths.insert((key, position, owner))
    }

    pub(in crate::analyzer::store) fn insert_lookup(
        &mut self,
        key: ImportKey,
        position: i64,
        owner: OwnerId,
        namespace: StrId,
        name: StrId,
    ) -> bool {
        self.lookups.insert((key, position, owner, namespace, name))
    }
}

/// True when `prefix` is a module-path ancestor of `path` (or equals it).
/// Both spellings are workspace-relative Rust module paths such as `crate` or
/// `crate::inner`; the empty path is never an ancestor of a non-empty path.
pub(in crate::analyzer::store) fn module_path_prefix(prefix: &str, path: &str) -> bool {
    if prefix == path {
        return true;
    }
    path.len() > prefix.len() && path.starts_with(prefix) && path[prefix.len()..].starts_with("::")
}

/// The interned spellings the rules compare by handle. Interned once when a
/// solver starts, so a rule never allocates a string just to match a constant.
pub(in crate::analyzer::store) struct KnownStrings {
    pub(in crate::analyzer::store) public: StrId,
    pub(in crate::analyzer::store) crate_: StrId,
    pub(in crate::analyzer::store) restricted: StrId,
    pub(in crate::analyzer::store) private: StrId,
    pub(in crate::analyzer::store) type_: StrId,
    pub(in crate::analyzer::store) value: StrId,
    pub(in crate::analyzer::store) macro_: StrId,
    pub(in crate::analyzer::store) self_: StrId,
    pub(in crate::analyzer::store) declaration: StrId,
    pub(in crate::analyzer::store) reexport: StrId,
    pub(in crate::analyzer::store) glob_reexport: StrId,
    pub(in crate::analyzer::store) prelude: StrId,
    pub(in crate::analyzer::store) unknown: StrId,
    pub(in crate::analyzer::store) workspace_local: StrId,
    pub(in crate::analyzer::store) external_declared_unindexed: StrId,
    pub(in crate::analyzer::store) open_boundary: StrId,
    pub(in crate::analyzer::store) unsupported_import_target: StrId,
    pub(in crate::analyzer::store) cyclic_expansion: StrId,
    pub(in crate::analyzer::store) open_export_inventory: StrId,
    pub(in crate::analyzer::store) local_site: StrId,
    pub(in crate::analyzer::store) foreign: StrId,
    pub(in crate::analyzer::store) empty: StrId,
    pub(in crate::analyzer::store) null_json: StrId,
}

impl KnownStrings {
    pub(in crate::analyzer::store) fn intern(arena: &mut SolverArena) -> Self {
        Self {
            public: arena.intern_str("public"),
            crate_: arena.intern_str("crate"),
            restricted: arena.intern_str("restricted"),
            private: arena.intern_str("private"),
            type_: arena.intern_str("type"),
            value: arena.intern_str("value"),
            macro_: arena.intern_str("macro"),
            self_: arena.intern_str("self"),
            declaration: arena.intern_str("declaration"),
            reexport: arena.intern_str("reexport"),
            glob_reexport: arena.intern_str("glob_reexport"),
            prelude: arena.intern_str("prelude"),
            unknown: arena.intern_str("unknown"),
            workspace_local: arena.intern_str("workspace_local"),
            external_declared_unindexed: arena.intern_str("external_declared_unindexed"),
            open_boundary: arena.intern_str("OpenBoundary"),
            unsupported_import_target: arena.intern_str("UnsupportedImportTarget"),
            cyclic_expansion: arena.intern_str("CyclicExpansion"),
            open_export_inventory: arena.intern_str("open_export_inventory"),
            local_site: arena.intern_str("local_site"),
            foreign: arena.intern_str("foreign"),
            empty: arena.intern_str(""),
            null_json: arena.intern_str("null"),
        }
    }
}
