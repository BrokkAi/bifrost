//! The local-authority setup walks that run before the binding fixpoint.
//!
//! `LOCAL_OWNERS_SQL`, `LOCAL_PARENTS_SQL` and `LOCAL_DECLARATIONS_SQL` moved to
//! their own staged files in Step 1a; the arena now captures every relation
//! they read. The solver evaluates the same joins over that arena, so block
//! scopes, their lexical parents and their local declaration seeds exist before
//! imports and paths are materialized.

use std::collections::{BTreeSet, HashMap, HashSet};

use super::arena::{ArenaBudget, StrId};
use super::stage1::Solver;
use super::state::{OwnerId, TargetKey, TargetValue};
use crate::analyzer::store::Result;
use crate::analyzer::store::resolution_prepare::resolution_rows::namespace_from_code;
use brokk_bifrost_core::analyzer::rust_facts::{RustCfgCondition, RustCfgInstruction};
use brokk_bifrost_rust::cfg::crate_activation;
use brokk_bifrost_rust::selected_context::RustSelectedActivation;

#[cfg(any(test, feature = "test-support"))]
static MISSING_USED_RECIPES: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);

#[cfg(any(test, feature = "test-support"))]
pub(super) fn missing_used_recipes() -> usize {
    MISSING_USED_RECIPES.load(std::sync::atomic::Ordering::Relaxed)
}

fn missing_recipe(identity: i64) -> crate::analyzer::store::StoreError {
    #[cfg(any(test, feature = "test-support"))]
    MISSING_USED_RECIPES.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    crate::analyzer::store::StoreError::missing_required_source_facts(format!(
        "Rust local declaration lookup recipe is unpublished: identity={identity}"
    ))
}

#[derive(Clone, Copy)]
struct LocalNode {
    blob_id: i64,
    local_key: i64,
    kind: Option<i64>,
    source_scope: Option<i64>,
    semantic_key: Option<i64>,
}

#[derive(Clone, Copy)]
struct LocalPath {
    blob_id: i64,
    start_node: i64,
    end_node: i64,
    start_lead_identity: Option<i64>,
    start_lead_local: Option<i64>,
    end_lead_identity: Option<i64>,
    end_lead_local: Option<i64>,
    root_terminal: Option<i64>,
}

#[derive(Clone, Copy)]
struct LocalDeclaration {
    blob_id: i64,
    declaration_id: i64,
    start_byte: i64,
    end_byte: i64,
}

#[derive(Clone)]
struct LocalAuthority {
    blob_id: i64,
    semantic_key: i64,
    declaration: i64,
    source_site: i64,
    cfg_condition: Option<String>,
}

#[derive(Clone, Copy)]
struct LocalModuleScope {
    blob_id: i64,
    ordinal: i64,
    resolution_scope: i64,
}

#[derive(Clone, Copy)]
struct LocalIdentity {
    id: i64,
    spelling: StrId,
    namespace: Option<i64>,
}

/// Join indexes shared by all local-authority passes in one solver attempt.
/// Each vector preserves the source order used by the original linear joins.
pub(in crate::analyzer::store) struct LocalAuthorityIndex {
    nodes: Vec<LocalNode>,
    nodes_by_key: HashMap<(i64, i64), usize>,
    nodes_by_scope: HashMap<(i64, i64), usize>,
    binding_nodes_by_scope: HashMap<(i64, i64), usize>,
    scope_nodes_by_blob: HashMap<i64, Vec<usize>>,
    paths: Vec<LocalPath>,
    paths_by_start: HashMap<(i64, i64), Vec<usize>>,
    authorities: Vec<LocalAuthority>,
    authorities_by_key: HashMap<(i64, i64), usize>,
    declarations: Vec<LocalDeclaration>,
    declarations_by_key: HashMap<(i64, i64), usize>,
    module_scopes: Vec<LocalModuleScope>,
    module_scopes_by_key: HashMap<(i64, i64), usize>,
    identities: Vec<LocalIdentity>,
    identities_by_id: HashMap<i64, usize>,
    member_blobs: Vec<i64>,
    member_scope_properties: HashSet<(i64, i64)>,
    // Original order is recorded alongside each member, while start-byte
    // ordering limits the candidate range for containment checks.
    members_by_blob: HashMap<i64, Vec<(usize, super::arena::MemberRow)>>,
    scopes_by_blob: HashMap<i64, Vec<super::arena::ScopeRow>>,
    _budget: ArenaBudget,
}

/// Type-namespace local declaration seed sites and their owner charge.
pub(in crate::analyzer::store) struct LocalTypeSeedSites {
    sites: HashSet<(i64, i64)>,
    _budget: ArenaBudget,
}
impl LocalTypeSeedSites {
    pub(in crate::analyzer::store) fn sites(&self) -> &HashSet<(i64, i64)> {
        &self.sites
    }
}

/// Complete local declaration seed identity, including the lexical owner.
pub(in crate::analyzer::store) type LocalDeclarationSeed = (OwnerId, StrId, StrId, i64, i64);
pub(in crate::analyzer::store) struct LocalDeclarationSeeds {
    rows: HashSet<LocalDeclarationSeed>,
    _budget: ArenaBudget,
}
impl LocalDeclarationSeeds {
    pub(in crate::analyzer::store) fn rows(&self) -> &HashSet<LocalDeclarationSeed> {
        &self.rows
    }
}

impl Solver<'_> {
    fn local_nodes(&self) -> Vec<LocalNode> {
        let Some((columns, rows)) = self.extra_rows("main.resolution_node_catalog") else {
            return Vec::new();
        };
        rows.filter_map(|row| {
            Some(LocalNode {
                blob_id: self.cell_int(columns, row, "blob_id")?,
                local_key: self.cell_int(columns, row, "local_key")?,
                kind: self.cell_int(columns, row, "kind"),
                source_scope: self.cell_int(columns, row, "source_scope"),
                semantic_key: self.cell_int(columns, row, "semantic_local_key"),
            })
        })
        .collect()
    }

    fn local_paths(&self) -> Vec<LocalPath> {
        let Some((columns, rows)) = self.extra_rows("main.resolution_paths") else {
            return Vec::new();
        };
        rows.filter_map(|row| {
            Some(LocalPath {
                blob_id: self.cell_int(columns, row, "blob_id")?,
                start_node: self.cell_int(columns, row, "start_node")?,
                end_node: self.cell_int(columns, row, "end_node")?,
                start_lead_identity: self.cell_int(columns, row, "start_lead_identity"),
                start_lead_local: self.cell_int(columns, row, "start_lead_local"),
                end_lead_identity: self.cell_int(columns, row, "end_lead_identity"),
                end_lead_local: self.cell_int(columns, row, "end_lead_local"),
                root_terminal: self.cell_int(columns, row, "root_terminal"),
            })
        })
        .collect()
    }

    fn local_declarations(&self) -> Vec<LocalDeclaration> {
        let Some((columns, rows)) = self.extra_rows("main.source_declarations") else {
            return Vec::new();
        };
        rows.filter_map(|row| {
            Some(LocalDeclaration {
                blob_id: self.cell_int(columns, row, "blob_id")?,
                declaration_id: self.cell_int(columns, row, "declaration_id")?,
                start_byte: self.cell_int(columns, row, "start_byte")?,
                end_byte: self.cell_int(columns, row, "end_byte")?,
            })
        })
        .collect()
    }

    fn local_authorities(&self) -> Vec<LocalAuthority> {
        let Some((columns, rows)) = self.extra_rows("main.resolution_rust_declaration_authorities")
        else {
            return Vec::new();
        };
        rows.filter_map(|row| {
            Some(LocalAuthority {
                blob_id: self.cell_int(columns, row, "blob_id")?,
                semantic_key: self.cell_int(columns, row, "semantic_key")?,
                declaration: self.cell_int(columns, row, "declaration")?,
                source_site: self.cell_int(columns, row, "source_site")?,
                cfg_condition: self.cell_text(columns, row, "cfg_condition"),
            })
        })
        .collect()
    }

    fn local_module_scopes(&self) -> Vec<LocalModuleScope> {
        let Some((columns, rows)) = self.extra_rows("main.source_rust_module_scopes") else {
            return Vec::new();
        };
        rows.filter_map(|row| {
            Some(LocalModuleScope {
                blob_id: self.cell_int(columns, row, "blob_id")?,
                ordinal: self.cell_int(columns, row, "ordinal")?,
                resolution_scope: self.cell_int(columns, row, "resolution_scope")?,
            })
        })
        .collect()
    }

    fn local_identities(&self) -> Vec<LocalIdentity> {
        let Some((columns, rows)) = self.extra_rows("main.resolution_identities") else {
            return Vec::new();
        };
        rows.filter_map(|row| {
            Some(LocalIdentity {
                id: self.cell_int(columns, row, "id")?,
                spelling: self.cell_str_id(columns, row, "spelling")?,
                namespace: self.cell_int(columns, row, "namespace"),
            })
        })
        .collect()
    }

    fn local_member_blobs(&self) -> Vec<i64> {
        let Some((columns, rows)) = self.extra_rows("cr_member_blobs") else {
            return Vec::new();
        };
        rows.filter_map(|row| self.cell_int(columns, row, "blob_id"))
            .collect()
    }

    pub(in crate::analyzer::store) fn build_local_authority_index(
        &self,
        owner: &brokk_bifrost_core::retention_budget::RetentionBudget,
    ) -> Result<LocalAuthorityIndex> {
        self.foreign.check_cancelled()?;
        let mut budget = ArenaBudget::new(owner);
        // Charge before materializing copied projections and hash buckets.
        for (relation, bytes) in [
            ("main.resolution_node_catalog", 320usize),
            ("main.resolution_paths", 256),
            ("main.resolution_rust_declaration_authorities", 192),
            ("main.source_declarations", 144),
            ("main.source_rust_module_scopes", 128),
            ("main.resolution_identities", 128),
            ("main.resolution_member_scope_properties", 96),
            ("cr_member_blobs", 32),
        ] {
            if let Some((columns, rows)) = self.extra_rows(relation) {
                for (index, row) in rows.enumerate() {
                    if index % 1024 == 0 {
                        self.foreign.check_cancelled()?;
                    }
                    budget.ensure(bytes);
                    if relation == "main.resolution_rust_declaration_authorities"
                        && let Some(super::arena::ExtraInputCell::Text(text)) =
                            self.cell(columns, row, "cfg_condition")
                    {
                        budget.ensure(self.arena.string(*text).len().saturating_mul(2));
                    }
                }
            }
        }
        budget.ensure(
            self.arena
                .members
                .len()
                .saturating_mul(256)
                .saturating_add(self.arena.scopes.len().saturating_mul(192)),
        );
        let nodes = self.local_nodes();
        let paths = self.local_paths();
        let authorities = self.local_authorities();
        let declarations = self.local_declarations();
        let module_scopes = self.local_module_scopes();
        let identities = self.local_identities();
        let member_blobs = self.local_member_blobs();
        let mut nodes_by_key = HashMap::new();
        let mut nodes_by_scope = HashMap::new();
        let mut binding_nodes_by_scope = HashMap::new();
        let mut scope_nodes_by_blob = HashMap::<i64, Vec<usize>>::new();
        for (index, node) in nodes.iter().enumerate() {
            if index % 1024 == 0 {
                self.foreign.check_cancelled()?;
            }
            nodes_by_key
                .entry((node.blob_id, node.local_key))
                .or_insert(index);
            if let Some(scope) = node.source_scope {
                nodes_by_scope.entry((node.blob_id, scope)).or_insert(index);
                if node.kind == Some(1) {
                    binding_nodes_by_scope
                        .entry((node.blob_id, scope))
                        .or_insert(index);
                    scope_nodes_by_blob
                        .entry(node.blob_id)
                        .or_default()
                        .push(index);
                }
            }
        }
        let mut paths_by_start = HashMap::<(i64, i64), Vec<usize>>::new();
        for (index, path) in paths.iter().enumerate() {
            if index % 1024 == 0 {
                self.foreign.check_cancelled()?;
            }
            paths_by_start
                .entry((path.blob_id, path.start_node))
                .or_default()
                .push(index);
        }
        let mut authorities_by_key = HashMap::new();
        for (index, row) in authorities.iter().enumerate() {
            authorities_by_key
                .entry((row.blob_id, row.semantic_key))
                .or_insert(index);
        }
        let mut declarations_by_key = HashMap::new();
        for (index, row) in declarations.iter().enumerate() {
            declarations_by_key
                .entry((row.blob_id, row.declaration_id))
                .or_insert(index);
        }
        let mut module_scopes_by_key = HashMap::new();
        for (index, row) in module_scopes.iter().enumerate() {
            module_scopes_by_key
                .entry((row.blob_id, row.ordinal))
                .or_insert(index);
        }
        let mut identities_by_id = HashMap::new();
        for (index, row) in identities.iter().enumerate() {
            identities_by_id.entry(row.id).or_insert(index);
        }
        let mut member_scope_properties = HashSet::new();
        if let Some((columns, rows)) = self.extra_rows("main.resolution_member_scope_properties") {
            for (index, row) in rows.enumerate() {
                if index % 1024 == 0 {
                    self.foreign.check_cancelled()?;
                }
                if let (Some(blob), Some(scope)) = (
                    self.cell_int(columns, row, "blob_id"),
                    self.cell_int(columns, row, "scope_head_node_key"),
                ) {
                    member_scope_properties.insert((blob, scope));
                }
            }
        }
        let mut members_by_blob = HashMap::<i64, Vec<(usize, super::arena::MemberRow)>>::new();
        for (index, member) in self.arena.members.iter().copied().enumerate() {
            members_by_blob
                .entry(self.arena.blob_store_id(member.blob_id))
                .or_default()
                .push((index, member));
        }
        for rows in members_by_blob.values_mut() {
            rows.sort_unstable_by_key(|(index, row)| (row.start_byte, *index));
        }
        let mut scopes_by_blob = HashMap::<i64, Vec<super::arena::ScopeRow>>::new();
        for scope in &self.arena.scopes {
            scopes_by_blob
                .entry(self.arena.blob_store_id(scope.blob_id))
                .or_default()
                .push(*scope);
        }
        for rows in scopes_by_blob.values_mut() {
            rows.sort_unstable_by_key(|row| row.start_byte);
        }
        Ok(LocalAuthorityIndex {
            nodes,
            nodes_by_key,
            nodes_by_scope,
            binding_nodes_by_scope,
            scope_nodes_by_blob,
            paths,
            paths_by_start,
            authorities,
            authorities_by_key,
            declarations,
            declarations_by_key,
            module_scopes,
            module_scopes_by_key,
            identities,
            identities_by_id,
            member_blobs,
            member_scope_properties,
            members_by_blob,
            scopes_by_blob,
            _budget: budget,
        })
    }

    pub(in crate::analyzer::store) fn setup_local_owners(
        &mut self,
        index: &LocalAuthorityIndex,
        owner: &brokk_bifrost_core::retention_budget::RetentionBudget,
    ) -> Result<()> {
        let Some(identity) = self.identity() else {
            return Ok(());
        };
        let max_members = index
            .members_by_blob
            .values()
            .map(Vec::len)
            .max()
            .unwrap_or(0);
        let mut scratch = ArenaBudget::new(owner);
        scratch.ensure(
            max_members.saturating_mul(2 * std::mem::size_of::<(usize, super::arena::MemberRow)>()),
        );
        let mut matching_members = Vec::with_capacity(max_members);
        for &member_blob in &index.member_blobs {
            self.foreign.check_cancelled()?;
            for (position, &scope_index) in index
                .scope_nodes_by_blob
                .get(&member_blob)
                .into_iter()
                .flatten()
                .enumerate()
            {
                if position % 1024 == 0 {
                    self.foreign.check_cancelled()?;
                }
                let scope = index.nodes[scope_index];
                let Some(source_scope) = scope.source_scope else {
                    continue;
                };
                for (position, &path_index) in index
                    .paths_by_start
                    .get(&(scope.blob_id, scope.local_key))
                    .into_iter()
                    .flatten()
                    .enumerate()
                {
                    if position % 1024 == 0 {
                        self.foreign.check_cancelled()?;
                    }
                    let path = index.paths[path_index];
                    if path.start_lead_identity.is_none() || path.root_terminal.is_some() {
                        continue;
                    }
                    let Some(endpoint_index) =
                        index.nodes_by_key.get(&(path.blob_id, path.end_node))
                    else {
                        continue;
                    };
                    let endpoint = index.nodes[*endpoint_index];
                    let Some(semantic_key) = endpoint.semantic_key else {
                        continue;
                    };
                    let Some(authority_index) = index
                        .authorities_by_key
                        .get(&(endpoint.blob_id, semantic_key))
                    else {
                        continue;
                    };
                    let authority = &index.authorities[*authority_index];
                    let Some(declaration_index) = index
                        .declarations_by_key
                        .get(&(authority.blob_id, authority.declaration))
                    else {
                        continue;
                    };
                    let declaration = index.declarations[*declaration_index];
                    if index
                        .member_scope_properties
                        .contains(&(scope.blob_id, scope.local_key))
                    {
                        continue;
                    }
                    matching_members.clear();
                    if let Some(members) = index.members_by_blob.get(&scope.blob_id) {
                        let upper = members.partition_point(|(_, member)| {
                            member.start_byte <= declaration.start_byte
                        });
                        matching_members.extend(
                            members[..upper]
                                .iter()
                                .copied()
                                .filter(|(_, member)| declaration.end_byte <= member.end_byte),
                        );
                    }
                    // A hash/range index must not change owner insertion order.
                    matching_members.sort_unstable_by_key(|(order, _)| *order);
                    for &(_, member) in &matching_members {
                        let member_blob = self.arena.blob_store_id(member.blob_id);
                        let Some(module_index) = index
                            .module_scopes_by_key
                            .get(&(member_blob, member.scope_ordinal))
                        else {
                            continue;
                        };
                        let module = index.module_scopes[*module_index];
                        if source_scope == module.resolution_scope {
                            continue;
                        }
                        let has_inner_scope =
                            index
                                .scopes_by_blob
                                .get(&member_blob)
                                .is_some_and(|scopes| {
                                    let lower = scopes.partition_point(|inner| {
                                        inner.start_byte < member.start_byte
                                    });
                                    let upper = scopes.partition_point(|inner| {
                                        inner.start_byte <= declaration.start_byte
                                    });
                                    lower < upper
                                        && scopes[lower..upper].iter().any(|inner| {
                                            inner.scope_ordinal != member.scope_ordinal
                                                && inner.end_byte <= member.end_byte
                                                && declaration.end_byte <= inner.end_byte
                                        })
                                });
                        if has_inner_scope {
                            continue;
                        }
                        self.charge::<super::state::Owner>(1);
                        self.state.insert_owner(
                            identity,
                            member.module_path,
                            scope.blob_id,
                            source_scope,
                            None,
                        );
                    }
                }
            }
        }
        Ok(())
    }

    pub(in crate::analyzer::store) fn setup_local_parents(
        &mut self,
        index: &LocalAuthorityIndex,
        owner: &brokk_bifrost_core::retention_budget::RetentionBudget,
    ) -> Result<()> {
        let mut scratch = ArenaBudget::new(owner);
        scratch.ensure(
            self.state
                .owners
                .len()
                .saturating_mul(2 * std::mem::size_of::<super::state::Owner>()),
        );
        let owners = self.state.owners.clone();
        for (owner_index, owner) in owners.iter().enumerate() {
            if owner_index % 1024 == 0 {
                self.foreign.check_cancelled()?;
            }
            if owner.blob_id == 0 {
                continue;
            }
            let Some(scope_index) = index
                .nodes_by_scope
                .get(&(owner.blob_id, owner.binder_scope))
            else {
                continue;
            };
            let mut current = Some(index.nodes[*scope_index].local_key);
            let mut visited = BTreeSet::new();
            while let Some(node_key) = current {
                if !visited.insert(node_key) {
                    break;
                }
                let Some(node_index) = index.nodes_by_key.get(&(owner.blob_id, node_key)) else {
                    break;
                };
                let node = index.nodes[*node_index];
                let next = index
                    .paths_by_start
                    .get(&(owner.blob_id, node.local_key))
                    .into_iter()
                    .flatten()
                    .map(|&path| &index.paths[path])
                    .find(|path| {
                        path.start_lead_identity.is_none()
                            && path.start_lead_local.is_none()
                            && path.end_lead_identity.is_none()
                            && path.end_lead_local.is_none()
                            && path.end_node >= 0
                    });
                let Some(next) = next else {
                    break;
                };
                let Some(next_index) = index.nodes_by_key.get(&(next.blob_id, next.end_node))
                else {
                    break;
                };
                let next_node = index.nodes[*next_index];
                if let Some(parent_scope) = next_node.source_scope
                    && let Some(parent) = self.state.owner_by_key(
                        owner.crate_key,
                        owner.module_path,
                        next_node.blob_id,
                        parent_scope,
                    )
                {
                    self.state.owners[owner_index].parent_owner = Some(parent);
                    break;
                }
                current = Some(next.end_node);
            }
        }
        Ok(())
    }

    pub(in crate::analyzer::store) fn setup_local_declarations(
        &mut self,
        cfg: &str,
        index: &LocalAuthorityIndex,
        owner: &brokk_bifrost_core::retention_budget::RetentionBudget,
    ) -> Result<()> {
        self.visit_local_declarations(cfg, index, owner, |solver, key, value| {
            if let Some(witness) = value.declaration_blob_id.zip(value.declaration_site) {
                solver.state.local_seed_witnesses.insert(witness);
            }
            solver.target_insert(key, value);
            Ok(())
        })
    }

    /// Re-evaluate the same seed walk without depending on the winning target:
    /// SQL's unmodeled-local view includes every type seed, including losers.
    pub(in crate::analyzer::store) fn local_type_seed_sites(
        &mut self,
        cfg: &str,
        owner: &brokk_bifrost_core::retention_budget::RetentionBudget,
    ) -> Result<LocalTypeSeedSites> {
        let mut budget = ArenaBudget::new(owner);
        let retained = self.local_authority_index.is_some();
        let index = match self.local_authority_index.take() {
            Some(index) => index,
            None => self.build_local_authority_index(owner)?,
        };
        let mut sites = HashSet::new();
        let result = self.visit_local_declarations(cfg, &index, owner, |solver, key, value| {
            if key.namespace == solver.known.type_
                && let Some(site) = value.declaration_blob_id.zip(value.declaration_site)
                && !sites.contains(&site)
            {
                budget.ensure(std::mem::size_of::<(i64, i64)>() + 64);
                sites.insert(site);
            }
            Ok(())
        });
        if retained {
            self.local_authority_index = Some(index);
        }
        result?;
        Ok(LocalTypeSeedSites {
            sites,
            _budget: budget,
        })
    }

    pub(in crate::analyzer::store) fn local_declaration_seeds(
        &mut self,
        cfg: &str,
        owner: &brokk_bifrost_core::retention_budget::RetentionBudget,
    ) -> Result<LocalDeclarationSeeds> {
        let mut budget = ArenaBudget::new(owner);
        let retained = self.local_authority_index.is_some();
        let index = match self.local_authority_index.take() {
            Some(index) => index,
            None => self.build_local_authority_index(owner)?,
        };
        let mut rows = HashSet::new();
        let result = self.visit_local_declarations(cfg, &index, owner, |_, key, value| {
            if let Some((blob, site)) = value.declaration_blob_id.zip(value.declaration_site) {
                let seed = (key.owner, key.namespace, key.name, blob, site);
                if !rows.contains(&seed) {
                    budget.ensure(std::mem::size_of::<LocalDeclarationSeed>() + 64);
                    rows.insert(seed);
                }
            }
            Ok(())
        });
        if retained {
            self.local_authority_index = Some(index);
        }
        result?;
        Ok(LocalDeclarationSeeds {
            rows,
            _budget: budget,
        })
    }

    fn visit_local_declarations(
        &mut self,
        cfg: &str,
        index: &LocalAuthorityIndex,
        owner: &brokk_bifrost_core::retention_budget::RetentionBudget,
        mut visit: impl FnMut(&mut Self, TargetKey, TargetValue) -> Result<()>,
    ) -> Result<()> {
        self.foreign.check_cancelled()?;
        let mut scratch = ArenaBudget::new(owner);
        scratch.ensure(
            self.state
                .owners
                .len()
                .saturating_mul(2 * std::mem::size_of::<super::state::Owner>())
                .saturating_add(cfg.len().saturating_mul(32)),
        );
        let Some(identity) = self.identity() else {
            return Ok(());
        };
        let owners = self.state.owners.clone();
        let atoms = serde_json::from_str::<BTreeSet<String>>(cfg).map_err(|error| {
            crate::analyzer::store::StoreError::corrupt(format!("invalid cfg JSON: {error}"))
        })?;
        for (owner_index, owner) in owners.iter().enumerate() {
            if owner_index % 128 == 0 {
                self.foreign.check_cancelled()?;
            }
            if owner.blob_id == 0 || owner.binder_scope < 0 {
                continue;
            }
            let owner_id = OwnerId::try_from(owner_index).unwrap();
            let Some(scope_index) = index
                .binding_nodes_by_scope
                .get(&(owner.blob_id, owner.binder_scope))
            else {
                continue;
            };
            let scope = index.nodes[*scope_index];
            for (path_index, path) in index
                .paths_by_start
                .get(&(scope.blob_id, scope.local_key))
                .into_iter()
                .flatten()
                .map(|&path| &index.paths[path])
                .filter(|path| {
                    path.root_terminal.is_none()
                        && path.end_lead_identity.is_none()
                        && path.end_lead_local.is_none()
                })
                .enumerate()
            {
                if path_index % 256 == 0 {
                    self.foreign.check_cancelled()?;
                }
                let Some(name_id) = path.start_lead_identity else {
                    continue;
                };
                let Some(endpoint_index) = index.nodes_by_key.get(&(path.blob_id, path.end_node))
                else {
                    continue;
                };
                let endpoint = &index.nodes[*endpoint_index];
                let Some(semantic_key) = endpoint.semantic_key else {
                    continue;
                };
                let Some(authority_index) = index
                    .authorities_by_key
                    .get(&(endpoint.blob_id, semantic_key))
                else {
                    continue;
                };
                let authority = &index.authorities[*authority_index];
                if !self.authority_active(authority, &atoms)? {
                    continue;
                }
                // Only this active declaration path needs a spelling and
                // namespace. An unfilled shared recipe is not proof that the
                // declaration is absent; another publication may fill it.
                let name_index = index
                    .identities_by_id
                    .get(&name_id)
                    .ok_or_else(|| missing_recipe(name_id))?;
                let name = &index.identities[*name_index];
                let namespace = self.authority_namespace(name.namespace).ok_or_else(|| {
                    if name.namespace.is_none() {
                        missing_recipe(name_id)
                    } else {
                        crate::analyzer::store::StoreError::corrupt(format!(
                            "Rust local declaration lookup recipe has an invalid namespace: identity={name_id}"
                        ))
                    }
                })?;
                let key = TargetKey {
                    owner: owner_id,
                    namespace,
                    name: name.spelling,
                    target_crate_key: identity,
                    target_module_path: owner.module_path,
                    target_name: name.spelling,
                };
                let value = TargetValue {
                    declaration_blob_id: Some(authority.blob_id),
                    declaration_site: Some(authority.source_site),
                    origin: self.known.declaration,
                    visibility: self.known.private,
                    restricted_module_path: None,
                };
                visit(self, key, value)?;
            }
        }
        Ok(())
    }

    fn decode_projected_cfg(encoded: &str) -> Result<RustCfgCondition> {
        let value: serde_json::Value = serde_json::from_str(encoded).map_err(|error| {
            crate::analyzer::store::StoreError::corrupt(format!(
                "stored local-authority cfg is not JSON: {error}: {encoded:?}"
            ))
        })?;
        let cells = value.as_array().ok_or_else(|| {
            crate::analyzer::store::StoreError::corrupt(format!(
                "stored local-authority cfg is not an array: {encoded:?}"
            ))
        })?;
        let tag = cells
            .first()
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| {
                crate::analyzer::store::StoreError::corrupt(format!(
                    "stored local-authority cfg has no tag: {encoded:?}"
                ))
            })?;
        let invalid = || {
            crate::analyzer::store::StoreError::corrupt(format!(
                "stored local-authority cfg has an invalid {tag:?} shape: {encoded:?}"
            ))
        };
        match tag {
            "always" if cells.len() == 1 => Ok(RustCfgCondition::Always),
            "unknown" if cells.len() == 1 => Ok(RustCfgCondition::Unknown),
            "atom" | "not" if cells.len() == 2 => {
                let atom = cells[1].as_str().ok_or_else(invalid)?.to_owned();
                if tag == "atom" {
                    Ok(RustCfgCondition::Atom(atom))
                } else {
                    Ok(RustCfgCondition::NotAtom(atom))
                }
            }
            "expression" if cells.len() == 2 => {
                let instructions: Box<[RustCfgInstruction]> =
                    serde_json::from_value(cells[1].clone()).map_err(|_| invalid())?;
                let mut depth = 0usize;
                for instruction in instructions.iter() {
                    match instruction {
                        RustCfgInstruction::Atom(_)
                        | RustCfgInstruction::KeyValue { .. }
                        | RustCfgInstruction::Unknown => depth += 1,
                        RustCfgInstruction::Not => {
                            if depth == 0 {
                                return Err(invalid());
                            }
                        }
                        RustCfgInstruction::All(count) | RustCfgInstruction::Any(count) => {
                            if depth < *count {
                                return Err(invalid());
                            }
                            depth = depth - *count + 1;
                        }
                    }
                }
                if depth != 1 {
                    return Err(invalid());
                }
                Ok(RustCfgCondition::Expression(instructions))
            }
            _ => Err(invalid()),
        }
    }

    fn authority_active(
        &self,
        authority: &LocalAuthority,
        atoms: &BTreeSet<String>,
    ) -> Result<bool> {
        let Some(encoded) = authority.cfg_condition.as_deref() else {
            return Ok(false);
        };
        let condition = Self::decode_projected_cfg(encoded)?;
        Ok(matches!(
            crate_activation(atoms, &condition),
            RustSelectedActivation::Active
        ))
    }

    fn authority_namespace(&self, namespace: Option<i64>) -> Option<StrId> {
        let namespace = namespace_from_code(namespace?).ok()?;
        Some(match namespace.label() {
            "type" => self.known.type_,
            "macro" => self.known.macro_,
            _ => self.known.value,
        })
    }
}

#[cfg(test)]
mod jsonb_projection_tests {
    use super::super::arena::{ArenaBudget, ExtraInputCell, ExtraInputRow, SolverArena};
    use super::super::stage1::{ForeignBridge, Solver};
    use super::super::state::KnownStrings;
    use super::*;
    use crate::CancellationToken;
    use crate::analyzer::store::rust_crates::derivation::foreign_capture::{LookupKey, Reader};
    use brokk_bifrost_core::retention_budget::RetentionBudget;

    struct EmptyBridge;
    impl ForeignBridge for EmptyBridge {
        fn speculative_units(&self) -> Vec<[u8; 32]> {
            Vec::new()
        }
        fn capture(
            &mut self,
            _: Reader,
            _: &[LookupKey],
        ) -> crate::analyzer::store::Result<
            crate::analyzer::store::rust_inmem_solver::stage1::CapturedRead,
        > {
            crate::analyzer::store::rust_inmem_solver::stage1::CapturedRead::for_test_result(|| {
                Ok(Vec::new())
            })
        }
        fn promote(&mut self, _: [u8; 32]) -> crate::analyzer::store::Result<()> {
            Ok(())
        }
        fn cancellation(&self) -> CancellationToken {
            CancellationToken::new()
        }
    }

    #[test]
    fn indexed_local_owners_preserve_member_insertion_order() {
        use super::super::arena::MemberRow;
        use ExtraInputCell::{Int, Null};
        fn relation(
            arena: &mut SolverArena,
            name: &str,
            columns: &[&str],
            rows: Vec<Vec<ExtraInputCell>>,
        ) {
            let relation = arena.intern_str(name);
            let columns = columns
                .iter()
                .map(|column| arena.intern_str(column))
                .collect();
            arena.extra_input_columns.insert(relation, columns);
            for cells in rows {
                arena.extra_inputs.push(ExtraInputRow { relation, cells });
            }
        }
        let budget = RetentionBudget::for_test_capacity(16 * 1024 * 1024);
        let mut arena = SolverArena::new(&budget);
        let identity = arena.intern_key(&[1; 32]);
        arena.identity = Some(identity);
        let blob = arena.intern_blob(7);
        let a = arena.intern_str("crate::a");
        let b = arena.intern_str("crate::b");
        let path = arena.intern_str("src/lib.rs");
        let placement = arena.intern_str("file");
        for (module_path, start_byte, scope_ordinal) in [(a, 40, 0), (b, 0, 1)] {
            arena.members.push(MemberRow {
                module_path,
                blob_id: blob,
                scope_ordinal,
                rel_path: path,
                placement,
                parent_module_path: None,
                start_byte,
                end_byte: 100,
            });
        }
        relation(
            &mut arena,
            "cr_member_blobs",
            &["blob_id"],
            vec![vec![Int(7)]],
        );
        relation(
            &mut arena,
            "main.resolution_node_catalog",
            &[
                "blob_id",
                "local_key",
                "kind",
                "source_scope",
                "semantic_local_key",
            ],
            vec![
                vec![Int(7), Int(1), Int(1), Int(5), Null],
                vec![Int(7), Int(2), Null, Null, Int(10)],
            ],
        );
        relation(
            &mut arena,
            "main.resolution_paths",
            &[
                "blob_id",
                "start_node",
                "end_node",
                "start_lead_identity",
                "start_lead_local",
                "end_lead_identity",
                "end_lead_local",
                "root_terminal",
            ],
            vec![vec![
                Int(7),
                Int(1),
                Int(2),
                Int(50),
                Null,
                Null,
                Null,
                Null,
            ]],
        );
        relation(
            &mut arena,
            "main.resolution_rust_declaration_authorities",
            &[
                "blob_id",
                "semantic_key",
                "declaration",
                "source_site",
                "cfg_condition",
            ],
            vec![vec![Int(7), Int(10), Int(20), Int(99), Null]],
        );
        relation(
            &mut arena,
            "main.source_declarations",
            &["blob_id", "declaration_id", "start_byte", "end_byte"],
            vec![vec![Int(7), Int(20), Int(50), Int(60)]],
        );
        relation(
            &mut arena,
            "main.source_rust_module_scopes",
            &["blob_id", "ordinal", "resolution_scope"],
            vec![vec![Int(7), Int(0), Int(0)], vec![Int(7), Int(1), Int(0)]],
        );
        let known = KnownStrings::intern(&mut arena);
        let mut bridge = EmptyBridge;
        let mut solver = Solver::new(&mut arena, known, ArenaBudget::new(&budget), &mut bridge);
        let index = solver.build_local_authority_index(&budget).unwrap();
        solver.setup_local_owners(&index, &budget).unwrap();
        let modules: Vec<_> = solver
            .state
            .owners
            .iter()
            .map(|owner| owner.module_path)
            .collect();
        assert_eq!(
            modules,
            [a, b],
            "range indexes preserve the member order used to allocate owners"
        );
    }

    #[test]
    fn local_declaration_walk_observes_cancellation() {
        struct CancelledBridge(CancellationToken);
        impl ForeignBridge for CancelledBridge {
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
            fn cancellation(&self) -> CancellationToken {
                self.0.clone()
            }
        }
        let budget = RetentionBudget::for_test_capacity(1024 * 1024);
        let mut arena = SolverArena::new(&budget);
        arena.identity = Some(arena.intern_key(&[1; 32]));
        let known = KnownStrings::intern(&mut arena);
        let token = CancellationToken::default();
        token.cancel();
        let mut bridge = CancelledBridge(token);
        let mut solver = Solver::new(&mut arena, known, ArenaBudget::new(&budget), &mut bridge);
        assert!(
            solver
                .build_local_authority_index(&budget)
                .err()
                .unwrap()
                .is_cancelled()
        );
        assert!(
            solver
                .local_type_seed_sites("[]", &budget)
                .err()
                .unwrap()
                .is_cancelled()
        );
    }

    #[test]
    fn missing_used_name_recipe_refuses_and_filling_it_recovers() {
        use ExtraInputCell::{Int, Null, Text};
        fn relation(
            arena: &mut SolverArena,
            name: &str,
            columns: &[&str],
            rows: Vec<Vec<ExtraInputCell>>,
        ) -> StrId {
            let id = arena.intern_str(name);
            let columns = columns
                .iter()
                .map(|column| arena.intern_str(column))
                .collect();
            arena.extra_input_columns.insert(id, columns);
            arena
                .extra_inputs
                .extend(rows.into_iter().map(|cells| ExtraInputRow {
                    relation: id,
                    cells,
                }));
            id
        }
        let owner = RetentionBudget::for_test_capacity(4 * 1024 * 1024);
        let mut arena = SolverArena::new(&owner);
        let identity = arena.intern_key(&[1; 32]);
        arena.identity = Some(identity);
        let module = arena.intern_str("crate");
        let name = arena.intern_str("Local");
        let always = arena.intern_str("[\"always\"]");
        let inactive = arena.intern_str("[\"atom\",\"disabled\"]");
        relation(
            &mut arena,
            "main.resolution_node_catalog",
            &[
                "blob_id",
                "local_key",
                "kind",
                "source_scope",
                "semantic_local_key",
            ],
            vec![
                vec![Int(7), Int(1), Int(1), Int(5), Null],
                vec![Int(7), Int(2), Null, Null, Int(11)],
                vec![Int(7), Int(3), Null, Null, Int(12)],
                vec![Int(7), Int(4), Null, Null, Int(13)],
            ],
        );
        relation(
            &mut arena,
            "main.resolution_paths",
            &[
                "blob_id",
                "start_node",
                "end_node",
                "start_lead_identity",
                "start_lead_local",
                "end_lead_identity",
                "end_lead_local",
                "root_terminal",
            ],
            vec![
                vec![Int(7), Int(1), Int(2), Int(50), Null, Null, Null, Null],
                // Identity 51 is intrinsic and has no declaration authority.
                vec![Int(7), Int(1), Int(3), Int(51), Null, Null, Null, Null],
                // Identity 52 names a declaration excluded by cfg.
                vec![Int(7), Int(1), Int(4), Int(52), Null, Null, Null, Null],
            ],
        );
        let identities = relation(
            &mut arena,
            "main.resolution_identities",
            &["id", "spelling", "namespace"],
            vec![
                vec![Int(50), Null, Null],
                vec![Int(51), Null, Null],
                vec![Int(52), Null, Null],
            ],
        );
        relation(
            &mut arena,
            "main.resolution_rust_declaration_authorities",
            &[
                "blob_id",
                "semantic_key",
                "source_site",
                "declaration",
                "cfg_condition",
            ],
            vec![
                vec![Int(7), Int(11), Int(101), Int(11), Text(always)],
                vec![Int(7), Int(13), Int(103), Int(13), Text(inactive)],
            ],
        );
        let position = arena
            .extra_inputs
            .iter()
            .position(|row| row.relation == identities && row.cells[0] == Int(50))
            .unwrap();
        let known = KnownStrings::intern(&mut arena);
        let mut bridge = EmptyBridge;
        let mut solver = Solver::new(&mut arena, known, ArenaBudget::new(&owner), &mut bridge);
        solver.state.insert_owner(identity, module, 7, 5, None);
        let index = solver.build_local_authority_index(&owner).unwrap();
        let error = solver
            .setup_local_declarations("[]", &index, &owner)
            .unwrap_err();
        drop(index);
        assert!(error.is_missing_required_source_facts(), "{error}");
        assert!(solver.state.targets.is_empty());
        drop(solver);
        // A later source publication fills the recipe. A fresh attempt accepts
        // the active declaration while the intrinsic and inactive ones stay unnamed.
        arena.extra_inputs[position].cells[1] = Text(name);
        arena.extra_inputs[position].cells[2] = Int(0);
        let known = KnownStrings::intern(&mut arena);
        let mut solver = Solver::new(&mut arena, known, ArenaBudget::new(&owner), &mut bridge);
        solver.state.insert_owner(identity, module, 7, 5, None);
        let index = solver.build_local_authority_index(&owner).unwrap();
        solver
            .setup_local_declarations("[]", &index, &owner)
            .unwrap();
        drop(index);
        assert_eq!(solver.state.targets.len(), 1);
        assert!(
            solver
                .state
                .targets
                .keys()
                .any(|target| target.name == name)
        );
    }

    #[test]
    fn local_type_seed_sites_keep_losing_declarations() {
        fn relation(
            arena: &mut SolverArena,
            name: &str,
            columns: &[&str],
            rows: Vec<Vec<ExtraInputCell>>,
        ) {
            let id = arena.intern_str(name);
            let columns = columns
                .iter()
                .map(|column| arena.intern_str(column))
                .collect();
            arena.extra_input_columns.insert(id, columns);
            for cells in rows {
                arena.extra_inputs.push(ExtraInputRow {
                    relation: id,
                    cells,
                });
            }
        }
        use super::super::arena::MemberRow;
        use super::super::state::{BindingImport, ImportKey};
        use ExtraInputCell::{Int, Null, Text};
        let budget = RetentionBudget::for_test_capacity(4 * 1024 * 1024);
        let mut arena = SolverArena::new(&budget);
        let identity = arena.intern_key(&[1; 32]);
        arena.identity = Some(identity);
        let module = arena.intern_str("crate");
        let blob = arena.intern_blob(7);
        let rel_path = arena.intern_str("src/lib.rs");
        arena.members.push(MemberRow {
            module_path: module,
            blob_id: blob,
            scope_ordinal: 0,
            rel_path,
            placement: module,
            parent_module_path: None,
            start_byte: 0,
            end_byte: 0,
        });
        let shared = arena.intern_str("Shared");
        let value = arena.intern_str("Value");
        let always = arena.intern_str("[\"always\"]");
        relation(
            &mut arena,
            "main.resolution_node_catalog",
            &[
                "blob_id",
                "local_key",
                "kind",
                "source_scope",
                "semantic_local_key",
            ],
            vec![
                vec![Int(7), Int(1), Int(1), Int(5), Null],
                vec![Int(7), Int(2), Null, Null, Int(11)],
                vec![Int(7), Int(3), Null, Null, Int(12)],
                vec![Int(7), Int(4), Null, Null, Int(13)],
            ],
        );
        relation(
            &mut arena,
            "main.resolution_paths",
            &[
                "blob_id",
                "start_node",
                "end_node",
                "start_lead_identity",
                "start_lead_local",
                "end_lead_identity",
                "end_lead_local",
                "root_terminal",
            ],
            vec![
                vec![Int(7), Int(1), Int(2), Int(50), Null, Null, Null, Null],
                vec![Int(7), Int(1), Int(3), Int(50), Null, Null, Null, Null],
                vec![Int(7), Int(1), Int(4), Int(51), Null, Null, Null, Null],
            ],
        );
        relation(
            &mut arena,
            "main.resolution_identities",
            &["id", "spelling", "namespace"],
            vec![
                vec![Int(50), Text(shared), Int(0)],
                vec![Int(51), Text(value), Int(1)],
            ],
        );
        relation(
            &mut arena,
            "main.resolution_rust_declaration_authorities",
            &[
                "blob_id",
                "semantic_key",
                "source_site",
                "declaration",
                "cfg_condition",
            ],
            vec![
                vec![Int(7), Int(11), Int(101), Int(11), Text(always)],
                vec![Int(7), Int(12), Int(102), Int(12), Text(always)],
                vec![Int(7), Int(13), Int(103), Int(13), Text(always)],
            ],
        );
        let known = KnownStrings::intern(&mut arena);
        let mut bridge = EmptyBridge;
        let mut solver = Solver::new(&mut arena, known, ArenaBudget::new(&budget), &mut bridge);
        let local = solver.state.insert_owner(identity, module, 7, 5, None);
        let index = solver.build_local_authority_index(&budget).unwrap();
        solver
            .setup_local_declarations("[]", &index, &budget)
            .unwrap();
        drop(index);
        let type_targets = solver
            .state
            .targets
            .iter()
            .filter(|(key, _)| key.namespace == solver.known.type_)
            .count();
        assert_eq!(
            type_targets, 1,
            "equal endpoint keys retain one binding target"
        );
        let baseline = budget.accounted_bytes();
        let sites = solver.local_type_seed_sites("[]", &budget).unwrap();
        let charge = sites._budget.accounted_bytes();
        assert!(charge >= (sites.sites().capacity() * std::mem::size_of::<(i64, i64)>()) as u64);
        assert_eq!(budget.accounted_bytes(), baseline + charge);
        assert_eq!(sites.sites(), &HashSet::from([(7, 101), (7, 102)]));
        drop(sites);
        assert_eq!(budget.accounted_bytes(), baseline);
        let seeds = solver.local_declaration_seeds("[]", &budget).unwrap();
        assert_eq!(
            seeds.rows(),
            &HashSet::from([
                (local, solver.known.type_, shared, 7, 101),
                (local, solver.known.type_, shared, 7, 102),
                (local, solver.known.value, value, 7, 103),
            ])
        );
        let charge = seeds._budget.accounted_bytes();
        assert!(
            charge >= (seeds.rows.capacity() * std::mem::size_of::<LocalDeclarationSeed>()) as u64
        );
        drop(seeds);
        assert_eq!(budget.accounted_bytes(), baseline);
        let owner = solver.state.insert_owner(identity, module, 0, 0, None);
        for ordinal in [1, 2] {
            let key = ImportKey {
                blob_id: 7,
                import_ordinal: ordinal,
                module_path: module,
            };
            solver.state.imports.insert(
                key,
                BindingImport {
                    blob_id: 7,
                    import_ordinal: ordinal,
                    module_path: module,
                    owner,
                    is_glob: true,
                    bound_name: None,
                    imported_name: None,
                    visibility: solver.known.public,
                    restricted_module_path: None,
                    segments: 1,
                    is_extern_crate: false,
                },
            );
            solver
                .state
                .import_complete
                .insert((key, solver.known.macro_));
            if ordinal == 2 {
                solver
                    .state
                    .import_complete
                    .insert((key, solver.known.value));
                solver.state.open_sources.insert((key, solver.known.type_));
            } else {
                solver
                    .state
                    .lookups
                    .insert((key, 0, local, solver.known.type_, shared));
            }
        }
        let blockers = solver
            .derive_incomplete_glob_blockers("[]", &budget)
            .unwrap();
        let actual: HashSet<_> = blockers
            .rows()
            .iter()
            .map(|row| {
                (
                    row.owner,
                    row.namespace,
                    row.reason,
                    row.boundary,
                    row.evidence_key,
                    row.evidence_unit,
                    row.evidence_module,
                    row.evidence_path,
                    row.evidence_occurrences,
                )
            })
            .collect();
        assert_eq!(
            actual,
            HashSet::from([
                (
                    owner,
                    solver.known.type_,
                    solver.known.unsupported_import_target,
                    solver.known.workspace_local,
                    1,
                    identity,
                    module,
                    rel_path,
                    1
                ),
                (
                    owner,
                    solver.known.value,
                    solver.known.unsupported_import_target,
                    solver.known.workspace_local,
                    1,
                    identity,
                    module,
                    rel_path,
                    1
                ),
                (
                    owner,
                    solver.known.type_,
                    solver.known.open_boundary,
                    solver.known.external_declared_unindexed,
                    2,
                    identity,
                    module,
                    rel_path,
                    1
                ),
            ])
        );
    }

    #[test]
    fn local_authorities_decode_projected_json_text() {
        let budget = RetentionBudget::for_test_capacity(1024 * 1024);
        let mut arena = SolverArena::new(&budget);
        let identity = arena.intern_key(&[1; 32]);
        arena.identity = Some(identity);
        let relation = arena.intern_str("main.resolution_rust_declaration_authorities");
        let columns = [
            "blob_id",
            "semantic_key",
            "source_site",
            "declaration",
            "visibility",
            "cfg_condition",
        ]
        .iter()
        .map(|column| arena.intern_str(column))
        .collect::<Vec<_>>();
        arena.extra_input_columns.insert(relation, columns);
        let visibility = arena.intern_str("[\"private\"]");
        let cfg_condition = arena.intern_str("[\"always\"]");
        arena.extra_inputs.push(ExtraInputRow {
            relation,
            cells: vec![
                ExtraInputCell::Int(7),
                ExtraInputCell::Int(1),
                ExtraInputCell::Int(1),
                ExtraInputCell::Int(1),
                ExtraInputCell::Text(visibility),
                ExtraInputCell::Text(cfg_condition),
            ],
        });
        let malformed = arena.intern_str("{galways");
        let malformed_row = |semantic_key: i64, cfg: StrId| ExtraInputRow {
            relation,
            cells: vec![
                ExtraInputCell::Int(7),
                ExtraInputCell::Int(semantic_key),
                ExtraInputCell::Int(semantic_key),
                ExtraInputCell::Int(semantic_key),
                ExtraInputCell::Null,
                ExtraInputCell::Text(cfg),
            ],
        };
        arena.extra_inputs.push(malformed_row(2, malformed));
        let empty = arena.intern_str("[]");
        arena.extra_inputs.push(malformed_row(3, empty));
        let bad_atom = arena.intern_str("[\"atom\", 42]");
        arena.extra_inputs.push(malformed_row(4, bad_atom));
        for (semantic_key, body) in [
            (5, "[\"expression\", []]"),
            (6, "[\"expression\", [{\"All\": 2}]]"),
            (
                7,
                "[\"expression\", [{\"Atom\": \"a\"}, {\"Atom\": \"b\"}]]",
            ),
        ] {
            let body = arena.intern_str(body);
            arena.extra_inputs.push(malformed_row(semantic_key, body));
        }
        let known = KnownStrings::intern(&mut arena);
        let mut bridge = EmptyBridge;
        let solver = Solver::new(&mut arena, known, ArenaBudget::new(&budget), &mut bridge);
        let authorities = solver.local_authorities();
        assert_eq!(authorities.len(), 7);
        assert!(
            solver
                .authority_active(&authorities[0], &BTreeSet::new())
                .unwrap()
        );
        for authority in &authorities[1..] {
            let error = solver
                .authority_active(authority, &BTreeSet::new())
                .unwrap_err();
            assert!(
                error.to_string().contains("stored local-authority cfg"),
                "malformed persisted cfg must fail closed: {error}"
            );
        }
    }
}
