//! Typed sidecars for inputs not held directly in the frozen solver arena.

pub(in crate::analyzer::store) const NATIVE_WITNESS_BLOB_IDENTITY_SQL: &str =
    "SELECT blob_oid,lang,parse_variant FROM main.blobs WHERE id=?1";

use std::collections::{BTreeMap, BTreeSet};

use rusqlite::Connection;

use super::arena::{ArenaBudget, BlobId, StrId};
use crate::analyzer::store::WorkspaceSnapshotId;
use crate::analyzer::store::rust_crates::Member;
use crate::analyzer::store::{Result, StoreError};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum DependencyAvailability {
    Missing,
    Unpublished,
    Published,
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct DependencyInput<'a> {
    pub(crate) extern_name: &'a str,
    pub(crate) _availability: DependencyAvailability,
    pub(crate) key: Option<[u8; 32]>,
    pub(crate) pass_unit_id: Option<i64>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct ForeignSelection {
    pub(crate) key: [u8; 32],
    pub(crate) pass_unit_id: i64,
    pub(crate) summary_id: i64,
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct PlacementGap<'a> {
    pub(crate) kind: &'a str,
    pub(crate) subject: &'a str,
    pub(crate) detail: &'a str,
    pub(crate) inventory_owner_module: Option<&'a str>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum MacroGateKind {
    Passthrough,
    NoRoute,
    UnprovenActivation,
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct MacroGate<'a> {
    pub(crate) blob_id: i64,
    pub(crate) invocation_occurrence_id: i64,
    pub(crate) decoration_cfg: &'a str,
    pub(crate) kind: MacroGateKind,
}

/// Complete attempt inputs supplied by the pinned module walk and frontier.
pub(crate) struct LoaderRequest<'a> {
    pub(crate) crate_key: [u8; 32],
    pub(crate) profile: (&'a str, &'a str),
    pub(crate) cfg_atoms: &'a BTreeSet<String>,
    pub(crate) _edition: &'a str,
    pub(crate) members: &'a [Member],
    pub(crate) placement_gaps: &'a [PlacementGap<'a>],
    pub(crate) gates: &'a [MacroGate<'a>],
    pub(crate) dependencies: &'a [DependencyInput<'a>],
    /// Only published, admitted selections. Missing selections must restart
    /// upstream rather than being supplied here as empty summaries.
    pub(crate) foreign: &'a [ForeignSelection],
    pub(crate) speculative_keys: &'a [[u8; 32]],
    pub(crate) _snapshot: &'a WorkspaceSnapshotId,
}

impl LoaderRequest<'_> {
    pub(crate) fn timing(&self, phase: &str) -> brokk_bifrost_core::profiling::Scope {
        crate::profiling::scope_with(|| {
            format!(
                "rust_inmem.{phase} name={} kind={}",
                self.profile.0, self.profile.1
            )
        })
    }
}

/// The foreign bridge owns summary selection and witnesses, including an
/// empty response. This is called only for admitted, published selections.
pub(crate) trait ForeignContainerReader {
    /// Read the selected provider's witnessed crate name.
    fn visit_crate_name(
        &mut self,
        selection: &ForeignSelection,
        emit: &mut dyn FnMut(&str) -> Result<()>,
    ) -> Result<()>;

    fn visit_containers(
        &mut self,
        selection: &ForeignSelection,
        emit: &mut dyn FnMut(&str) -> Result<()>,
    ) -> Result<()>;
}

/// Content identity of a blob read, independent of the store's reusable id.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct BlobIdentity {
    pub(crate) oid: String,
    pub(crate) language: String,
    pub(crate) parse_variant: Vec<u8>,
}

#[derive(Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct BlobRead {
    pub(crate) identity: BlobIdentity,
    pub(crate) relations: BTreeSet<&'static str>,
}

/// Check that repeated references to one digest have the same recipe during
/// the attempt; a missing recipe is also represented here.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct SharedIdentityRead {
    pub(crate) digest: [u8; 32],
    pub(crate) namespace: Option<i64>,
    pub(crate) spelling: Option<String>,
}

#[cfg(test)]
#[derive(Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct PlacementSelector {
    pub(crate) blob: usize,
    pub(crate) module_path: String,
    pub(crate) rel_path: String,
    pub(crate) placement: String,
    pub(crate) parent_path: Option<String>,
    pub(crate) scope: i64,
}

#[cfg(test)]
#[derive(Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct GateSelector {
    pub(crate) blob: usize,
    pub(crate) invocation_occurrence_id: i64,
    pub(crate) decoration_cfg: String,
    pub(crate) kind: MacroGateKind,
}

/// Non-blob inputs that choose and interpret the main reads. Blob references
/// are assigned in content order, never from store ids.
#[cfg(test)]
pub(crate) struct AttemptSelectors {
    pub(crate) cfg_atoms: Vec<String>,
    pub(crate) placements: Vec<PlacementSelector>,
    pub(crate) gates: Vec<GateSelector>,
}

/// Validated attempt selectors and their allocation lease.
pub(crate) struct MainReadWitness {
    blob_indices: BTreeMap<i64, usize>,
    _indices_budget: Option<ArenaBudget>,
    #[cfg(test)]
    pub(crate) selectors: Option<AttemptSelectors>,
    _budget: ArenaBudget,
}

pub(crate) struct MainReadTracker {
    reads: BTreeMap<i64, BTreeSet<&'static str>>,
    shared_identities: BTreeMap<[u8; 32], SharedIdentityRead>,
    budget: ArenaBudget,
    owner: brokk_bifrost_core::retention_budget::RetentionBudget,
}

/// A returned staging collection owns the lease for exactly its lifetime.
pub(crate) struct ScopedRows<T> {
    pub(crate) rows: Vec<T>,
    pub(crate) _budget: ArenaBudget,
}

impl<T> std::ops::Deref for ScopedRows<T> {
    type Target = [T];
    fn deref(&self) -> &[T] {
        &self.rows
    }
}

impl MainReadWitness {
    /// Attach all non-blob selectors. The caller must have recorded each
    /// member/gate blob before finalizing so a missing identity fails closed.
    pub(crate) fn attach_selectors(&mut self, request: &LoaderRequest<'_>) -> Result<()> {
        #[cfg(test)]
        {
            let count = request.cfg_atoms.len()
                + request.members.len()
                + request.placement_gaps.len()
                + request.gates.len()
                + request.dependencies.len()
                + request.foreign.len()
                + request.speculative_keys.len();
            let bytes = request._edition.len()
                + request.cfg_atoms.iter().map(String::len).sum::<usize>()
                + request
                    .members
                    .iter()
                    .map(|m| {
                        m.module_path.len()
                            + m.rel_path.len()
                            + m.placement.len()
                            + m.parent_path.as_ref().map_or(0, String::len)
                    })
                    .sum::<usize>()
                + request
                    .placement_gaps
                    .iter()
                    .map(|g| {
                        g.kind.len()
                            + g.subject.len()
                            + g.detail.len()
                            + g.inventory_owner_module.map_or(0, str::len)
                    })
                    .sum::<usize>()
                + request
                    .gates
                    .iter()
                    .map(|g| g.decoration_cfg.len())
                    .sum::<usize>()
                + request
                    .dependencies
                    .iter()
                    .map(|d| d.extern_name.len())
                    .sum::<usize>()
                + request._snapshot.workspace_id.as_str().len()
                + request._snapshot.lang.len();
            self._budget
                .ensure(count.saturating_mul(256).saturating_add(bytes));
            let mut placements = Vec::with_capacity(request.members.len());
            for member in request.members {
                let blob = *self
                    .blob_indices
                    .get(&member.blob_id)
                    .ok_or_else(|| StoreError::corrupt("member selector lacks blob identity"))?;
                placements.push(PlacementSelector {
                    blob,
                    module_path: member.module_path.clone(),
                    rel_path: member.rel_path.clone(),
                    placement: member.placement.clone(),
                    parent_path: member.parent_path.clone(),
                    scope: member.scope,
                });
            }
            placements.sort();
            let mut gates = Vec::with_capacity(request.gates.len());
            for gate in request.gates {
                let blob = *self.blob_indices.get(&gate.blob_id).ok_or_else(|| {
                    StoreError::corrupt("macro gate selector lacks blob identity")
                })?;
                gates.push(GateSelector {
                    blob,
                    invocation_occurrence_id: gate.invocation_occurrence_id,
                    decoration_cfg: gate.decoration_cfg.into(),
                    kind: gate.kind,
                });
            }
            gates.sort();
            self.selectors = Some(AttemptSelectors {
                cfg_atoms: request.cfg_atoms.iter().cloned().collect(),
                placements,
                gates,
            });
        }
        #[cfg(not(test))]
        {
            for member in request.members {
                if !self.blob_indices.contains_key(&member.blob_id) {
                    return Err(StoreError::corrupt("member selector lacks blob identity"));
                }
            }
            for gate in request.gates {
                if !self.blob_indices.contains_key(&gate.blob_id) {
                    return Err(StoreError::corrupt(
                        "macro gate selector lacks blob identity",
                    ));
                }
            }
        }
        self.blob_indices.clear();
        self._indices_budget.take();
        Ok(())
    }
}

impl MainReadTracker {
    pub(crate) fn new(owner: &brokk_bifrost_core::retention_budget::RetentionBudget) -> Self {
        Self {
            reads: BTreeMap::new(),
            shared_identities: BTreeMap::new(),
            budget: ArenaBudget::new(owner),
            owner: owner.clone(),
        }
    }

    pub(crate) fn scratch_budget(&self) -> ArenaBudget {
        ArenaBudget::new(&self.owner)
    }

    /// Record before querying, so an empty result is still a read.
    pub(crate) fn record(&mut self, blob_id: i64, relation: &'static str) {
        if self
            .reads
            .get(&blob_id)
            .is_some_and(|relations| relations.contains(relation))
        {
            return;
        }
        self.budget.ensure(256);
        self.reads.entry(blob_id).or_default().insert(relation);
    }

    pub(crate) fn include_selector_blob(&mut self, blob_id: i64) {
        if !self.reads.contains_key(&blob_id) {
            self.budget.ensure(128);
            self.reads.insert(blob_id, BTreeSet::new());
        }
    }

    pub(crate) fn record_shared_identity(
        &mut self,
        digest: [u8; 32],
        namespace: Option<i64>,
        spelling: Option<&str>,
    ) -> Result<()> {
        if let Some(item) = self.shared_identities.get(&digest) {
            if item.namespace != namespace || item.spelling.as_deref() != spelling {
                return Err(StoreError::corrupt(
                    "shared identity recipe changed during attempt",
                ));
            }
            return Ok(());
        }
        self.budget.ensure(256 + spelling.map_or(0, str::len));
        self.shared_identities.insert(
            digest,
            SharedIdentityRead {
                digest,
                namespace,
                spelling: spelling.map(str::to_owned),
            },
        );
        Ok(())
    }

    pub(crate) fn finish(
        self,
        conn: &Connection,
        cancellation: &crate::CancellationToken,
    ) -> Result<MainReadWitness> {
        let mut statement = conn.prepare_cached(NATIVE_WITNESS_BLOB_IDENTITY_SQL)?;
        let mut retained = ArenaBudget::new(&self.owner);
        let mut build = ArenaBudget::new(&self.owner);
        let mut indices_budget = ArenaBudget::new(&self.owner);
        retained.ensure(
            self.reads
                .len()
                .saturating_mul(std::mem::size_of::<BlobRead>()),
        );
        build.ensure(
            self.reads
                .len()
                .saturating_mul(std::mem::size_of::<(i64, BlobRead)>()),
        );
        indices_budget.ensure(self.reads.len().saturating_mul(128));
        let mut indexed = Vec::with_capacity(self.reads.len());
        for (id, relations) in self.reads {
            if cancellation.is_cancelled() {
                return Err(StoreError::cancelled("finalizing main read witness"));
            }
            let mut rows = statement.query([id])?;
            let row = rows.next()?.ok_or_else(|| {
                StoreError::corrupt(format!("read blob {id} has no content identity"))
            })?;
            let oid = row
                .get_ref(0)?
                .as_str()
                .map_err(|e| StoreError::corrupt(e.to_string()))?;
            let language = row
                .get_ref(1)?
                .as_str()
                .map_err(|e| StoreError::corrupt(e.to_string()))?;
            let variant = row
                .get_ref(2)?
                .as_blob()
                .map_err(|e| StoreError::corrupt(e.to_string()))?;
            retained.ensure(
                oid.len() + language.len() + variant.len() + relations.len().saturating_mul(128),
            );
            indexed.push((
                id,
                BlobRead {
                    identity: BlobIdentity {
                        oid: oid.to_owned(),
                        language: language.to_owned(),
                        parse_variant: variant.to_vec(),
                    },
                    relations,
                },
            ));
        }
        indexed.sort_by(|a, b| a.1.cmp(&b.1));
        let mut blob_indices = BTreeMap::new();
        let mut blobs = Vec::with_capacity(indexed.len());
        for (id, read) in indexed {
            blob_indices.insert(id, blobs.len());
            blobs.push(read);
        }
        retained.ensure(
            self.shared_identities
                .len()
                .saturating_mul(std::mem::size_of::<SharedIdentityRead>())
                + self
                    .shared_identities
                    .values()
                    .map(|read| read.spelling.as_ref().map_or(0, String::len))
                    .sum::<usize>(),
        );
        Ok(MainReadWitness {
            blob_indices,
            _indices_budget: Some(indices_budget),
            #[cfg(test)]
            selectors: None,
            _budget: ArenaBudget::new(&self.owner),
        })
    }
}

/// A declared child module and its owning parent, with interned paths.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct ModuleDeclaration {
    pub(crate) module_path: StrId,
    pub(crate) parent_module_path: StrId,
    pub(crate) module_name: StrId,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct EnumContainer {
    pub(crate) container_path: StrId,
    pub(crate) blob_id: BlobId,
    pub(crate) declaration_id: i64,
    pub(crate) definition_semantic_key: i64,
    pub(crate) scope_node_key: i64,
    pub(crate) rel_path: StrId,
    pub(crate) module_path: StrId,
}

/// One enum scope under a particular placed member occurrence.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct EnumScopeCensus {
    pub(crate) container_path: StrId,
    pub(crate) module_path: StrId,
    pub(crate) rel_path: StrId,
    /// None preserves missing surface evidence for the caller's refusal path.
    pub(crate) surface_ordinal: Option<i64>,
}

/// One position in a subject or trait path from an implementation fact.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct ImplSegment {
    pub(crate) blob_id: BlobId,
    pub(crate) relation_key: i64,
    pub(crate) ordinal: i64,
    pub(crate) segment: StrId,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct ImplSource {
    pub(crate) blob_id: BlobId,
    pub(crate) relation_key: i64,
    pub(crate) module_path: StrId,
    pub(crate) impl_site: i64,
    pub(crate) subject_name: Option<StrId>,
    pub(crate) subject_segments: i64,
    pub(crate) trait_name: Option<StrId>,
    pub(crate) trait_segments: Option<i64>,
    pub(crate) impl_declaration_id: Option<i64>,
}

pub(crate) struct ImplSegments {
    pub(crate) subject: Vec<ImplSegment>,
    pub(crate) trait_: Vec<ImplSegment>,
    pub(crate) budget: ArenaBudget,
}

impl ImplSegments {
    pub(crate) fn new(witness: &MainReadTracker) -> Self {
        Self {
            subject: Vec::new(),
            trait_: Vec::new(),
            budget: witness.scratch_budget(),
        }
    }
}

/// A source import placed in one member, before cfg admission.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct MemberImport {
    pub(crate) blob_id: BlobId,
    pub(crate) import_ordinal: i64,
    pub(crate) module_path: StrId,
    pub(crate) binder_scope: i64,
    pub(crate) bound_name: Option<StrId>,
    pub(crate) imported_name: Option<StrId>,
    pub(crate) is_glob: Option<bool>,
    pub(crate) visibility: Option<StrId>,
    pub(crate) cfg_condition: Option<StrId>,
    pub(crate) is_macro_use: Option<bool>,
    pub(crate) local_start: Option<i64>,
    pub(crate) is_extern_crate: Option<bool>,
    pub(crate) macro_use_scope: Option<i64>,
    pub(crate) macro_use_names: Option<Vec<StrId>>,
    pub(crate) rel_path: StrId,
}
