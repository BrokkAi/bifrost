//! The selected definition crosswalk of one mount and the share that lets one
//! outer request build each crosswalk once.
//!
//! These types hold no connection. The store builds a [`HierarchyCrosswalk`]
//! from its projected definitions and re-exports every name here at the path
//! its consumers already use.

use super::native::{LocatedSemantic, SelectedNativeDefinition};
use crate::resolution::SemanticId;
use brokk_bifrost_core::analyzer::CodeUnit;
use brokk_bifrost_core::analyzer::reuse_verdict::Judged;
use brokk_bifrost_core::hash::HashMap;
use brokk_bifrost_store_api::error::{Result, StoreError};
use std::sync::Arc;

/// How one mount's crosswalk build ended. Only `Ready` is ever shared.
#[doc(hidden)]
#[derive(Clone)]
pub enum HierarchyCrosswalkBuild {
    Ready(Arc<dyn HeldHierarchyCrosswalk>),
    Cancelled,
    /// A definition of the mount projects to no unique unit or declaration.
    Unavailable,
}

/// Everything one mount's crosswalk build reads, within one outer request.
/// The routing digest covers the selection inputs (languages and revisions,
/// overlay masks, explicit content mounts); the inventory fingerprint covers
/// every selected mount record (blob OID, file version, projection and
/// publication identity), so it fixes the blob whose immutable crosswalk rows
/// are read and the module anchors the units hydrate with. The fingerprint
/// leaves placement ordinals out, and the projected identities carry the
/// ordinal, so the key also names the mount's file at that ordinal. The scope
/// identity fixes the mounts the request may bind into. Units are verified
/// against the analyzer's declarations only when analyzer services are
/// attached, and those declarations are those of one analysis generation.
/// Overlay-staged operations are excluded by the caller: only an operation at
/// staged read epoch (0, 0) shares a build.
#[doc(hidden)]
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct HierarchyCrosswalkKey {
    pub routing: [u8; 32],
    pub inventory: [u8; 32],
    pub scope: [u8; 32],
    pub mount: u32,
    pub storage_language: String,
    pub persisted_relative_path: String,
    pub verified_with_analyzer: bool,
    pub analysis_generation: u64,
}

impl brokk_bifrost_core::retention_budget::RetainedBytes for HierarchyCrosswalkKey {
    fn retained_bytes(&self) -> usize {
        std::mem::size_of::<Self>()
            + self.storage_language.capacity()
            + self.persisted_relative_path.capacity()
    }
}

/// Crosswalks shared by every selected operation of one outer request. The
/// analysis layer owns it in the request's memo registry: a hit there replays
/// the reads of the build that published it, and only a complete build is
/// published.
#[doc(hidden)]
pub trait HierarchyCrosswalkShare: Send + Sync {
    /// Restore or build the crosswalk of `key`. Without a key the build is
    /// private to the operation: its receipt is kept, nothing is published.
    /// `build` judges itself by the stops its session marked while it ran;
    /// the share joins that verdict into the capture it builds in.
    fn crosswalk(
        &self,
        key: Option<HierarchyCrosswalkKey>,
        build: &mut dyn FnMut() -> Result<Judged<HierarchyCrosswalkBuild>>,
    ) -> Result<HierarchyCrosswalkBuild>;
}

/// One mount's selected definition crosswalk: the identity of every source
/// unit the mount's hierarchy definitions project to. Immutable once built.
#[doc(hidden)]
pub struct HierarchyCrosswalk {
    /// The scope steps the projection took. The building session paid them as
    /// it built; every other resolution session pays them once, so a
    /// budget-limited answer does not depend on which question came first.
    scope_steps: usize,
    units: HashMap<CodeUnit, SemanticId>,
    /// Units projected from more than one definition. Locating one is a
    /// store invariant violation, reported as it is found.
    duplicates: HashMap<CodeUnit, Vec<SemanticId>>,
}

impl HierarchyCrosswalk {
    pub fn new(projected: Vec<(SemanticId, SelectedNativeDefinition)>, scope_steps: usize) -> Self {
        let mut units = HashMap::default();
        let mut duplicates: HashMap<CodeUnit, Vec<SemanticId>> = HashMap::default();
        for (id, definition) in projected {
            let SelectedNativeDefinition::Unit(unit) = definition else {
                continue;
            };
            if let Some(ids) = duplicates.get_mut(&unit) {
                ids.push(id);
            } else if let Some(first) = units.remove(&unit) {
                duplicates.insert(unit, vec![first, id]);
            } else {
                units.insert(unit, id);
            }
        }
        Self {
            scope_steps,
            units,
            duplicates,
        }
    }

    /// The scope steps the building session paid.
    pub fn scope_steps(&self) -> usize {
        self.scope_steps
    }

    pub fn locate(&self, target: &CodeUnit) -> Result<LocatedSemantic> {
        if let Some(found) = self.duplicates.get(target) {
            return Err(StoreError::new(format!(
                "selected JVM unit has several definition identities: {target:?}, {found:?}"
            )));
        }
        // Source units can be class-shaped without hierarchy semantics, as
        // with Python's PEP 695 type aliases.
        Ok(self
            .units
            .get(target)
            .map_or(LocatedSemantic::Missing, |id| LocatedSemantic::Found(*id)))
    }

    #[doc(hidden)]
    pub fn retained_bytes(&self) -> usize {
        use brokk_bifrost_core::retention_budget::RetainedBytes;
        let entry = std::mem::size_of::<(CodeUnit, SemanticId)>();
        std::mem::size_of::<Self>()
            + self.units.capacity() * entry
            + self
                .units
                .keys()
                .map(RetainedBytes::retained_bytes)
                .sum::<usize>()
            + self
                .duplicates
                .iter()
                .map(|(unit, ids)| {
                    std::mem::size_of::<(CodeUnit, Vec<SemanticId>)>()
                        + unit.retained_bytes()
                        + ids.capacity() * std::mem::size_of::<SemanticId>()
                })
                .sum::<usize>()
    }
}

/// A crosswalk together with whatever keeps its memory charged while it is
/// held: a shared crosswalk stays charged to the request's budget until its
/// last holder drops, even after the request memo evicts or retires it.
#[doc(hidden)]
pub trait HeldHierarchyCrosswalk: Send + Sync {
    fn crosswalk(&self) -> &HierarchyCrosswalk;
    /// Whether an operation may reuse it now: only a build whose receipt can
    /// be replayed into the current capture. Asked at every reuse.
    fn reusable(&self) -> bool;
    /// Whether the retention budget charges it, so an operation may keep it
    /// until it closes. An operation keeps at most one it does not.
    fn holdable(&self) -> bool;
    /// Record the reads of the build that made it in the current capture.
    fn replay(&self);
}

/// A bare build. Without a receipt to replay it is never reused: an
/// operation without a share builds once per lookup.
impl HeldHierarchyCrosswalk for HierarchyCrosswalk {
    fn crosswalk(&self) -> &HierarchyCrosswalk {
        self
    }
    fn reusable(&self) -> bool {
        false
    }
    fn holdable(&self) -> bool {
        false
    }
    fn replay(&self) {}
}
