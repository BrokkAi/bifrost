use brokk_bifrost_semantic_api::analyzer::semantic::ids::StableDigest;

/// Selected nominal identity, independent of summary content and source offsets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RustDropInventorySubject {
    pub owning_unit: StableDigest,
    pub module_path: Box<str>,
    pub identity_digest: StableDigest,
    pub config_digest: StableDigest,
}

/// Failure to form a question must never be interpreted as proven absence.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RustDropInventoryReason {
    OwnerMissing,
    OwnerAmbiguous,
    CensusMissing,
    CensusCorrupt,
    Boundary(u8),
    ModuleUniverseOpen,
    UnresolvedDropSubject,
    AliasSubject,
    UnpairedImpl,
    UnverifiedImplItems,
    NegatedImpl,
    PublicationIncomplete,
    Budget,
    Cancelled,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RustDropInventory {
    Present {
        witness: StableDigest,
        digest: StableDigest,
    },
    Absent {
        digest: StableDigest,
    },
    Unknown {
        reason: RustDropInventoryReason,
        digest: StableDigest,
    },
}

/// Compact crate evidence held by the per-request memo, keyed by selected
/// snapshot, owning unit and configuration. Contains no source text and no
/// currentness verdict: each answer takes the verdict of its own selection.
#[derive(Debug, Clone)]
pub struct RustDropCrateInventory {
    #[doc(hidden)]
    pub owning_unit: StableDigest,
    #[doc(hidden)]
    pub config_digest: StableDigest,
    #[doc(hidden)]
    pub reason: Option<RustDropInventoryReason>,
    /// The scanned summary's digest. An answer certifies absence only under a
    /// Current verdict for exactly this publication.
    #[doc(hidden)]
    pub summary_digest: StableDigest,
    #[doc(hidden)]
    pub crate_digest: StableDigest,
    #[doc(hidden)]
    pub subjects: std::collections::HashSet<(Box<str>, StableDigest)>,
    #[doc(hidden)]
    pub witnesses: std::collections::HashMap<(StableDigest, Box<str>, StableDigest), StableDigest>,
    #[doc(hidden)]
    pub unverified_subjects: std::collections::HashSet<(StableDigest, Box<str>, StableDigest)>,
    #[doc(hidden)]
    pub stopped: bool,
}

impl brokk_bifrost_core::retention_budget::RetainedBytes for RustDropCrateInventory {
    fn retained_bytes(&self) -> usize {
        RustDropCrateInventory::retained_bytes(self)
    }
}

impl RustDropCrateInventory {
    /// The scanned summary's digest, which a Current verdict must certify.
    pub fn summary_digest(&self) -> StableDigest {
        self.summary_digest
    }

    /// Rows retained after the streamed crate scan has finished.
    pub fn retained_rows(&self) -> usize {
        1 + self.subjects.len() + self.witnesses.len() + self.unverified_subjects.len()
    }

    /// Charge the inventory and all allocations retained by its request memo.
    pub fn retained_bytes(&self) -> usize {
        let mut heap = crate::cache_budget::RetainedHeap::default();
        heap.add(std::mem::size_of::<Self>());
        heap.hash_set(&self.subjects);
        heap.map(&self.witnesses);
        heap.hash_set(&self.unverified_subjects);
        for (_, module, _) in &self.unverified_subjects {
            heap.add(module.len());
        }
        for (module, _) in &self.subjects {
            heap.add(module.len());
        }
        for (_, module, _) in self.witnesses.keys() {
            heap.add(module.len());
        }
        heap.total()
    }

    /// Assemble a subject-bound answer without reading the store. `current`
    /// is the caller's verdict now (`rust_summary_current_digest` in the store); without
    /// one for the scanned summary only positive witnesses and content
    /// reasons stand, and absence stays Unknown.
    pub fn answer_for(
        &self,
        subject: &RustDropInventorySubject,
        current: Option<StableDigest>,
    ) -> RustDropInventory {
        self.answer_with(subject, current != Some(self.summary_digest))
    }

    /// Whether this subject's answer depends on a verdict at all: only an
    /// otherwise certified absence does. A positive witness and every content
    /// or subject reason stand without one.
    pub fn absence_needs_verdict(&self, subject: &RustDropInventorySubject) -> bool {
        matches!(
            self.answer_with(subject, false),
            RustDropInventory::Absent { .. }
        )
    }

    /// Whether only the missing Current verdict turned this subject's
    /// absence into Unknown. Measures what the full-unit gate withholds.
    pub fn negative_withheld_by_currentness(
        &self,
        subject: &RustDropInventorySubject,
        current: Option<StableDigest>,
    ) -> bool {
        current != Some(self.summary_digest) && self.absence_needs_verdict(subject)
    }

    fn answer_with(
        &self,
        subject: &RustDropInventorySubject,
        currentness_refused: bool,
    ) -> RustDropInventory {
        assert_eq!(self.owning_unit, subject.owning_unit);
        assert_eq!(self.config_digest, subject.config_digest);
        let mut hasher = brokk_bifrost_core::analyzer::canonical_hash::CanonicalHasher::new(
            b"bifrost:rust-drop-impl-inventory:v1",
        );
        hasher.field("owning_unit", subject.owning_unit.as_bytes());
        hasher.field("target_unit", subject.owning_unit.as_bytes());
        hasher.field("module_path", subject.module_path.as_bytes());
        hasher.field("target_identity", subject.identity_digest.as_bytes());
        hasher.field("config", subject.config_digest.as_bytes());
        hasher.field("crate", self.crate_digest.as_bytes());
        let witness = self.witnesses.get(&(
            subject.owning_unit,
            subject.module_path.clone(),
            subject.identity_digest,
        ));
        if !self.stopped
            && let Some(&witness) = witness
        {
            hasher.field("present", witness.as_bytes());
            RustDropInventory::Present {
                witness,
                digest: StableDigest::from_array(hasher.finish()),
            }
        } else if let Some(reason) = self
            .reason
            .or_else(|| {
                self.unverified_subjects
                    .contains(&(
                        subject.owning_unit,
                        subject.module_path.clone(),
                        subject.identity_digest,
                    ))
                    .then_some(RustDropInventoryReason::UnverifiedImplItems)
            })
            .or_else(|| {
                (!self
                    .subjects
                    .contains(&(subject.module_path.clone(), subject.identity_digest)))
                .then_some(RustDropInventoryReason::OwnerMissing)
            })
            // The verdict only withholds an absence: every content and
            // subject-specific reason above keeps its own label and digest.
            .or_else(|| {
                currentness_refused.then_some(RustDropInventoryReason::PublicationIncomplete)
            })
        {
            hasher.field("unknown", format!("{reason:?}").as_bytes());
            RustDropInventory::Unknown {
                reason,
                digest: StableDigest::from_array(hasher.finish()),
            }
        } else {
            hasher.field("absent", &[]);
            RustDropInventory::Absent {
                digest: StableDigest::from_array(hasher.finish()),
            }
        }
    }
}
