use crate::class_set_summaries::ClassSetSummaryDigest;
use brokk_bifrost_core::{analyzer::Language, gitblob::ParseVariant};
use brokk_bifrost_semantic_api::analyzer::semantic::{CandidateCoverage, SemanticCapability};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClassSetProcedureSurfaceKey {
    pub procedure_lineage: ClassSetSummaryDigest,
    pub owner_rel_path: String,
    pub owner_storage_language_key:
        brokk_bifrost_semantic_api::analyzer::semantic::StorageLanguageKey,
    pub language: Language,
    pub schema_version: u32,
    pub local_structure_digest: ClassSetSummaryDigest,
    pub behavior_read_digest: ClassSetSummaryDigest,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ClassSetProcedureIdentityRow {
    pub procedure_lineage: ClassSetSummaryDigest,
    pub rel_path: String,
    pub language: Language,
    pub artifact_public_identity: ClassSetSummaryDigest,
    pub artifact_content_identity: ClassSetSummaryDigest,
    pub local_structure_digest: ClassSetSummaryDigest,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ClassSetProcedureSurfaceStatusRow {
    Complete,
    Ambiguous,
    Unknown,
    Unsupported { capability: SemanticCapability },
    Unproven,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClassSetProcedureSurfaceDispatchRow {
    Resolved {
        status: ClassSetProcedureSurfaceStatusRow,
        coverage: CandidateCoverage,
    },
    Unavailable {
        status: ClassSetProcedureSurfaceStatusRow,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClassSetProcedureSurfaceCallRow {
    /// The artifact-local `CallSiteId` ordinal. Call ids are unique but need
    /// not be dense in a projected procedure surface.
    pub call_ordinal: u32,
    pub has_uncovered_boundary: bool,
    pub truncated: bool,
    pub complete_receiver_hint_refinable: bool,
    pub dispatch: ClassSetProcedureSurfaceDispatchRow,
    /// One answered status for every in-mount dispatch candidate, including
    /// candidates whose semantic outcome did not yield an available binding.
    pub binding_statuses: Vec<ClassSetProcedureSurfaceStatusRow>,
    /// Targets whose answered binding was available, in deterministic entered
    /// order. This is intentionally separate from `binding_statuses`: the two
    /// lists need not have equal length.
    pub entered: Vec<ClassSetProcedureIdentityRow>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClassSetProcedureSurfaceHeaderRow {
    pub key: ClassSetProcedureSurfaceKey,
    pub owner_blob_oid: String,
    /// Write-time owner identity, recovered through the owner blob FK on load.
    pub owner_parse_variant: ParseVariant,
    pub artifact_public_identity: ClassSetSummaryDigest,
    pub artifact_content_identity: ClassSetSummaryDigest,
    /// Exact provider behavior that produced this certificate. This is replay
    /// provenance rather than semantic surface identity: an equal canonical
    /// surface may refresh it in place when current behavior is revalidated.
    pub exact_behavior_digest: ClassSetSummaryDigest,
    pub carrier_semantics_digest: ClassSetSummaryDigest,
    /// Existing class-set procedure contract over call coverage and entered
    /// lineage identities. Replay of this opaque digest certifies consumers
    /// that still use that established key recipe.
    pub direct_calls_digest: ClassSetSummaryDigest,
}

/// Lightweight candidate returned by compatible-family discovery. Child rows
/// are loaded only after the caller has reserved validation work and selected
/// this digest for replay.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClassSetProcedureSurfaceCandidateRow {
    pub surface_digest: ClassSetSummaryDigest,
    pub exact_provenance_digest: ClassSetSummaryDigest,
    pub header: ClassSetProcedureSurfaceHeaderRow,
    pub call_count: usize,
    pub binding_count: usize,
    pub entered_count: usize,
    pub lexical_child_count: usize,
    pub read_count: usize,
}

use crate::error::{Result, StoreError};
use brokk_bifrost_core::analyzer::canonical_hash::Sha256;
use brokk_bifrost_core::hash::HashSet;
use brokk_bifrost_semantic_api::analyzer::semantic::{
    StableDigest,
    read_ledger::{LookupKind, LookupQuestion, ReadKey},
};
pub const MAX_CLASS_SET_SURFACE_CALLS: usize = 100_000;
pub const MAX_CLASS_SET_SURFACE_BINDINGS: usize = 1_000_000;
pub const MAX_CLASS_SET_SURFACE_ENTERED: usize = 1_000_000;
pub const MAX_CLASS_SET_SURFACE_LEXICAL_CHILDREN: usize = 100_000;
pub const MAX_CLASS_SET_SURFACE_READS: usize = 100_000;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClassSetProcedureSurfaceRow {
    pub header: ClassSetProcedureSurfaceHeaderRow,
    pub calls: Vec<ClassSetProcedureSurfaceCallRow>,
    pub lexical_children: Vec<ClassSetProcedureIdentityRow>,
    pub reads: Vec<ReadKey>,
    surface_digest: ClassSetSummaryDigest,
    exact_provenance_digest: ClassSetSummaryDigest,
}

impl ClassSetProcedureSurfaceRow {
    pub fn try_new(
        header: ClassSetProcedureSurfaceHeaderRow,
        mut calls: Vec<ClassSetProcedureSurfaceCallRow>,
        mut lexical_children: Vec<ClassSetProcedureIdentityRow>,
        mut reads: Vec<ReadKey>,
    ) -> Result<Self> {
        if header.key.schema_version == 0 {
            return Err(StoreError::new(
                "class-set procedure surface schema version is zero",
            ));
        }
        require_identity_fields(
            header.key.owner_rel_path.as_str(),
            header.key.language,
            "surface owner",
        )?;
        if header.owner_blob_oid.is_empty() {
            return Err(StoreError::new(
                "class-set procedure surface owner blob is empty",
            ));
        }

        calls.sort_unstable_by_key(|call| call.call_ordinal);
        if calls
            .windows(2)
            .any(|rows| rows[0].call_ordinal == rows[1].call_ordinal)
        {
            return Err(StoreError::new(
                "class-set procedure surface duplicates a call site",
            ));
        }
        let mut binding_count = 0usize;
        let mut entered_count = 0usize;
        for call in &calls {
            if call.truncated
                || matches!(
                    call.dispatch,
                    ClassSetProcedureSurfaceDispatchRow::Resolved {
                        coverage: CandidateCoverage::Truncated,
                        ..
                    }
                )
            {
                return Err(StoreError::new(
                    "class-set procedure surface contains truncated call coverage",
                ));
            }
            if call.entered.len() > call.binding_statuses.len()
                || matches!(
                    call.dispatch,
                    ClassSetProcedureSurfaceDispatchRow::Unavailable { .. }
                ) && (!call.binding_statuses.is_empty() || !call.entered.is_empty())
            {
                return Err(StoreError::new(
                    "class-set procedure surface call binding and entered shape disagrees",
                ));
            }
            binding_count = binding_count
                .checked_add(call.binding_statuses.len())
                .ok_or_else(|| {
                    StoreError::new("class-set procedure surface binding count overflow")
                })?;
            entered_count = entered_count
                .checked_add(call.entered.len())
                .ok_or_else(|| {
                    StoreError::new("class-set procedure surface entered count overflow")
                })?;
            for entered in &call.entered {
                require_identity(entered, "entered target")?;
            }
        }

        lexical_children
            .sort_unstable_by(|left, right| semantic_identity(left).cmp(&semantic_identity(right)));
        if lexical_children
            .windows(2)
            .any(|rows| semantic_identity(&rows[0]) == semantic_identity(&rows[1]))
        {
            return Err(StoreError::new(
                "class-set procedure surface duplicates a lexical child",
            ));
        }
        for child in &lexical_children {
            require_identity(child, "lexical child")?;
        }

        reads.sort_unstable();
        let mut read_keys = HashSet::default();
        for read in &reads {
            if !matches!(
                read,
                ReadKey::Lookup {
                    kind: LookupKind::ProcedureDispatch,
                    question: LookupQuestion::CallSite { .. },
                    ..
                }
            ) {
                return Err(StoreError::new(
                    "class-set procedure surface contains a non-procedure-dispatch read",
                ));
            }
            if !read_keys.insert(*read.canonical_digest().as_bytes()) {
                return Err(StoreError::new(
                    "class-set procedure surface duplicates a dispatch read",
                ));
            }
        }
        validate_counts(
            calls.len(),
            binding_count,
            entered_count,
            lexical_children.len(),
            reads.len(),
        )?;

        let mut row = Self {
            header,
            calls,
            lexical_children,
            reads,
            surface_digest: [0; 32],
            exact_provenance_digest: [0; 32],
        };
        row.surface_digest = row.canonical_surface_digest();
        row.exact_provenance_digest = row.canonical_exact_provenance_digest();
        Ok(row)
    }

    pub const fn surface_digest(&self) -> &ClassSetSummaryDigest {
        &self.surface_digest
    }

    pub const fn exact_provenance_digest(&self) -> &ClassSetSummaryDigest {
        &self.exact_provenance_digest
    }

    /// Validate the exact replay provenance retained at construction time.
    /// Runtime repositories call this before trusting a surface that could
    /// have been mutated after construction.
    pub fn has_valid_exact_provenance(&self) -> bool {
        self.exact_provenance_digest == self.canonical_exact_provenance_digest()
    }

    pub fn canonical_surface_digest(&self) -> ClassSetSummaryDigest {
        self.surface_digest_with_reads(self.reads.iter().map(ReadKey::canonical_digest))
    }

    #[doc(hidden)]
    pub fn surface_digest_with_reads(
        &self,
        reads: impl ExactSizeIterator<Item = StableDigest>,
    ) -> ClassSetSummaryDigest {
        let mut hash = SurfaceDigest::new(b"bifrost-class-set-procedure-surface-v1");
        let key = &self.header.key;
        hash.bytes(&key.procedure_lineage);
        hash.text(&key.owner_rel_path);
        hash.text(key.language.config_label());
        hash.u64(u64::from(key.schema_version));
        hash.bytes(&key.local_structure_digest);
        hash.bytes(&key.behavior_read_digest);
        hash.bytes(&self.header.carrier_semantics_digest);
        hash.bytes(&self.header.direct_calls_digest);
        hash.u64(self.calls.len() as u64);
        for call in &self.calls {
            hash.u64(u64::from(call.call_ordinal));
            hash.tag(u8::from(call.has_uncovered_boundary));
            hash.tag(u8::from(call.truncated));
            hash.tag(u8::from(call.complete_receiver_hint_refinable));
            match call.dispatch {
                ClassSetProcedureSurfaceDispatchRow::Resolved { status, coverage } => {
                    hash.text("resolved");
                    hash.status(status);
                    hash.text(coverage.label());
                }
                ClassSetProcedureSurfaceDispatchRow::Unavailable { status } => {
                    hash.text("unavailable");
                    hash.status(status);
                }
            }
            hash.u64(call.binding_statuses.len() as u64);
            for status in &call.binding_statuses {
                hash.status(*status);
            }
            hash.u64(call.entered.len() as u64);
            for entered in &call.entered {
                hash.identity(entered);
            }
        }
        hash.u64(self.lexical_children.len() as u64);
        for child in &self.lexical_children {
            hash.identity(child);
        }
        hash.u64(reads.len() as u64);
        for digest in reads {
            hash.bytes(digest.as_bytes());
        }
        hash.finish()
    }

    #[doc(hidden)]
    pub fn canonical_exact_provenance_digest(&self) -> ClassSetSummaryDigest {
        self.exact_provenance_for_surface(&self.canonical_surface_digest())
    }

    #[doc(hidden)]
    pub fn exact_provenance_for_surface(
        &self,
        surface_digest: &ClassSetSummaryDigest,
    ) -> ClassSetSummaryDigest {
        let mut hash = SurfaceDigest::new(b"bifrost-class-set-procedure-surface-provenance-v1");
        hash.bytes(surface_digest);
        hash.bytes(&self.header.exact_behavior_digest);
        hash.bytes(&self.header.artifact_public_identity);
        hash.bytes(&self.header.artifact_content_identity);
        hash.u64(self.calls.len() as u64);
        for call in &self.calls {
            hash.u64(u64::from(call.call_ordinal));
            hash.u64(call.entered.len() as u64);
            for (ordinal, entered) in call.entered.iter().enumerate() {
                hash.u64(ordinal as u64);
                hash.identity(entered);
                hash.bytes(&entered.artifact_public_identity);
                hash.bytes(&entered.artifact_content_identity);
            }
        }
        hash.u64(self.lexical_children.len() as u64);
        for (ordinal, child) in self.lexical_children.iter().enumerate() {
            hash.u64(ordinal as u64);
            hash.identity(child);
            hash.bytes(&child.artifact_public_identity);
            hash.bytes(&child.artifact_content_identity);
        }
        hash.finish()
    }

    #[doc(hidden)]
    pub fn has_same_semantic_surface(&self, other: &Self) -> bool {
        self.header.key == other.header.key
            && self.header.carrier_semantics_digest == other.header.carrier_semantics_digest
            && self.header.direct_calls_digest == other.header.direct_calls_digest
            && self.calls.len() == other.calls.len()
            && self.calls.iter().zip(&other.calls).all(|(left, right)| {
                left.call_ordinal == right.call_ordinal
                    && left.has_uncovered_boundary == right.has_uncovered_boundary
                    && left.truncated == right.truncated
                    && left.complete_receiver_hint_refinable
                        == right.complete_receiver_hint_refinable
                    && left.dispatch == right.dispatch
                    && left.binding_statuses == right.binding_statuses
                    && left.entered.len() == right.entered.len()
                    && left
                        .entered
                        .iter()
                        .zip(&right.entered)
                        .all(|(left, right)| semantic_identity(left) == semantic_identity(right))
            })
            && self.lexical_children.len() == other.lexical_children.len()
            && self
                .lexical_children
                .iter()
                .zip(&other.lexical_children)
                .all(|(left, right)| semantic_identity(left) == semantic_identity(right))
            && self.reads == other.reads
    }
}

#[doc(hidden)]
pub fn semantic_identity(
    identity: &ClassSetProcedureIdentityRow,
) -> (&ClassSetSummaryDigest, &str, &str, &ClassSetSummaryDigest) {
    (
        &identity.procedure_lineage,
        identity.rel_path.as_str(),
        identity.language.config_label(),
        &identity.local_structure_digest,
    )
}

#[doc(hidden)]
pub fn require_identity(identity: &ClassSetProcedureIdentityRow, label: &str) -> Result<()> {
    require_identity_fields(&identity.rel_path, identity.language, label)
}

#[doc(hidden)]
pub fn require_identity_fields(rel_path: &str, language: Language, label: &str) -> Result<()> {
    if rel_path.is_empty() || language == Language::None {
        return Err(StoreError::new(format!(
            "class-set procedure surface {label} has an invalid path or language"
        )));
    }
    Ok(())
}

#[doc(hidden)]
pub fn validate_counts(
    calls: usize,
    bindings: usize,
    entered: usize,
    lexical: usize,
    reads: usize,
) -> Result<()> {
    for (actual, limit, label) in [
        (calls, MAX_CLASS_SET_SURFACE_CALLS, "call"),
        (bindings, MAX_CLASS_SET_SURFACE_BINDINGS, "binding"),
        (entered, MAX_CLASS_SET_SURFACE_ENTERED, "entered"),
        (
            lexical,
            MAX_CLASS_SET_SURFACE_LEXICAL_CHILDREN,
            "lexical child",
        ),
        (reads, MAX_CLASS_SET_SURFACE_READS, "read"),
    ] {
        if actual > limit {
            return Err(StoreError::new(format!(
                "class-set procedure surface {label} count {actual} exceeds {limit}"
            )));
        }
    }
    Ok(())
}

struct SurfaceDigest(Sha256);

impl SurfaceDigest {
    #[doc(hidden)]
    pub fn new(domain: &[u8]) -> Self {
        Self(crate::class_set_summaries::new_sha256_with_length_prefixed_domain(domain))
    }
    #[doc(hidden)]
    pub fn bytes(&mut self, value: &[u8]) {
        crate::class_set_summaries::update_sha256_with_length_prefix(&mut self.0, value);
    }
    #[doc(hidden)]
    pub fn text(&mut self, value: &str) {
        crate::class_set_summaries::update_sha256_with_length_prefixed_text(&mut self.0, value);
    }
    #[doc(hidden)]
    pub fn tag(&mut self, value: u8) {
        crate::class_set_summaries::update_sha256_with_length_prefixed_byte(&mut self.0, value);
    }
    #[doc(hidden)]
    pub fn u64(&mut self, value: u64) {
        crate::class_set_summaries::update_sha256_with_length_prefixed_u64(&mut self.0, value);
    }
    #[doc(hidden)]
    pub fn status(&mut self, status: ClassSetProcedureSurfaceStatusRow) {
        let (label, capability) = status_columns(status);
        self.text(label);
        match capability {
            Some(capability) => {
                self.tag(1);
                self.text(capability);
            }
            None => self.tag(0),
        }
    }
    #[doc(hidden)]
    pub fn identity(&mut self, identity: &ClassSetProcedureIdentityRow) {
        self.bytes(&identity.procedure_lineage);
        self.text(&identity.rel_path);
        self.text(identity.language.config_label());
        self.bytes(&identity.local_structure_digest);
    }
    #[doc(hidden)]
    pub fn finish(self) -> [u8; 32] {
        brokk_bifrost_core::analyzer::canonical_hash::finish_sha256(self.0)
    }
}

#[doc(hidden)]
pub fn status_columns(
    status: ClassSetProcedureSurfaceStatusRow,
) -> (&'static str, Option<&'static str>) {
    match status {
        ClassSetProcedureSurfaceStatusRow::Complete => ("complete", None),
        ClassSetProcedureSurfaceStatusRow::Ambiguous => ("ambiguous", None),
        ClassSetProcedureSurfaceStatusRow::Unknown => ("unknown", None),
        ClassSetProcedureSurfaceStatusRow::Unsupported { capability } => {
            ("unsupported", Some(capability.label()))
        }
        ClassSetProcedureSurfaceStatusRow::Unproven => ("unproven", None),
    }
}
