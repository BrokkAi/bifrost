//! Normalized persisted rows for complete class-set procedure summaries.
//!
//! These DTOs deliberately contain only store-neutral primitives. Canonical
//! event and carrier keys are producer-defined bytes, not a serialized Rust
//! object. The discriminants that make those bytes meaningful remain ordinary
//! constrained columns.

use brokk_bifrost_core::gitblob::ParseVariant;
use rusqlite::{OptionalExtension, TransactionBehavior, params};
use sha2::Sha256;
use std::sync::LazyLock;

use super::read_keys::{ReadKeyBatch, ReadKeyColumns};
use super::{AnalyzerStore, PARSED_BLOB_COMPLETE_CONDITION, Result, StoreError};
use crate::analyzer::semantic::ids::StableDigest;
use crate::hash::{HashMap, HashSet};
use crate::{CancellationToken, analyzer::Language, analyzer::read_ledger::ReadKey};

pub type ClassSetSummaryDigest = [u8; 32];

/// Digest of only the caller-visible relation published by one class-set row.
///
/// This is intentionally not interchangeable with a lookup or canonical
/// storage digest. It excludes provenance, dependencies, recorded reads, and
/// replay charges so a recomputed callee can prove that its observable output
/// stayed equal even when the inputs that produced it moved.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ClassSetSummaryOutputDigest(ClassSetSummaryDigest);

impl ClassSetSummaryOutputDigest {
    pub const fn new(digest: ClassSetSummaryDigest) -> Self {
        Self(digest)
    }

    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClassSetSummaryRowKey {
    pub lookup_digest: ClassSetSummaryDigest,
    pub procedure_lineage: ClassSetSummaryDigest,
}

/// Exact immutable dimensions selecting one compatible procedure family.
/// Historical rows may share lineage, so the bounded query constrains every
/// current semantic dimension before applying its row limit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClassSetSummaryFamilyKey {
    pub procedure_lineage: ClassSetSummaryDigest,
    pub owner_rel_path: String,
    pub owner_storage_language_key: crate::analyzer::semantic::StorageLanguageKey,
    pub language: Language,
    pub schema_version: u32,
    pub semantics_digest: ClassSetSummaryDigest,
    pub context_digest: ClassSetSummaryDigest,
    pub behavior_read_digest: ClassSetSummaryDigest,
    pub carrier_digest: ClassSetSummaryDigest,
    pub field_slots_digest: ClassSetSummaryDigest,
    pub root_surface_digest: ClassSetSummaryDigest,
}

/// One bounded compatible-family member and the property needed to select a
/// mandatory zero-entry cut without loading the complete summary first.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClassSetSummaryFamilyLookupRow {
    pub lookup_digest: ClassSetSummaryDigest,
    pub zero_entry: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClassSetSummaryAttachment {
    pub rel_path: String,
    pub blob_oid: String,
    /// Together with the OID and storage namespace, the complete owner BlobKey.
    /// On load, recovered from the existing owner blob FK.
    pub parse_variant: ParseVariant,
    pub storage_language_key: crate::analyzer::semantic::StorageLanguageKey,
    pub language: Language,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClassSetSummaryHeaderRow {
    pub key: ClassSetSummaryRowKey,
    pub attachment: ClassSetSummaryAttachment,
    pub artifact_public_identity: ClassSetSummaryDigest,
    pub artifact_content_identity: ClassSetSummaryDigest,
    pub schema_version: u32,
    pub semantics_digest: ClassSetSummaryDigest,
    pub context_digest: ClassSetSummaryDigest,
    pub behavior_read_digest: ClassSetSummaryDigest,
    pub dependency_digest: ClassSetSummaryDigest,
    pub carrier_digest: ClassSetSummaryDigest,
    pub field_slots_digest: ClassSetSummaryDigest,
    pub root_surface_digest: ClassSetSummaryDigest,
    pub direct_calls_digest: ClassSetSummaryDigest,
    pub entry_fact_ordinal: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClassSetSummaryFactSourceRow {
    None,
    Entry,
    Event(Vec<u8>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClassSetSummaryFactShapeRow {
    Zero,
    Carrier {
        source: ClassSetSummaryFactSourceRow,
        carrier_key: Vec<u8>,
        uncertain: bool,
    },
    Meeting {
        source: ClassSetSummaryFactSourceRow,
        sink_event_key: Vec<u8>,
        uncertain: bool,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClassSetSummaryFactRow {
    pub ordinal: u32,
    pub shape: ClassSetSummaryFactShapeRow,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClassSetSummaryExitKindRow {
    Normal,
    Exceptional,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClassSetSummaryExitRow {
    pub ordinal: u32,
    pub kind: ClassSetSummaryExitKindRow,
    pub fact_ordinal: u32,
    pub quality_mask: u8,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClassSetSummaryReachedRow {
    pub ordinal: u32,
    pub point_id: u32,
    pub fact_ordinal: u32,
    pub quality_mask: u8,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClassSetSummaryDependencyRow {
    pub ordinal: u32,
    pub callee_procedure_lineage: ClassSetSummaryDigest,
    pub callee_entry_selector_digest: ClassSetSummaryDigest,
    pub expected_output_digest: ClassSetSummaryOutputDigest,
    pub consumed_child_lookup_digest: ClassSetSummaryDigest,
    pub entry: ClassSetSummaryDependencyEntryRow,
    pub source_witnesses: Vec<ClassSetSummaryDigest>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClassSetSummaryDependencyEntryRow {
    Zero,
    Carrier {
        carrier_key: ClassSetSummaryDigest,
        uncertain: bool,
        source_behavior_digest: Option<ClassSetSummaryDigest>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClassSetSummaryReadRow {
    pub ordinal: u32,
    pub key: ReadKey,
}

/// One persisted direct dependency and the summary row that consumed it.
///
/// This is evidence consumed by the flow layer's invalidation coordinator;
/// returning it does not itself mutate, evict, or apply invalidation policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClassSetSummaryDependentRow {
    pub dependent_lookup_digest: ClassSetSummaryDigest,
    pub dependency: ClassSetSummaryDependencyRow,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClassSetSummaryChargeRow {
    pub kind: String,
    pub amount: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClassSetSummaryRow {
    pub header: ClassSetSummaryHeaderRow,
    pub facts: Vec<ClassSetSummaryFactRow>,
    pub exits: Vec<ClassSetSummaryExitRow>,
    pub reached: Vec<ClassSetSummaryReachedRow>,
    pub dependencies: Vec<ClassSetSummaryDependencyRow>,
    pub reads: Vec<ClassSetSummaryReadRow>,
    pub charges: Vec<ClassSetSummaryChargeRow>,
    content_digest: ClassSetSummaryDigest,
}

impl ClassSetSummaryRow {
    pub fn try_new(
        header: ClassSetSummaryHeaderRow,
        mut facts: Vec<ClassSetSummaryFactRow>,
        mut exits: Vec<ClassSetSummaryExitRow>,
        mut reached: Vec<ClassSetSummaryReachedRow>,
        mut dependencies: Vec<ClassSetSummaryDependencyRow>,
        mut reads: Vec<ClassSetSummaryReadRow>,
        mut charges: Vec<ClassSetSummaryChargeRow>,
    ) -> Result<Self> {
        facts.sort_unstable_by_key(|row| row.ordinal);
        exits.sort_unstable_by_key(|row| row.ordinal);
        reached.sort_unstable_by_key(|row| row.ordinal);
        dependencies.sort_unstable_by_key(|row| row.ordinal);
        for dependency in &mut dependencies {
            dependency.source_witnesses.sort_unstable();
            dependency.source_witnesses.dedup();
            match dependency.entry {
                ClassSetSummaryDependencyEntryRow::Zero
                    if !dependency.source_witnesses.is_empty() =>
                {
                    return Err(StoreError::new(
                        "zero class-set dependency has source witnesses",
                    ));
                }
                ClassSetSummaryDependencyEntryRow::Carrier { .. }
                    if dependency.source_witnesses.is_empty() =>
                {
                    return Err(StoreError::new(
                        "carrier class-set dependency has no source witnesses",
                    ));
                }
                ClassSetSummaryDependencyEntryRow::Zero
                | ClassSetSummaryDependencyEntryRow::Carrier { .. } => {}
            }
        }
        reads.sort_unstable_by_key(|row| row.ordinal);
        charges.sort_unstable_by(|left, right| left.kind.cmp(&right.kind));
        require_dense("dependency", dependencies.iter().map(|row| row.ordinal))?;
        require_dense("read", reads.iter().map(|row| row.ordinal))?;
        if header.schema_version == 0 {
            return Err(StoreError::new("class-set summary schema version is zero"));
        }
        if facts.is_empty() || header.entry_fact_ordinal as usize >= facts.len() {
            return Err(StoreError::new("class-set summary entry fact is absent"));
        }
        validate_class_set_summary_relation(&facts, &exits, &reached)?;
        if charges.is_empty() {
            return Err(StoreError::new("class-set summary has no replay charges"));
        }
        let mut dependency_lookups = HashSet::default();
        if dependencies
            .iter()
            .any(|row| !dependency_lookups.insert(row.consumed_child_lookup_digest))
        {
            return Err(StoreError::new(
                "class-set dependencies duplicate a child lookup",
            ));
        }
        let mut read_keys = HashSet::default();
        if reads
            .iter()
            .any(|row| !read_keys.insert(*row.key.canonical_digest().as_bytes()))
        {
            return Err(StoreError::new("class-set reads duplicate a key"));
        }
        if charges.iter().any(|row| row.kind.is_empty())
            || charges.iter().any(|row| row.amount == 0)
            || charges.windows(2).any(|rows| rows[0].kind == rows[1].kind)
        {
            return Err(StoreError::new(
                "class-set charge kind is empty or duplicated",
            ));
        }
        let mut row = Self {
            header,
            facts,
            exits,
            reached,
            dependencies,
            reads,
            charges,
            content_digest: [0; 32],
        };
        row.content_digest = row.canonical_content_digest();
        Ok(row)
    }

    /// Hash every logical stored value except publication time and the digest
    /// itself. Length framing makes this independent of SQLite row encoding.
    pub fn canonical_content_digest(&self) -> ClassSetSummaryDigest {
        self.content_digest_with_reads(
            self.reads
                .iter()
                .map(|row| (row.ordinal, row.key.canonical_digest())),
        )
    }

    fn content_digest_with_reads(
        &self,
        reads: impl ExactSizeIterator<Item = (u32, StableDigest)>,
    ) -> ClassSetSummaryDigest {
        let mut hash = CanonicalDigest::new(b"bifrost-class-set-store-row-v3");
        hash.bytes(&self.header.key.lookup_digest);
        hash.bytes(&self.header.key.procedure_lineage);
        hash.text(&self.header.attachment.rel_path);
        hash.text(&self.header.attachment.blob_oid);
        hash.text(self.header.attachment.language.config_label());
        hash.bytes(&self.header.artifact_public_identity);
        hash.bytes(&self.header.artifact_content_identity);
        hash.u64(u64::from(self.header.schema_version));
        hash.bytes(&self.header.semantics_digest);
        hash.bytes(&self.header.context_digest);
        hash.bytes(&self.header.behavior_read_digest);
        hash.bytes(&self.header.dependency_digest);
        hash.bytes(&self.header.carrier_digest);
        hash.bytes(&self.header.field_slots_digest);
        hash.bytes(&self.header.root_surface_digest);
        hash.bytes(&self.header.direct_calls_digest);
        hash.u64(u64::from(self.header.entry_fact_ordinal));
        hash.text("facts");
        hash.u64(self.facts.len() as u64);
        for row in &self.facts {
            hash.u64(u64::from(row.ordinal));
            match &row.shape {
                ClassSetSummaryFactShapeRow::Zero => hash.tag(0),
                ClassSetSummaryFactShapeRow::Carrier {
                    source,
                    carrier_key,
                    uncertain,
                } => {
                    hash.tag(1);
                    hash.source(source);
                    hash.bytes(carrier_key);
                    hash.tag(u8::from(*uncertain));
                }
                ClassSetSummaryFactShapeRow::Meeting {
                    source,
                    sink_event_key,
                    uncertain,
                } => {
                    hash.tag(2);
                    hash.source(source);
                    hash.bytes(sink_event_key);
                    hash.tag(u8::from(*uncertain));
                }
            }
        }
        hash.text("exits");
        hash.u64(self.exits.len() as u64);
        for row in &self.exits {
            hash.u64(u64::from(row.ordinal));
            hash.tag(match row.kind {
                ClassSetSummaryExitKindRow::Normal => 0,
                ClassSetSummaryExitKindRow::Exceptional => 1,
            });
            hash.u64(u64::from(row.fact_ordinal));
            hash.tag(row.quality_mask);
        }
        hash.text("reached");
        hash.u64(self.reached.len() as u64);
        for row in &self.reached {
            hash.u64(u64::from(row.ordinal));
            hash.u64(u64::from(row.point_id));
            hash.u64(u64::from(row.fact_ordinal));
            hash.tag(row.quality_mask);
        }
        hash.text("dependencies");
        hash.u64(self.dependencies.len() as u64);
        for row in &self.dependencies {
            hash.u64(u64::from(row.ordinal));
            hash.bytes(&row.callee_procedure_lineage);
            hash.bytes(&row.callee_entry_selector_digest);
            hash.bytes(row.expected_output_digest.as_bytes());
            hash.bytes(&row.consumed_child_lookup_digest);
            match &row.entry {
                ClassSetSummaryDependencyEntryRow::Zero => hash.tag(0),
                ClassSetSummaryDependencyEntryRow::Carrier {
                    carrier_key,
                    uncertain,
                    source_behavior_digest,
                } => {
                    hash.tag(1);
                    hash.bytes(carrier_key);
                    hash.tag(u8::from(*uncertain));
                    match source_behavior_digest {
                        Some(digest) => {
                            hash.tag(1);
                            hash.bytes(digest);
                        }
                        None => hash.tag(0),
                    }
                }
            }
            hash.u64(row.source_witnesses.len() as u64);
            for source in &row.source_witnesses {
                hash.bytes(source);
            }
        }
        hash.text("reads");
        hash.u64(reads.len() as u64);
        for (ordinal, digest) in reads {
            hash.u64(u64::from(ordinal));
            hash.bytes(digest.as_bytes());
        }
        hash.text("charges");
        hash.u64(self.charges.len() as u64);
        for row in &self.charges {
            hash.text(&row.kind);
            hash.u64(row.amount);
        }
        hash.finish()
    }

    /// Whether two stored rows constitute the same semantic publication.
    ///
    /// Source-blob, whole-artifact, and common-envelope dependency identities
    /// are provenance: they must be refreshed after an unrelated same-file
    /// edit so liveness and cleanup remain correct, but that refresh does not
    /// publish a new procedure-local relation. Exact dependency rows and the
    /// procedure-local contract retain the evidence reuse validates. Path and
    /// language remain part of this comparison because they participate in
    /// interpreting the row.
    pub fn has_same_semantic_publication(&self, other: &Self) -> bool {
        let ClassSetSummaryRow {
            header,
            facts,
            exits,
            reached,
            dependencies,
            reads,
            charges,
            content_digest: _,
        } = self;
        let ClassSetSummaryRow {
            header: other_header,
            facts: other_facts,
            exits: other_exits,
            reached: other_reached,
            dependencies: other_dependencies,
            reads: other_reads,
            charges: other_charges,
            content_digest: _,
        } = other;
        let ClassSetSummaryHeaderRow {
            key,
            attachment,
            artifact_public_identity: _,
            artifact_content_identity: _,
            schema_version,
            semantics_digest,
            context_digest,
            behavior_read_digest,
            dependency_digest: _,
            carrier_digest,
            field_slots_digest,
            root_surface_digest,
            direct_calls_digest,
            entry_fact_ordinal,
        } = header;
        let ClassSetSummaryHeaderRow {
            key: other_key,
            attachment: other_attachment,
            artifact_public_identity: _,
            artifact_content_identity: _,
            schema_version: other_schema_version,
            semantics_digest: other_semantics_digest,
            context_digest: other_context_digest,
            behavior_read_digest: other_behavior_read_digest,
            dependency_digest: _,
            carrier_digest: other_carrier_digest,
            field_slots_digest: other_field_slots_digest,
            root_surface_digest: other_root_surface_digest,
            direct_calls_digest: other_direct_calls_digest,
            entry_fact_ordinal: other_entry_fact_ordinal,
        } = other_header;
        let ClassSetSummaryAttachment {
            rel_path,
            blob_oid: _,
            parse_variant: _,
            storage_language_key,
            language,
        } = attachment;
        let ClassSetSummaryAttachment {
            rel_path: other_rel_path,
            blob_oid: _,
            parse_variant: _,
            storage_language_key: other_storage_language_key,
            language: other_language,
        } = other_attachment;

        key == other_key
            && rel_path == other_rel_path
            && storage_language_key == other_storage_language_key
            && language == other_language
            && schema_version == other_schema_version
            && semantics_digest == other_semantics_digest
            && context_digest == other_context_digest
            && behavior_read_digest == other_behavior_read_digest
            && carrier_digest == other_carrier_digest
            && field_slots_digest == other_field_slots_digest
            && root_surface_digest == other_root_surface_digest
            && direct_calls_digest == other_direct_calls_digest
            && entry_fact_ordinal == other_entry_fact_ordinal
            && facts == other_facts
            && exits == other_exits
            && reached == other_reached
            && dependencies.len() == other_dependencies.len()
            && dependencies
                .iter()
                .zip(other_dependencies)
                .all(|(dependency, other_dependency)| {
                    let ClassSetSummaryDependencyRow {
                        ordinal,
                        callee_procedure_lineage,
                        callee_entry_selector_digest,
                        expected_output_digest,
                        consumed_child_lookup_digest: _,
                        entry,
                        source_witnesses: _,
                    } = dependency;
                    let ClassSetSummaryDependencyRow {
                        ordinal: other_ordinal,
                        callee_procedure_lineage: other_callee_procedure_lineage,
                        callee_entry_selector_digest: other_callee_entry_selector_digest,
                        expected_output_digest: other_expected_output_digest,
                        consumed_child_lookup_digest: _,
                        entry: other_entry,
                        source_witnesses: _,
                    } = other_dependency;
                    ordinal == other_ordinal
                        && callee_procedure_lineage == other_callee_procedure_lineage
                        && callee_entry_selector_digest == other_callee_entry_selector_digest
                        && expected_output_digest == other_expected_output_digest
                        && entry == other_entry
                })
            && reads == other_reads
            && charges == other_charges
    }

    pub const fn content_digest(&self) -> &ClassSetSummaryDigest {
        &self.content_digest
    }

    /// Hash the canonical relation a caller observes from this complete row.
    ///
    /// Exit and reached ordinals are normalized storage coordinates, not
    /// semantic output. Each relation therefore hashes its referenced fact
    /// shape inline, and the resulting row digests are sorted before the final
    /// digest. This makes the answer independent of fact-table numbering and
    /// relation-row numbering while retaining duplicate rows, qualities, exit
    /// kinds, reached points, and every referenced fact field.
    pub fn output_digest(&self) -> ClassSetSummaryOutputDigest {
        class_set_summary_output_digest(&self.facts, &self.exits, &self.reached)
            .expect("constructed class-set summary relation remains valid")
    }
}

/// Hash the canonical complete, exhaustive relation visible to a caller.
///
/// The three inputs are the normalized store-neutral rows produced by the
/// class-set projection. Their ordinals must each be dense and ordered so a
/// fact reference is unambiguous. Ordinals themselves are excluded from the
/// digest: facts are hashed inline at every exit and reached observation, and
/// those relation-row digests are sorted before aggregation.
pub fn class_set_summary_output_digest(
    facts: &[ClassSetSummaryFactRow],
    exits: &[ClassSetSummaryExitRow],
    reached: &[ClassSetSummaryReachedRow],
) -> Result<ClassSetSummaryOutputDigest> {
    const OUTPUT_DOMAIN: &[u8] = b"bifrost-class-set-summary-output-v2";
    const EXIT_DOMAIN: &[u8] = b"bifrost-class-set-summary-exit-output-v1";
    const REACHED_DOMAIN: &[u8] = b"bifrost-class-set-summary-reached-output-v1";

    validate_class_set_summary_relation(facts, exits, reached)?;

    let mut exit_digests = exits
        .iter()
        .map(|row| {
            let fact = &facts[row.fact_ordinal as usize];
            let mut hash = CanonicalDigest::new(EXIT_DOMAIN);
            hash.tag(match row.kind {
                ClassSetSummaryExitKindRow::Normal => 0,
                ClassSetSummaryExitKindRow::Exceptional => 1,
            });
            hash.fact_shape(&fact.shape);
            hash.tag(row.quality_mask);
            hash.finish()
        })
        .collect::<Vec<_>>();
    exit_digests.sort_unstable();

    let mut reached_digests = reached
        .iter()
        .map(|row| {
            let fact = &facts[row.fact_ordinal as usize];
            let mut hash = CanonicalDigest::new(REACHED_DOMAIN);
            hash.u64(u64::from(row.point_id));
            hash.fact_shape(&fact.shape);
            hash.tag(row.quality_mask);
            hash.finish()
        })
        .collect::<Vec<_>>();
    reached_digests.sort_unstable();

    let mut hash = CanonicalDigest::new(OUTPUT_DOMAIN);
    // Both construction paths admit only complete, exhaustive relations. Keep
    // that represented completeness in the output identity so a future row
    // vocabulary cannot silently compare a weaker answer as equal.
    hash.text("complete");
    hash.text("exhaustive");
    hash.text("exits");
    hash.u64(exit_digests.len() as u64);
    for row in exit_digests {
        hash.bytes(&row);
    }
    hash.text("reached");
    hash.u64(reached_digests.len() as u64);
    for row in reached_digests {
        hash.bytes(&row);
    }
    Ok(ClassSetSummaryOutputDigest(hash.finish()))
}

fn validate_class_set_summary_relation(
    facts: &[ClassSetSummaryFactRow],
    exits: &[ClassSetSummaryExitRow],
    reached: &[ClassSetSummaryReachedRow],
) -> Result<()> {
    require_dense("fact", facts.iter().map(|row| row.ordinal))?;
    require_dense("exit", exits.iter().map(|row| row.ordinal))?;
    require_dense("reached", reached.iter().map(|row| row.ordinal))?;
    if facts.is_empty() {
        return Err(StoreError::new("class-set summary has no fact rows"));
    }
    if exits.is_empty() {
        return Err(StoreError::new("class-set summary has no exit rows"));
    }
    for row in facts {
        match &row.shape {
            ClassSetSummaryFactShapeRow::Zero => {}
            ClassSetSummaryFactShapeRow::Carrier {
                source,
                carrier_key,
                ..
            } => {
                require_flow_source(source)?;
                if carrier_key.len() != 32 {
                    return Err(StoreError::new("class-set carrier key is not 32 bytes"));
                }
            }
            ClassSetSummaryFactShapeRow::Meeting {
                source,
                sink_event_key,
                ..
            } => {
                require_flow_source(source)?;
                if sink_event_key.len() != 32 {
                    return Err(StoreError::new("class-set sink event key is not 32 bytes"));
                }
            }
        }
    }
    for fact in exits
        .iter()
        .map(|row| row.fact_ordinal)
        .chain(reached.iter().map(|row| row.fact_ordinal))
    {
        if fact as usize >= facts.len() {
            return Err(StoreError::new(format!(
                "class-set relation references absent fact {fact}"
            )));
        }
    }
    if exits
        .iter()
        .any(|row| !matches!(row.quality_mask, 1 | 2 | 4 | 6 | 8))
        || reached
            .iter()
            .any(|row| !matches!(row.quality_mask, 1 | 2 | 4 | 6 | 8))
    {
        return Err(StoreError::new(
            "class-set relation has an invalid quality mask",
        ));
    }
    Ok(())
}

fn require_dense(name: &str, ordinals: impl Iterator<Item = u32>) -> Result<()> {
    for (expected, actual) in ordinals.enumerate() {
        if usize::try_from(actual).ok() != Some(expected) {
            return Err(StoreError::new(format!(
                "class-set {name} ordinal {actual} is not dense at {expected}"
            )));
        }
    }
    Ok(())
}

fn require_flow_source(source: &ClassSetSummaryFactSourceRow) -> Result<()> {
    match source {
        ClassSetSummaryFactSourceRow::None => {
            Err(StoreError::new("nonzero class-set fact has no source"))
        }
        ClassSetSummaryFactSourceRow::Entry => Ok(()),
        ClassSetSummaryFactSourceRow::Event(key) if key.len() != 32 => Err(StoreError::new(
            "class-set source event key is not 32 bytes",
        )),
        ClassSetSummaryFactSourceRow::Event(_) => Ok(()),
    }
}

struct CanonicalDigest(Sha256);
impl CanonicalDigest {
    fn new(domain: &[u8]) -> Self {
        Self(super::new_sha256_with_length_prefixed_domain(domain))
    }
    fn bytes(&mut self, bytes: &[u8]) {
        super::update_sha256_with_length_prefix(&mut self.0, bytes);
    }
    fn text(&mut self, text: &str) {
        super::update_sha256_with_length_prefixed_text(&mut self.0, text);
    }
    fn tag(&mut self, value: u8) {
        super::update_sha256_with_length_prefixed_byte(&mut self.0, value);
    }
    fn u64(&mut self, value: u64) {
        super::update_sha256_with_length_prefixed_u64(&mut self.0, value);
    }
    fn source(&mut self, source: &ClassSetSummaryFactSourceRow) {
        match source {
            ClassSetSummaryFactSourceRow::None => self.tag(0),
            ClassSetSummaryFactSourceRow::Entry => self.tag(1),
            ClassSetSummaryFactSourceRow::Event(key) => {
                self.tag(2);
                self.bytes(key);
            }
        }
    }
    fn fact_shape(&mut self, shape: &ClassSetSummaryFactShapeRow) {
        match shape {
            ClassSetSummaryFactShapeRow::Zero => self.tag(0),
            ClassSetSummaryFactShapeRow::Carrier {
                source,
                carrier_key,
                uncertain,
            } => {
                self.tag(1);
                self.source(source);
                self.bytes(carrier_key);
                self.tag(u8::from(*uncertain));
            }
            ClassSetSummaryFactShapeRow::Meeting {
                source,
                sink_event_key,
                uncertain,
            } => {
                self.tag(2);
                self.source(source);
                self.bytes(sink_event_key);
                self.tag(u8::from(*uncertain));
            }
        }
    }
    fn finish(self) -> [u8; 32] {
        brokk_bifrost_core::analyzer::canonical_hash::finish_sha256(self.0)
    }
}

pub(crate) static CLASS_SET_SUMMARY_LOOKUP_SQL: LazyLock<String> = LazyLock::new(|| {
    format!(
        "SELECT summaries.summary_id, summaries.procedure_lineage,
            summaries.owner_rel_path, blobs.blob_oid, blobs.lang, summaries.lang,
            artifact_public_identity, artifact_content_identity, schema_version,
            semantics_digest, context_digest, behavior_read_digest, dependency_digest,
            carrier_digest, field_slots_digest, root_surface_digest, direct_calls_digest,
            entry_fact_ordinal, fact_count, exit_count,
            reached_count, dependency_count, read_count, charge_count, output_digest,
            content_digest, blobs.parse_variant
     FROM class_set_summaries AS summaries
     JOIN blobs ON blobs.id = summaries.owner_blob_id
     JOIN blob_meta AS meta ON meta.blob_id = blobs.id
     WHERE summaries.lookup_digest = ?1
       AND {PARSED_BLOB_COMPLETE_CONDITION}"
    )
});

pub(crate) static CLASS_SET_SUMMARY_PROCEDURE_SQL: LazyLock<String> = LazyLock::new(|| {
    format!(
        "SELECT 1
     FROM class_set_summaries AS summaries
     JOIN blobs ON blobs.id = summaries.owner_blob_id
     JOIN blob_meta AS meta ON meta.blob_id = blobs.id
     WHERE summaries.procedure_lineage = ?1
       AND blobs.lang = ?2
       AND {PARSED_BLOB_COMPLETE_CONDITION}
     LIMIT 1"
    )
});
pub(crate) static CLASS_SET_SUMMARY_FAMILY_SQL: LazyLock<String> = LazyLock::new(|| {
    format!(
        "SELECT summaries.lookup_digest, entry_facts.fact_kind = 'zero'
         FROM class_set_summaries AS summaries
         JOIN blobs ON blobs.id=summaries.owner_blob_id
         JOIN blob_meta AS meta ON meta.blob_id=blobs.id
         JOIN class_set_summary_facts AS entry_facts
           ON entry_facts.summary_id=summaries.summary_id
          AND entry_facts.fact_ordinal=summaries.entry_fact_ordinal
         WHERE summaries.procedure_lineage=?1 AND summaries.owner_rel_path=?2
           AND summaries.lang=?3 AND blobs.lang=?4 AND summaries.schema_version=?5
           AND summaries.semantics_digest=?6 AND summaries.context_digest=?7
           AND summaries.behavior_read_digest=?8 AND summaries.carrier_digest=?9
           AND summaries.field_slots_digest=?10 AND summaries.root_surface_digest=?11
           AND {PARSED_BLOB_COMPLETE_CONDITION}
         ORDER BY summaries.lookup_digest LIMIT ?12"
    )
});
pub(crate) const FACTS_SQL: &str = "SELECT fact_ordinal,fact_kind,source_kind,source_event_key,
        carrier_key,sink_event_key,uncertain
     FROM class_set_summary_facts WHERE summary_id=?1 ORDER BY fact_ordinal";
pub(crate) const EXITS_SQL: &str = "SELECT exit_ordinal,exit_kind,fact_ordinal,quality_mask
     FROM class_set_summary_exits WHERE summary_id=?1 ORDER BY exit_ordinal";
pub(crate) const REACHED_SQL: &str = "SELECT reached_ordinal,point_id,fact_ordinal,quality_mask
     FROM class_set_summary_reached WHERE summary_id=?1 ORDER BY reached_ordinal";
pub(crate) static CLASS_SET_SUMMARY_DEPENDENTS_BY_LOOKUP_SQL: LazyLock<String> =
    LazyLock::new(|| dependent_summary_sql("dependencies.consumed_child_lookup_digest = ?1"));
pub(crate) static CLASS_SET_SUMMARY_DEPENDENTS_BY_LINEAGE_ENTRY_SQL: LazyLock<String> =
    LazyLock::new(|| {
        dependent_summary_sql(
            "dependencies.callee_procedure_lineage = ?1
             AND dependencies.callee_entry_selector_digest = ?2",
        )
    });
pub(crate) static CLASS_SET_SUMMARY_DEPENDENTS_BY_READ_SQL: LazyLock<String> =
    LazyLock::new(|| {
        format!(
            "SELECT summaries.lookup_digest
         FROM class_set_summary_reads AS reads
         JOIN class_set_summaries AS summaries ON summaries.summary_id = reads.summary_id
         JOIN blobs ON blobs.id = summaries.owner_blob_id
         JOIN blob_meta AS meta ON meta.blob_id = blobs.id
         WHERE reads.key_digest = ?1
           AND {PARSED_BLOB_COMPLETE_CONDITION}
         ORDER BY summaries.lookup_digest"
        )
    });

fn dependent_summary_sql(predicate: &str) -> String {
    format!(
        "SELECT summaries.lookup_digest, dependencies.dependency_ordinal,
            dependencies.callee_procedure_lineage,
            dependencies.callee_entry_selector_digest,
            dependencies.expected_output_digest,
            dependencies.consumed_child_lookup_digest,
            dependencies.entry_kind, dependencies.entry_carrier_key,
            dependencies.entry_uncertain,
            dependencies.entry_source_behavior_digest,
            dependencies.entry_source_count,
            sources.source_ordinal, sources.source_event_digest
         FROM class_set_summary_dependencies AS dependencies
         LEFT JOIN class_set_summary_dependency_sources AS sources
           ON sources.summary_id = dependencies.summary_id
          AND sources.dependency_ordinal = dependencies.dependency_ordinal
         JOIN class_set_summaries AS summaries
           ON summaries.summary_id = dependencies.summary_id
         JOIN blobs ON blobs.id = summaries.owner_blob_id
         JOIN blob_meta AS meta ON meta.blob_id = blobs.id
         WHERE {predicate}
           AND {PARSED_BLOB_COMPLETE_CONDITION}
         ORDER BY summaries.lookup_digest, dependencies.dependency_ordinal,
            sources.source_ordinal"
    )
}

pub(crate) const DEPENDENCIES_SQL: &str = "SELECT dependency_ordinal,callee_procedure_lineage,
        callee_entry_selector_digest,expected_output_digest,consumed_child_lookup_digest,
        entry_kind,entry_carrier_key,entry_uncertain,entry_source_behavior_digest,
        entry_source_count
     FROM class_set_summary_dependencies WHERE summary_id=?1 ORDER BY dependency_ordinal";
pub(crate) const DEPENDENCY_SOURCES_SQL: &str =
    "SELECT dependency_ordinal,source_ordinal,source_event_digest
     FROM class_set_summary_dependency_sources
     WHERE summary_id=?1 ORDER BY dependency_ordinal,source_ordinal";
pub(crate) const READS_SQL: &str =
    "SELECT key_digest,kind,family,languages,rel_path,name,index_key,
        blob_oid,subject,start_byte,end_byte,digest,site_ordinal,decl_kind,decl_signature,workspace_fact_family,fact_member,json(fact_names),NULL AS copy_owning_unit,NULL AS copy_target_unit,NULL AS copy_module_path,NULL AS copy_target_identity_digest,NULL AS copy_census_version,NULL AS copy_config_digest,NULL AS copy_producer_digest,parse_variant_kind,parse_variant_digest,structural_role,structural_keyword,selected_receiver_question, selected_resolution_epoch, selected_application_digest, selected_receiver_digest, selected_transfer_rule_digest,selected_reference_digest,read_ordinal,drop_owning_unit,drop_module_path,drop_identity_digest,drop_config_digest,drop_proof_version
     FROM class_set_summary_reads WHERE summary_id=?1 ORDER BY read_ordinal";
pub(crate) const CHARGES_SQL: &str = "SELECT charge_kind,amount
     FROM class_set_summary_charges WHERE summary_id=?1 ORDER BY charge_kind";

impl AnalyzerStore {
    #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
    pub fn contains_class_set_summary_procedure(
        &self,
        identity: ClassSetSummaryDigest,
        storage_language_key: &crate::analyzer::semantic::StorageLanguageKey,
    ) -> Result<bool> {
        let conn = self.read_conn()?;
        Ok(conn
            .query_row(
                CLASS_SET_SUMMARY_PROCEDURE_SQL.as_str(),
                params![identity.as_slice(), storage_language_key.as_str()],
                |_| Ok(()),
            )
            .optional()?
            .is_some())
    }

    pub fn publish_class_set_summary(
        &self,
        summary: ClassSetSummaryRow,
        cancellation: &CancellationToken,
    ) -> Result<bool> {
        validate_summary_for_publication(&summary, cancellation)?;
        self.conn.execute({
            let cancellation = cancellation.clone();
            move |conn| {
                let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
                ensure_not_cancelled(&cancellation)?;
                let lang = summary.header.attachment.language.config_label();
                let blob_id = live_owner_blob_id(&tx, &summary)?;
                validate_root_surface(&tx, &summary)?;
                if let Some(existing) =
                    load_summary_for_digest(&tx, summary.header.key.lookup_digest)?
                {
                    if existing == summary {
                        tx.commit()?;
                        return Ok(false);
                    }
                    return Err(StoreError::new(
                        "class-set summary lookup digest names different content",
                    ));
                }
                // A prior language generation or an incomplete parse can leave
                // an intentionally hidden header behind. It is not reusable and
                // must not block publication under the unique lookup identity.
                tx.execute(
                    "DELETE FROM class_set_summaries WHERE lookup_digest = ?1",
                    params![summary.header.key.lookup_digest.as_slice()],
                )?;
                insert_summary(&tx, &summary, blob_id, lang, &cancellation)?;
                ensure_not_cancelled(&cancellation)?;
                tx.commit()?;
                Ok(true)
            }
        })
    }

    /// Atomically replace one current owner-local lookup after checking its
    /// complete stored content.
    ///
    /// A retry whose desired row is already current is an idempotent no-op even
    /// if it still carries the predecessor's digest. Any other stale expected
    /// digest is rejected before the old header and its children are deleted.
    pub fn replace_class_set_summary(
        &self,
        expected_current_content_digest: ClassSetSummaryDigest,
        summary: ClassSetSummaryRow,
        cancellation: &CancellationToken,
    ) -> Result<bool> {
        validate_summary_for_publication(&summary, cancellation)?;
        self.conn.execute({
            let cancellation = cancellation.clone();
            move |conn| {
                let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
                ensure_not_cancelled(&cancellation)?;
                let lang = summary.header.attachment.language.config_label();
                let blob_id = live_owner_blob_id(&tx, &summary)?;
                validate_root_surface(&tx, &summary)?;
                let Some(current) = load_summary_for_digest(&tx, summary.header.key.lookup_digest)?
                else {
                    return Err(StoreError::new(
                        "class-set summary replacement has no current row",
                    ));
                };
                if current == summary {
                    tx.commit()?;
                    return Ok(false);
                }
                if current.content_digest != expected_current_content_digest {
                    return Err(StoreError::new(
                        "class-set summary replacement expected a stale current row",
                    ));
                }
                ensure_not_cancelled(&cancellation)?;
                let deleted = tx.execute(
                    "DELETE FROM class_set_summaries
                     WHERE lookup_digest = ?1 AND content_digest = ?2",
                    params![
                        summary.header.key.lookup_digest.as_slice(),
                        expected_current_content_digest.as_slice()
                    ],
                )?;
                if deleted != 1 {
                    return Err(StoreError::new(
                        "class-set summary replacement lost its current row",
                    ));
                }
                ensure_not_cancelled(&cancellation)?;
                insert_summary(&tx, &summary, blob_id, lang, &cancellation)?;
                ensure_not_cancelled(&cancellation)?;
                tx.commit()?;
                Ok(true)
            }
        })
    }

    #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
    pub fn class_set_summary_for_digest(
        &self,
        lookup_digest: ClassSetSummaryDigest,
    ) -> Result<Option<ClassSetSummaryRow>> {
        let mut conn = self.read_conn()?;
        let tx = conn.transaction()?;
        let summary = load_summary_for_digest(&tx, lookup_digest)?;
        tx.commit()?;
        Ok(summary)
    }

    /// Return a complete bounded compatible family. `None` reports that the
    /// family exceeded `max_rows`; a truncated prefix is never exposed.
    #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
    pub fn class_set_summary_family_lookups(
        &self,
        key: &ClassSetSummaryFamilyKey,
        max_rows: usize,
    ) -> Result<Option<Vec<ClassSetSummaryFamilyLookupRow>>> {
        let limit = i64::try_from(max_rows.saturating_add(1))
            .map_err(|_| StoreError::new("class-set summary family limit exceeds i64"))?;
        let conn = self.read_conn()?;
        let mut statement = conn.prepare_cached(CLASS_SET_SUMMARY_FAMILY_SQL.as_str())?;
        let rows = statement.query_map(
            params![
                key.procedure_lineage.as_slice(),
                &key.owner_rel_path,
                key.language.config_label(),
                key.owner_storage_language_key.as_str(),
                key.schema_version,
                key.semantics_digest.as_slice(),
                key.context_digest.as_slice(),
                key.behavior_read_digest.as_slice(),
                key.carrier_digest.as_slice(),
                key.field_slots_digest.as_slice(),
                key.root_surface_digest.as_slice(),
                limit,
            ],
            |row| Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, bool>(1)?)),
        )?;
        let lookups = rows
            .map(|row| {
                let (lookup_digest, zero_entry) = row?;
                Ok(ClassSetSummaryFamilyLookupRow {
                    lookup_digest: digest(lookup_digest, "class-set family lookup")?,
                    zero_entry,
                })
            })
            .collect::<Result<Vec<_>>>()?;
        if lookups.len() > max_rows {
            Ok(None)
        } else {
            Ok(Some(lookups))
        }
    }

    #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
    pub fn class_set_summary_dependents_of_lookup(
        &self,
        lookup_digest: ClassSetSummaryDigest,
    ) -> Result<Vec<ClassSetSummaryDependentRow>> {
        let conn = self.read_conn()?;
        load_dependents(
            &conn,
            CLASS_SET_SUMMARY_DEPENDENTS_BY_LOOKUP_SQL.as_str(),
            params![lookup_digest.as_slice()],
        )
    }

    #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
    pub fn class_set_summary_dependents_of_lineage_entry(
        &self,
        procedure_lineage: ClassSetSummaryDigest,
        entry_selector_digest: ClassSetSummaryDigest,
    ) -> Result<Vec<ClassSetSummaryDependentRow>> {
        let conn = self.read_conn()?;
        load_dependents(
            &conn,
            CLASS_SET_SUMMARY_DEPENDENTS_BY_LINEAGE_ENTRY_SQL.as_str(),
            params![
                procedure_lineage.as_slice(),
                entry_selector_digest.as_slice()
            ],
        )
    }

    #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
    pub fn class_set_summary_dependents_of_read(
        &self,
        read: &ReadKey,
    ) -> Result<Vec<ClassSetSummaryDigest>> {
        let conn = self.read_conn()?;
        let mut statement =
            conn.prepare_cached(CLASS_SET_SUMMARY_DEPENDENTS_BY_READ_SQL.as_str())?;
        let rows = statement.query_map(
            params![read.canonical_digest().as_bytes().as_slice()],
            |row| row.get::<_, Vec<u8>>(0),
        )?;
        rows.map(|row| digest(row?, "read dependent lookup"))
            .collect()
    }
}

fn load_summary_for_digest(
    conn: &rusqlite::Connection,
    lookup_digest: ClassSetSummaryDigest,
) -> Result<Option<ClassSetSummaryRow>> {
    let raw = conn
        .query_row(
            CLASS_SET_SUMMARY_LOOKUP_SQL.as_str(),
            params![lookup_digest.as_slice()],
            |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, Vec<u8>>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, String>(4)?,
                    row.get::<_, String>(5)?,
                    row.get::<_, Vec<u8>>(6)?,
                    row.get::<_, Vec<u8>>(7)?,
                    row.get::<_, u32>(8)?,
                    row.get::<_, Vec<u8>>(9)?,
                    row.get::<_, Vec<u8>>(10)?,
                    row.get::<_, Vec<u8>>(11)?,
                    row.get::<_, Vec<u8>>(12)?,
                    row.get::<_, Vec<u8>>(13)?,
                    row.get::<_, Vec<u8>>(14)?,
                    row.get::<_, Vec<u8>>(15)?,
                    row.get::<_, Vec<u8>>(16)?,
                    row.get::<_, u32>(17)?,
                    row.get::<_, usize>(18)?,
                    row.get::<_, usize>(19)?,
                    row.get::<_, usize>(20)?,
                    row.get::<_, usize>(21)?,
                    row.get::<_, usize>(22)?,
                    row.get::<_, usize>(23)?,
                    row.get::<_, Vec<u8>>(24)?,
                    row.get::<_, Vec<u8>>(25)?,
                    row.get::<_, ParseVariant>(26)?,
                ))
            },
        )
        .optional()?;
    let Some(raw) = raw else {
        return Ok(None);
    };
    match load_summary(conn, lookup_digest, raw) {
        Ok(summary) => Ok(Some(summary)),
        Err(error) if error.is_unsupported_read_key() => Ok(None),
        Err(error) => Err(error),
    }
}

fn validate_summary_for_publication(
    summary: &ClassSetSummaryRow,
    cancellation: &CancellationToken,
) -> Result<()> {
    if summary.content_digest != summary.canonical_content_digest() {
        return Err(StoreError::new(
            "class-set summary changed after canonical construction",
        ));
    }
    ensure_not_cancelled(cancellation)
}

fn live_owner_blob_id(conn: &rusqlite::Connection, summary: &ClassSetSummaryRow) -> Result<i64> {
    let storage_language_key = &summary.header.attachment.storage_language_key;
    super::live_class_set_owner_blob_id(
        conn,
        &super::BlobKey {
            oid: git2::Oid::from_str(&summary.header.attachment.blob_oid)?,
            lang: storage_language_key.as_str().to_owned(),
            variant: summary.header.attachment.parse_variant,
        },
    )?
    .ok_or_else(|| {
        StoreError::new(format!(
            "class-set summary owner blob {}/{} is absent",
            summary.header.attachment.blob_oid,
            storage_language_key.as_str()
        ))
    })
}

fn validate_root_surface(conn: &rusqlite::Connection, summary: &ClassSetSummaryRow) -> Result<()> {
    let header = &summary.header;
    let stored = conn
        .query_row(
            &format!(
                "SELECT surfaces.procedure_lineage,surfaces.owner_rel_path,blobs.lang,surfaces.lang,
                        surfaces.schema_version,surfaces.behavior_read_digest,
                        surfaces.carrier_semantics_digest,surfaces.direct_calls_digest
                 FROM class_set_procedure_surfaces AS surfaces
                 JOIN blobs ON blobs.id=surfaces.owner_blob_id
                 JOIN blob_meta AS meta ON meta.blob_id=blobs.id
                 WHERE surfaces.surface_digest=?1 AND {PARSED_BLOB_COMPLETE_CONDITION}"
            ),
            params![header.root_surface_digest.as_slice()],
            |row| {
                Ok((
                    row.get::<_, Vec<u8>>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, u32>(4)?,
                    row.get::<_, Vec<u8>>(5)?,
                    row.get::<_, Vec<u8>>(6)?,
                    row.get::<_, Vec<u8>>(7)?,
                ))
            },
        )
        .optional()?;
    let Some((lineage, path, storage_language, language, schema, behavior, carrier, direct_calls)) =
        stored
    else {
        return Err(StoreError::new("class-set summary root surface is absent"));
    };
    if digest(lineage, "root surface lineage")? != header.key.procedure_lineage
        || path != header.attachment.rel_path
        || storage_language != header.attachment.storage_language_key.as_str()
        || language != header.attachment.language.config_label()
        || schema != header.schema_version
        || digest(behavior, "root surface behavior")? != header.behavior_read_digest
        || digest(carrier, "root surface carrier semantics")? != header.carrier_digest
        || digest(direct_calls, "root surface direct calls")? != header.direct_calls_digest
    {
        return Err(StoreError::new(
            "class-set summary root surface is incompatible with its header",
        ));
    }
    Ok(())
}

fn ensure_not_cancelled(cancellation: &CancellationToken) -> Result<()> {
    super::ensure_store_not_cancelled(cancellation, "class-set summary publication cancelled")
}

fn digest(bytes: Vec<u8>, field: &str) -> Result<[u8; 32]> {
    super::checked_fixed_digest(bytes)
        .map_err(|length| StoreError::new(format!("class-set summary {field} has {length} bytes")))
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct StoredDependency {
    ordinal: u32,
    lineage: Vec<u8>,
    entry_selector: Vec<u8>,
    output: Vec<u8>,
    lookup: Vec<u8>,
    entry_kind: String,
    entry_carrier: Option<Vec<u8>>,
    entry_uncertain: bool,
    entry_behavior: Option<Vec<u8>>,
    source_count: usize,
}

impl StoredDependency {
    fn from_row(row: &rusqlite::Row<'_>, offset: usize) -> rusqlite::Result<Self> {
        Ok(Self {
            ordinal: row.get(offset)?,
            lineage: row.get(offset + 1)?,
            entry_selector: row.get(offset + 2)?,
            output: row.get(offset + 3)?,
            lookup: row.get(offset + 4)?,
            entry_kind: row.get(offset + 5)?,
            entry_carrier: row.get(offset + 6)?,
            entry_uncertain: row.get(offset + 7)?,
            entry_behavior: row.get(offset + 8)?,
            source_count: row.get(offset + 9)?,
        })
    }

    fn finish(
        self,
        sources: Vec<(u32, ClassSetSummaryDigest)>,
    ) -> Result<ClassSetSummaryDependencyRow> {
        require_dense(
            "dependency source",
            sources.iter().map(|(ordinal, _)| *ordinal),
        )?;
        if sources.len() != self.source_count {
            return Err(StoreError::corrupt(
                "class-set dependency source count does not match its rows",
            ));
        }
        let entry = dependency_entry(
            self.entry_kind,
            self.entry_carrier,
            self.entry_uncertain,
            self.entry_behavior,
        )?;
        if matches!(entry, ClassSetSummaryDependencyEntryRow::Zero) != sources.is_empty() {
            return Err(StoreError::corrupt(
                "class-set dependency entry and source witnesses disagree",
            ));
        }
        Ok(ClassSetSummaryDependencyRow {
            ordinal: self.ordinal,
            callee_procedure_lineage: digest(self.lineage, "dependency lineage")?,
            callee_entry_selector_digest: digest(self.entry_selector, "dependency entry selector")?,
            expected_output_digest: ClassSetSummaryOutputDigest::new(digest(
                self.output,
                "dependency output",
            )?),
            consumed_child_lookup_digest: digest(self.lookup, "dependency lookup")?,
            entry,
            source_witnesses: sources.into_iter().map(|(_, source)| source).collect(),
        })
    }
}

fn dependency_source(
    ordinal: Option<u32>,
    source: Option<Vec<u8>>,
) -> Result<Option<(u32, ClassSetSummaryDigest)>> {
    match (ordinal, source) {
        (None, None) => Ok(None),
        (Some(ordinal), Some(source)) => Ok(Some((
            ordinal,
            digest(source, "dependency source witness")?,
        ))),
        _ => Err(StoreError::new(
            "class-set dependency source row has an invalid shape",
        )),
    }
}

fn load_dependents(
    conn: &rusqlite::Connection,
    sql: &str,
    parameters: impl rusqlite::Params,
) -> Result<Vec<ClassSetSummaryDependentRow>> {
    let mut statement = conn.prepare_cached(sql)?;
    let rows = statement.query_map(parameters, |row| {
        Ok((
            row.get::<_, Vec<u8>>(0)?,
            StoredDependency::from_row(row, 1)?,
            row.get::<_, Option<u32>>(11)?,
            row.get::<_, Option<Vec<u8>>>(12)?,
        ))
    })?;
    let raw = rows.collect::<std::result::Result<Vec<_>, _>>()?;
    drop(statement);
    let mut dependents = Vec::new();
    let mut current = None::<(Vec<u8>, StoredDependency, Vec<_>)>;
    for (dependent, dependency, source_ordinal, source) in raw {
        let source = dependency_source(source_ordinal, source)?;
        if current
            .as_ref()
            .is_some_and(|(current_dependent, current_dependency, _)| {
                current_dependent != &dependent || current_dependency != &dependency
            })
        {
            let (dependent, dependency, sources) = current.take().expect("a row was grouped");
            dependents.push(ClassSetSummaryDependentRow {
                dependent_lookup_digest: digest(dependent, "dependent lookup")?,
                dependency: dependency.finish(sources)?,
            });
        }
        let (_, _, sources) = current.get_or_insert((dependent, dependency, Vec::new()));
        if let Some(source) = source {
            sources.push(source);
        }
    }
    if let Some((dependent, dependency, sources)) = current {
        dependents.push(ClassSetSummaryDependentRow {
            dependent_lookup_digest: digest(dependent, "dependent lookup")?,
            dependency: dependency.finish(sources)?,
        });
    }
    Ok(dependents)
}

fn insert_summary(
    conn: &rusqlite::Connection,
    summary: &ClassSetSummaryRow,
    blob_id: i64,
    lang: &str,
    cancellation: &CancellationToken,
) -> Result<()> {
    let h = &summary.header;
    let output_digest = summary.output_digest();
    ensure_not_cancelled(cancellation)?;
    conn.execute(
        "INSERT INTO class_set_summaries(
           lookup_digest,procedure_lineage,owner_rel_path,owner_blob_id,lang,
           artifact_public_identity,artifact_content_identity,schema_version,
           semantics_digest,context_digest,behavior_read_digest,dependency_digest,
           carrier_digest,field_slots_digest,root_surface_digest,direct_calls_digest,entry_fact_ordinal,
           fact_count,exit_count,reached_count,dependency_count,read_count,charge_count,
           completion,budget_mode,output_digest,content_digest,published_at
         ) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,
                  ?18,?19,?20,?21,?22,?23,'complete','exhaustive',?24,?25,unixepoch())",
        params![
            h.key.lookup_digest.as_slice(), h.key.procedure_lineage.as_slice(),
            &h.attachment.rel_path, blob_id, lang, h.artifact_public_identity.as_slice(),
            h.artifact_content_identity.as_slice(), h.schema_version,
            h.semantics_digest.as_slice(), h.context_digest.as_slice(),
            h.behavior_read_digest.as_slice(), h.dependency_digest.as_slice(),
            h.carrier_digest.as_slice(), h.field_slots_digest.as_slice(),
            h.root_surface_digest.as_slice(), h.direct_calls_digest.as_slice(),
            h.entry_fact_ordinal, summary.facts.len(),
            summary.exits.len(), summary.reached.len(), summary.dependencies.len(),
            summary.reads.len(), summary.charges.len(), output_digest.as_bytes().as_slice(),
            summary.content_digest.as_slice(),
        ],
    )?;
    let id = conn.last_insert_rowid();
    for row in &summary.facts {
        ensure_not_cancelled(cancellation)?;
        let (kind, source_kind, source_key, carrier, sink, uncertain) = fact_columns(&row.shape);
        conn.execute("INSERT INTO class_set_summary_facts(summary_id,fact_ordinal,fact_kind,source_kind,source_event_key,carrier_key,sink_event_key,uncertain) VALUES(?1,?2,?3,?4,?5,?6,?7,?8)", params![id,row.ordinal,kind,source_kind,source_key,carrier,sink,uncertain])?;
    }
    for row in &summary.exits {
        ensure_not_cancelled(cancellation)?;
        conn.execute(
            "INSERT INTO class_set_summary_exits VALUES(?1,?2,?3,?4,?5)",
            params![
                id,
                row.ordinal,
                match row.kind {
                    ClassSetSummaryExitKindRow::Normal => "normal",
                    ClassSetSummaryExitKindRow::Exceptional => "exceptional",
                },
                row.fact_ordinal,
                row.quality_mask
            ],
        )?;
    }
    for row in &summary.reached {
        ensure_not_cancelled(cancellation)?;
        conn.execute(
            "INSERT INTO class_set_summary_reached VALUES(?1,?2,?3,?4,?5)",
            params![
                id,
                row.ordinal,
                row.point_id,
                row.fact_ordinal,
                row.quality_mask
            ],
        )?;
    }
    for row in &summary.dependencies {
        ensure_not_cancelled(cancellation)?;
        let (entry_kind, entry_carrier, entry_uncertain, entry_behavior) = match &row.entry {
            ClassSetSummaryDependencyEntryRow::Zero => ("zero", None, false, None),
            ClassSetSummaryDependencyEntryRow::Carrier {
                carrier_key,
                uncertain,
                source_behavior_digest,
            } => (
                "carrier",
                Some(carrier_key.as_slice()),
                *uncertain,
                source_behavior_digest.as_ref().map(<[u8; 32]>::as_slice),
            ),
        };
        conn.execute(
            "INSERT INTO class_set_summary_dependencies VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11)",
            params![
                id,
                row.ordinal,
                row.callee_procedure_lineage.as_slice(),
                row.callee_entry_selector_digest.as_slice(),
                row.expected_output_digest.as_bytes().as_slice(),
                row.consumed_child_lookup_digest.as_slice(),
                entry_kind,
                entry_carrier,
                entry_uncertain,
                entry_behavior,
                row.source_witnesses.len(),
            ],
        )?;
        for (source_ordinal, source) in row.source_witnesses.iter().enumerate() {
            ensure_not_cancelled(cancellation)?;
            conn.execute(
                "INSERT INTO class_set_summary_dependency_sources VALUES(?1,?2,?3,?4)",
                params![id, row.ordinal, source_ordinal, source.as_slice()],
            )?;
        }
    }
    for row in &summary.reads {
        ensure_not_cancelled(cancellation)?;
        let columns = ReadKeyColumns::of(&row.key)?;
        conn.execute(
            "INSERT INTO class_set_summary_reads(
                summary_id,read_ordinal,key_digest,kind,family,languages,rel_path,name,
                index_key,blob_oid,subject,start_byte,end_byte,digest,site_ordinal,decl_kind,decl_signature,workspace_fact_family,fact_member,fact_names,parse_variant_kind,parse_variant_digest,structural_role,structural_keyword,selected_receiver_question, selected_resolution_epoch, selected_application_digest, selected_receiver_digest, selected_transfer_rule_digest, selected_reference_digest,drop_owning_unit,drop_module_path,drop_identity_digest,drop_config_digest,drop_proof_version
             ) VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, jsonb(?20), ?21, ?22, ?23, ?24, ?25, ?26, ?27, ?28, ?29, ?30, ?31, ?32, ?33, ?34, ?35)",
            params![
                id,
                row.ordinal,
                columns.key_digest.as_slice(),
                columns.kind,
                columns.family,
                columns.languages,
                columns.rel_path,
                columns.name,
                columns.index_key,
                columns.blob_oid,
                columns.subject,
                columns.start_byte,
                columns.end_byte,
                columns.digest,
                columns.site_ordinal,
                columns.decl_kind,
                columns.decl_signature,
                columns.workspace_fact_family,
            columns.fact_member,
            columns.fact_names,
            columns.parse_variant_kind,
            columns.parse_variant_digest,
            columns.structural_role,
            columns.structural_keyword,
            columns.selected_receiver_question,
            columns.selected_resolution_epoch,
            columns.selected_application_digest,
            columns.selected_receiver_digest,
            columns.selected_transfer_rule_digest,
            columns.selected_reference_digest,
            columns.drop_owning_unit,
            columns.drop_module_path,
            columns.drop_identity_digest,
            columns.drop_config_digest,
            columns.drop_proof_version,

            ],
        )?;
    }
    for row in &summary.charges {
        ensure_not_cancelled(cancellation)?;
        let amount = i64::try_from(row.amount)
            .map_err(|_| StoreError::new("class-set replay charge exceeds SQLite INTEGER"))?;
        conn.execute(
            "INSERT INTO class_set_summary_charges VALUES(?1,?2,?3)",
            params![id, &row.kind, amount],
        )?;
    }
    Ok(())
}

type FactColumns<'a> = (
    &'static str,
    &'static str,
    Option<&'a [u8]>,
    Option<&'a [u8]>,
    Option<&'a [u8]>,
    bool,
);
fn fact_columns(shape: &ClassSetSummaryFactShapeRow) -> FactColumns<'_> {
    match shape {
        ClassSetSummaryFactShapeRow::Zero => ("zero", "none", None, None, None, false),
        ClassSetSummaryFactShapeRow::Carrier {
            source: s,
            carrier_key,
            uncertain,
        } => {
            let (kind, key) = source_columns(s);
            ("carrier", kind, key, Some(carrier_key), None, *uncertain)
        }
        ClassSetSummaryFactShapeRow::Meeting {
            source: s,
            sink_event_key,
            uncertain,
        } => {
            let (kind, key) = source_columns(s);
            ("meeting", kind, key, None, Some(sink_event_key), *uncertain)
        }
    }
}

fn source_columns(source: &ClassSetSummaryFactSourceRow) -> (&'static str, Option<&[u8]>) {
    match source {
        ClassSetSummaryFactSourceRow::None => ("none", None),
        ClassSetSummaryFactSourceRow::Entry => ("entry", None),
        ClassSetSummaryFactSourceRow::Event(key) => ("event", Some(key.as_slice())),
    }
}

type RawHeader = (
    i64,
    Vec<u8>,
    String,
    String,
    String,
    String,
    Vec<u8>,
    Vec<u8>,
    u32,
    Vec<u8>,
    Vec<u8>,
    Vec<u8>,
    Vec<u8>,
    Vec<u8>,
    Vec<u8>,
    Vec<u8>,
    Vec<u8>,
    u32,
    usize,
    usize,
    usize,
    usize,
    usize,
    usize,
    Vec<u8>,
    Vec<u8>,
    ParseVariant,
);
fn load_summary(
    conn: &rusqlite::Connection,
    lookup: [u8; 32],
    raw: RawHeader,
) -> Result<ClassSetSummaryRow> {
    let (
        id,
        procedure,
        rel_path,
        blob_oid,
        storage_lang,
        lang,
        artifact_public,
        artifact_content,
        schema,
        semantics,
        context,
        behavior,
        dependency_digest,
        carrier,
        fields,
        root_surface,
        direct_calls,
        entry,
        fact_count,
        exit_count,
        reached_count,
        dependency_count,
        read_count,
        charge_count,
        stored_output,
        stored_content,
        parse_variant,
    ) = raw;
    let language = Language::from_config_label(&lang).ok_or_else(|| {
        StoreError::new(format!(
            "class-set summary records unknown language {lang:?}"
        ))
    })?;
    let facts = load_facts(conn, id)?;
    let exits = load_exits(conn, id)?;
    let reached = load_reached(conn, id)?;
    let dependencies = load_dependencies(conn, id)?;
    let reads = load_reads(conn, id)?;
    let charges = load_charges(conn, id)?;
    let actual = [
        facts.len(),
        exits.len(),
        reached.len(),
        dependencies.len(),
        reads.len(),
        charges.len(),
    ];
    let expected = [
        fact_count,
        exit_count,
        reached_count,
        dependency_count,
        read_count,
        charge_count,
    ];
    if actual != expected {
        return Err(StoreError::new(format!(
            "class-set summary child counts disagree: stored {expected:?}, found {actual:?}"
        )));
    }
    reads.finish_with(|keys, digests| {
        let mut summary = ClassSetSummaryRow::try_new(
            ClassSetSummaryHeaderRow {
                key: ClassSetSummaryRowKey {
                    lookup_digest: lookup,
                    procedure_lineage: digest(procedure, "procedure lineage")?,
                },
                attachment: ClassSetSummaryAttachment {
                    rel_path,
                    blob_oid,
                    parse_variant,
                    storage_language_key: crate::analyzer::semantic::StorageLanguageKey::from_store(
                        storage_lang,
                    ),
                    language,
                },
                artifact_public_identity: digest(artifact_public, "artifact public identity")?,
                artifact_content_identity: digest(artifact_content, "artifact content identity")?,
                schema_version: schema,
                semantics_digest: digest(semantics, "semantics digest")?,
                context_digest: digest(context, "context digest")?,
                behavior_read_digest: digest(behavior, "behavior digest")?,
                dependency_digest: digest(dependency_digest, "dependency digest")?,
                carrier_digest: digest(carrier, "carrier digest")?,
                field_slots_digest: digest(fields, "field-slots digest")?,
                root_surface_digest: digest(root_surface, "root surface digest")?,
                direct_calls_digest: digest(direct_calls, "direct calls digest")?,
                entry_fact_ordinal: entry,
            },
            facts,
            exits,
            reached,
            dependencies,
            keys.into_iter().enumerate().map(|(ordinal, key)| ClassSetSummaryReadRow {
                ordinal: u32::try_from(ordinal).expect("validated dense read ordinal"),
                key,
            }).collect(),
            charges,
        )?;
        let content = summary.content_digest_with_reads(digests.iter().copied().enumerate().map(|(ordinal, digest)| (
            u32::try_from(ordinal).expect("validated dense read ordinal"), digest,
        )));
        let stored_content = digest(stored_content, "content digest")?;
        if content != stored_content {
            return Err(StoreError::new(format!(
                "class-set summary content digest mismatch: stored {stored_content:?}, computed {content:?}"
            )));
        }
        let stored_output = ClassSetSummaryOutputDigest::new(digest(stored_output, "output digest")?);
        let computed_output = summary.output_digest();
        if computed_output != stored_output {
            return Err(StoreError::new(format!(
                "class-set summary output digest mismatch: stored {stored_output:?}, computed {computed_output:?}"
            )));
        }
        summary.content_digest = content;
        Ok(summary)
    })
}

fn load_facts(conn: &rusqlite::Connection, id: i64) -> Result<Vec<ClassSetSummaryFactRow>> {
    let mut s = conn.prepare_cached(FACTS_SQL)?;
    let rows = s.query_map(params![id], |r| {
        Ok((
            r.get::<_, u32>(0)?,
            r.get::<_, String>(1)?,
            r.get::<_, String>(2)?,
            r.get::<_, Option<Vec<u8>>>(3)?,
            r.get::<_, Option<Vec<u8>>>(4)?,
            r.get::<_, Option<Vec<u8>>>(5)?,
            r.get::<_, bool>(6)?,
        ))
    })?;
    rows.map(|r| {
        let (ordinal, kind, source, source_key, carrier, sink, uncertain) = r?;
        let source = match (source.as_str(), source_key) {
            ("none", None) => ClassSetSummaryFactSourceRow::None,
            ("entry", None) => ClassSetSummaryFactSourceRow::Entry,
            ("event", Some(k)) => ClassSetSummaryFactSourceRow::Event(k),
            _ => return Err(StoreError::new("class-set fact source shape is corrupt")),
        };
        let shape = match (kind.as_str(), carrier, sink) {
            ("zero", None, None) => ClassSetSummaryFactShapeRow::Zero,
            ("carrier", Some(k), None) => ClassSetSummaryFactShapeRow::Carrier {
                source,
                carrier_key: k,
                uncertain,
            },
            ("meeting", None, Some(k)) => ClassSetSummaryFactShapeRow::Meeting {
                source,
                sink_event_key: k,
                uncertain,
            },
            _ => return Err(StoreError::new("class-set fact shape is corrupt")),
        };
        Ok(ClassSetSummaryFactRow { ordinal, shape })
    })
    .collect()
}
fn load_exits(conn: &rusqlite::Connection, id: i64) -> Result<Vec<ClassSetSummaryExitRow>> {
    load_rows(conn, EXITS_SQL, id, |o, k, f, q| {
        Ok(ClassSetSummaryExitRow {
            ordinal: o,
            kind: match k.as_str() {
                "normal" => ClassSetSummaryExitKindRow::Normal,
                "exceptional" => ClassSetSummaryExitKindRow::Exceptional,
                _ => return Err(StoreError::new("class-set exit kind is corrupt")),
            },
            fact_ordinal: f,
            quality_mask: q,
        })
    })
}
fn load_reached(conn: &rusqlite::Connection, id: i64) -> Result<Vec<ClassSetSummaryReachedRow>> {
    let mut s = conn.prepare_cached(REACHED_SQL)?;
    let rows = s.query_map(params![id], |r| {
        Ok((
            r.get::<_, u32>(0)?,
            r.get::<_, u32>(1)?,
            r.get::<_, u32>(2)?,
            r.get::<_, u8>(3)?,
        ))
    })?;
    rows.map(|r| {
        let (o, p, f, q) = r?;
        Ok(ClassSetSummaryReachedRow {
            ordinal: o,
            point_id: p,
            fact_ordinal: f,
            quality_mask: q,
        })
    })
    .collect()
}
fn load_dependencies(
    conn: &rusqlite::Connection,
    id: i64,
) -> Result<Vec<ClassSetSummaryDependencyRow>> {
    let mut s = conn.prepare_cached(DEPENDENCIES_SQL)?;
    let rows = s.query_map(params![id], |row| StoredDependency::from_row(row, 0))?;
    let raw = rows.collect::<std::result::Result<Vec<_>, _>>()?;
    drop(s);
    let mut sources_by_dependency = load_dependency_sources(conn, id)?;
    let mut dependencies = Vec::with_capacity(raw.len());
    for dependency in raw {
        let sources = sources_by_dependency
            .remove(&dependency.ordinal)
            .unwrap_or_default();
        dependencies.push(dependency.finish(sources)?);
    }
    if !sources_by_dependency.is_empty() {
        return Err(StoreError::new(
            "class-set dependency sources reference an absent dependency",
        ));
    }
    Ok(dependencies)
}

fn load_dependency_sources(
    conn: &rusqlite::Connection,
    summary_id: i64,
) -> Result<HashMap<u32, Vec<(u32, ClassSetSummaryDigest)>>> {
    let mut statement = conn.prepare_cached(DEPENDENCY_SOURCES_SQL)?;
    let rows = statement.query_map(params![summary_id], |row| {
        Ok((
            row.get::<_, u32>(0)?,
            row.get::<_, u32>(1)?,
            row.get::<_, Vec<u8>>(2)?,
        ))
    })?;
    let rows = rows.collect::<std::result::Result<Vec<_>, _>>()?;
    let mut grouped = HashMap::default();
    for (dependency, ordinal, source) in rows {
        grouped
            .entry(dependency)
            .or_insert_with(Vec::new)
            .push((ordinal, digest(source, "dependency source witness")?));
    }
    Ok(grouped)
}

fn dependency_entry(
    kind: String,
    carrier: Option<Vec<u8>>,
    uncertain: bool,
    behavior: Option<Vec<u8>>,
) -> Result<ClassSetSummaryDependencyEntryRow> {
    match (kind.as_str(), carrier, uncertain, behavior) {
        ("zero", None, false, None) => Ok(ClassSetSummaryDependencyEntryRow::Zero),
        ("carrier", Some(carrier), uncertain, behavior) => {
            Ok(ClassSetSummaryDependencyEntryRow::Carrier {
                carrier_key: digest(carrier, "dependency entry carrier")?,
                uncertain,
                source_behavior_digest: behavior
                    .map(|behavior| digest(behavior, "dependency source behavior"))
                    .transpose()?,
            })
        }
        _ => Err(StoreError::new(
            "class-set dependency entry descriptor has an invalid shape",
        )),
    }
}
fn load_reads(conn: &rusqlite::Connection, id: i64) -> Result<ReadKeyBatch> {
    let mut s = conn.prepare_cached(READS_SQL)?;
    let mut rows = s.query(params![id])?;
    let mut reads = ReadKeyBatch::default();
    while let Some(row) = rows.next()? {
        let ordinal: u32 = row.get(35)?;
        if ordinal as usize != reads.len() {
            return Err(StoreError::corrupt(
                "class-set summary read ordinals are not dense",
            ));
        }
        reads.push(row)?;
    }
    Ok(reads)
}
fn load_charges(conn: &rusqlite::Connection, id: i64) -> Result<Vec<ClassSetSummaryChargeRow>> {
    let mut s = conn.prepare_cached(CHARGES_SQL)?;
    let rows = s.query_map(params![id], |r| {
        Ok((r.get::<_, String>(0)?, r.get::<_, u64>(1)?))
    })?;
    rows.map(|r| {
        let (kind, amount) = r?;
        Ok(ClassSetSummaryChargeRow { kind, amount })
    })
    .collect()
}
fn load_rows<T>(
    conn: &rusqlite::Connection,
    sql: &str,
    id: i64,
    decode: impl Fn(u32, String, u32, u8) -> Result<T>,
) -> Result<Vec<T>> {
    let mut s = conn.prepare_cached(sql)?;
    let rows = s.query_map(params![id], |r| {
        Ok((
            r.get::<_, u32>(0)?,
            r.get::<_, String>(1)?,
            r.get::<_, u32>(2)?,
            r.get::<_, u8>(3)?,
        ))
    })?;
    rows.map(|r| {
        let (o, k, f, q) = r?;
        decode(o, k, f, q)
    })
    .collect()
}

#[cfg(test)]
mod tests {
    use rusqlite::params;

    use super::*;
    use crate::analyzer::store::class_set_procedure_surfaces::{
        ClassSetProcedureSurfaceHeaderRow, ClassSetProcedureSurfaceKey, ClassSetProcedureSurfaceRow,
    };
    // Every EXPLAIN QUERY PLAN pin below runs its assertions once against a
    // store with no planner statistics and once with the statistics captured
    // from real corpus stores, because production carries the latter (#3016).
    use crate::analyzer::read_ledger::{CallSiteLocator, LookupKind, LookupQuestion};
    use crate::analyzer::semantic::ids::StableDigest;
    use crate::analyzer::store::planner_statistics::tests::{explain_pin, pinned};
    use crate::analyzer::store::test_adapters::{
        ephemeral_store_with_complete_python_blob, insert_complete_python_blob,
        stored_blob_cascade_costs,
    };
    use brokk_bifrost_core::cache_gc::PlannerStatisticsState;

    const BLOB: &str = "1111111111111111111111111111111111111111";
    const REPLACEMENT_BLOB: &str = "2222222222222222222222222222222222222222";

    fn digest_byte(value: u8) -> [u8; 32] {
        [value; 32]
    }

    fn store_with_blob() -> AnalyzerStore {
        let store = ephemeral_store_with_complete_python_blob(BLOB, 0);
        store
            .publish_class_set_procedure_surface(root_surface(), &CancellationToken::new())
            .unwrap();
        store
    }

    fn insert_complete_storage_blob(store: &AnalyzerStore, oid: &str, storage_key: &str) {
        let conn = store.conn.lock().unwrap();
        conn.execute(
            "INSERT INTO blobs(blob_oid,lang,generation) VALUES(?1,?2,0)",
            rusqlite::params![oid, storage_key],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO blob_meta(
               blob_id,lang,contains_tests,content_package,stored_unit_count,
               range_count,signature_count,signature_metadata_count,supertype_count,
               child_count,import_statement_count,type_identifier_count,is_complete
             )
             SELECT id,lang,0,'',0,0,0,0,0,0,0,0,1
             FROM blobs WHERE blob_oid=?1 AND lang=?2 AND parse_variant=X''",
            rusqlite::params![oid, storage_key],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO blob_payload_costs(blob_id,payload_bytes)
             SELECT id,0 FROM blobs WHERE blob_oid=?1 AND lang=?2 AND parse_variant=X''",
            rusqlite::params![oid, storage_key],
        )
        .unwrap();
    }

    fn dialect_surface(
        path: &str,
        storage_key: &'static str,
        language: Language,
        lineage: u8,
        identity: u8,
    ) -> ClassSetProcedureSurfaceRow {
        ClassSetProcedureSurfaceRow::try_new(
            ClassSetProcedureSurfaceHeaderRow {
                key: ClassSetProcedureSurfaceKey {
                    procedure_lineage: digest_byte(lineage),
                    owner_rel_path: path.to_owned(),
                    owner_storage_language_key:
                        crate::analyzer::semantic::StorageLanguageKey::from_adapter(storage_key),
                    language,
                    schema_version: 1,
                    local_structure_digest: digest_byte(identity),
                    behavior_read_digest: digest_byte(7),
                },
                owner_blob_oid: BLOB.to_owned(),
                owner_parse_variant: ParseVariant::Empty,
                artifact_public_identity: digest_byte(identity + 1),
                artifact_content_identity: digest_byte(identity + 2),
                exact_behavior_digest: digest_byte(18),
                carrier_semantics_digest: digest_byte(9),
                direct_calls_digest: digest_byte(17),
            },
            Vec::new(),
            Vec::new(),
            Vec::new(),
        )
        .unwrap()
    }

    fn summary_for_dialect_surface(
        lookup: u8,
        surface: &ClassSetProcedureSurfaceRow,
    ) -> ClassSetSummaryRow {
        let mut summary = row(lookup);
        summary.header.key.procedure_lineage = surface.header.key.procedure_lineage;
        summary.header.attachment = ClassSetSummaryAttachment {
            rel_path: surface.header.key.owner_rel_path.clone(),
            blob_oid: surface.header.owner_blob_oid.clone(),
            parse_variant: surface.header.owner_parse_variant,
            storage_language_key: surface.header.key.owner_storage_language_key.clone(),
            language: surface.header.key.language,
        };
        summary.header.artifact_public_identity = surface.header.artifact_public_identity;
        summary.header.artifact_content_identity = surface.header.artifact_content_identity;
        summary.header.behavior_read_digest = surface.header.key.behavior_read_digest;
        summary.header.carrier_digest = surface.header.carrier_semantics_digest;
        summary.header.root_surface_digest = *surface.surface_digest();
        summary.header.direct_calls_digest = surface.header.direct_calls_digest;
        summary.content_digest = summary.canonical_content_digest();
        summary
    }

    fn root_surface() -> ClassSetProcedureSurfaceRow {
        ClassSetProcedureSurfaceRow::try_new(
            ClassSetProcedureSurfaceHeaderRow {
                key: ClassSetProcedureSurfaceKey {
                    procedure_lineage: digest_byte(2),
                    owner_rel_path: "src/app.py".to_string(),
                    owner_storage_language_key:
                        crate::analyzer::semantic::StorageLanguageKey::from_adapter("python"),
                    language: Language::Python,
                    schema_version: 1,
                    local_structure_digest: digest_byte(16),
                    behavior_read_digest: digest_byte(7),
                },
                owner_blob_oid: BLOB.to_string(),
                owner_parse_variant: ParseVariant::Empty,
                artifact_public_identity: digest_byte(3),
                artifact_content_identity: digest_byte(4),
                exact_behavior_digest: digest_byte(18),
                carrier_semantics_digest: digest_byte(9),
                direct_calls_digest: digest_byte(17),
            },
            Vec::new(),
            Vec::new(),
            Vec::new(),
        )
        .unwrap()
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#15587: a dependency entry that disagreed with its source witnesses was returned as evidence"
    )]
    fn dependency_entry_and_source_witness_disagreement_fails_closed() {
        for damage in [
            // A zero entry that still lists source witnesses.
            "UPDATE class_set_summary_dependencies SET entry_kind='zero', entry_carrier_key=NULL, entry_uncertain=0, entry_source_behavior_digest=NULL",
            // A carrier entry that lists no source witnesses.
            "UPDATE class_set_summary_dependencies SET entry_source_count=0; DELETE FROM class_set_summary_dependency_sources",
        ] {
            let store = store_with_blob();
            store
                .publish_class_set_summary(row(1), &CancellationToken::new())
                .unwrap();
            {
                let conn = store.conn.lock().unwrap();
                conn.execute_batch("PRAGMA ignore_check_constraints=ON")
                    .unwrap();
                conn.execute_batch(damage).unwrap();
                conn.execute_batch("PRAGMA ignore_check_constraints=OFF")
                    .unwrap();
            }
            let error = store
                .class_set_summary_dependents_of_lookup(digest_byte(14))
                .unwrap_err();
            assert!(error.is_corrupt(), "{damage}: {error:?}");
            assert!(
                error
                    .to_string()
                    .contains("entry and source witnesses disagree"),
                "{damage}: {error}"
            );
        }
    }

    fn row(lookup: u8) -> ClassSetSummaryRow {
        ClassSetSummaryRow::try_new(
            ClassSetSummaryHeaderRow {
                key: ClassSetSummaryRowKey {
                    lookup_digest: digest_byte(lookup),
                    procedure_lineage: digest_byte(2),
                },
                attachment: ClassSetSummaryAttachment {
                    rel_path: "src/app.py".to_string(),
                    blob_oid: BLOB.to_string(),
                    parse_variant: ParseVariant::Empty,
                    storage_language_key:
                        crate::analyzer::semantic::StorageLanguageKey::from_adapter("python"),
                    language: Language::Python,
                },
                artifact_public_identity: digest_byte(3),
                artifact_content_identity: digest_byte(4),
                schema_version: 1,
                semantics_digest: digest_byte(5),
                context_digest: digest_byte(6),
                behavior_read_digest: digest_byte(7),
                dependency_digest: digest_byte(8),
                carrier_digest: digest_byte(9),
                field_slots_digest: digest_byte(10),
                root_surface_digest: *root_surface().surface_digest(),
                direct_calls_digest: digest_byte(17),
                entry_fact_ordinal: 1,
            },
            vec![
                ClassSetSummaryFactRow {
                    ordinal: 2,
                    shape: ClassSetSummaryFactShapeRow::Meeting {
                        source: ClassSetSummaryFactSourceRow::Event(vec![33; 32]),
                        sink_event_key: vec![44; 32],
                        uncertain: true,
                    },
                },
                ClassSetSummaryFactRow {
                    ordinal: 0,
                    shape: ClassSetSummaryFactShapeRow::Zero,
                },
                ClassSetSummaryFactRow {
                    ordinal: 1,
                    shape: ClassSetSummaryFactShapeRow::Carrier {
                        source: ClassSetSummaryFactSourceRow::Entry,
                        carrier_key: vec![22; 32],
                        uncertain: false,
                    },
                },
            ],
            vec![ClassSetSummaryExitRow {
                ordinal: 0,
                kind: ClassSetSummaryExitKindRow::Normal,
                fact_ordinal: 1,
                quality_mask: 1,
            }],
            vec![ClassSetSummaryReachedRow {
                ordinal: 0,
                point_id: 7,
                fact_ordinal: 2,
                quality_mask: 6,
            }],
            vec![ClassSetSummaryDependencyRow {
                ordinal: 0,
                callee_procedure_lineage: digest_byte(11),
                callee_entry_selector_digest: digest_byte(12),
                expected_output_digest: ClassSetSummaryOutputDigest::new(digest_byte(13)),
                consumed_child_lookup_digest: digest_byte(14),
                entry: ClassSetSummaryDependencyEntryRow::Carrier {
                    carrier_key: digest_byte(15),
                    uncertain: false,
                    source_behavior_digest: Some(digest_byte(16)),
                },
                source_witnesses: vec![digest_byte(18), digest_byte(17)],
            }],
            vec![ClassSetSummaryReadRow {
                ordinal: 0,
                key: ReadKey::Lookup {
                    kind: LookupKind::ProcedureDispatch,
                    question: LookupQuestion::CallSite {
                        rel_path: Box::from("src/callee.py"),
                        procedure: StableDigest::sha256(b"callee"),
                        site: CallSiteLocator { ordinal: 0 },
                    },
                    digest: StableDigest::sha256(b"targets"),
                },
            }],
            vec![
                ClassSetSummaryChargeRow {
                    kind: "propagated_outputs".to_string(),
                    amount: 2,
                },
                ClassSetSummaryChargeRow {
                    kind: "callback_rows".to_string(),
                    amount: 2,
                },
            ],
        )
        .unwrap()
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#5141: class-set owners lost their exact physical storage dialect"
    )]
    fn class_set_owners_keep_exact_storage_dialects_for_shared_blob_oids() {
        let store = AnalyzerStore::open_ephemeral().unwrap();
        let dialects = [
            (
                "typescript:ts",
                "typescript:tsx",
                "typescript",
                Language::TypeScript,
                "ts",
                "tsx",
            ),
            (
                "javascript",
                "javascript:jsx",
                "javascript",
                Language::JavaScript,
                "js",
                "jsx",
            ),
            ("cpp", "cpp:c", "cpp", Language::Cpp, "cpp", "c"),
        ];
        let mut surfaces = Vec::new();
        let mut summaries = Vec::new();
        for (pair_index, (standard, variant, coarse, language, standard_ext, variant_ext)) in
            dialects.into_iter().enumerate()
        {
            insert_complete_storage_blob(&store, BLOB, standard);
            insert_complete_storage_blob(&store, BLOB, variant);
            let path_standard = format!("src/owner-{pair_index}.{standard_ext}");
            let path_variant = format!("src/owner-{pair_index}.{variant_ext}");
            let standard_lineage = 40 + (pair_index as u8 * 2);
            let variant_lineage = standard_lineage + 1;
            let standard_surface = dialect_surface(
                &path_standard,
                standard,
                language,
                standard_lineage,
                50 + pair_index as u8 * 2,
            );
            let variant_surface = dialect_surface(
                &path_variant,
                variant,
                language,
                variant_lineage,
                51 + pair_index as u8 * 2,
            );
            for surface in [&standard_surface, &variant_surface] {
                store
                    .publish_class_set_procedure_surface(surface.clone(), &CancellationToken::new())
                    .unwrap();
            }
            let standard_summary =
                summary_for_dialect_surface(60 + pair_index as u8 * 2, &standard_surface);
            let variant_summary =
                summary_for_dialect_surface(61 + pair_index as u8 * 2, &variant_surface);
            for summary in [&standard_summary, &variant_summary] {
                assert!(
                    store
                        .publish_class_set_summary(summary.clone(), &CancellationToken::new())
                        .unwrap()
                );
            }
            surfaces.push((standard_surface, variant_surface));
            summaries.push((standard_summary, variant_summary, coarse, standard, variant));
        }

        for (
            (standard_surface, variant_surface),
            (standard_summary, variant_summary, coarse, standard, variant),
        ) in surfaces.into_iter().zip(summaries)
        {
            for surface in [&standard_surface, &variant_surface] {
                let candidates = store
                    .class_set_procedure_surface_candidates(&surface.header.key, 4)
                    .unwrap()
                    .expect("the exact physical family is complete");
                assert_eq!(candidates.len(), 1);
                assert_eq!(candidates[0].header.key, surface.header.key);
                let loaded = store
                    .class_set_procedure_surface_for_digest(*surface.surface_digest())
                    .unwrap()
                    .expect("published surface remains readable");
                assert_eq!(
                    loaded.header.key.owner_storage_language_key,
                    surface.header.key.owner_storage_language_key
                );

                let mut wrong_physical_alias = surface.header.key.clone();
                wrong_physical_alias.owner_storage_language_key =
                    crate::analyzer::semantic::StorageLanguageKey::from_adapter(
                        if surface.header.key.owner_storage_language_key.as_str() == standard {
                            variant
                        } else {
                            standard
                        },
                    );
                assert!(
                    store
                        .class_set_procedure_surface_candidates(&wrong_physical_alias, 4)
                        .unwrap()
                        .expect("the exact alias query is complete")
                        .is_empty()
                );
            }

            for (summary, same_language_lineage) in [
                (
                    &standard_summary,
                    standard_surface.header.key.procedure_lineage,
                ),
                (
                    &variant_summary,
                    variant_surface.header.key.procedure_lineage,
                ),
            ] {
                let loaded = store
                    .class_set_summary_for_digest(summary.header.key.lookup_digest)
                    .unwrap()
                    .expect("published summary remains readable");
                assert_eq!(
                    loaded.header.attachment.storage_language_key,
                    summary.header.attachment.storage_language_key
                );
                assert!(
                    store
                        .contains_class_set_summary_procedure(
                            same_language_lineage,
                            &summary.header.attachment.storage_language_key,
                        )
                        .unwrap()
                );
            }

            let variant_key = &variant_summary.header.attachment.storage_language_key;
            let mut family = ClassSetSummaryFamilyKey {
                procedure_lineage: variant_summary.header.key.procedure_lineage,
                owner_rel_path: variant_summary.header.attachment.rel_path.clone(),
                owner_storage_language_key: variant_key.clone(),
                language: variant_summary.header.attachment.language,
                schema_version: variant_summary.header.schema_version,
                semantics_digest: variant_summary.header.semantics_digest,
                context_digest: variant_summary.header.context_digest,
                behavior_read_digest: variant_summary.header.behavior_read_digest,
                carrier_digest: variant_summary.header.carrier_digest,
                field_slots_digest: variant_summary.header.field_slots_digest,
                root_surface_digest: variant_summary.header.root_surface_digest,
            };
            assert_eq!(
                store
                    .class_set_summary_family_lookups(&family, 4)
                    .unwrap()
                    .expect("the exact summary family is complete")
                    .len(),
                1
            );
            family.owner_storage_language_key =
                crate::analyzer::semantic::StorageLanguageKey::from_adapter(coarse);
            assert!(
                store
                    .class_set_summary_family_lookups(&family, 4)
                    .unwrap()
                    .expect("the wrong physical family is complete")
                    .is_empty()
            );
            assert!(
                !store
                    .contains_class_set_summary_procedure(
                        variant_summary.header.key.procedure_lineage,
                        &family.owner_storage_language_key,
                    )
                    .unwrap()
            );
        }
        // A second C# decision product for identical bytes is a distinct owner.
        let variants = [
            ParseVariant::Digest([71; 32]),
            ParseVariant::Digest([72; 32]),
        ];
        let mut variant_products = Vec::new();
        for (index, variant) in variants.into_iter().enumerate() {
            insert_complete_storage_blob(&store, BLOB, "csharp");
            store.conn.lock().unwrap().execute(
                "UPDATE blobs SET parse_variant=?1 WHERE blob_oid=?2 AND lang='csharp' AND parse_variant=X''",
                rusqlite::params![variant, BLOB],
            ).unwrap();
            let mut header = dialect_surface(
                "src/Owner.cs",
                "csharp",
                Language::CSharp,
                80 + index as u8,
                90 + index as u8,
            )
            .header;
            header.owner_parse_variant = variant;
            let surface =
                ClassSetProcedureSurfaceRow::try_new(header, vec![], vec![], vec![]).unwrap();
            store
                .publish_class_set_procedure_surface(surface.clone(), &CancellationToken::new())
                .unwrap();
            let summary = summary_for_dialect_surface(100 + index as u8, &surface);
            store
                .publish_class_set_summary(summary.clone(), &CancellationToken::new())
                .unwrap();
            assert_eq!(
                store
                    .class_set_summary_for_digest(summary.header.key.lookup_digest)
                    .unwrap()
                    .unwrap()
                    .header
                    .attachment
                    .parse_variant,
                variant
            );
            assert_eq!(
                store
                    .class_set_procedure_surface_for_digest(*surface.surface_digest())
                    .unwrap()
                    .unwrap()
                    .header
                    .owner_parse_variant,
                variant
            );
            variant_products.push((surface, summary));
        }
        // Exercise the same FK cascade that blob GC uses. Deleting the other
        // decision row must retain both products attached to the selected row.
        let conn = store.conn.lock().unwrap();
        let _fixture = crate::analyzer::store::sealed_families::Fixture::new(&conn);
        assert_eq!(
            conn.execute(
                "DELETE FROM blobs WHERE blob_oid=?1 AND lang='csharp' AND parse_variant=?2",
                rusqlite::params![BLOB, variants[0]],
            )
            .unwrap(),
            1
        );
        drop(_fixture);
        drop(conn);
        for (index, (surface, summary)) in variant_products.into_iter().enumerate() {
            assert_eq!(
                store
                    .class_set_procedure_surface_for_digest(*surface.surface_digest())
                    .unwrap()
                    .is_some(),
                index == 1
            );
            assert_eq!(
                store
                    .class_set_summary_for_digest(summary.header.key.lookup_digest)
                    .unwrap()
                    .is_some(),
                index == 1
            );
        }
    }

    fn relation_row(remap_ordinals: bool) -> ClassSetSummaryRow {
        let template = row(1);
        let zero = template.facts[0].shape.clone();
        let carrier = template.facts[1].shape.clone();
        let meeting = template.facts[2].shape.clone();
        let (facts, entry_fact_ordinal, carrier_fact, meeting_fact) = if remap_ordinals {
            (
                vec![
                    ClassSetSummaryFactRow {
                        ordinal: 0,
                        shape: meeting,
                    },
                    ClassSetSummaryFactRow {
                        ordinal: 1,
                        shape: zero,
                    },
                    ClassSetSummaryFactRow {
                        ordinal: 2,
                        shape: carrier,
                    },
                ],
                2,
                2,
                0,
            )
        } else {
            (template.facts.clone(), 1, 1, 2)
        };
        let (normal_ordinal, exceptional_ordinal) = if remap_ordinals { (1, 0) } else { (0, 1) };
        let (meeting_ordinal, carrier_ordinal) = if remap_ordinals { (1, 0) } else { (0, 1) };
        let mut header = template.header;
        header.entry_fact_ordinal = entry_fact_ordinal;
        ClassSetSummaryRow::try_new(
            header,
            facts,
            vec![
                ClassSetSummaryExitRow {
                    ordinal: normal_ordinal,
                    kind: ClassSetSummaryExitKindRow::Normal,
                    fact_ordinal: carrier_fact,
                    quality_mask: 1,
                },
                ClassSetSummaryExitRow {
                    ordinal: exceptional_ordinal,
                    kind: ClassSetSummaryExitKindRow::Exceptional,
                    fact_ordinal: meeting_fact,
                    quality_mask: 4,
                },
            ],
            vec![
                ClassSetSummaryReachedRow {
                    ordinal: meeting_ordinal,
                    point_id: 7,
                    fact_ordinal: meeting_fact,
                    quality_mask: 6,
                },
                ClassSetSummaryReachedRow {
                    ordinal: carrier_ordinal,
                    point_id: 9,
                    fact_ordinal: carrier_fact,
                    quality_mask: 2,
                },
            ],
            template.dependencies,
            template.reads,
            template.charges,
        )
        .unwrap()
    }

    fn replacement_row() -> ClassSetSummaryRow {
        let mut replacement = replacement_with_dependency_evidence(81, 82, 83);
        replacement.reached[0].point_id = 8;
        replacement.content_digest = replacement.canonical_content_digest();
        replacement
    }

    fn evidence_only_replacement_row() -> ClassSetSummaryRow {
        let mut replacement = replacement_with_dependency_evidence(91, 92, 93);
        replacement.content_digest = replacement.canonical_content_digest();
        replacement
    }

    fn replacement_with_dependency_evidence(
        dependency_digest: u8,
        expected_output_digest: u8,
        consumed_child_lookup_digest: u8,
    ) -> ClassSetSummaryRow {
        let mut replacement = row(1);
        replacement.header.dependency_digest = digest_byte(dependency_digest);
        replacement.dependencies[0].expected_output_digest =
            ClassSetSummaryOutputDigest::new(digest_byte(expected_output_digest));
        replacement.dependencies[0].consumed_child_lookup_digest =
            digest_byte(consumed_child_lookup_digest);
        replacement
    }

    #[test]
    fn output_digest_excludes_metadata_dependencies_reads_and_charges() {
        let expected = row(1);
        let mut changed = row(2);
        changed.header.key.procedure_lineage = digest_byte(21);
        changed.header.attachment.rel_path = "src/other.py".to_owned();
        changed.header.attachment.blob_oid = REPLACEMENT_BLOB.to_owned();
        changed.header.attachment.language = Language::Go;
        changed.header.artifact_public_identity = digest_byte(22);
        changed.header.artifact_content_identity = digest_byte(23);
        changed.header.schema_version = 2;
        changed.header.semantics_digest = digest_byte(24);
        changed.header.context_digest = digest_byte(25);
        changed.header.behavior_read_digest = digest_byte(26);
        changed.header.dependency_digest = digest_byte(27);
        changed.header.carrier_digest = digest_byte(28);
        changed.header.field_slots_digest = digest_byte(29);
        changed.header.entry_fact_ordinal = 0;
        changed.facts[0].shape = ClassSetSummaryFactShapeRow::Carrier {
            source: ClassSetSummaryFactSourceRow::Entry,
            carrier_key: vec![98; 32],
            uncertain: true,
        };
        changed.dependencies[0].callee_procedure_lineage = digest_byte(30);
        changed.dependencies[0].callee_entry_selector_digest = digest_byte(31);
        changed.dependencies[0].expected_output_digest =
            ClassSetSummaryOutputDigest::new(digest_byte(32));
        changed.dependencies[0].consumed_child_lookup_digest = digest_byte(33);
        changed.dependencies[0].entry = ClassSetSummaryDependencyEntryRow::Carrier {
            carrier_key: digest_byte(34),
            uncertain: true,
            source_behavior_digest: None,
        };
        changed.dependencies[0].source_witnesses = vec![digest_byte(35)];
        changed.reads[0].key = ReadKey::Configuration(StableDigest::sha256(b"configuration"));
        changed.charges[0].amount = 99;
        changed.charges[1].amount = 100;

        assert_ne!(
            expected.canonical_content_digest(),
            changed.canonical_content_digest()
        );
        assert_eq!(expected.output_digest(), changed.output_digest());
    }

    #[test]
    fn semantic_publication_excludes_rotating_owner_and_rebind_provenance() {
        let expected = row(1);
        let mut refreshed = expected.clone();
        refreshed.header.attachment.blob_oid = REPLACEMENT_BLOB.to_owned();
        refreshed.header.artifact_public_identity = digest_byte(98);
        refreshed.header.artifact_content_identity = digest_byte(99);
        refreshed.header.dependency_digest = digest_byte(96);
        refreshed.dependencies[0].consumed_child_lookup_digest = digest_byte(95);
        refreshed.dependencies[0].source_witnesses = vec![digest_byte(94)];
        refreshed.content_digest = refreshed.canonical_content_digest();

        assert_ne!(expected, refreshed);
        assert!(expected.has_same_semantic_publication(&refreshed));

        let mut moved = refreshed.clone();
        moved.header.attachment.rel_path = "src/other.py".to_owned();
        assert!(!expected.has_same_semantic_publication(&moved));

        let mut changed_language = refreshed.clone();
        changed_language.header.attachment.language = Language::Go;
        assert!(!expected.has_same_semantic_publication(&changed_language));

        let mut semantic_change = refreshed;
        semantic_change.header.semantics_digest = digest_byte(97);
        semantic_change.content_digest = semantic_change.canonical_content_digest();
        assert!(!expected.has_same_semantic_publication(&semantic_change));

        let mut changed_dependency = expected.clone();
        changed_dependency.dependencies[0].expected_output_digest =
            ClassSetSummaryOutputDigest::new(digest_byte(94));
        assert!(!expected.has_same_semantic_publication(&changed_dependency));

        let mut changed_entry = expected.clone();
        changed_entry.dependencies[0].entry = ClassSetSummaryDependencyEntryRow::Carrier {
            carrier_key: digest_byte(93),
            uncertain: false,
            source_behavior_digest: Some(digest_byte(16)),
        };
        assert!(!expected.has_same_semantic_publication(&changed_entry));

        let mut changed_relation = expected.clone();
        changed_relation.reached[0].point_id += 1;
        assert!(!expected.has_same_semantic_publication(&changed_relation));

        let mut changed_read = expected.clone();
        changed_read.reads[0].key = ReadKey::Configuration(StableDigest::sha256(b"changed"));
        assert!(!expected.has_same_semantic_publication(&changed_read));

        let mut changed_charge = expected.clone();
        changed_charge.charges[0].amount += 1;
        assert!(!expected.has_same_semantic_publication(&changed_charge));
    }

    #[test]
    fn relation_only_output_digest_matches_the_full_row_path() {
        for summary in [relation_row(false), relation_row(true)] {
            assert_eq!(
                class_set_summary_output_digest(&summary.facts, &summary.exits, &summary.reached,)
                    .unwrap(),
                summary.output_digest()
            );
        }
    }

    #[test]
    fn output_digest_changes_with_every_relation_output_dimension() {
        let expected = row(1).output_digest();
        let mut changes = Vec::new();

        let mut fact = row(1);
        fact.facts[1].shape = ClassSetSummaryFactShapeRow::Carrier {
            source: ClassSetSummaryFactSourceRow::Entry,
            carrier_key: vec![99; 32],
            uncertain: false,
        };
        changes.push(fact);

        let mut exit_kind = row(1);
        exit_kind.exits[0].kind = ClassSetSummaryExitKindRow::Exceptional;
        changes.push(exit_kind);

        let mut exit_quality = row(1);
        exit_quality.exits[0].quality_mask = 2;
        changes.push(exit_quality);

        let mut reached_point = row(1);
        reached_point.reached[0].point_id = 8;
        changes.push(reached_point);

        let mut reached_fact = row(1);
        reached_fact.reached[0].fact_ordinal = 0;
        changes.push(reached_fact);

        let mut reached_quality = row(1);
        reached_quality.reached[0].quality_mask = 4;
        changes.push(reached_quality);

        for changed in changes {
            assert_ne!(expected, changed.output_digest(), "{changed:#?}");
        }
    }

    #[test]
    fn output_digest_canonicalizes_fact_and_relation_ordinals() {
        let canonical = relation_row(false);
        let remapped = relation_row(true);

        assert_ne!(
            canonical.canonical_content_digest(),
            remapped.canonical_content_digest(),
            "storage ordinals remain part of canonical stored content"
        );
        assert_eq!(canonical.output_digest(), remapped.output_digest());
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#10126: future read vocabulary made a class-set summary fail to load"
    )]
    fn unsupported_read_evidence_misses_only_its_class_set_summary() {
        for label in ["future_lookup", "procedure_dispatch:v2"] {
            let store = store_with_blob();
            let affected = row(1);
            let unaffected = row(2);
            for summary in [&affected, &unaffected] {
                store
                    .publish_class_set_summary(summary.clone(), &CancellationToken::new())
                    .unwrap();
            }
            {
                let conn = store.conn.lock().unwrap();
                // Simulate a newer schema admitting the future lookup family.
                conn.execute_batch("PRAGMA ignore_check_constraints=ON")
                    .unwrap();
                conn.execute("UPDATE class_set_summary_reads SET family=?1 WHERE summary_id=(SELECT summary_id FROM class_set_summaries WHERE lookup_digest=?2)", params![label, digest_byte(1).as_slice()]).unwrap();
                conn.execute_batch("PRAGMA ignore_check_constraints=OFF")
                    .unwrap();
            }
            assert_eq!(
                store.class_set_summary_for_digest(digest_byte(1)).unwrap(),
                None,
                "{label}"
            );
            assert_eq!(
                store.class_set_summary_for_digest(digest_byte(2)).unwrap(),
                Some(unaffected),
                "{label}"
            );
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#10126: unsupported reads bypassed summary child-count and content validation"
    )]
    fn unsupported_reads_do_not_hide_other_summary_corruption() {
        for damage in [
            "charge_count=charge_count+1",
            "semantics_digest=zeroblob(32)",
            "output_digest=zeroblob(32)",
        ] {
            let store = store_with_blob();
            let affected = row(1);
            store
                .publish_class_set_summary(affected, &CancellationToken::new())
                .unwrap();
            {
                let conn = store.conn.lock().unwrap();
                conn.execute_batch("PRAGMA ignore_check_constraints=ON")
                    .unwrap();
                conn.execute(
                    "UPDATE class_set_summary_reads SET family='future_lookup'",
                    [],
                )
                .unwrap();
                conn.execute(&format!("UPDATE class_set_summaries SET {damage}"), [])
                    .unwrap();
                conn.execute_batch("PRAGMA ignore_check_constraints=OFF")
                    .unwrap();
            }
            assert!(
                store.class_set_summary_for_digest(digest_byte(1)).is_err(),
                "{damage}"
            );
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#10879: normalized summaries rejected blob-bearing Drop receipts"
    )]
    fn a_complete_normalized_summary_round_trips_and_republishes_as_a_noop() {
        let store = store_with_blob();
        use crate::analyzer::read_ledger::{LookupKind, LookupQuestion, WorkspaceFactFamily};
        use crate::analyzer::semantic::ids::StableDigest;
        let mut expected = row(1);
        for key in super::super::read_keys::selected_receiver_proof_keys() {
            expected.reads.push(ClassSetSummaryReadRow {
                ordinal: expected.reads.len().try_into().unwrap(),
                key,
            });
        }
        for key in super::super::read_keys::rust_drop_receipt_keys() {
            expected.reads.push(ClassSetSummaryReadRow {
                ordinal: u32::try_from(expected.reads.len()).unwrap(),
                key,
            });
        }

        for subject in super::super::read_keys::workspace_fact_subjects() {
            expected.reads.push(ClassSetSummaryReadRow {
                ordinal: u32::try_from(expected.reads.len()).unwrap(),
                key: ReadKey::lookup(
                    LookupKind::WorkspaceFact,
                    LookupQuestion::WorkspaceFact {
                        family: WorkspaceFactFamily::FieldSlots,
                        language: Language::Python,
                        subject,
                    },
                    StableDigest::from_array(digest_byte(12)),
                ),
            });
        }
        expected.content_digest = expected.canonical_content_digest();
        assert!(
            store
                .publish_class_set_summary(expected.clone(), &CancellationToken::new())
                .unwrap()
        );
        assert!(
            !store
                .publish_class_set_summary(expected.clone(), &CancellationToken::new())
                .unwrap()
        );
        assert!(
            store
                .contains_class_set_summary_procedure(
                    digest_byte(2),
                    &crate::analyzer::semantic::StorageLanguageKey::from_adapter("python"),
                )
                .unwrap()
        );
        assert_eq!(
            store.class_set_summary_for_digest(digest_byte(1)).unwrap(),
            Some(expected)
        );
    }

    #[test]
    fn selected_receiver_proof_future_family_misses_without_hiding_corruption() {
        let store = store_with_blob();
        let mut expected = row(1);
        for key in super::super::read_keys::selected_receiver_proof_keys() {
            expected.reads.push(ClassSetSummaryReadRow {
                ordinal: expected.reads.len().try_into().unwrap(),
                key,
            });
        }
        expected.content_digest = expected.canonical_content_digest();
        store
            .publish_class_set_summary(expected, &CancellationToken::new())
            .unwrap();
        {
            let conn = store.conn.lock().unwrap();
            conn.execute_batch("PRAGMA ignore_check_constraints=ON; UPDATE class_set_summary_reads SET family='selected_receiver_proof:v2' WHERE selected_receiver_question IS NOT NULL; PRAGMA ignore_check_constraints=OFF;").unwrap();
        }
        assert_eq!(
            store.class_set_summary_for_digest(digest_byte(1)).unwrap(),
            None
        );
        for column in [
            "selected_application_digest",
            "selected_receiver_digest",
            "selected_transfer_rule_digest",
            "selected_reference_digest",
        ] {
            {
                let conn = store.conn.lock().unwrap();
                conn.execute_batch(&format!(
                    "PRAGMA ignore_check_constraints=ON; UPDATE class_set_summary_reads SET {column}=zeroblob(31) WHERE selected_receiver_question IS NOT NULL; PRAGMA ignore_check_constraints=OFF;"
                )).unwrap();
            }
            let error = store
                .class_set_summary_for_digest(digest_byte(1))
                .unwrap_err();
            assert!(!error.is_unsupported_read_key(), "{column}: {error}");
            {
                let conn = store.conn.lock().unwrap();
                conn.execute_batch(&format!(
                    "PRAGMA ignore_check_constraints=ON; UPDATE class_set_summary_reads SET {column}=zeroblob(32) WHERE selected_receiver_question IS NOT NULL; PRAGMA ignore_check_constraints=OFF;"
                )).unwrap();
            }
        }
        {
            let conn = store.conn.lock().unwrap();
            conn.execute_batch("UPDATE class_set_summaries SET read_count=read_count+1")
                .unwrap();
        }
        assert!(store.class_set_summary_for_digest(digest_byte(1)).is_err());
    }

    #[test]
    fn an_external_selection_read_round_trips_through_the_summary_ledger() {
        use crate::analyzer::read_ledger::{LookupKind, LookupQuestion};
        use crate::analyzer::semantic::ids::StableDigest;
        let store = store_with_blob();
        let mut expected = row(1);
        expected.reads.push(ClassSetSummaryReadRow {
            ordinal: u32::try_from(expected.reads.len()).unwrap(),
            key: ReadKey::lookup(
                LookupKind::ExternalSelection,
                LookupQuestion::ExternalSelection {
                    question_digest: *StableDigest::sha256(b"question").as_bytes(),
                },
                StableDigest::sha256(b"answer"),
            ),
        });
        expected.content_digest = expected.canonical_content_digest();
        assert!(
            store
                .publish_class_set_summary(expected.clone(), &CancellationToken::new())
                .unwrap()
        );
        assert_eq!(
            store.class_set_summary_for_digest(digest_byte(1)).unwrap(),
            Some(expected)
        );
    }

    #[test]
    fn bounded_summary_family_exposes_zero_entry_without_loading_full_rows() {
        let store = store_with_blob();
        let carrier = row(2);
        let mut zero = row(1);
        zero.header.entry_fact_ordinal = 0;
        zero.content_digest = zero.canonical_content_digest();
        for summary in [&carrier, &zero] {
            store
                .publish_class_set_summary(summary.clone(), &CancellationToken::new())
                .unwrap();
        }
        let header = &zero.header;
        let key = ClassSetSummaryFamilyKey {
            procedure_lineage: header.key.procedure_lineage,
            owner_rel_path: header.attachment.rel_path.clone(),
            owner_storage_language_key: header.attachment.storage_language_key.clone(),
            language: header.attachment.language,
            schema_version: header.schema_version,
            semantics_digest: header.semantics_digest,
            context_digest: header.context_digest,
            behavior_read_digest: header.behavior_read_digest,
            carrier_digest: header.carrier_digest,
            field_slots_digest: header.field_slots_digest,
            root_surface_digest: header.root_surface_digest,
        };

        assert!(
            store
                .class_set_summary_family_lookups(&key, 1)
                .unwrap()
                .is_none(),
            "the bounded family must not expose a truncated prefix"
        );
        assert_eq!(
            store.class_set_summary_family_lookups(&key, 2).unwrap(),
            Some(vec![
                ClassSetSummaryFamilyLookupRow {
                    lookup_digest: digest_byte(1),
                    zero_entry: true,
                },
                ClassSetSummaryFamilyLookupRow {
                    lookup_digest: digest_byte(2),
                    zero_entry: false,
                },
            ])
        );
    }

    #[test]
    fn reverse_dependency_queries_return_exact_deterministic_evidence() {
        let store = store_with_blob();
        let first = row(2);
        let mut second = row(1);
        second.header.key.procedure_lineage = digest_byte(42);
        let template = root_surface();
        let mut header = template.header.clone();
        header.key.procedure_lineage = digest_byte(42);
        let second_surface = ClassSetProcedureSurfaceRow::try_new(
            header,
            template.calls,
            template.lexical_children,
            template.reads,
        )
        .unwrap();
        store
            .publish_class_set_procedure_surface(second_surface.clone(), &CancellationToken::new())
            .unwrap();
        second.header.root_surface_digest = *second_surface.surface_digest();
        second.content_digest = second.canonical_content_digest();
        for summary in [&first, &second] {
            store
                .publish_class_set_summary(summary.clone(), &CancellationToken::new())
                .unwrap();
        }

        let expected = vec![
            ClassSetSummaryDependentRow {
                dependent_lookup_digest: digest_byte(1),
                dependency: second.dependencies[0].clone(),
            },
            ClassSetSummaryDependentRow {
                dependent_lookup_digest: digest_byte(2),
                dependency: first.dependencies[0].clone(),
            },
        ];
        assert_eq!(
            store
                .class_set_summary_dependents_of_lookup(digest_byte(14))
                .unwrap(),
            expected
        );
        assert_eq!(
            store
                .class_set_summary_dependents_of_lineage_entry(digest_byte(11), digest_byte(12),)
                .unwrap(),
            expected
        );
        assert!(
            store
                .class_set_summary_dependents_of_lookup(digest_byte(99))
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            store
                .class_set_summary_dependents_of_read(&first.reads[0].key)
                .unwrap(),
            vec![digest_byte(1), digest_byte(2)]
        );
    }

    #[test]
    fn corrupt_dependency_source_count_fails_closed() {
        let store = store_with_blob();
        store
            .publish_class_set_summary(row(1), &CancellationToken::new())
            .unwrap();
        store
            .conn
            .lock()
            .unwrap()
            .execute(
                "UPDATE class_set_summary_dependencies SET entry_source_count = 3",
                [],
            )
            .unwrap();

        let error = store
            .class_set_summary_for_digest(digest_byte(1))
            .unwrap_err();
        assert!(error.to_string().contains("source count"), "{error}");
    }

    #[test]
    fn a_corrupt_stored_output_digest_fails_closed() {
        let store = store_with_blob();
        store
            .publish_class_set_summary(row(1), &CancellationToken::new())
            .unwrap();
        store
            .conn
            .lock()
            .unwrap()
            .execute(
                "UPDATE class_set_summaries SET output_digest = ?1",
                params![digest_byte(99).as_slice()],
            )
            .unwrap();

        let error = store
            .class_set_summary_for_digest(digest_byte(1))
            .unwrap_err();
        assert!(
            error.to_string().contains("output digest mismatch"),
            "{error}"
        );
    }

    #[test]
    fn corrupt_structured_read_columns_fail_lossless_reconstruction() {
        let store = store_with_blob();
        store
            .publish_class_set_summary(row(1), &CancellationToken::new())
            .unwrap();
        let conn = store.conn.lock().unwrap();
        let shape_error = conn
            .execute("UPDATE class_set_summary_reads SET digest = X'00'", [])
            .unwrap_err();
        assert!(shape_error.to_string().contains("CHECK constraint failed"));
        conn.execute(
            "UPDATE class_set_summary_reads SET digest = ?1",
            params![digest_byte(99).as_slice()],
        )
        .unwrap();
        drop(conn);

        let error = store
            .class_set_summary_for_digest(digest_byte(1))
            .unwrap_err();
        assert!(error.to_string().contains("did not rebuild"), "{error}");
    }

    #[test]
    fn the_same_lookup_digest_cannot_name_different_content() {
        let store = store_with_blob();
        store
            .publish_class_set_summary(row(1), &CancellationToken::new())
            .unwrap();
        let mut changed = row(1);
        changed.reached[0].point_id = 8;
        changed.content_digest = changed.canonical_content_digest();
        let error = store
            .publish_class_set_summary(changed, &CancellationToken::new())
            .unwrap_err();
        assert!(error.to_string().contains("different content"), "{error}");
    }

    #[test]
    fn checked_replacement_changes_dependency_and_output_evidence_atomically() {
        let store = store_with_blob();
        let original = row(1);
        let replacement = replacement_row();
        assert_ne!(original.output_digest(), replacement.output_digest());
        store
            .publish_class_set_summary(original.clone(), &CancellationToken::new())
            .unwrap();

        assert!(
            store
                .replace_class_set_summary(
                    *original.content_digest(),
                    replacement.clone(),
                    &CancellationToken::new(),
                )
                .unwrap()
        );
        assert_eq!(
            store.class_set_summary_for_digest(digest_byte(1)).unwrap(),
            Some(replacement.clone())
        );
        assert!(
            store
                .class_set_summary_dependents_of_lookup(digest_byte(14))
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            store
                .class_set_summary_dependents_of_lookup(digest_byte(83))
                .unwrap(),
            vec![ClassSetSummaryDependentRow {
                dependent_lookup_digest: digest_byte(1),
                dependency: replacement.dependencies[0].clone(),
            }]
        );
        let conn = store.conn.lock().unwrap();
        assert_eq!(
            conn.query_row("SELECT COUNT(*) FROM class_set_summaries", [], |row| {
                row.get::<_, i64>(0)
            })
            .unwrap(),
            1,
            "replacement must not accumulate same-lookup history"
        );
        drop(conn);

        assert!(
            !store
                .replace_class_set_summary(
                    *original.content_digest(),
                    replacement,
                    &CancellationToken::new(),
                )
                .unwrap(),
            "retrying an already-current replacement is idempotent"
        );
    }

    #[test]
    fn checked_replacement_supports_equal_output_stabilization() {
        let store = store_with_blob();
        let original = row(1);
        let replacement = evidence_only_replacement_row();
        assert_eq!(original.output_digest(), replacement.output_digest());
        assert_ne!(original.content_digest(), replacement.content_digest());
        store
            .publish_class_set_summary(original.clone(), &CancellationToken::new())
            .unwrap();

        assert!(
            store
                .replace_class_set_summary(
                    *original.content_digest(),
                    replacement.clone(),
                    &CancellationToken::new(),
                )
                .unwrap()
        );
        assert_eq!(
            store.class_set_summary_for_digest(digest_byte(1)).unwrap(),
            Some(replacement)
        );
    }

    #[test]
    fn checked_replacement_rejects_a_stale_expected_row() {
        let store = store_with_blob();
        let original = row(1);
        let replacement = replacement_row();
        store
            .publish_class_set_summary(original.clone(), &CancellationToken::new())
            .unwrap();
        store
            .replace_class_set_summary(
                *original.content_digest(),
                replacement.clone(),
                &CancellationToken::new(),
            )
            .unwrap();
        let mut next = replacement.clone();
        next.reached[0].point_id = 9;
        next.content_digest = next.canonical_content_digest();

        let error = store
            .replace_class_set_summary(*original.content_digest(), next, &CancellationToken::new())
            .unwrap_err();
        assert!(error.to_string().contains("stale current row"), "{error}");
        assert_eq!(
            store.class_set_summary_for_digest(digest_byte(1)).unwrap(),
            Some(replacement)
        );
    }

    #[test]
    fn cancelled_replacement_rolls_back_the_delete_and_candidate() {
        let store = store_with_blob();
        let original = row(1);
        store
            .publish_class_set_summary(original.clone(), &CancellationToken::new())
            .unwrap();
        let cancellation = CancellationToken::cancel_after_checks_for_test(4);

        let error = store
            .replace_class_set_summary(*original.content_digest(), replacement_row(), &cancellation)
            .unwrap_err();
        assert!(error.to_string().contains("cancelled"), "{error}");
        assert_eq!(
            store.class_set_summary_for_digest(digest_byte(1)).unwrap(),
            Some(original)
        );
        let conn = store.conn.lock().unwrap();
        assert_eq!(
            conn.query_row("SELECT COUNT(*) FROM class_set_summaries", [], |row| {
                row.get::<_, i64>(0)
            })
            .unwrap(),
            1
        );
    }

    #[test]
    fn cancellation_after_the_header_insert_rolls_back_every_row() {
        let store = store_with_blob();
        let cancellation = CancellationToken::cancel_after_checks_for_test(4);
        let error = store
            .publish_class_set_summary(row(1), &cancellation)
            .unwrap_err();
        assert!(error.to_string().contains("cancelled"), "{error}");
        let conn = store.conn.lock().unwrap();
        let count: i64 = conn
            .query_row("SELECT COUNT(*) FROM class_set_summaries", [], |row| {
                row.get(0)
            })
            .unwrap();
        assert_eq!(count, 0);
    }

    #[test]
    fn an_incomplete_owner_blob_cannot_publish_a_summary() {
        let store = store_with_blob();
        store
            .conn
            .lock()
            .unwrap()
            .execute("UPDATE blob_meta SET is_complete = 0", [])
            .unwrap();
        let error = store
            .publish_class_set_summary(row(1), &CancellationToken::new())
            .unwrap_err();
        assert!(error.to_string().contains("owner blob"), "{error}");
        assert_eq!(
            store.class_set_summary_for_digest(digest_byte(1)).unwrap(),
            None
        );
    }

    #[test]
    fn a_published_summary_is_hidden_when_its_owner_becomes_incomplete() {
        let store = store_with_blob();
        store
            .publish_class_set_summary(row(1), &CancellationToken::new())
            .unwrap();
        store
            .conn
            .lock()
            .unwrap()
            .execute("UPDATE blob_meta SET is_complete = 0", [])
            .unwrap();

        assert!(
            !store
                .contains_class_set_summary_procedure(
                    digest_byte(2),
                    &crate::analyzer::semantic::StorageLanguageKey::from_adapter("python"),
                )
                .unwrap()
        );
        assert_eq!(
            store.class_set_summary_for_digest(digest_byte(1)).unwrap(),
            None
        );
    }

    #[test]
    fn stale_hidden_summary_does_not_block_current_generation_publication() {
        let store = store_with_blob();
        store
            .publish_class_set_summary(row(1), &CancellationToken::new())
            .unwrap();
        store
            .conn
            .lock()
            .unwrap()
            .execute(
                "INSERT INTO analysis_epochs(lang, epoch, generation)
                 VALUES('python', 'next', 1)",
                [],
            )
            .unwrap();

        assert!(
            !store
                .contains_class_set_summary_procedure(
                    digest_byte(2),
                    &crate::analyzer::semantic::StorageLanguageKey::from_adapter("python"),
                )
                .unwrap()
        );
        assert_eq!(
            store.class_set_summary_for_digest(digest_byte(1)).unwrap(),
            None
        );

        insert_complete_python_blob(&store, REPLACEMENT_BLOB, 1);
        let prior_surface = root_surface();
        let mut refreshed_surface_header = prior_surface.header.clone();
        refreshed_surface_header.owner_blob_oid = REPLACEMENT_BLOB.to_string();
        store
            .publish_class_set_procedure_surface(
                ClassSetProcedureSurfaceRow::try_new(
                    refreshed_surface_header,
                    prior_surface.calls,
                    prior_surface.lexical_children,
                    prior_surface.reads,
                )
                .unwrap(),
                &CancellationToken::new(),
            )
            .unwrap();
        let mut replacement = row(1);
        replacement.header.attachment.blob_oid = REPLACEMENT_BLOB.to_string();
        replacement.content_digest = replacement.canonical_content_digest();
        assert!(
            store
                .publish_class_set_summary(replacement.clone(), &CancellationToken::new())
                .unwrap()
        );
        assert_eq!(
            store.class_set_summary_for_digest(digest_byte(1)).unwrap(),
            Some(replacement)
        );
    }

    #[test]
    fn missing_child_rows_fail_closed() {
        let store = store_with_blob();
        store
            .publish_class_set_summary(row(1), &CancellationToken::new())
            .unwrap();
        store
            .conn
            .lock()
            .unwrap()
            .execute("DELETE FROM class_set_summary_reached", [])
            .unwrap();
        let error = store
            .class_set_summary_for_digest(digest_byte(1))
            .unwrap_err();
        assert!(error.to_string().contains("counts disagree"), "{error}");
    }

    #[test]
    fn corrupt_children_make_idempotent_republication_fail_closed() {
        let store = store_with_blob();
        let summary = row(1);
        store
            .publish_class_set_summary(summary.clone(), &CancellationToken::new())
            .unwrap();
        store
            .conn
            .lock()
            .unwrap()
            .execute("DELETE FROM class_set_summary_reached", [])
            .unwrap();

        let error = store
            .publish_class_set_summary(summary.clone(), &CancellationToken::new())
            .unwrap_err();
        assert!(error.to_string().contains("counts disagree"), "{error}");
        let error = store
            .replace_class_set_summary(
                *summary.content_digest(),
                replacement_row(),
                &CancellationToken::new(),
            )
            .unwrap_err();
        assert!(error.to_string().contains("counts disagree"), "{error}");
    }

    fn stored_cascade_cost(store: &AnalyzerStore, oid: &str) -> (usize, usize) {
        stored_blob_cascade_costs(store, oid)
    }

    #[test]
    fn class_set_rows_and_payload_are_charged_to_blob_replacement() {
        let store = store_with_blob();
        let original = row(1);
        let before = stored_cascade_cost(&store, BLOB);
        store
            .publish_class_set_summary(original.clone(), &CancellationToken::new())
            .unwrap();
        let after = stored_cascade_cost(&store, BLOB);

        assert_eq!(after.0 - before.0, 12);
        assert_eq!(after.1 - before.1, 1043);

        store
            .replace_class_set_summary(
                *original.content_digest(),
                replacement_row(),
                &CancellationToken::new(),
            )
            .unwrap();
        assert_eq!(
            stored_cascade_cost(&store, BLOB),
            after,
            "same-shaped replacement remains bounded and fully accounted"
        );
    }

    #[test]
    fn class_set_cascade_costs_seek_owner_and_child_indexes() {
        for state in PlannerStatisticsState::BOTH {
            class_set_cascade_costs_seek_owner_and_child_indexes_in(state);
        }
    }

    fn class_set_cascade_costs_seek_owner_and_child_indexes_in(state: PlannerStatisticsState) {
        let store = store_with_blob();
        let conn = store.conn.lock().unwrap();
        state.install(&conn);
        let plan = explain_pin(&conn, &pinned("class_set_summary_cascade_costs"));

        assert!(
            plan.iter().any(|detail| {
                detail.contains("SEARCH summary_cost USING INDEX")
                    && detail.contains("class_set_summaries_owner_blob")
            }),
            "{state}: {plan:#?}"
        );
        assert!(
            plan.iter()
                .filter(|detail| detail.contains("SEARCH child_cost USING"))
                .count()
                >= 24,
            "{state}: {plan:#?}"
        );
        assert!(
            plan.iter().all(|detail| {
                !detail.contains("SCAN summary_cost") && !detail.contains("SCAN child_cost")
            }),
            "{state}: {plan:#?}"
        );
    }

    fn explain(store: &AnalyzerStore, state: PlannerStatisticsState, name: &str) -> Vec<String> {
        let conn = store.conn.lock().unwrap();
        state.install(&conn);
        explain_pin(&conn, &pinned(name))
    }

    #[test]
    fn reverse_dependency_queries_seek_the_named_indexes() {
        for state in PlannerStatisticsState::BOTH {
            reverse_dependency_queries_seek_the_named_indexes_in(state);
        }
    }

    fn reverse_dependency_queries_seek_the_named_indexes_in(state: PlannerStatisticsState) {
        let store = AnalyzerStore::open_ephemeral().unwrap();
        let by_lookup = explain(&store, state, "class_set_summary_dependents_by_lookup");
        assert!(
            by_lookup.iter().any(|detail| {
                detail.contains("SEARCH dependencies USING INDEX")
                    && detail.contains("class_set_summary_dependencies_child_lookup")
            }),
            "{state}: {by_lookup:#?}"
        );
        assert!(
            by_lookup
                .iter()
                .all(|detail| !detail.contains("SCAN dependencies")),
            "{state}: {by_lookup:#?}"
        );
        assert!(
            by_lookup.iter().any(|detail| {
                detail.contains("SEARCH sources USING PRIMARY KEY")
                    && detail.contains("summary_id=?")
                    && detail.contains("dependency_ordinal=?")
            }),
            "{state}: {by_lookup:#?}"
        );

        let by_lineage = explain(
            &store,
            state,
            "class_set_summary_dependents_by_lineage_entry",
        );
        assert!(
            by_lineage.iter().any(|detail| {
                detail.contains("SEARCH dependencies USING INDEX")
                    && detail.contains("class_set_summary_dependencies_lineage_entry")
            }),
            "{state}: {by_lineage:#?}"
        );
        assert!(
            by_lineage
                .iter()
                .all(|detail| !detail.contains("SCAN dependencies")),
            "{state}: {by_lineage:#?}"
        );
        assert!(
            by_lineage.iter().any(|detail| {
                detail.contains("SEARCH sources USING PRIMARY KEY")
                    && detail.contains("summary_id=?")
                    && detail.contains("dependency_ordinal=?")
            }),
            "{state}: {by_lineage:#?}"
        );

        let by_read = explain(&store, state, "class_set_summary_dependents_by_read");
        assert!(
            by_read.iter().any(|detail| {
                detail.contains("SEARCH reads USING")
                    && detail.contains("class_set_summary_reads_by_key")
            }),
            "{state}: {by_read:#?}"
        );
        assert!(
            by_read.iter().all(|detail| !detail.contains("SCAN reads")),
            "{state}: {by_read:#?}"
        );
    }

    #[test]
    fn exact_summary_lookups_seek_the_named_indexes() {
        for state in PlannerStatisticsState::BOTH {
            exact_summary_lookups_seek_the_named_indexes_in(state);
        }
    }

    fn exact_summary_lookups_seek_the_named_indexes_in(state: PlannerStatisticsState) {
        let store = AnalyzerStore::open_ephemeral().unwrap();
        let lookup = explain(&store, state, "class_set_summary_lookup");
        assert!(
            lookup
                .iter()
                .any(|detail| detail.contains("SEARCH summaries USING INDEX")
                    && detail.contains("class_set_summaries_lookup")),
            "{state}: {lookup:#?}"
        );
        assert!(
            lookup
                .iter()
                .all(|detail| !detail.contains("SCAN summaries")),
            "{state}: {lookup:#?}"
        );
        for seek in [
            "SEARCH blobs USING INTEGER PRIMARY KEY",
            "SEARCH meta USING PRIMARY KEY",
            "SEARCH active_blob USING INTEGER PRIMARY KEY",
            "SEARCH active_epoch USING PRIMARY KEY",
        ] {
            assert!(
                lookup.iter().any(|detail| detail.contains(seek)),
                "{state}: {lookup:#?}"
            );
        }
        let procedure = explain(&store, state, "class_set_summary_procedure");
        assert!(
            procedure
                .iter()
                .any(|detail| detail.contains("SEARCH summaries USING INDEX")
                    && detail.contains("class_set_summaries_lineage")),
            "{state}: {procedure:#?}"
        );
        assert!(
            procedure
                .iter()
                .all(|detail| !detail.contains("SCAN summaries")),
            "{state}: {procedure:#?}"
        );
        let family = explain(&store, state, "class_set_summary_family");
        assert!(
            family.iter().any(|detail| {
                detail.contains("SEARCH summaries USING INDEX")
                    && detail.contains("class_set_summaries_exact_family")
            }),
            "{state}: {family:#?}"
        );
        assert!(
            family
                .iter()
                .all(|detail| !detail.contains("SCAN summaries")),
            "{state}: {family:#?}"
        );
        assert!(
            family
                .iter()
                .any(|detail| { detail.contains("SEARCH entry_facts USING PRIMARY KEY") }),
            "{state}: {family:#?}"
        );
        assert!(
            family
                .iter()
                .all(|detail| !detail.contains("SCAN entry_facts")),
            "{state}: {family:#?}"
        );

        for table in [
            "class_set_summary_facts",
            "class_set_summary_exits",
            "class_set_summary_reached",
            "class_set_summary_dependencies",
            "class_set_summary_dependency_sources",
            "class_set_summary_reads",
            "class_set_summary_charges",
        ] {
            let plan = explain(&store, state, table);
            assert!(
                plan.iter().any(|detail| detail.contains("SEARCH")
                    && detail.contains(table)
                    && detail.contains("PRIMARY KEY")),
                "{table} {state}: {plan:#?}"
            );
            assert!(
                plan.iter()
                    .all(|detail| !detail.contains(&format!("SCAN {table}"))),
                "{table} {state}: {plan:#?}"
            );
        }
    }

    #[test]
    fn relation_only_output_digest_rejects_an_absent_fact_reference() {
        let summary = row(1);
        let mut exits = summary.exits.clone();
        exits[0].fact_ordinal = 99;

        let error =
            class_set_summary_output_digest(&summary.facts, &exits, &summary.reached).unwrap_err();
        assert!(error.to_string().contains("absent fact 99"), "{error}");
    }

    #[test]
    fn deleting_the_owner_blob_cascades_the_whole_summary() {
        let store = store_with_blob();
        let original = row(1);
        store
            .publish_class_set_summary(original.clone(), &CancellationToken::new())
            .unwrap();
        store
            .replace_class_set_summary(
                *original.content_digest(),
                replacement_row(),
                &CancellationToken::new(),
            )
            .unwrap();
        {
            let conn = store.conn.lock().unwrap();
            let _fixture = crate::analyzer::store::sealed_families::Fixture::new(&conn);
            conn.execute(
                "DELETE FROM blobs WHERE blob_oid = ?1 AND lang = 'python'",
                params![BLOB],
            )
            .unwrap();
        }
        assert_eq!(
            store.class_set_summary_for_digest(digest_byte(1)).unwrap(),
            None
        );
    }
}
