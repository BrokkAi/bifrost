use brokk_bifrost_core::{analyzer::Language, gitblob::ParseVariant};
use brokk_bifrost_semantic_api::analyzer::semantic::read_ledger::ReadKey;

pub type ClassSetSummaryDigest = [u8; 32];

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
    pub owner_storage_language_key:
        brokk_bifrost_semantic_api::analyzer::semantic::StorageLanguageKey,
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
    pub storage_language_key: brokk_bifrost_semantic_api::analyzer::semantic::StorageLanguageKey,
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

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClassSetSummaryChargeRow {
    pub kind: String,
    pub amount: u64,
}

use crate::error::{Result, StoreError};
use brokk_bifrost_core::CancellationToken;
use brokk_bifrost_core::analyzer::canonical_hash::Sha256;
use brokk_bifrost_core::hash::HashSet;
use brokk_bifrost_semantic_api::analyzer::semantic::StableDigest;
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
pub struct ClassSetSummaryDependencyRow {
    pub ordinal: u32,
    pub callee_procedure_lineage: ClassSetSummaryDigest,
    pub callee_entry_selector_digest: ClassSetSummaryDigest,
    pub expected_output_digest: ClassSetSummaryOutputDigest,
    pub consumed_child_lookup_digest: ClassSetSummaryDigest,
    pub entry: ClassSetSummaryDependencyEntryRow,
    pub source_witnesses: Vec<ClassSetSummaryDigest>,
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

    #[doc(hidden)]
    pub fn content_digest_with_reads(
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

#[doc(hidden)]
pub fn validate_class_set_summary_relation(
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

#[doc(hidden)]
pub fn require_dense(name: &str, ordinals: impl Iterator<Item = u32>) -> Result<()> {
    for (expected, actual) in ordinals.enumerate() {
        if usize::try_from(actual).ok() != Some(expected) {
            return Err(StoreError::new(format!(
                "class-set {name} ordinal {actual} is not dense at {expected}"
            )));
        }
    }
    Ok(())
}

#[doc(hidden)]
pub fn require_flow_source(source: &ClassSetSummaryFactSourceRow) -> Result<()> {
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
    #[doc(hidden)]
    pub fn new(domain: &[u8]) -> Self {
        Self(crate::class_set_summaries::new_sha256_with_length_prefixed_domain(domain))
    }
    #[doc(hidden)]
    pub fn bytes(&mut self, bytes: &[u8]) {
        crate::class_set_summaries::update_sha256_with_length_prefix(&mut self.0, bytes);
    }
    #[doc(hidden)]
    pub fn text(&mut self, text: &str) {
        crate::class_set_summaries::update_sha256_with_length_prefixed_text(&mut self.0, text);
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
    pub fn source(&mut self, source: &ClassSetSummaryFactSourceRow) {
        match source {
            ClassSetSummaryFactSourceRow::None => self.tag(0),
            ClassSetSummaryFactSourceRow::Entry => self.tag(1),
            ClassSetSummaryFactSourceRow::Event(key) => {
                self.tag(2);
                self.bytes(key);
            }
        }
    }
    #[doc(hidden)]
    pub fn fact_shape(&mut self, shape: &ClassSetSummaryFactShapeRow) {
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
    #[doc(hidden)]
    pub fn finish(self) -> [u8; 32] {
        brokk_bifrost_core::analyzer::canonical_hash::finish_sha256(self.0)
    }
}

#[doc(hidden)]
pub fn update_sha256_with_length_prefix(hasher: &mut Sha256, value: &[u8]) {
    brokk_bifrost_semantic_api::analyzer::semantic::digest::update_length_delimited_sha256(
        hasher, value,
    );
}

#[doc(hidden)]
pub fn update_sha256_with_length_prefixed_text(hasher: &mut Sha256, value: &str) {
    update_sha256_with_length_prefix(hasher, value.as_bytes());
}

#[doc(hidden)]
pub fn update_sha256_with_length_prefixed_byte(hasher: &mut Sha256, value: u8) {
    update_sha256_with_length_prefix(hasher, &[value]);
}

#[doc(hidden)]
pub fn update_sha256_with_length_prefixed_u64(hasher: &mut Sha256, value: u64) {
    update_sha256_with_length_prefix(hasher, &value.to_le_bytes());
}

#[doc(hidden)]
pub fn new_sha256_with_length_prefixed_domain(domain: &[u8]) -> Sha256 {
    brokk_bifrost_semantic_api::analyzer::semantic::digest::new_length_delimited_sha256(domain)
}

#[doc(hidden)]
pub fn valid_workspace_relative_path(path: &Path) -> bool {
    path.to_str().is_some_and(|path_text| {
        !path_text.is_empty()
            && brokk_bifrost_semantic_api::analyzer::semantic::WorkspaceRelativePath::try_from_path(
                path,
            )
            .is_ok_and(|normalized| normalized.as_str() == path_text)
    })
}

#[doc(hidden)]
pub fn ensure_store_not_cancelled(
    cancellation: &CancellationToken,
    message: &'static str,
) -> Result<()> {
    if cancellation.is_cancelled() {
        Err(StoreError::new(message))
    } else {
        Ok(())
    }
}

use std::path::Path;
