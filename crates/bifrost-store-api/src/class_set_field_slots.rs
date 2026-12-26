use brokk_bifrost_core::analyzer::Language;
use brokk_bifrost_semantic_api::analyzer::semantic::SemanticWork;

pub type ClassSetFieldSlotDigest = [u8; 32];

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ClassSetFieldSlotIndexKey {
    pub language: Language,
    pub workspace_content_digest: ClassSetFieldSlotDigest,
    pub provider_behavior_digest: ClassSetFieldSlotDigest,
    pub active_pack_digest: ClassSetFieldSlotDigest,
    pub adapter_semantics_digest: ClassSetFieldSlotDigest,
    pub representation_version: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClassSetFieldSlotArtifactRow {
    pub rel_path: String,
    pub public_digest: ClassSetFieldSlotDigest,
    pub work: SemanticWork,
    pub construction_peak: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClassSetFieldSlotClassRow {
    Workspace {
        declaration_id: String,
        fq_name: String,
        rel_path: String,
    },
    External {
        fq_name: String,
        symbol_id: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClassSetFieldSlotAtomValueRow {
    Class(ClassSetFieldSlotClassRow),
    Unknown(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClassSetFieldSlotSourceRow {
    pub rel_path: String,
    pub start_byte: u32,
    pub start_line: u32,
    pub start_byte_column: u32,
    pub end_byte: u32,
    pub end_line: u32,
    pub end_byte_column: u32,
    pub kind: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClassSetFieldSlotAtomRow {
    pub value: ClassSetFieldSlotAtomValueRow,
    pub source: ClassSetFieldSlotSourceRow,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClassSetFieldSlotRow {
    pub owner: ClassSetFieldSlotClassRow,
    pub member: String,
    pub atoms: Vec<ClassSetFieldSlotAtomRow>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ClassSetFieldStoreSurveyRow {
    pub stores: Vec<ClassSetFieldStoreRow>,
    pub unknown_members: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClassSetFieldStoreRow {
    pub owner: Option<ClassSetFieldSlotClassRow>,
    pub member: String,
}

use crate::error::{Result, StoreError};
use brokk_bifrost_core::CancellationToken;
use brokk_bifrost_core::analyzer::canonical_hash::Sha256;
use brokk_bifrost_semantic_api::analyzer::semantic::{SourcePosition, SourceSpan};
use std::path::Path;
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClassSetFieldSlotIndexRow {
    pub key: ClassSetFieldSlotIndexKey,
    pub slots: Vec<ClassSetFieldSlotRow>,
    pub artifacts: Vec<ClassSetFieldSlotArtifactRow>,
    pub store_survey: ClassSetFieldStoreSurveyRow,
    content_digest: ClassSetFieldSlotDigest,
}

impl ClassSetFieldSlotIndexRow {
    pub fn try_new(
        key: ClassSetFieldSlotIndexKey,
        slots: Vec<ClassSetFieldSlotRow>,
        artifacts: Vec<ClassSetFieldSlotArtifactRow>,
        store_survey: ClassSetFieldStoreSurveyRow,
    ) -> Result<Self> {
        Self::try_new_cancellable(key, slots, artifacts, store_survey, None)
    }

    #[doc(hidden)]
    pub fn try_new_cancellable(
        key: ClassSetFieldSlotIndexKey,
        slots: Vec<ClassSetFieldSlotRow>,
        artifacts: Vec<ClassSetFieldSlotArtifactRow>,
        store_survey: ClassSetFieldStoreSurveyRow,
        cancellation: Option<&CancellationToken>,
    ) -> Result<Self> {
        ensure_optional_cancellation(cancellation)?;
        if key.language == Language::None || key.representation_version == 0 {
            return Err(StoreError::new("class-set field-slot key is invalid"));
        }
        for slot in &slots {
            ensure_optional_cancellation(cancellation)?;
            validate_class(&slot.owner)?;
            if slot.member.is_empty() || slot.atoms.is_empty() {
                return Err(StoreError::new(
                    "class-set field slot has an empty member or atom set",
                ));
            }
            for atom in &slot.atoms {
                ensure_optional_cancellation(cancellation)?;
                match &atom.value {
                    ClassSetFieldSlotAtomValueRow::Class(class) => validate_class(class)?,
                    ClassSetFieldSlotAtomValueRow::Unknown(reason) if reason.is_empty() => {
                        return Err(StoreError::new(
                            "class-set field-slot unknown reason is empty",
                        ));
                    }
                    ClassSetFieldSlotAtomValueRow::Unknown(_) => {}
                }
                if !crate::class_set_summaries::valid_workspace_relative_path(Path::new(
                    &atom.source.rel_path,
                )) || SourceSpan::new(
                    SourcePosition::new(
                        atom.source.start_byte,
                        atom.source.start_line,
                        atom.source.start_byte_column,
                    ),
                    SourcePosition::new(
                        atom.source.end_byte,
                        atom.source.end_line,
                        atom.source.end_byte_column,
                    ),
                )
                .is_err()
                    || !valid_source_kind(&atom.source.kind)
                {
                    return Err(StoreError::new("class-set field-slot source is invalid"));
                }
                if let ClassSetFieldSlotAtomValueRow::Unknown(reason) = &atom.value
                    && !valid_unknown_reason(reason)
                {
                    return Err(StoreError::new(
                        "class-set field-slot unknown reason is invalid",
                    ));
                }
            }
        }
        ensure_optional_cancellation(cancellation)?;
        if slots.windows(2).any(|pair| {
            class_row_order(&pair[0].owner, &pair[1].owner)
                .then_with(|| pair[0].member.cmp(&pair[1].member))
                .is_ge()
        }) || slots.iter().any(|slot| {
            slot.atoms
                .windows(2)
                .any(|pair| atom_row_order(&pair[0], &pair[1]).is_ge())
        }) {
            return Err(StoreError::new(
                "class-set field-slot rows are not canonical",
            ));
        }
        for store in &store_survey.stores {
            ensure_optional_cancellation(cancellation)?;
            if store.member.is_empty() {
                return Err(StoreError::new(
                    "class-set field-store survey has an empty member",
                ));
            }
            if let Some(owner) = &store.owner {
                validate_class(owner)?;
            }
        }
        if store_survey
            .stores
            .windows(2)
            .any(|pair| field_store_row_order(&pair[0], &pair[1]).is_ge())
        {
            return Err(StoreError::new(
                "class-set field-store survey rows are not canonical",
            ));
        }
        if artifacts
            .windows(2)
            .any(|pair| pair[0].rel_path >= pair[1].rel_path)
            || artifacts.iter().any(|artifact| {
                !crate::class_set_summaries::valid_workspace_relative_path(Path::new(
                    &artifact.rel_path,
                )) || artifact.work.source_bytes != 0
                    || i64::try_from(artifact.construction_peak).is_err()
            })
        {
            return Err(StoreError::new(
                "class-set field-slot artifact identities are not canonical",
            ));
        }
        enforce_payload_bounds_cancellable(&store_survey, &slots, &artifacts, cancellation)?;
        let mut row = Self {
            key,
            slots,
            artifacts,
            store_survey,
            content_digest: [0; 32],
        };
        row.content_digest = row.canonical_content_digest_cancellable(cancellation)?;
        Ok(row)
    }

    pub const fn content_digest(&self) -> &ClassSetFieldSlotDigest {
        &self.content_digest
    }

    #[doc(hidden)]
    pub fn canonical_content_digest_cancellable(
        &self,
        cancellation: Option<&CancellationToken>,
    ) -> Result<ClassSetFieldSlotDigest> {
        let mut hash = FieldSlotDigest::new(b"bifrost-class-set-field-slot-store-v3");
        hash.text(self.key.language.config_label());
        hash.bytes(&self.key.workspace_content_digest);
        hash.bytes(&self.key.provider_behavior_digest);
        hash.bytes(&self.key.active_pack_digest);
        hash.bytes(&self.key.adapter_semantics_digest);
        hash.u64(u64::from(self.key.representation_version));
        hash.u64(self.store_survey.stores.len() as u64);
        for store in &self.store_survey.stores {
            ensure_optional_cancellation(cancellation)?;
            match &store.owner {
                Some(owner) => {
                    hash.tag(1);
                    hash.class(owner);
                }
                None => hash.tag(0),
            }
            hash.text(&store.member);
        }
        hash.tag(u8::from(self.store_survey.unknown_members));
        hash.u64(self.artifacts.len() as u64);
        for artifact in &self.artifacts {
            ensure_optional_cancellation(cancellation)?;
            hash.text(&artifact.rel_path);
            hash.bytes(&artifact.public_digest);
            hash.semantic_work(artifact.work);
            hash.u64(artifact.construction_peak);
        }
        hash.u64(self.slots.len() as u64);
        for slot in &self.slots {
            ensure_optional_cancellation(cancellation)?;
            hash.class(&slot.owner);
            hash.text(&slot.member);
            hash.u64(slot.atoms.len() as u64);
            for atom in &slot.atoms {
                ensure_optional_cancellation(cancellation)?;
                match &atom.value {
                    ClassSetFieldSlotAtomValueRow::Class(class) => {
                        hash.tag(0);
                        hash.class(class);
                    }
                    ClassSetFieldSlotAtomValueRow::Unknown(reason) => {
                        hash.tag(1);
                        hash.text(reason);
                    }
                }
                hash.text(&atom.source.rel_path);
                hash.u64(u64::from(atom.source.start_byte));
                hash.u64(u64::from(atom.source.start_line));
                hash.u64(u64::from(atom.source.start_byte_column));
                hash.u64(u64::from(atom.source.end_byte));
                hash.u64(u64::from(atom.source.end_line));
                hash.u64(u64::from(atom.source.end_byte_column));
                hash.text(&atom.source.kind);
            }
        }
        Ok(hash.finish())
    }
}

#[doc(hidden)]
pub fn class_row_order(
    left: &ClassSetFieldSlotClassRow,
    right: &ClassSetFieldSlotClassRow,
) -> std::cmp::Ordering {
    match (left, right) {
        (
            ClassSetFieldSlotClassRow::Workspace {
                declaration_id: left_id,
                fq_name: left_name,
                rel_path: left_path,
            },
            ClassSetFieldSlotClassRow::Workspace {
                declaration_id: right_id,
                fq_name: right_name,
                rel_path: right_path,
            },
        ) => left_name
            .cmp(right_name)
            .then_with(|| left_path.cmp(right_path))
            .then_with(|| left_id.cmp(right_id)),
        (ClassSetFieldSlotClassRow::Workspace { .. }, _) => std::cmp::Ordering::Less,
        (_, ClassSetFieldSlotClassRow::Workspace { .. }) => std::cmp::Ordering::Greater,
        (
            ClassSetFieldSlotClassRow::External {
                fq_name: left_name,
                symbol_id: left_id,
            },
            ClassSetFieldSlotClassRow::External {
                fq_name: right_name,
                symbol_id: right_id,
            },
        ) => left_name
            .cmp(right_name)
            .then_with(|| left_id.cmp(right_id)),
    }
}

#[doc(hidden)]
pub fn field_store_row_order(
    left: &ClassSetFieldStoreRow,
    right: &ClassSetFieldStoreRow,
) -> std::cmp::Ordering {
    match (&left.owner, &right.owner) {
        (None, None) => left.member.cmp(&right.member),
        (None, Some(_)) => std::cmp::Ordering::Less,
        (Some(_), None) => std::cmp::Ordering::Greater,
        (Some(left_owner), Some(right_owner)) => {
            class_row_order(left_owner, right_owner).then_with(|| left.member.cmp(&right.member))
        }
    }
}

#[doc(hidden)]
pub fn atom_row_order(
    left: &ClassSetFieldSlotAtomRow,
    right: &ClassSetFieldSlotAtomRow,
) -> std::cmp::Ordering {
    let value = match (&left.value, &right.value) {
        (
            ClassSetFieldSlotAtomValueRow::Class(left),
            ClassSetFieldSlotAtomValueRow::Class(right),
        ) => class_row_order(left, right),
        (ClassSetFieldSlotAtomValueRow::Class(_), ClassSetFieldSlotAtomValueRow::Unknown(_)) => {
            std::cmp::Ordering::Less
        }
        (ClassSetFieldSlotAtomValueRow::Unknown(_), ClassSetFieldSlotAtomValueRow::Class(_)) => {
            std::cmp::Ordering::Greater
        }
        (
            ClassSetFieldSlotAtomValueRow::Unknown(left),
            ClassSetFieldSlotAtomValueRow::Unknown(right),
        ) => left.cmp(right),
    };
    value
        .then_with(|| left.source.rel_path.cmp(&right.source.rel_path))
        .then_with(|| left.source.start_byte.cmp(&right.source.start_byte))
        .then_with(|| left.source.end_byte.cmp(&right.source.end_byte))
        .then_with(|| left.source.kind.cmp(&right.source.kind))
}

/// Source kinds accepted by the persisted field-slot representation.
pub const CLASS_SET_FIELD_SLOT_SOURCE_KINDS: &[&str] = &[
    "constructor_call",
    "exact_call_result",
    "exact_access_result",
    "literal",
    "container_literal",
    "declared_parameter",
    "root_receiver",
    "unknown",
];

/// Unknown reasons accepted by the persisted field-slot representation.
///
/// A guard's `unmodeled_guard:<class>` reason is deliberately absent. The
/// field-slot index persists only the unknown atoms it builds itself; any other
/// unknown reason in a stored value's seed, a guard's included, marks the slot
/// incomplete and is written as `field_slot_incomplete` instead (`observe_seed`
/// and `finish` in bifrost-flow's type_flow/field_slots.rs). A guard narrows a
/// value inside one root's plan and never seeds a slot.
pub const CLASS_SET_FIELD_SLOT_UNKNOWN_REASONS: &[&str] = &[
    "root_parameter",
    "self_receiver",
    "variadic_parameter",
    "unresolved_call",
    "truncated",
    "unmodeled_load",
    "await",
    "capture",
    "ambiguous_callee",
    "external_not_modeled",
    "unresolved_base",
    "dynamic_attributes",
    "pack_incomplete",
    "uncertain_flow",
    "field_slot_incomplete",
    "dynamic_field_write",
    "solver_budget",
    "semantic_budget",
    "incomplete_root",
    "open_type_bound",
    "scalar_receiver",
    "class_creation",
    "class_object",
    "unmodeled_predicate",
];

#[doc(hidden)]
pub fn valid_source_kind(kind: &str) -> bool {
    CLASS_SET_FIELD_SLOT_SOURCE_KINDS.contains(&kind)
}

#[doc(hidden)]
pub fn valid_unknown_reason(reason: &str) -> bool {
    CLASS_SET_FIELD_SLOT_UNKNOWN_REASONS.contains(&reason)
}

#[doc(hidden)]
pub fn validate_class(class: &ClassSetFieldSlotClassRow) -> Result<()> {
    match class {
        ClassSetFieldSlotClassRow::Workspace {
            declaration_id,
            fq_name,
            rel_path,
        } if !declaration_id.is_empty()
            && !fq_name.is_empty()
            && crate::class_set_summaries::valid_workspace_relative_path(Path::new(rel_path)) =>
        {
            Ok(())
        }
        ClassSetFieldSlotClassRow::External { fq_name, symbol_id }
            if !fq_name.is_empty() && !symbol_id.is_empty() =>
        {
            Ok(())
        }
        _ => Err(StoreError::new("class-set field-slot class is invalid")),
    }
}

#[doc(hidden)]
pub fn payload_text_bytes_cancellable(
    store_survey: &ClassSetFieldStoreSurveyRow,
    slots: &[ClassSetFieldSlotRow],
    artifacts: &[ClassSetFieldSlotArtifactRow],
    cancellation: Option<&CancellationToken>,
) -> Result<usize> {
    #[doc(hidden)]
    pub fn checked_add(left: usize, right: usize) -> Result<usize> {
        left.checked_add(right).ok_or_else(|| {
            StoreError::resource_bound("class-set field-slot payload text size overflows usize")
        })
    }

    #[doc(hidden)]
    pub fn class_bytes(class: &ClassSetFieldSlotClassRow) -> Result<usize> {
        match class {
            ClassSetFieldSlotClassRow::Workspace {
                declaration_id,
                fq_name,
                rel_path,
            } => checked_add(
                checked_add(declaration_id.len(), fq_name.len())?,
                rel_path.len(),
            ),
            ClassSetFieldSlotClassRow::External { fq_name, symbol_id } => {
                checked_add(fq_name.len(), symbol_id.len())
            }
        }
    }

    let mut total = 0usize;
    for artifact in artifacts {
        ensure_optional_cancellation(cancellation)?;
        total = checked_add(total, artifact.rel_path.len())?;
    }
    for store in &store_survey.stores {
        ensure_optional_cancellation(cancellation)?;
        if let Some(owner) = &store.owner {
            total = checked_add(total, class_bytes(owner)?)?;
        }
        total = checked_add(total, store.member.len())?;
    }
    for slot in slots {
        ensure_optional_cancellation(cancellation)?;
        total = checked_add(total, class_bytes(&slot.owner)?)?;
        total = checked_add(total, slot.member.len())?;
        for atom in &slot.atoms {
            ensure_optional_cancellation(cancellation)?;
            let value_bytes = match &atom.value {
                ClassSetFieldSlotAtomValueRow::Class(class) => class_bytes(class)?,
                ClassSetFieldSlotAtomValueRow::Unknown(reason) => reason.len(),
            };
            total = checked_add(total, value_bytes)?;
            total = checked_add(total, atom.source.rel_path.len())?;
            total = checked_add(total, atom.source.kind.len())?;
        }
    }
    Ok(total)
}

#[doc(hidden)]
pub fn enforce_payload_bounds_cancellable(
    store_survey: &ClassSetFieldStoreSurveyRow,
    slots: &[ClassSetFieldSlotRow],
    artifacts: &[ClassSetFieldSlotArtifactRow],
    cancellation: Option<&CancellationToken>,
) -> Result<()> {
    ensure_optional_cancellation(cancellation)?;
    if slots.len() > MAX_FIELD_SLOTS {
        return Err(StoreError::resource_bound(format!(
            "class-set field-slot count exceeds {MAX_FIELD_SLOTS}"
        )));
    }
    if artifacts.len() > MAX_FIELD_SLOT_ARTIFACTS {
        return Err(StoreError::resource_bound(format!(
            "class-set field-slot artifact count exceeds {MAX_FIELD_SLOT_ARTIFACTS}"
        )));
    }
    if store_survey.stores.len() > MAX_FIELD_SLOT_STORES {
        return Err(StoreError::resource_bound(format!(
            "class-set field-store survey count exceeds {MAX_FIELD_SLOT_STORES}"
        )));
    }
    let atom_count = slots.iter().try_fold(0usize, |total, slot| {
        ensure_optional_cancellation(cancellation)?;
        total.checked_add(slot.atoms.len()).ok_or_else(|| {
            StoreError::resource_bound("class-set field-slot atom count overflows usize")
        })
    })?;
    if atom_count > MAX_FIELD_SLOT_ATOMS {
        return Err(StoreError::resource_bound(format!(
            "class-set field-slot atom count exceeds {MAX_FIELD_SLOT_ATOMS}"
        )));
    }
    enforce_declared_payload_bounds(
        store_survey.stores.len(),
        slots.len(),
        atom_count,
        artifacts.len(),
        payload_text_bytes_cancellable(store_survey, slots, artifacts, cancellation)?,
    )
}

#[doc(hidden)]
pub fn enforce_declared_payload_bounds(
    store_count: usize,
    slot_count: usize,
    atom_count: usize,
    artifact_count: usize,
    text_bytes: usize,
) -> Result<()> {
    let fixed_bytes = store_count
        .checked_mul(std::mem::size_of::<ClassSetFieldStoreRow>())
        .and_then(|stores| {
            slot_count
                .checked_mul(std::mem::size_of::<ClassSetFieldSlotRow>())
                .and_then(|slots| stores.checked_add(slots))
        })
        .and_then(|bytes| {
            atom_count
                .checked_mul(std::mem::size_of::<ClassSetFieldSlotAtomRow>())
                .and_then(|atoms| bytes.checked_add(atoms))
        })
        .and_then(|bytes| {
            artifact_count
                .checked_mul(std::mem::size_of::<ClassSetFieldSlotArtifactRow>())
                .and_then(|artifacts| bytes.checked_add(artifacts))
        })
        .and_then(|bytes| bytes.checked_add(text_bytes))
        .and_then(|bytes| bytes.checked_mul(2))
        .ok_or_else(|| {
            StoreError::resource_bound("class-set field-slot retained size overflows usize")
        })?;
    if fixed_bytes > MAX_FIELD_SLOT_RETAINED_BYTES {
        return Err(StoreError::resource_bound(format!(
            "class-set field-slot retained size exceeds {MAX_FIELD_SLOT_RETAINED_BYTES} bytes"
        )));
    }
    Ok(())
}

struct FieldSlotDigest(Sha256);

impl FieldSlotDigest {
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
    pub fn class(&mut self, class: &ClassSetFieldSlotClassRow) {
        match class {
            ClassSetFieldSlotClassRow::Workspace {
                declaration_id,
                fq_name,
                rel_path,
            } => {
                self.tag(0);
                self.text(declaration_id);
                self.text(fq_name);
                self.text(rel_path);
            }
            ClassSetFieldSlotClassRow::External { fq_name, symbol_id } => {
                self.tag(1);
                self.text(fq_name);
                self.text(symbol_id);
            }
        }
    }

    #[doc(hidden)]
    pub fn semantic_work(&mut self, work: SemanticWork) {
        for amount in semantic_work_values(work) {
            self.u64(amount as u64);
        }
    }

    #[doc(hidden)]
    pub fn finish(self) -> [u8; 32] {
        brokk_bifrost_core::analyzer::canonical_hash::finish_sha256(self.0)
    }
}

#[doc(hidden)]
pub const MAX_FIELD_SLOTS: usize = 262_144;
#[doc(hidden)]
pub const MAX_FIELD_SLOT_ATOMS: usize = 262_144;
#[doc(hidden)]
pub const MAX_FIELD_SLOT_ARTIFACTS: usize = 262_144;
#[doc(hidden)]
pub const MAX_FIELD_SLOT_STORES: usize = 262_144;
#[doc(hidden)]
pub const MAX_FIELD_SLOT_RETAINED_BYTES: usize = 64 * 1024 * 1024;
#[doc(hidden)]
pub const MAX_FIELD_SLOT_TEXT_BYTES: usize = MAX_FIELD_SLOT_RETAINED_BYTES;

#[doc(hidden)]
pub fn ensure_not_cancelled(cancellation: &CancellationToken) -> Result<()> {
    crate::class_set_summaries::ensure_store_not_cancelled(
        cancellation,
        "class-set field-slot publication cancelled",
    )
}

#[doc(hidden)]
pub fn ensure_optional_cancellation(cancellation: Option<&CancellationToken>) -> Result<()> {
    match cancellation {
        Some(cancellation) => ensure_not_cancelled(cancellation),
        None => Ok(()),
    }
}

#[doc(hidden)]
pub fn semantic_work_values(work: SemanticWork) -> [usize; 16] {
    [
        work.source_bytes,
        work.procedures,
        work.blocks,
        work.program_points,
        work.values,
        work.allocations,
        work.call_sites,
        work.memory_locations,
        work.captures,
        work.source_mappings,
        work.evidence,
        work.gaps,
        work.events,
        work.control_edges,
        work.nested_entries,
        work.owned_text_bytes,
    ]
}
