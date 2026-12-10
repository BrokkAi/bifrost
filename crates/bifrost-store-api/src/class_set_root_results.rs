use brokk_bifrost_core::analyzer::Language;
use brokk_bifrost_semantic_api::analyzer::semantic::{SourceSpan, UnknownReason};
use std::path::PathBuf;

pub type ClassSetRootResultDigest = [u8; 32];

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ClassSetRootResultGenerationKey {
    pub language: Language,
    pub workspace_content_digest: ClassSetRootResultDigest,
    pub provider_behavior_digest: ClassSetRootResultDigest,
    pub active_pack_digest: ClassSetRootResultDigest,
    pub field_slots_digest: ClassSetRootResultDigest,
    pub semantics_digest: ClassSetRootResultDigest,
    pub representation_version: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct FindingFreeClassSetRootKey {
    pub generation: ClassSetRootResultGenerationKey,
    pub root_public_digest: ClassSetRootResultDigest,
    pub owner_storage_language_key:
        brokk_bifrost_semantic_api::analyzer::semantic::StorageLanguageKey,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PersistedClassSetStatus {
    Known,
    Partial,
    NoInformation,
    Inconclusive,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PersistedClassSetAtom {
    WorkspaceClass(Box<str>),
    ExternalClass(Box<str>),
    Unknown(UnknownReason),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PersistedClassSetRootRow {
    pub ordinal: u32,
    pub relative_path: PathBuf,
    pub span: SourceSpan,
    pub member: Box<str>,
    pub atom: PersistedClassSetAtom,
    pub status: PersistedClassSetStatus,
    pub guard_only: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClassSetRootResultRejection {
    Validation,
    ResourceBound,
}

impl PersistedClassSetStatus {
    pub const fn label(self) -> &'static str {
        match self {
            Self::Known => "known",
            Self::Partial => "partial",
            Self::NoInformation => "no_information",
            Self::Inconclusive => "inconclusive",
        }
    }

    pub fn from_label(label: &str) -> Option<Self> {
        match label {
            "known" => Some(Self::Known),
            "partial" => Some(Self::Partial),
            "no_information" => Some(Self::NoInformation),
            "inconclusive" => Some(Self::Inconclusive),
            _ => None,
        }
    }
}

use crate::class_set_summaries::ClassSetSummaryAttachment;
use crate::error::{Result, StoreError};
use brokk_bifrost_core::CancellationToken;
use brokk_bifrost_core::analyzer::canonical_hash::Sha256;
use std::{cmp::Ordering, path::Path};
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FindingFreeClassSetRootResult {
    pub key: FindingFreeClassSetRootKey,
    pub attachment: ClassSetSummaryAttachment,
    pub rows: Vec<PersistedClassSetRootRow>,
    content_digest: ClassSetRootResultDigest,
    payload_text_bytes: usize,
    retained_bytes: usize,
}

impl FindingFreeClassSetRootResult {
    /// Build the canonical persisted representation from stable projected rows.
    ///
    /// Input ordinals are ignored. Rows are sorted by their complete rendered
    /// payload and assigned dense ordinals, so callers do not duplicate store
    /// ordering or digest rules.
    pub fn try_new(
        key: FindingFreeClassSetRootKey,
        attachment: ClassSetSummaryAttachment,
        mut rows: Vec<PersistedClassSetRootRow>,
    ) -> Result<Self> {
        validate_key_and_attachment(&key, &attachment)?;
        if rows.len() > MAX_CLASS_SET_ROOT_ROWS {
            return Err(StoreError::resource_bound(format!(
                "class-set root row count exceeds {MAX_CLASS_SET_ROOT_ROWS}"
            )));
        }
        for row in &rows {
            validate_row(row)?;
        }
        rows.sort_by(row_payload_order);
        if rows
            .windows(2)
            .any(|pair| row_payload_order(&pair[0], &pair[1]).is_eq())
        {
            return Err(StoreError::new(
                "class-set root result contains duplicate projected rows",
            ));
        }
        for (ordinal, row) in rows.iter_mut().enumerate() {
            row.ordinal = u32::try_from(ordinal).map_err(|_| {
                StoreError::resource_bound("class-set root result ordinal exceeds u32")
            })?;
        }
        Self::try_from_canonical_rows(key, attachment, rows, None)
    }

    pub fn content_digest(&self) -> &ClassSetRootResultDigest {
        &self.content_digest
    }

    pub fn payload_text_bytes(&self) -> usize {
        self.payload_text_bytes
    }

    pub fn retained_bytes(&self) -> usize {
        self.retained_bytes
    }

    #[doc(hidden)]
    pub fn try_from_canonical_rows(
        key: FindingFreeClassSetRootKey,
        attachment: ClassSetSummaryAttachment,
        rows: Vec<PersistedClassSetRootRow>,
        cancellation: Option<&CancellationToken>,
    ) -> Result<Self> {
        ensure_optional_cancellation(cancellation)?;
        validate_key_and_attachment(&key, &attachment)?;
        if rows.len() > MAX_CLASS_SET_ROOT_ROWS {
            return Err(StoreError::resource_bound(format!(
                "class-set root row count exceeds {MAX_CLASS_SET_ROOT_ROWS}"
            )));
        }
        for (ordinal, row) in rows.iter().enumerate() {
            ensure_optional_cancellation(cancellation)?;
            validate_row(row)?;
            if usize::try_from(row.ordinal).ok() != Some(ordinal) {
                return Err(StoreError::new(
                    "class-set root result ordinals are not dense",
                ));
            }
        }
        if rows
            .windows(2)
            .any(|pair| !row_payload_order(&pair[0], &pair[1]).is_lt())
        {
            return Err(StoreError::new(
                "class-set root result rows are not canonical",
            ));
        }
        let payload_text_bytes = payload_text_bytes(&attachment, &rows, cancellation)?;
        let retained_bytes = retained_bytes(rows.len(), payload_text_bytes)?;
        let mut result = Self {
            key,
            attachment,
            rows,
            content_digest: [0; 32],
            payload_text_bytes,
            retained_bytes,
        };
        result.content_digest = result.canonical_content_digest(cancellation)?;
        Ok(result)
    }

    #[doc(hidden)]
    pub fn canonical_content_digest(
        &self,
        cancellation: Option<&CancellationToken>,
    ) -> Result<ClassSetRootResultDigest> {
        let mut hash = RootResultDigest::new(b"bifrost-class-set-root-result-store-v1");
        let generation = &self.key.generation;
        hash.text(generation.language.config_label());
        hash.bytes(&generation.workspace_content_digest);
        hash.bytes(&generation.provider_behavior_digest);
        hash.bytes(&generation.active_pack_digest);
        hash.bytes(&generation.field_slots_digest);
        hash.bytes(&generation.semantics_digest);
        hash.u64(u64::from(generation.representation_version));
        hash.bytes(&self.key.root_public_digest);
        hash.text(&self.attachment.rel_path);
        hash.text(&self.attachment.blob_oid);
        hash.text(self.attachment.language.config_label());
        hash.u64(self.rows.len() as u64);
        for row in &self.rows {
            ensure_optional_cancellation(cancellation)?;
            hash.u64(u64::from(row.ordinal));
            hash.text(path_text(&row.relative_path)?);
            hash.span(row.span);
            hash.text(&row.member);
            match &row.atom {
                PersistedClassSetAtom::WorkspaceClass(class) => {
                    hash.tag(0);
                    hash.text(class);
                }
                PersistedClassSetAtom::ExternalClass(class) => {
                    hash.tag(1);
                    hash.text(class);
                }
                PersistedClassSetAtom::Unknown(reason) => {
                    hash.tag(2);
                    hash.text(&reason.to_string());
                }
            }
            hash.text(row.status.label());
            hash.tag(u8::from(row.guard_only));
        }
        Ok(hash.finish())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClassSetRootResultLookup {
    Hit(Box<FindingFreeClassSetRootResult>),
    Miss,
    Rejected(ClassSetRootResultRejection),
}

pub const MAX_CLASS_SET_ROOT_ROWS: usize = 262_144;
pub const MAX_CLASS_SET_ROOT_RETAINED_BYTES: usize = 64 * 1024 * 1024;
#[doc(hidden)]
pub const MAX_CLASS_SET_ROOT_TEXT_BYTES: usize = MAX_CLASS_SET_ROOT_RETAINED_BYTES;
#[doc(hidden)]
pub fn validate_key_and_attachment(
    key: &FindingFreeClassSetRootKey,
    attachment: &ClassSetSummaryAttachment,
) -> Result<()> {
    validate_generation_key(&key.generation)?;
    if attachment.language != key.generation.language
        || attachment.storage_language_key != key.owner_storage_language_key
        || attachment.rel_path.is_empty()
        || !crate::class_set_summaries::valid_workspace_relative_path(Path::new(
            &attachment.rel_path,
        ))
        || git2::Oid::from_str(&attachment.blob_oid).is_err()
    {
        return Err(StoreError::new(
            "class-set root-result owner attachment is invalid",
        ));
    }
    let parsed_oid = git2::Oid::from_str(&attachment.blob_oid)
        .map_err(|error| StoreError::new(format!("invalid owner blob identity: {error}")))?;
    if parsed_oid.to_string() != attachment.blob_oid {
        return Err(StoreError::new(
            "class-set root-result owner blob identity is not canonical",
        ));
    }
    Ok(())
}

#[doc(hidden)]
pub fn validate_generation_key(key: &ClassSetRootResultGenerationKey) -> Result<()> {
    if key.language == Language::None || key.representation_version == 0 {
        return Err(StoreError::new(
            "class-set root-result generation key is invalid",
        ));
    }
    Ok(())
}

#[doc(hidden)]
pub fn validate_row(row: &PersistedClassSetRootRow) -> Result<()> {
    if !crate::class_set_summaries::valid_workspace_relative_path(&row.relative_path)
        || row.member.is_empty()
    {
        return Err(StoreError::new("class-set root-result row is invalid"));
    }
    match &row.atom {
        PersistedClassSetAtom::Unknown(_) if row.guard_only => {
            Err(StoreError::new("guard-only evidence requires a class atom"))
        }
        PersistedClassSetAtom::Unknown(UnknownReason::DynamicFieldWrite) => Err(StoreError::new(
            "dynamic field write evidence is request-local",
        )),
        PersistedClassSetAtom::WorkspaceClass(class)
        | PersistedClassSetAtom::ExternalClass(class)
        | PersistedClassSetAtom::Unknown(UnknownReason::UnmodeledGuard { class })
            if class.is_empty() =>
        {
            Err(StoreError::new("class-set root-result class name is empty"))
        }
        _ => Ok(()),
    }
}

#[doc(hidden)]
pub fn path_text(path: &Path) -> Result<&str> {
    path.to_str()
        .filter(|_| crate::class_set_summaries::valid_workspace_relative_path(path))
        .ok_or_else(|| StoreError::new("class-set root-result path is not portable"))
}

#[doc(hidden)]
pub fn row_payload_order(
    left: &PersistedClassSetRootRow,
    right: &PersistedClassSetRootRow,
) -> Ordering {
    left.relative_path
        .to_str()
        .expect("the left root-result path was validated")
        .cmp(
            right
                .relative_path
                .to_str()
                .expect("the right root-result path was validated"),
        )
        .then_with(|| left.span.cmp(&right.span))
        .then_with(|| left.member.cmp(&right.member))
        .then_with(|| left.atom.cmp(&right.atom))
        .then_with(|| left.status.cmp(&right.status))
        .then_with(|| left.guard_only.cmp(&right.guard_only))
}

#[doc(hidden)]
pub fn payload_text_bytes(
    attachment: &ClassSetSummaryAttachment,
    rows: &[PersistedClassSetRootRow],
    cancellation: Option<&CancellationToken>,
) -> Result<usize> {
    ensure_optional_cancellation(cancellation)?;
    let attachment_bytes = attachment
        .rel_path
        .len()
        .checked_add(attachment.blob_oid.len())
        .and_then(|bytes| bytes.checked_add(attachment.storage_language_key.as_str().len()))
        .ok_or_else(|| {
            StoreError::resource_bound("class-set root-result text size overflows usize")
        })?;
    rows.iter().try_fold(attachment_bytes, |total, row| {
        ensure_optional_cancellation(cancellation)?;
        let atom_bytes = match &row.atom {
            PersistedClassSetAtom::WorkspaceClass(class)
            | PersistedClassSetAtom::ExternalClass(class) => class.len(),
            PersistedClassSetAtom::Unknown(reason) => {
                reason.label().len()
                    + match reason {
                        UnknownReason::UnmodeledGuard { class } => class.len(),
                        _ => 0,
                    }
            }
        };
        [
            path_text(&row.relative_path)?.len(),
            row.member.len(),
            atom_kind(&row.atom).len(),
            atom_bytes,
            row.status.label().len(),
        ]
        .into_iter()
        .try_fold(total, |total, bytes| {
            total.checked_add(bytes).ok_or_else(|| {
                StoreError::resource_bound("class-set root-result text size overflows usize")
            })
        })
    })
}

#[doc(hidden)]
pub fn retained_bytes(row_count: usize, text_bytes: usize) -> Result<usize> {
    if text_bytes > MAX_CLASS_SET_ROOT_TEXT_BYTES {
        return Err(StoreError::resource_bound(format!(
            "class-set root-result text exceeds {MAX_CLASS_SET_ROOT_TEXT_BYTES} bytes"
        )));
    }
    let bytes = row_count
        .checked_mul(std::mem::size_of::<PersistedClassSetRootRow>())
        .and_then(|fixed| fixed.checked_add(text_bytes))
        .and_then(|bytes| bytes.checked_add(std::mem::size_of::<FindingFreeClassSetRootResult>()))
        .and_then(|bytes| bytes.checked_mul(2))
        .ok_or_else(|| {
            StoreError::resource_bound("class-set root-result retained size overflows usize")
        })?;
    if bytes > MAX_CLASS_SET_ROOT_RETAINED_BYTES {
        return Err(StoreError::resource_bound(format!(
            "class-set root-result retained size exceeds {MAX_CLASS_SET_ROOT_RETAINED_BYTES} bytes"
        )));
    }
    Ok(bytes)
}

#[doc(hidden)]
pub fn atom_kind(atom: &PersistedClassSetAtom) -> &'static str {
    match atom {
        PersistedClassSetAtom::WorkspaceClass(_) => "workspace",
        PersistedClassSetAtom::ExternalClass(_) => "external",
        PersistedClassSetAtom::Unknown(_) => "unknown",
    }
}

#[doc(hidden)]
pub fn ensure_not_cancelled(cancellation: &CancellationToken) -> Result<()> {
    crate::class_set_summaries::ensure_store_not_cancelled(
        cancellation,
        "class-set root-result operation cancelled",
    )
}

#[doc(hidden)]
pub fn ensure_optional_cancellation(cancellation: Option<&CancellationToken>) -> Result<()> {
    match cancellation {
        Some(cancellation) => ensure_not_cancelled(cancellation),
        None => Ok(()),
    }
}

struct RootResultDigest(Sha256);

impl RootResultDigest {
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
    pub fn span(&mut self, span: SourceSpan) {
        self.u64(u64::from(span.start().byte_offset()));
        self.u64(u64::from(span.start().line()));
        self.u64(u64::from(span.start().byte_column()));
        self.u64(u64::from(span.end().byte_offset()));
        self.u64(u64::from(span.end().line()));
        self.u64(u64::from(span.end().byte_column()));
    }

    #[doc(hidden)]
    pub fn finish(self) -> ClassSetRootResultDigest {
        brokk_bifrost_core::analyzer::canonical_hash::finish_sha256(self.0)
    }
}
