//! SQL-free declaration candidate projections and identity hydration.
use crate::{
    blob_declaration::{CandidateFlags, PathSymbolRow},
    error::{Result, StoreError},
    language_adapter::StoreLanguageAdapter,
};
use brokk_bifrost_core::{
    analyzer::{
        CodeUnit, ProjectFile, Range, RelationalName,
        fq_name::{FqName, SegmentKind, segment_interner},
        model::{CodeUnitType, PackageAnchor},
    },
    gitblob::{BlobKey, ParseVariant},
};
use git2::Oid;
use std::path::{Path, PathBuf};
/// Persisted identity metadata that is cheap to select with a candidate row.
/// It deliberately contains no child segments; crossing from this header to a
/// complete identity requires an explicit relational batch read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FqIdentityHeader {
    pub anchor: Option<PackageAnchor>,
    pub package_tail_segments: usize,
    pub expected_segment_count: usize,
    pub expected_segment_bytes: usize,
    #[doc(hidden)]
    pub exact_tail: String,
    pub normalized_tail: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CandidateRow<I = FqIdentityHeader> {
    pub blob_oid: Oid,
    pub variant: ParseVariant,
    pub lang: String,
    pub unit_key: i64,
    pub kind: CodeUnitType,
    pub short_name: String,
    pub content_qualifier: String,
    pub signature: Option<String>,
    pub flags: CandidateFlags,
    /// Header for the authoritative relational identity. The default type is
    /// intentionally not hydrated.
    pub fq: Option<I>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[doc(hidden)]
pub struct MountedCandidateRow<I = FqIdentityHeader> {
    #[doc(hidden)]
    pub candidate: CandidateRow<I>,
    #[doc(hidden)]
    pub rel_path: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[doc(hidden)]
pub struct MountedCandidatePrimaryRangeRow<I = FqIdentityHeader> {
    #[doc(hidden)]
    pub candidate: CandidateRow<I>,
    #[doc(hidden)]
    pub rel_path: String,
    #[doc(hidden)]
    pub primary_range: Option<Range>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[doc(hidden)]
pub struct CandidatePrimaryRangeRow<I = FqIdentityHeader> {
    #[doc(hidden)]
    pub candidate: CandidateRow<I>,
    #[doc(hidden)]
    pub in_test_region: bool,
    #[doc(hidden)]
    pub primary_range: Option<Range>,
}

/// Persisted metadata needed to preserve definition ordering without
/// reconstructing the candidate's complete file state.
#[derive(Debug, Clone, PartialEq, Eq)]
#[doc(hidden)]
pub struct DefinitionOrderCandidateRow<I = FqIdentityHeader> {
    #[doc(hidden)]
    pub candidate: CandidateRow<I>,
    #[doc(hidden)]
    pub first_start_byte: Option<usize>,
    /// The workspace-derived half of this candidate's live mounted identity.
    /// It comes from `live_definition_exact_names`, so filtering it never
    /// re-walks a language's package discovery rules or the filesystem.
    pub mounted_prefix: String,
}

#[derive(Debug, Clone)]
#[doc(hidden)]
pub struct RenderedDefinitionRequest {
    #[doc(hidden)]
    pub exact_name: String,
    #[doc(hidden)]
    pub normalized_name: String,
    /// False when the language's persisted spelling vocabulary proves this
    /// request cannot name a stored unit. It may still reach path symbols or
    /// dirty state outside this store query.
    #[doc(hidden)]
    pub seekable: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SearchCandidateRow<I = FqIdentityHeader> {
    pub candidate: CandidateRow<I>,
    pub primary_range: Option<Range>,
    pub has_multiple_ranges: bool,
    pub secondary_range: Option<Range>,
    pub has_more_ranges: bool,
    pub all_ranges_are_definitions: bool,
    /// Per-declaration test-region taint (issue #1102): true when this specific
    /// unit is inside a structurally-evidenced test region, replacing the old
    /// file-level `contains_tests` replication so production symbols in a file
    /// with inline tests are not hidden.
    pub in_test_region: bool,
}

/// One complete relational identity loaded from `code_unit_fq_segments`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelationalUnitFq {
    pub anchor: Option<PackageAnchor>,
    pub package_tail_segments: usize,
    pub expected_segment_count: usize,
    pub expected_segment_bytes: usize,
    #[doc(hidden)]
    pub segments: Vec<(SegmentKind, String)>,
}

/// A conservative candidate mounted in the selected workspace snapshot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DefinitionIndexCandidate {
    pub mounted_path: PathBuf,
    pub blob: BlobKey,
}

#[doc(hidden)]
pub struct PersistedUnitFq {
    #[doc(hidden)]
    pub anchor: Option<PackageAnchor>,
    #[doc(hidden)]
    pub package_tail_segments: usize,
    #[doc(hidden)]
    pub tail: FqName,
}

#[doc(hidden)]
pub enum RenderedDefinitionCandidateOutcome {
    Complete(Vec<Vec<HydratedDefinitionOrderCandidateRow>>),
    Cancelled,
}

pub type HydratedCandidateRow = CandidateRow<RelationalUnitFq>;

pub type HydratedMountedCandidateRow = MountedCandidateRow<RelationalUnitFq>;

pub type HydratedMountedCandidatePrimaryRangeRow =
    MountedCandidatePrimaryRangeRow<RelationalUnitFq>;

pub type HydratedCandidatePrimaryRangeRow = CandidatePrimaryRangeRow<RelationalUnitFq>;

pub type HydratedDefinitionOrderCandidateRow = DefinitionOrderCandidateRow<RelationalUnitFq>;

pub type HydratedSearchCandidateRow = SearchCandidateRow<RelationalUnitFq>;

pub type PathSymbolRowsResult = Result<Vec<(String, PathSymbolRow)>>;

impl RelationalUnitFq {
    #[doc(hidden)]
    pub fn new(
        anchor: Option<PackageAnchor>,
        package_tail_segments: usize,
        expected_segment_count: usize,
        expected_segment_bytes: usize,
        segments: Vec<(SegmentKind, String)>,
    ) -> Self {
        Self {
            anchor,
            package_tail_segments,
            expected_segment_count,
            expected_segment_bytes,
            segments,
        }
    }
}

impl RelationalUnitFq {
    pub fn from_header(header: FqIdentityHeader) -> Self {
        let FqIdentityHeader {
            anchor,
            package_tail_segments,
            expected_segment_count,
            expected_segment_bytes,
            exact_tail: _,
            normalized_tail: _,
        } = header;
        Self {
            anchor,
            package_tail_segments,
            expected_segment_count,
            expected_segment_bytes,
            segments: Vec::with_capacity(expected_segment_count),
        }
    }
}

#[doc(hidden)]
pub fn persisted_unit_fq<A: StoreLanguageAdapter + ?Sized>(
    adapter: &A,
    unit: &CodeUnit,
    content_qualifier: &str,
) -> Option<PersistedUnitFq> {
    let unit = unit.physical_unit();
    let fq = unit.fq();
    if fq.is_empty() {
        return None;
    }
    let explicit_anchor = unit.package_anchor();
    let anchored = explicit_anchor
        .or_else(|| adapter.default_package_anchor())
        .and_then(|anchor| {
            let prefix =
                adapter.resolve_package_anchor(anchor, content_qualifier, unit.source())?;
            let package = unit.package_fq();
            let placed = if explicit_anchor.is_some() {
                package.starts_with(&prefix)
            } else {
                package == prefix
            };
            if !placed {
                return None;
            }
            Some(PersistedUnitFq {
                anchor: Some(anchor),
                package_tail_segments: package.len() - prefix.len(),
                tail: fq.suffix_from(prefix.len()),
            })
        });
    match anchored {
        Some(anchored) => Some(anchored),
        None => {
            if explicit_anchor.is_none()
                && let Some(content_only) = adapter.content_only_persisted_unit_fq(unit)
            {
                return Some(content_only);
            }
            debug_assert!(
                explicit_anchor.is_none(),
                "an explicitly anchored CodeUnit must resolve to a prefix of its package \
                 (anchor={explicit_anchor:?}, content_qualifier={content_qualifier:?}, \
                 unit={unit:?})"
            );
            Some(PersistedUnitFq {
                anchor: None,
                package_tail_segments: unit.package_segment_count(),
                tail: fq.clone(),
            })
        }
    }
}

/// Address `unit` through the same mounted prefix/content tail split used by
/// persistence.
///
/// A hydrated unit carries its complete workspace identity, while relational
/// rows for path-derived languages store only the content-stable suffix. Query
/// construction must reproduce that boundary instead of treating the complete
/// identity as a stable tail.
#[doc(hidden)]
pub fn relational_name_for_unit<A: StoreLanguageAdapter + ?Sized>(
    adapter: &A,
    unit: &CodeUnit,
    content_qualifier: &str,
) -> RelationalName {
    let Some(persisted) = persisted_unit_fq(adapter, unit, content_qualifier) else {
        return RelationalName::stable(unit.fq().clone());
    };
    let prefix_len = unit
        .fq()
        .len()
        .checked_sub(persisted.tail.len())
        .expect("a persisted unit tail is a suffix of its hydrated identity");
    RelationalName::new(unit.fq().prefix(prefix_len), persisted.tail)
}

/// Hydrate the structured identity and its package boundary from authoritative
/// relational segments. There is no binary or rendered-name fallback.
#[doc(hidden)]
pub fn hydrate_unit_fq<A: StoreLanguageAdapter + ?Sized>(
    adapter: &A,
    persisted: Option<&RelationalUnitFq>,
    content_qualifier: &str,
    file: &ProjectFile,
) -> Result<(FqName, usize)> {
    let prefix = persisted
        .and_then(|identity| identity.anchor)
        .map(|anchor| adapter.hydrate_package_anchor(anchor, content_qualifier, file))
        .transpose()?
        .flatten();
    hydrate_unit_fq_with_anchor(persisted, content_qualifier, file, |_, _, _| prefix)?
        .ok_or_else(anchor_unavailable_error)
}

#[doc(hidden)]
pub fn hydrate_mounted_candidate<A: StoreLanguageAdapter + ?Sized>(
    adapter: &A,
    project_root: &Path,
    row: HydratedCandidateRow,
    rel_path: String,
) -> Result<CodeUnit> {
    let file = ProjectFile::new(project_root.to_path_buf(), rel_path);
    let (fq, package_segment_count) =
        hydrate_unit_fq(adapter, row.fq.as_ref(), &row.content_qualifier, &file)?;
    Ok(code_unit_from_hydrated_row(
        &row,
        &file,
        fq,
        package_segment_count,
    ))
}

#[doc(hidden)]
pub fn code_unit_from_hydrated_row(
    row: &HydratedCandidateRow,
    file: &ProjectFile,
    fq: FqName,
    package_segment_count: usize,
) -> CodeUnit {
    let unit = CodeUnit::from_fq(
        file.clone(),
        row.kind,
        fq,
        package_segment_count,
        row.signature.clone(),
        row.flags.synthetic,
    );
    if row.lang == "rust"
        && let Some(anchor) = row.fq.as_ref().and_then(|identity| identity.anchor)
    {
        unit.with_package_anchor(anchor)
    } else {
        unit
    }
}

#[doc(hidden)]
pub fn anchor_unavailable_error() -> StoreError {
    StoreError::new("analyzer adapter did not provide the persisted anchored package prefix")
}

/// Assemble a stored identity using the caller's selected package authority.
/// Returns None when the persisted anchor cannot be resolved.
pub fn hydrate_unit_fq_with_anchor(
    persisted: Option<&RelationalUnitFq>,
    content_qualifier: &str,
    file: &ProjectFile,
    resolve_anchor: impl FnOnce(PackageAnchor, &str, &ProjectFile) -> Option<FqName>,
) -> Result<Option<(FqName, usize)>> {
    let interner = segment_interner();
    let persisted = persisted
        .ok_or_else(|| StoreError::new("analyzer store row is missing its structured FqName"))?;
    if persisted.segments.len() != persisted.expected_segment_count {
        return Err(StoreError::new(format!(
            "analyzer store FqName expected {} segments but loaded {}",
            persisted.expected_segment_count,
            persisted.segments.len()
        )));
    }
    let mut stored_fq = FqName::new();
    for (kind, segment) in &persisted.segments {
        stored_fq.push(interner.intern(segment, *kind));
    }
    if persisted.package_tail_segments >= stored_fq.len() {
        return Err(StoreError::new(
            "analyzer store FqName package boundary leaves no declaration tail",
        ));
    }
    let Some(anchor) = persisted.anchor else {
        return Ok(Some((stored_fq, persisted.package_tail_segments)));
    };
    let Some(mut prefix) = resolve_anchor(anchor, content_qualifier, file) else {
        return Ok(None);
    };
    let package_segment_count = prefix.len() + persisted.package_tail_segments;
    prefix.extend_from(&stored_fq);
    if package_segment_count >= prefix.len() {
        return Err(StoreError::new(
            "analyzer store FqName package boundary leaves no declaration tail",
        ));
    }
    Ok(Some((prefix, package_segment_count)))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum SemanticPackActivationSourceKind {
    Installed,
    Generated,
    PreShipped,
    WorkspaceProduced,
    Embedded,
    EphemeralWorkspace,
}

impl SemanticPackActivationSourceKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Installed => "installed",
            Self::Generated => "generated",
            Self::PreShipped => "pre_shipped",
            Self::WorkspaceProduced => "workspace_produced",
            Self::Embedded => "embedded",
            Self::EphemeralWorkspace => "ephemeral_workspace",
        }
    }
    pub fn parse(value: &str) -> Result<Self> {
        [
            Self::Installed,
            Self::Generated,
            Self::PreShipped,
            Self::WorkspaceProduced,
            Self::Embedded,
            Self::EphemeralWorkspace,
        ]
        .into_iter()
        .find(|kind| kind.as_str() == value)
        .ok_or_else(|| {
            StoreError::new(format!(
                "unknown semantic-pack activation source kind {value:?}"
            ))
        })
    }
}

pub use crate::workspace_inputs::{
    DefinitionInventoryState, DefinitionNameRow, WorkspaceFileDefinitionInventory,
};
