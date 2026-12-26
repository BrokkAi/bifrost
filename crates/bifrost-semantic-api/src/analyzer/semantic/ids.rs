//! Durable semantic identities and artifact-local dense IDs.

use std::fmt;
use std::hash::{Hash, Hasher};
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;

use sha2::{Digest, Sha256};

use crate::analyzer::semantic::ir::EvidenceCompleteness;

use crate::analyzer::semantic::ir::ProofStatus;

use brokk_bifrost_core::analyzer::dense_id::define_dense_id;

pub use brokk_bifrost_core::analyzer::model::LanguageDialect as SemanticLanguage;

pub use brokk_bifrost_core::analyzer::dense_id::DenseIdOverflow;

macro_rules! dense_ids {
    ($($name:ident),+ $(,)?) => {
        $(
            define_dense_id! {
                #[derive(Debug, Default, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
                pub struct $name {
                    new: pub,
                    get: pub,
                    index: pub,
                    try_from_index: pub,
                }
            }

            impl TryFrom<usize> for $name {
                type Error = DenseIdOverflow;

                fn try_from(index: usize) -> Result<Self, Self::Error> {
                    Self::try_from_index(index)
                }
            }

            impl From<$name> for u32 {
                fn from(id: $name) -> Self {
                    id.get()
                }
            }

            impl From<$name> for usize {
                fn from(id: $name) -> Self {
                    id.index()
                }
            }

        )+
    };
}

dense_ids! {
    ProcedureId,
    BlockId,
    ProgramPointId,
    ControlEdgeId,
    ValueId,
    AllocationId,
    CallSiteId,
    MemoryLocationId,
    CaptureId,
    SourceMappingId,
    EvidenceId,
    SemanticGapId,
    GuardId,
    SwitchFactId,
    PointerOriginId,
}

/// One stable SHA-256 digest. Domain-specific wrappers prevent accidental key mixing.
///
/// Serializable because a persisted read key names its subject by digest and
/// must round-trip: the digest is 32 content-derived bytes with no interior
/// structure, so its wire form is those bytes and nothing else.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, serde::Serialize, serde::Deserialize,
)]
pub struct StableDigest([u8; 32]);

impl brokk_bifrost_core::retention_budget::RetainedBytes for StableDigest {
    fn retained_bytes(&self) -> usize {
        std::mem::size_of::<Self>()
    }
}

impl brokk_bifrost_core::retention_budget::RetainedBytes for SourceSpan {
    fn retained_bytes(&self) -> usize {
        std::mem::size_of::<Self>()
    }
}

impl StableDigest {
    pub const fn from_array(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub fn sha256(bytes: impl AsRef<[u8]>) -> Self {
        Self(brokk_bifrost_core::analyzer::canonical_hash::sha256_bytes(
            bytes.as_ref(),
        ))
    }

    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl fmt::Display for StableDigest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        brokk_bifrost_core::analyzer::canonical_hash::write_lower_hex(&self.0, formatter)
    }
}

macro_rules! typed_digests {
    ($($name:ident),+ $(,)?) => {
        $(
            #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
            pub struct $name(StableDigest);

            impl $name {
                pub const fn from_digest(digest: StableDigest) -> Self {
                    Self(digest)
                }

                pub fn hash_bytes(bytes: impl AsRef<[u8]>) -> Self {
                    Self(StableDigest::sha256(bytes))
                }

                pub const fn digest(self) -> StableDigest {
                    self.0
                }

                pub const fn as_bytes(&self) -> &[u8; 32] {
                    self.0.as_bytes()
                }
            }

            impl fmt::Display for $name {
                fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                    self.0.fmt(formatter)
                }
            }
        )+
    };
}

typed_digests! {
    ContentIdentity,
    OverlaySnapshotId,
    SemanticIrVersion,
    ConfigurationFingerprint,
    DependencyFingerprint,
    WorkspaceMountId,
}

impl ContentIdentity {
    /// Scope C# source identity by its selected parse decision. Other languages
    /// retain their raw source digest, including its exact historical spelling.
    pub fn from_source_digest(
        digest: StableDigest,
        language: brokk_bifrost_core::analyzer::model::Language,
        variant: brokk_bifrost_core::gitblob::ParseVariant,
    ) -> Self {
        if language != brokk_bifrost_core::analyzer::model::Language::CSharp {
            return Self::from_digest(digest);
        }
        let mut hash = LengthDelimitedDigest::new(b"bifrost-csharp-content-identity-v1");
        hash.push(digest.as_bytes());
        hash.push(variant.as_bytes());
        Self::from_digest(hash.finish())
    }

    pub fn from_source_bytes(
        bytes: impl AsRef<[u8]>,
        language: brokk_bifrost_core::analyzer::model::Language,
        variant: brokk_bifrost_core::gitblob::ParseVariant,
    ) -> Self {
        Self::from_source_digest(StableDigest::sha256(bytes), language, variant)
    }
}

/// The exact content-scoped identity of one normalized structural fact node.
///
/// The normalized node id is meaningful only for the exact source content it
/// was extracted from. Keeping the content identity beside the dense id makes
/// joins between structural facts and semantic source mappings fail closed
/// across revisions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct StructuralNodeIdentity {
    content: ContentIdentity,
    normalized_node_id: u32,
}

impl StructuralNodeIdentity {
    pub const fn new(content: ContentIdentity, normalized_node_id: u32) -> Self {
        Self {
            content,
            normalized_node_id,
        }
    }

    pub const fn content(self) -> ContentIdentity {
        self.content
    }

    pub const fn normalized_node_id(self) -> u32 {
        self.normalized_node_id
    }

    /// Alias for callers that use the structural fact vocabulary directly.
    pub const fn node_id(self) -> u32 {
        self.normalized_node_id()
    }
}

impl WorkspaceMountId {
    /// Derive the mount identity used by every semantic producer for one
    /// normalized workspace root.
    pub fn from_root(root: &Path) -> Self {
        Self::hash_bytes(root.as_os_str().as_encoded_bytes())
    }
}

/// Domain separator for the language-neutral semantic IR schema fingerprint.
pub const SEMANTIC_IR_SCHEMA_DOMAIN: &[u8] = b"bifrost-language-neutral-semantic-ir";

/// Current language-neutral semantic IR schema revision.
/// Revision 46 adds deferred member selection on a receiver place/value,
/// preserving static pointer depth until query-time method/field lookup.
/// Revision 45 adds call receiver type facts: the written receiver type of a
/// method call as the file alone proves it, so a query can apply model
/// contracts at the call port instead of the lowerer applying them during
/// lowering. This is what lets a blob's lowered IR be stored as rows that
/// depend on nothing but the file's bytes and the producer version.
/// Revision 43 adds typed lifecycle and pointer provenance relations.
/// Revision 42 carries conditional Go predeclared-builtin package-scope proofs.
///
/// Revision 40 adds two gap discharges: `InertDropGlue`, for an omitted
/// implicit drop of parameters and `let` bindings that a language proof can
/// show runs no user code, and `NonRejoiningExceptionalExitAfterInertDrops`,
/// for an abort whose only active cleanups are those drops.
///
/// Revision 39 adds explicit pointer-dereference memory locations and accesses.
///
/// Revision 38 records module-qualified callable references whose namespace
/// qualifier participates in lookup without binding as a runtime receiver.
/// Revision 37 records producer-attested loop sites: the point each new
/// iteration re-enters and the body entry of one source loop.
/// Revision 36 lets a point-scoped exceptional-control gap declare retained
/// control topology for an exception dispatch whose successors are all
/// retained.
/// Revision 35 adds the rebind-at-call-or-suspension gap discharge for a
/// binding a nested callable assigns.
/// Revision 34 records exact binary64 floating constants and the ordered
/// floating and NaN self-comparison guard predicates.
/// Revision 33 records producer-attested source statement entry sites, which
/// may map several CFG points to one statement or share a point with another
/// statement. Revision 32 records signed integer constant facts.
/// Revision 29 admits isolated heap-write effect partitions alongside heap reads.
/// Revision 28 combines reference transport, bounded memory copies, and integer
/// offsets with the property and backing-store alternative vocabulary. It
/// retains revision 27's call-argument conversion provenance with scoped
/// completeness while retaining revision 25's structured assignment events.
/// Revision 26 adds undeclared keyed property memory locations and access
/// selectors for runtime-global reads. Revision 23 adds saved definition-time
/// default argument values, selected
/// by conditional call bindings rather than executed in the callee body.
/// Revision 31 distinguishes allocation-preserving initializers from
/// constructors whose normal return can replace the allocated instance.
/// Revision 30 adds the value-carrier adaptation transfer operation, which
/// binds a transfer to the exact declaration/member/boundary witness a
/// language adapter proved for a declared value type whose runtime carrier
/// differs from it. Revision 20 replaces the fieldless aggregate-copy value-flow marker with
/// the identity-separating transfer vocabulary (copy, aggregate copy, move
/// with invalidation, conversion with value preservation, boxing, unboxing,
/// each with an exact selected-operation binding). Revision 19 added
/// aggregate-versus-element indexed location identity, revision 18 added
/// capture-slot binding identities, and revision 17 added synchronization
/// capabilities and effects. Revision 16 added
/// producer-authored constant index magnitudes, slice allocation and
/// backing-store flow identities, aggregate-copy boundaries, and orthogonal
/// call invocation-mode and execution-timing facts while retaining revision
/// 14's structural source-mapping identity.
///
/// The version of one language adapter's execution semantics.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AdapterSemanticsVersion {
    name: Box<str>,
    fingerprint: StableDigest,
}

/// Adapter names are part of artifact identity and therefore cannot be empty.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EmptyAdapterName;

impl fmt::Display for EmptyAdapterName {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("adapter semantics name must not be empty")
    }
}

impl std::error::Error for EmptyAdapterName {}

impl AdapterSemanticsVersion {
    pub fn new(
        name: impl Into<String>,
        fingerprint: StableDigest,
    ) -> Result<Self, EmptyAdapterName> {
        let name = name.into();
        if name.is_empty() {
            return Err(EmptyAdapterName);
        }
        Ok(Self {
            name: name.into_boxed_str(),
            fingerprint,
        })
    }

    pub fn hash_bytes(
        name: impl Into<String>,
        semantics: impl AsRef<[u8]>,
    ) -> Result<Self, EmptyAdapterName> {
        Self::new(name, StableDigest::sha256(semantics))
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub const fn fingerprint(&self) -> StableDigest {
        self.fingerprint
    }
}

/// A portable, canonical path relative to one workspace mount.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct WorkspaceRelativePath(Box<str>);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WorkspaceRelativePathError {
    Empty,
    Absolute,
    Prefix,
    ParentComponent,
    CurrentComponent,
    EmptyComponent,
    NonUtf8,
    InvalidCharacter,
    TrailingDotOrSpace,
    ReservedDeviceName,
}

impl fmt::Display for WorkspaceRelativePathError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            Self::Empty => "workspace-relative path must not be empty",
            Self::Absolute => "workspace-relative path must not be absolute",
            Self::Prefix => "workspace-relative path must not have a platform prefix",
            Self::ParentComponent => "workspace-relative path must not contain `..`",
            Self::CurrentComponent => "workspace-relative path must not contain `.`",
            Self::EmptyComponent => "workspace-relative path must not contain empty components",
            Self::NonUtf8 => "workspace-relative path must be valid UTF-8",
            Self::InvalidCharacter => {
                "workspace-relative path contains a character that is not portable to Windows"
            }
            Self::TrailingDotOrSpace => {
                "workspace-relative path component must not end in a dot or space"
            }
            Self::ReservedDeviceName => {
                "workspace-relative path contains a reserved Windows device name"
            }
        };
        formatter.write_str(message)
    }
}

impl std::error::Error for WorkspaceRelativePathError {}

impl WorkspaceRelativePath {
    /// Parse an already portable slash-canonical path.
    pub fn new(path: impl AsRef<str>) -> Result<Self, WorkspaceRelativePathError> {
        let path = path.as_ref();
        if path.is_empty() {
            return Err(WorkspaceRelativePathError::Empty);
        }
        if path.starts_with('/') {
            return Err(WorkspaceRelativePathError::Absolute);
        }
        let bytes = path.as_bytes();
        if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
            return Err(WorkspaceRelativePathError::Prefix);
        }

        let mut normalized = String::with_capacity(path.len());
        for component in path.split('/') {
            push_portable_component(&mut normalized, component)?;
        }
        Ok(Self(normalized.into_boxed_str()))
    }

    /// Convert a native relative path through platform-aware components, then
    /// store it in the portable slash-canonical form.
    pub fn try_from_path(path: &Path) -> Result<Self, WorkspaceRelativePathError> {
        if path.as_os_str().is_empty() {
            return Err(WorkspaceRelativePathError::Empty);
        }

        let mut normalized = String::new();
        for component in path.components() {
            match component {
                Component::Prefix(_) => return Err(WorkspaceRelativePathError::Prefix),
                Component::RootDir => return Err(WorkspaceRelativePathError::Absolute),
                Component::ParentDir => {
                    return Err(WorkspaceRelativePathError::ParentComponent);
                }
                Component::CurDir => return Err(WorkspaceRelativePathError::CurrentComponent),
                Component::Normal(component) => {
                    let component = component
                        .to_str()
                        .ok_or(WorkspaceRelativePathError::NonUtf8)?;
                    push_portable_component(&mut normalized, component)?;
                }
            }
        }
        if normalized.is_empty() {
            return Err(WorkspaceRelativePathError::Empty);
        }
        Ok(Self(normalized.into_boxed_str()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn as_path(&self) -> &Path {
        Path::new(self.as_str())
    }
}

fn push_portable_component(
    normalized: &mut String,
    component: &str,
) -> Result<(), WorkspaceRelativePathError> {
    validate_portable_component(component)?;
    if !normalized.is_empty() {
        normalized.push('/');
    }
    normalized.push_str(component);
    Ok(())
}

fn validate_portable_component(component: &str) -> Result<(), WorkspaceRelativePathError> {
    if component.is_empty() {
        return Err(WorkspaceRelativePathError::EmptyComponent);
    }
    match component {
        "." => return Err(WorkspaceRelativePathError::CurrentComponent),
        ".." => return Err(WorkspaceRelativePathError::ParentComponent),
        _ => {}
    }

    if component.chars().any(|character| {
        character <= '\u{1f}' || matches!(character, '<' | '>' | ':' | '"' | '\\' | '|' | '?' | '*')
    }) {
        return Err(WorkspaceRelativePathError::InvalidCharacter);
    }
    if component.ends_with('.') || component.ends_with(' ') {
        return Err(WorkspaceRelativePathError::TrailingDotOrSpace);
    }
    if is_reserved_windows_device_name(component) {
        return Err(WorkspaceRelativePathError::ReservedDeviceName);
    }
    Ok(())
}

fn is_reserved_windows_device_name(component: &str) -> bool {
    let basename = component
        .split_once('.')
        .map_or(component, |(basename, _)| basename)
        .trim_end_matches(['.', ' ']);
    let basename = basename.to_ascii_uppercase();
    if matches!(
        basename.as_str(),
        "CON" | "PRN" | "AUX" | "NUL" | "CLOCK$" | "CONIN$" | "CONOUT$"
    ) {
        return true;
    }
    ["COM", "LPT"].into_iter().any(|prefix| {
        basename.strip_prefix(prefix).is_some_and(|suffix| {
            matches!(
                suffix,
                "1" | "2" | "3" | "4" | "5" | "6" | "7" | "8" | "9" | "¹" | "²" | "³"
            )
        })
    })
}

impl TryFrom<&Path> for WorkspaceRelativePath {
    type Error = WorkspaceRelativePathError;

    fn try_from(path: &Path) -> Result<Self, Self::Error> {
        Self::try_from_path(path)
    }
}

impl TryFrom<PathBuf> for WorkspaceRelativePath {
    type Error = WorkspaceRelativePathError;

    fn try_from(path: PathBuf) -> Result<Self, Self::Error> {
        Self::try_from_path(&path)
    }
}

impl AsRef<str> for WorkspaceRelativePath {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl AsRef<Path> for WorkspaceRelativePath {
    fn as_ref(&self) -> &Path {
        self.as_path()
    }
}

impl fmt::Display for WorkspaceRelativePath {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// The exact disk or overlay source snapshot interpreted by an artifact.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SourceRevision {
    Disk {
        content: ContentIdentity,
    },
    Overlay {
        content: ContentIdentity,
        snapshot: OverlaySnapshotId,
    },
}

impl SourceRevision {
    pub const fn content(self) -> ContentIdentity {
        match self {
            Self::Disk { content } | Self::Overlay { content, .. } => content,
        }
    }

    pub const fn overlay_snapshot(self) -> Option<OverlaySnapshotId> {
        match self {
            Self::Disk { .. } => None,
            Self::Overlay { snapshot, .. } => Some(snapshot),
        }
    }
}

/// A zero-based source position. `byte_offset` is authoritative.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SourcePosition {
    byte_offset: u32,
    line: u32,
    byte_column: u32,
}

impl SourcePosition {
    pub const fn new(byte_offset: u32, line: u32, byte_column: u32) -> Self {
        Self {
            byte_offset,
            line,
            byte_column,
        }
    }

    pub const fn byte_offset(self) -> u32 {
        self.byte_offset
    }

    pub const fn line(self) -> u32 {
        self.line
    }

    pub const fn byte_column(self) -> u32 {
        self.byte_column
    }
}

/// A half-open byte-authoritative source span.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SourceSpan {
    start: SourcePosition,
    end: SourcePosition,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SourceSpanError {
    ReversedBytes,
    ReversedLines,
    ReversedColumn,
    InconsistentCoordinates,
}

impl fmt::Display for SourceSpanError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            Self::ReversedBytes => "source span end byte precedes its start byte",
            Self::ReversedLines => "source span end line precedes its start line",
            Self::ReversedColumn => "single-line source span end column precedes its start column",
            Self::InconsistentCoordinates => {
                "source span byte offsets disagree with its zero-based line and UTF-8 byte-column coordinates"
            }
        };
        formatter.write_str(message)
    }
}

impl std::error::Error for SourceSpanError {}

impl SourceSpan {
    pub fn new(start: SourcePosition, end: SourcePosition) -> Result<Self, SourceSpanError> {
        if end.byte_offset < start.byte_offset {
            return Err(SourceSpanError::ReversedBytes);
        }
        if end.byte_offset == start.byte_offset
            && (end.line != start.line || end.byte_column != start.byte_column)
        {
            return Err(SourceSpanError::InconsistentCoordinates);
        }
        if end.line < start.line {
            return Err(SourceSpanError::ReversedLines);
        }
        if end.line == start.line && end.byte_column < start.byte_column {
            return Err(SourceSpanError::ReversedColumn);
        }
        if end.line == start.line
            && end.byte_offset - start.byte_offset != end.byte_column - start.byte_column
        {
            return Err(SourceSpanError::InconsistentCoordinates);
        }
        Ok(Self { start, end })
    }

    pub const fn start(self) -> SourcePosition {
        self.start
    }

    pub const fn end(self) -> SourcePosition {
        self.end
    }

    pub const fn start_byte(self) -> u32 {
        self.start.byte_offset
    }

    pub const fn end_byte(self) -> u32 {
        self.end.byte_offset
    }
}

/// A span plus a deterministic occurrence number for equal or zero-width spans.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SourceAnchor {
    span: SourceSpan,
    occurrence: u32,
}

impl SourceAnchor {
    pub const fn new(span: SourceSpan, occurrence: u32) -> Self {
        Self { span, occurrence }
    }

    pub const fn span(self) -> SourceSpan {
        self.span
    }

    pub const fn occurrence(self) -> u32 {
        self.occurrence
    }
}

/// Name of the `Initializer` segment for a synthetic whole-file procedure
/// (a Ruby or JS/TS program body). Structural lookup uses it to recognize the
/// file root when a top-level callable has the same source span.
pub const FILE_INITIALIZER_SEGMENT_NAME: &str = "<file>";

/// A normalized declaration-path segment kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DeclarationSegmentKind {
    File,
    Namespace,
    Type,
    Function,
    Method,
    Constructor,
    Initializer,
    LocalFunction,
    Lambda,
    Closure,
    AnonymousCallable,
}

impl DeclarationSegmentKind {
    pub const fn stable_label(self) -> &'static str {
        match self {
            Self::File => "file",
            Self::Namespace => "namespace",
            Self::Type => "type",
            Self::Function => "function",
            Self::Method => "method",
            Self::Constructor => "constructor",
            Self::Initializer => "initializer",
            Self::LocalFunction => "local_function",
            Self::Lambda => "lambda",
            Self::Closure => "closure",
            Self::AnonymousCallable => "anonymous_callable",
        }
    }
}

/// One named or anonymous declaration in a lexical nesting path.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DeclarationSegment {
    kind: DeclarationSegmentKind,
    name: Option<Box<str>>,
    anchor: SourceAnchor,
    sibling_ordinal: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeclarationLocatorError {
    Empty,
    EmptySegmentName,
}

impl fmt::Display for DeclarationLocatorError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => formatter.write_str("declaration locator must contain a segment"),
            Self::EmptySegmentName => {
                formatter.write_str("named declaration segment must not have an empty name")
            }
        }
    }
}

impl std::error::Error for DeclarationLocatorError {}

impl DeclarationSegment {
    pub fn named(
        kind: DeclarationSegmentKind,
        name: impl Into<String>,
        anchor: SourceAnchor,
        sibling_ordinal: u32,
    ) -> Result<Self, DeclarationLocatorError> {
        let name = name.into();
        if name.is_empty() {
            return Err(DeclarationLocatorError::EmptySegmentName);
        }
        Ok(Self {
            kind,
            name: Some(name.into_boxed_str()),
            anchor,
            sibling_ordinal,
        })
    }

    pub const fn anonymous(
        kind: DeclarationSegmentKind,
        anchor: SourceAnchor,
        sibling_ordinal: u32,
    ) -> Self {
        Self {
            kind,
            name: None,
            anchor,
            sibling_ordinal,
        }
    }

    pub const fn kind(&self) -> DeclarationSegmentKind {
        self.kind
    }

    pub fn name(&self) -> Option<&str> {
        self.name.as_deref()
    }

    pub const fn anchor(&self) -> SourceAnchor {
        self.anchor
    }

    pub const fn sibling_ordinal(&self) -> u32 {
        self.sibling_ordinal
    }
}

/// The complete lexical declaration path enclosing a semantic locator.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DeclarationLocator(Arc<[DeclarationSegment]>);

impl DeclarationLocator {
    pub fn new(segments: Vec<DeclarationSegment>) -> Result<Self, DeclarationLocatorError> {
        if segments.is_empty() {
            return Err(DeclarationLocatorError::Empty);
        }
        Ok(Self(segments.into()))
    }

    pub fn segments(&self) -> &[DeclarationSegment] {
        &self.0
    }

    pub fn last_segment_name(&self) -> Option<&str> {
        self.0.last().and_then(|segment| segment.name())
    }

    /// Conservative deterministic charge, counting shared backing in full.
    pub fn retained_heap_bytes(&self) -> usize {
        self.retained_allocation().1.saturating_add(
            self.segments()
                .iter()
                .filter_map(DeclarationSegment::name)
                .map(|name| conservative_locator_allocation_bytes(name.len()))
                .sum::<usize>(),
        )
    }

    /// Identity and conservative bytes of the shared declaration allocation.
    #[doc(hidden)]
    pub fn retained_allocation(&self) -> (usize, usize) {
        (
            self.0.as_ptr() as usize,
            conservative_locator_allocation_bytes(
                std::mem::size_of::<[usize; 2]>() + std::mem::size_of_val(self.segments()),
            ),
        )
    }
}

// Round to 16 bytes after adding at least 32 bytes, or 25% for larger
// allocations. The slack covers system-allocator rounding and jemalloc's
// size-class spacing while remaining the same on every host.
#[doc(hidden)]
pub fn conservative_locator_allocation_bytes(bytes: usize) -> usize {
    bytes
        .saturating_add(bytes.div_ceil(4).max(32))
        .checked_add(15)
        .map_or(usize::MAX, |rounded| rounded & !15)
}

/// The source-facing role of a semantic locator.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SemanticRole {
    Artifact,
    Procedure,
    Block,
    ProgramPoint,
    Value,
    Allocation,
    CallSite,
    MemoryLocation,
    Capture,
    SourceMapping,
    Evidence,
    Gap,
}

impl SemanticRole {
    pub const fn stable_label(self) -> &'static str {
        match self {
            Self::Artifact => "artifact",
            Self::Procedure => "procedure",
            Self::Block => "block",
            Self::ProgramPoint => "program_point",
            Self::Value => "value",
            Self::Allocation => "allocation",
            Self::CallSite => "call_site",
            Self::MemoryLocation => "memory_location",
            Self::Capture => "capture",
            Self::SourceMapping => "source_mapping",
            Self::Evidence => "evidence",
            Self::Gap => "gap",
        }
    }
}

/// Prefix of the segment that spells a Rust field's key, `named:f` or `tuple:0`.
pub const RUST_FIELD_KEY_PREFIX: &str = "rust-field:";

/// How the locators of two field accesses relate, strongest evidence first, so
/// a path relates as the maximum of its steps. Only `Same` can answer a demand,
/// bind a member or prove coverage, and only `Different` proves two members
/// apart. `OwnerUnproven` adds a possible flow beside whatever else holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum FieldMatch {
    Same,
    /// The keys agree, and one side does not know which struct declares it.
    OwnerUnproven,
    Different,
}

/// Workspace path of every Rust field-member identity. The path is synthetic
/// and no source file owns it, so a member locator with this path names one
/// field in every artifact.
pub const RUST_FIELD_MEMBER_PATH: &str = "__bifrost__/rust-field-members";

const _: () = {
    let namespace = brokk_bifrost_core::analyzer::SYNTHETIC_LOCATOR_NAMESPACE.as_bytes();
    let path = RUST_FIELD_MEMBER_PATH.as_bytes();
    assert!(path.len() > namespace.len() + 1);
    let mut index = 0;
    while index < namespace.len() {
        assert!(path[index] == namespace[index]);
        index += 1;
    }
    assert!(path[namespace.len()] == b'/');
};

// A one-element slice retains the previous locator field's two-word layout.
// Its hash must be the path hash, without the slice's length prefix.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
struct SharedLocatorPath(Arc<[WorkspaceRelativePath]>);

impl Hash for SharedLocatorPath {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.0[0].hash(state);
    }
}

/// A remappable source-facing semantic locator. It is not a cache-validity key.
///
/// `Debug` omits the mount: its digest depends on the workspace root, so the
/// same code under two roots would otherwise render different diagnostic text
/// wherever a locator is nested in a Debug-printed value (#13775).
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SemanticLocator {
    mount: WorkspaceMountId,
    path: SharedLocatorPath,
    language: SemanticLanguage,
    declaration: DeclarationLocator,
    role: SemanticRole,
    anchor: SourceAnchor,
}

impl std::fmt::Debug for SemanticLocator {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SemanticLocator")
            .field("path", self.path())
            .field("language", &self.language)
            .field("declaration", &self.declaration)
            .field("role", &self.role)
            .field("anchor", &self.anchor)
            .finish_non_exhaustive()
    }
}

/// A declaration path paired with the identity of the file it belongs to.
#[doc(hidden)]
#[derive(Clone)]
pub struct MemoryLocationOwner {
    mount: WorkspaceMountId,
    path: SharedLocatorPath,
    language: SemanticLanguage,
    declaration: DeclarationLocator,
}

impl SemanticLocator {
    pub fn new(
        mount: WorkspaceMountId,
        path: WorkspaceRelativePath,
        language: SemanticLanguage,
        declaration: DeclarationLocator,
        role: SemanticRole,
        anchor: SourceAnchor,
    ) -> Self {
        Self {
            mount,
            path: SharedLocatorPath(Arc::from([path])),
            language,
            declaration,
            role,
            anchor,
        }
    }

    /// Build a memory-location locator with this locator's source identity.
    #[doc(hidden)]
    pub fn memory_location_at(&self, anchor: SourceAnchor) -> Self {
        self.with_declaration_role_anchor(
            self.declaration.clone(),
            SemanticRole::MemoryLocation,
            anchor,
        )
    }

    /// Pair a declaring path with the file from which it was built.
    #[doc(hidden)]
    pub fn memory_location_owner(&self, declaration: DeclarationLocator) -> MemoryLocationOwner {
        assert_eq!(
            declaration.segments()[0],
            self.declaration.segments()[0],
            "owner file segment differs"
        );
        MemoryLocationOwner {
            mount: self.mount,
            path: self.path.clone(),
            language: self.language,
            declaration,
        }
    }

    /// Address a resolved static in its declaring owner, independent of the accessing procedure.
    #[doc(hidden)]
    pub fn owned_memory_location(&self, owner: MemoryLocationOwner, anchor: SourceAnchor) -> Self {
        assert_eq!(
            owner.mount, self.mount,
            "static owner must be in the same workspace"
        );
        assert!(
            owner.path == self.path,
            "static owner must be in the same file"
        );
        assert_eq!(
            owner.language, self.language,
            "static owner must use the same language"
        );
        assert_ne!(
            owner.declaration, self.declaration,
            "static owner cannot be the accessing procedure"
        );
        self.with_declaration_role_anchor(owner.declaration, SemanticRole::MemoryLocation, anchor)
    }

    /// Reuse the file identity while decoding another locator from its rows.
    #[doc(hidden)]
    pub fn with_declaration_role_anchor(
        &self,
        declaration: DeclarationLocator,
        role: SemanticRole,
        anchor: SourceAnchor,
    ) -> Self {
        Self {
            mount: self.mount,
            path: self.path.clone(),
            language: self.language,
            declaration,
            role,
            anchor,
        }
    }

    /// Rebuild the common file declaration's extent for a freshly verified
    /// file-local publication. All occurrence and inner declaration anchors
    /// keep their verified positions.
    #[doc(hidden)]
    pub fn remount_file_declaration(&mut self, from: SourceAnchor, to: SourceAnchor) {
        let file = self.declaration.0.first().expect("nonempty declaration");
        if file.kind == DeclarationSegmentKind::File && file.anchor == from {
            Arc::make_mut(&mut self.declaration.0)[0].anchor = to;
        }
    }

    pub const fn mount(&self) -> WorkspaceMountId {
        self.mount
    }

    pub fn path(&self) -> &WorkspaceRelativePath {
        &self.path.0[0]
    }

    pub const fn language(&self) -> SemanticLanguage {
        self.language
    }

    pub fn declaration(&self) -> &DeclarationLocator {
        &self.declaration
    }

    /// Conservative heap charge for an independently retained locator.
    /// Shared allocations are charged in full for every holder.
    pub fn retained_heap_bytes(&self) -> usize {
        self.retained_path_allocation()
            .1
            .saturating_add(conservative_locator_allocation_bytes(
                self.path().as_str().len(),
            ))
            .saturating_add(self.declaration.retained_heap_bytes())
    }

    /// Identity and conservative bytes of the shared locator-path allocation.
    #[doc(hidden)]
    pub fn retained_path_allocation(&self) -> (usize, usize) {
        (
            self.path.0.as_ptr() as usize,
            conservative_locator_allocation_bytes(
                std::mem::size_of::<[usize; 2]>() + std::mem::size_of::<WorkspaceRelativePath>(),
            ),
        )
    }

    pub const fn role(&self) -> SemanticRole {
        self.role
    }

    pub const fn anchor(&self) -> SourceAnchor {
        self.anchor
    }

    /// Whether this locator names a field member that no artifact owns: the
    /// Rust field-member identity, which is the same entity wherever it is
    /// read. Every other locator is tied to the artifact that holds it.
    pub fn is_artifact_independent_field(&self) -> bool {
        self.path().as_str() == RUST_FIELD_MEMBER_PATH
    }

    /// The key a field spells after the dot, for a Rust field locator. A field
    /// whose struct the file declares carries it beside its declaration, and a
    /// field whose struct is unknown there carries nothing else.
    pub fn rust_field_key(&self) -> Option<&str> {
        self.declaration()
            .segments()
            .last()?
            .name()?
            .strip_prefix(RUST_FIELD_KEY_PREFIX)
    }

    /// Whether two field locators name one member. The declaration anchor
    /// identifies a member across the declaration chains of its use sites. A
    /// locator without a declaration has only its key, so beside a declared
    /// one it can match but not prove the owner.
    pub fn field_match(&self, other: &Self) -> FieldMatch {
        if self == other {
            return FieldMatch::Same;
        }
        match (
            self.is_artifact_independent_field(),
            other.is_artifact_independent_field(),
        ) {
            (true, true) => FieldMatch::Different,
            (false, false) => {
                if self.mount == other.mount
                    && self.path == other.path
                    && self.language == other.language
                    && self.role == other.role
                    && self.anchor == other.anchor
                {
                    FieldMatch::Same
                } else {
                    FieldMatch::Different
                }
            }
            _ => {
                if self.mount == other.mount
                    && self.language == other.language
                    && self.rust_field_key().is_some()
                    && self.rust_field_key() == other.rust_field_key()
                {
                    FieldMatch::OwnerUnproven
                } else {
                    FieldMatch::Different
                }
            }
        }
    }

    /// Whether this locator belongs to the same structured procedure
    /// declaration as `procedure`.
    pub fn belongs_to_procedure(&self, procedure: &SemanticLocator) -> bool {
        self.path == procedure.path
            && self.language == procedure.language
            && declaration_shapes_equal(&self.declaration, &procedure.declaration)
    }

    /// Push this locator's stable segments into a domain-separated digest.
    ///
    /// This is the sanctioned encoding of a locator inside an identity.
    /// `Debug` output is not a stability contract: it changes with any derive
    /// or field change, so a Debug-rendered locator inside a cache or batching
    /// identity silently splits or merges classes that must stay equal.
    ///
    /// The absolute mount is deliberately excluded, the same way
    /// [`SemanticArtifactKey::public_fingerprint`] excludes it, so the encoding
    /// is checkout-independent. Anonymous segments are tagged rather than
    /// rendered as an empty name, so an anonymous declaration cannot collide
    /// with one whose name is the empty string.
    pub fn push_stable_identity(&self, digest: &mut LengthDelimitedDigest) {
        digest.push(self.path().as_str().as_bytes());
        digest.push(self.language.stable_label().as_bytes());
        digest.push(self.role.stable_label().as_bytes());
        digest.push_anchor(self.anchor);
        for segment in self.declaration.segments() {
            digest.push(segment.kind().stable_label().as_bytes());
            match segment.name() {
                Some(name) => {
                    digest.push(b"named");
                    digest.push(name.as_bytes());
                }
                None => digest.push(b"anonymous"),
            }
            digest.push_anchor(segment.anchor());
            digest.push(&segment.sibling_ordinal().to_le_bytes());
        }
    }

    /// Push a checkout-independent identity relative to one owning procedure.
    ///
    /// Locators inside `procedure` use byte offsets relative to that
    /// procedure's start and omit line/column coordinates. An edit to a
    /// preceding sibling can therefore move the whole procedure without
    /// changing its local semantic identity. Locators outside the procedure
    /// retain their ordinary stable identity because their exact source
    /// address is an external input to the procedure contract.
    pub fn push_procedure_local_identity(
        &self,
        digest: &mut LengthDelimitedDigest,
        procedure: &SemanticLocator,
    ) {
        if self.belongs_to_procedure(procedure) {
            let owner_start = procedure.anchor.span().start_byte();
            let span = self.anchor.span();
            let Some(start) = span.start_byte().checked_sub(owner_start) else {
                digest.push(b"external-locator");
                self.push_stable_identity(digest);
                return;
            };
            let Some(end) = span.end_byte().checked_sub(owner_start) else {
                digest.push(b"external-locator");
                self.push_stable_identity(digest);
                return;
            };
            digest.push(b"procedure-local-locator");
            self.push_local_identity_fields(digest, start, end);
        } else {
            digest.push(b"external-locator");
            self.push_stable_identity(digest);
        }
    }

    /// Push this locator relative to the declaration segment that owns it.
    ///
    /// Semantic source mappings retain their complete enclosing declaration,
    /// whose final segment anchor is the procedure anchor. This encoding is
    /// therefore stable when a preceding declaration moves the procedure,
    /// while retaining the locator's exact offset inside that procedure.
    pub fn push_enclosing_declaration_local_identity(&self, digest: &mut LengthDelimitedDigest) {
        let procedure = self
            .declaration
            .segments()
            .last()
            .expect("a procedure-owned semantic locator has a declaration segment");
        let owner_start = procedure.anchor().span().start_byte();
        let span = self.anchor.span();
        let start = span
            .start_byte()
            .checked_sub(owner_start)
            .expect("a procedure-owned locator starts within its declaration");
        let end = span
            .end_byte()
            .checked_sub(owner_start)
            .expect("a procedure-owned locator ends within its declaration");
        digest.push(b"enclosing-procedure-local-locator");
        self.push_local_identity_fields(digest, start, end);
    }

    fn push_local_identity_fields(&self, digest: &mut LengthDelimitedDigest, start: u32, end: u32) {
        digest.push(self.path().as_str().as_bytes());
        digest.push(self.language.stable_label().as_bytes());
        digest.push(self.role.stable_label().as_bytes());
        digest.push(&start.to_le_bytes());
        digest.push(&end.to_le_bytes());
        digest.push(&self.anchor.occurrence().to_le_bytes());
        push_declaration_shape(digest, &self.declaration);
    }

    /// Push this procedure locator's anchor-free declaration address.
    ///
    /// This names the same declared semantic role across edits without
    /// claiming that its source body is unchanged. Consumers may use it for a
    /// cross-procedure reference only when they separately retain the exact
    /// semantic dependency or answer that reference contributed.
    pub fn push_anchor_free_procedure_declaration_identity(
        &self,
        digest: &mut LengthDelimitedDigest,
    ) {
        assert_eq!(
            self.role,
            SemanticRole::Procedure,
            "only a procedure locator has an anchor-free declaration address"
        );
        digest.push(b"procedure-lineage-locator");
        digest.push(self.path().as_str().as_bytes());
        digest.push(self.language.stable_label().as_bytes());
        digest.push(self.role.stable_label().as_bytes());
        push_declaration_shape(digest, &self.declaration);
    }
}

fn declaration_shapes_equal(left: &DeclarationLocator, right: &DeclarationLocator) -> bool {
    left.segments().len() == right.segments().len()
        && left
            .segments()
            .iter()
            .zip(right.segments())
            .all(|(left, right)| {
                left.kind() == right.kind()
                    && left.name() == right.name()
                    && left.sibling_ordinal() == right.sibling_ordinal()
            })
}

/// Append a declaration locator's stable shape, excluding source anchors.
pub fn push_declaration_shape(
    digest: &mut LengthDelimitedDigest,
    declaration: &DeclarationLocator,
) {
    digest.push(
        &u64::try_from(declaration.segments().len())
            .expect("declaration segment count fits in u64")
            .to_le_bytes(),
    );
    for_each_declaration_lineage_part(declaration, |part| digest.push(part));
}

/// Visit the anchor-free parts that identify a declaration's lineage.
pub fn for_each_declaration_lineage_part(
    declaration: &DeclarationLocator,
    mut push: impl FnMut(&[u8]),
) {
    for segment in declaration.segments() {
        push(segment.kind().stable_label().as_bytes());
        match segment.name() {
            Some(name) => {
                push(b"named");
                push(name.as_bytes());
            }
            None => push(b"anonymous"),
        }
        push(&segment.sibling_ordinal().to_le_bytes());
    }
}

/// The complete validity identity for one mounted immutable semantic artifact.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SemanticArtifactKey {
    mount: WorkspaceMountId,
    path: WorkspaceRelativePath,
    language: SemanticLanguage,
    revision: SourceRevision,
    adapter: AdapterSemanticsVersion,
    ir_version: SemanticIrVersion,
    configuration: ConfigurationFingerprint,
    dependencies: DependencyFingerprint,
}

impl SemanticArtifactKey {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        mount: WorkspaceMountId,
        path: WorkspaceRelativePath,
        language: SemanticLanguage,
        revision: SourceRevision,
        adapter: AdapterSemanticsVersion,
        ir_version: SemanticIrVersion,
        configuration: ConfigurationFingerprint,
        dependencies: DependencyFingerprint,
    ) -> Self {
        Self {
            mount,
            path,
            language,
            revision,
            adapter,
            ir_version,
            configuration,
            dependencies,
        }
    }

    pub const fn mount(&self) -> WorkspaceMountId {
        self.mount
    }

    pub fn path(&self) -> &WorkspaceRelativePath {
        &self.path
    }

    pub const fn language(&self) -> SemanticLanguage {
        self.language
    }

    pub const fn revision(&self) -> SourceRevision {
        self.revision
    }

    pub fn adapter(&self) -> &AdapterSemanticsVersion {
        &self.adapter
    }

    pub const fn ir_version(&self) -> SemanticIrVersion {
        self.ir_version
    }

    pub const fn configuration(&self) -> ConfigurationFingerprint {
        self.configuration
    }

    pub const fn dependencies(&self) -> DependencyFingerprint {
        self.dependencies
    }

    /// A deterministic length-delimited SHA-256 fingerprint of every validity input.
    pub fn fingerprint(&self) -> StableDigest {
        let mut digest = LengthDelimitedDigest::new(b"bifrost-semantic-artifact-key-v1");
        digest.push(self.mount.as_bytes());
        digest.push(self.path.as_str().as_bytes());
        digest.push(self.language.stable_label().as_bytes());
        match self.revision {
            SourceRevision::Disk { content } => {
                digest.push(b"disk");
                digest.push(content.as_bytes());
            }
            SourceRevision::Overlay { content, snapshot } => {
                digest.push(b"overlay");
                digest.push(content.as_bytes());
                digest.push(snapshot.as_bytes());
            }
        }
        self.push_environment_identity(&mut digest);
        digest.finish()
    }

    /// A checkout-independent fingerprint for source-facing result identity.
    ///
    /// Unlike [`Self::fingerprint`], this deliberately excludes the absolute
    /// workspace mount and the ephemeral overlay snapshot token. The
    /// workspace-relative path, exact content, adapter semantics, IR version,
    /// configuration, and dependency identity still scope the result to the
    /// semantic inputs that can change its meaning.
    pub fn public_fingerprint(&self) -> StableDigest {
        let mut digest = LengthDelimitedDigest::new(b"bifrost-semantic-public-artifact-key-v1");
        digest.push(self.path.as_str().as_bytes());
        digest.push(self.language.stable_label().as_bytes());
        digest.push(self.revision.content().as_bytes());
        self.push_environment_identity(&mut digest);
        digest.finish()
    }

    /// Checkout-independent inputs shared by every procedure in this artifact.
    ///
    /// Source revision is deliberately absent. A reusable procedure summary
    /// combines this environment with a procedure-local structured-semantics
    /// key, so an unrelated edit in the same file does not invalidate it.
    pub fn procedure_environment_fingerprint(&self) -> StableDigest {
        let mut digest = LengthDelimitedDigest::new(b"bifrost-semantic-procedure-environment-v1");
        digest.push(self.path.as_str().as_bytes());
        digest.push(self.language.stable_label().as_bytes());
        self.push_environment_identity(&mut digest);
        digest.finish()
    }

    /// Hashes the semantic environment that scopes every public wire id: the
    /// adapter name and fingerprint, the IR version, configuration and
    /// dependencies. Changing any of them (a line added to an adapter lever
    /// file or to `semantic-ir-schema.tokens`) rotates every id derived from
    /// this key even when the documented behavior does not change. The golden
    /// harness and the code-query tutorial pages elide these volatile ids
    /// instead (#5016).
    fn push_environment_identity(&self, digest: &mut LengthDelimitedDigest) {
        digest.push(self.adapter.name().as_bytes());
        digest.push(self.adapter.fingerprint().as_bytes());
        digest.push(self.ir_version.as_bytes());
        digest.push(self.configuration.as_bytes());
        digest.push(self.dependencies.as_bytes());
    }

    /// Stable lineage of one procedure declaration in this artifact's
    /// checkout-independent semantic environment.
    ///
    /// Source revision and declaration anchors are deliberately absent. The
    /// result addresses the same declaration across an edit without claiming
    /// that its body is unchanged. Exact procedure-local products must combine
    /// this lineage with their own structured semantics before reuse.
    pub fn procedure_lineage_fingerprint(&self, declaration: &DeclarationLocator) -> StableDigest {
        let mut digest = LengthDelimitedDigest::new(b"bifrost-procedure-summary-lineage-v1");
        digest.push(self.procedure_environment_fingerprint().as_bytes());
        for_each_declaration_lineage_part(declaration, |part| digest.push(part));
        digest.finish()
    }
}

#[derive(Clone)]
pub struct LengthDelimitedDigest(Sha256);

impl LengthDelimitedDigest {
    pub fn new(domain: &[u8]) -> Self {
        Self(crate::analyzer::semantic::digest::new_length_delimited_sha256(domain))
    }

    pub fn push(&mut self, value: &[u8]) {
        crate::analyzer::semantic::digest::update_length_delimited_sha256(&mut self.0, value);
    }

    pub fn push_anchor(&mut self, anchor: SourceAnchor) {
        let span = anchor.span();
        for value in [
            span.start().byte_offset(),
            span.start().line(),
            span.start().byte_column(),
            span.end().byte_offset(),
            span.end().line(),
            span.end().byte_column(),
            anchor.occurrence(),
        ] {
            self.push(&value.to_le_bytes());
        }
    }

    pub fn finish(self) -> StableDigest {
        let digest = self.0.finalize();
        let mut value = [0_u8; 32];
        value.copy_from_slice(&digest);
        StableDigest::from_array(value)
    }
}

#[doc(hidden)]
pub struct SemanticDigestHasher(LengthDelimitedDigest);

/// Fingerprint a Hash value without allocating a serialized copy. Values
/// containing instance-scoped handles remain instance-scoped; this is not a
/// portable encoding for persisted or public identities.
#[doc(hidden)]
pub fn semantic_value_fingerprint<T: std::hash::Hash + ?Sized>(
    domain: &[u8],
    value: &T,
) -> StableDigest {
    let mut digest = SemanticDigestHasher::new(domain);
    value.hash(&mut digest);
    digest.finish_digest()
}

impl SemanticDigestHasher {
    #[doc(hidden)]
    pub fn new(domain: &[u8]) -> Self {
        Self(LengthDelimitedDigest::new(domain))
    }

    #[doc(hidden)]
    pub fn finish_digest(self) -> StableDigest {
        self.0.finish()
    }
}

impl Hasher for SemanticDigestHasher {
    fn finish(&self) -> u64 {
        let digest = self.0.clone().finish();
        let mut head = [0_u8; 8];
        head.copy_from_slice(&digest.as_bytes()[..8]);
        u64::from_le_bytes(head)
    }

    fn write(&mut self, bytes: &[u8]) {
        self.0.push(bytes);
    }

    fn write_u8(&mut self, value: u8) {
        self.write(&value.to_le_bytes());
    }

    fn write_u16(&mut self, value: u16) {
        self.write(&value.to_le_bytes());
    }

    fn write_u32(&mut self, value: u32) {
        self.write(&value.to_le_bytes());
    }

    fn write_u64(&mut self, value: u64) {
        self.write(&value.to_le_bytes());
    }

    fn write_u128(&mut self, value: u128) {
        self.write(&value.to_le_bytes());
    }

    fn write_usize(&mut self, value: usize) {
        self.write_u64(u64::try_from(value).expect("usize fits u64 on supported targets"));
    }

    fn write_i8(&mut self, value: i8) {
        self.write(&value.to_le_bytes());
    }

    fn write_i16(&mut self, value: i16) {
        self.write(&value.to_le_bytes());
    }

    fn write_i32(&mut self, value: i32) {
        self.write(&value.to_le_bytes());
    }

    fn write_i64(&mut self, value: i64) {
        self.write(&value.to_le_bytes());
    }

    fn write_i128(&mut self, value: i128) {
        self.write(&value.to_le_bytes());
    }

    fn write_isize(&mut self, value: isize) {
        self.write_i64(i64::try_from(value).expect("isize fits i64 on supported targets"));
    }
}

/// Fingerprint one numeric semantics version under a length-delimited domain.
#[doc(hidden)]
pub fn versioned_dependency_fingerprint(domain: &[u8], version: i64) -> DependencyFingerprint {
    let mut digest = LengthDelimitedDigest::new(domain);
    digest.push(&version.to_le_bytes());
    DependencyFingerprint::from_digest(digest.finish())
}

#[doc(hidden)]
pub fn push_optional_bytes(digest: &mut LengthDelimitedDigest, value: Option<&[u8]>) {
    match value {
        Some(value) => {
            digest.push(b"some");
            digest.push(value);
        }
        None => digest.push(b"none"),
    }
}

/// Append a proof status using the canonical length-delimited encoding.
pub fn push_proof_status(digest: &mut LengthDelimitedDigest, proof: &ProofStatus) {
    digest.push(proof.label().as_bytes());
    if let ProofStatus::Unproven(reason) = proof {
        digest.push(reason.as_bytes());
    }
}

/// Append evidence completeness using the canonical length-delimited encoding.
pub fn push_evidence_completeness(
    digest: &mut LengthDelimitedDigest,
    completeness: &EvidenceCompleteness,
) {
    digest.push(completeness.label().as_bytes());
    if let EvidenceCompleteness::Partial(reason) = completeness {
        digest.push(reason.as_bytes());
    }
}

impl brokk_bifrost_core::retention_budget::RetainedBytes for ContentIdentity {
    fn retained_bytes(&self) -> usize {
        std::mem::size_of::<Self>()
    }
}

impl brokk_bifrost_core::retention_budget::RetainedBytes for SemanticArtifactKey {
    fn retained_bytes(&self) -> usize {
        std::mem::size_of::<Self>().saturating_add(
            brokk_bifrost_core::allocation_size::allocation_size(self.path().as_str().len()),
        )
    }
}

#[cfg(test)]
mod parse_identity_tests {
    use super::*;
    use brokk_bifrost_core::{analyzer::Language, gitblob::ParseVariant};

    #[test]
    fn shared_locator_path_hash_is_the_original_path_hash() {
        use std::collections::hash_map::DefaultHasher;

        let path = WorkspaceRelativePath::new("src/lib.rs").unwrap();
        let shared = SharedLocatorPath(Arc::from([path.clone()]));
        let hash = |value: &dyn Fn(&mut DefaultHasher)| {
            let mut state = DefaultHasher::new();
            value(&mut state);
            state.finish()
        };
        assert_eq!(
            hash(&|state| path.hash(state)),
            hash(&|state| shared.hash(state))
        );
    }

    #[test]
    fn source_identity_scopes_csharp_decisions_and_preserves_other_languages() {
        let raw = StableDigest::sha256(b"class Shared {}");
        let first = ParseVariant::Digest([1; 32]);
        let second = ParseVariant::Digest([2; 32]);
        assert_ne!(
            ContentIdentity::from_source_digest(raw, Language::CSharp, first),
            ContentIdentity::from_source_digest(raw, Language::CSharp, second)
        );
        for language in [Language::Rust, Language::Python, Language::Java] {
            assert_eq!(
                ContentIdentity::from_source_digest(raw, language, ParseVariant::Empty),
                ContentIdentity::from_digest(raw)
            );
        }
    }
}
