//! Live parse state prepared from one exact source snapshot.
//!
//! [`PreparedSyntaxTree`] is what request-time code reads when it needs the
//! actual `tree_sitter::Tree` for a file rather than the persisted declaration
//! facts: usage extraction, resolvers, the per-language semantic lowerers. It
//! holds model-layer data plus a tree, so a language crate below
//! `brokk-bifrost-analysis` can consume one; the preparation pipeline that
//! parses, caches and evicts them stays in the analysis crate.
//!
//! The indexed backing is a [`PreparedSourceIndex`] rather than a concrete
//! type because the analyzer's `FileState` -- the full hydrated per-file record
//! -- is storage machinery. Only the three facts below are part of the
//! contract, so the trait names exactly those and `FileState` implements it.

use std::sync::{Arc, OnceLock};
use tree_sitter::{Node, Tree};

use crate::analyzer::model::{CodeUnit, ImportInfo, LanguageDialect, Range};
use crate::analyzer::project::OverlayRevision;
use crate::retention_budget::{AllocationCharge, LazyRetentionCharge, SelfCharged};

/// Source-local preprocessing evidence produced once before parsing. It travels
/// with that tree through the existing bounded syntax cache; it is not a second
/// memo or a workspace index. The language retains its concrete scan for native
/// fact production while shared consumers read conditional activation.
pub trait SourcePreprocessor: std::fmt::Debug + Send + Sync {
    fn included_ranges(&self) -> Option<&[tree_sitter::Range]>;
    fn conditional_regions(
        &self,
        source: &str,
    ) -> crate::analyzer::structural::conditional_regions::ConditionalRegions;
    fn estimated_retained_bytes(&self) -> usize;
    fn as_any(&self) -> &dyn std::any::Any;
}

/// The declaration facts a prepared tree consults when it was prepared from an
/// indexed file rather than a bare source snapshot.
pub trait PreparedSourceIndex: std::fmt::Debug + Send + Sync {
    /// The exact source snapshot the tree was parsed from.
    fn source(&self) -> &str;

    /// Declaration ranges recorded for `code_unit`, preferred range first.
    fn declaration_ranges(&self, code_unit: &CodeUnit) -> Option<&[Range]>;

    /// Declarations directly nested inside `owner`.
    fn direct_children(&self, owner: &CodeUnit) -> Option<&[CodeUnit]>;
}

/// The same idiom applied to a bulk read of the analyzer's indexed state: a
/// whole-workspace pass that wants declarations, imports and source per file
/// gets exactly those, not the storage record they are stored in.
///
/// The two facts [`PreparedSourceIndex`] already names -- the source snapshot
/// and a declaration's recorded ranges -- are inherited rather than restated,
/// so `FileState` satisfies both contracts out of the same fields.
pub trait IndexedFileFacts: PreparedSourceIndex {
    /// Declarations at the file's top level, in index order.
    fn top_level_declarations(&self) -> &[CodeUnit];

    /// The file's parsed import statements.
    fn imports(&self) -> &[ImportInfo];
}

/// Source backing for an immutable prepared syntax tree.
///
/// Ordinary unbounded queries retain the indexed file record needed by
/// declaration-oriented helpers. Bounded syntax-only queries retain just the
/// exact admitted source snapshot, avoiding analyzer hydration and store
/// writes before their cancellable parse.
#[derive(Debug)]
pub enum PreparedSyntaxSource {
    Indexed(Arc<dyn PreparedSourceIndex>),
    Exact(Arc<str>),
}

impl PreparedSyntaxSource {
    pub fn source(&self) -> &str {
        match self {
            Self::Indexed(index) => index.source(),
            Self::Exact(source) => source,
        }
    }

    fn index(&self) -> Option<&dyn PreparedSourceIndex> {
        match self {
            Self::Indexed(index) => Some(index.as_ref()),
            Self::Exact(_) => None,
        }
    }
}

/// How the exact source snapshot selected for a prepared syntax tree entered
/// the analyzer. The content digest remains authoritative; this marker keeps
/// disk and unsaved-overlay revisions distinct even when their bytes match.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PreparedSourceOrigin {
    Disk,
    Overlay,
}

/// Immutable syntax prepared from one exact source snapshot. Keeping the
/// backing alive prevents the source bytes and tree from drifting apart while
/// concurrent queries reuse it.
#[derive(Debug)]
pub struct PreparedSyntaxTree {
    source: PreparedSyntaxSource,
    source_sha256: OnceLock<[u8; 32]>,
    source_oid: OnceLock<git2::Oid>,
    parse_variant: crate::gitblob::ParseVariant,
    #[cfg(debug_assertions)]
    source_key: (usize, usize),
    tree: Arc<Tree>,
    preprocessor: Option<Arc<dyn SourcePreprocessor>>,
    line_starts: Vec<usize>,
    dialect: LanguageDialect,
    origin: PreparedSourceOrigin,
    overlay_revision: Option<OverlayRevision>,
    // Drop after the tree and source backing.
    retention_charge: LazyRetentionCharge,
}

impl PreparedSyntaxTree {
    /// Bind an already-parsed tree to the source snapshot it came from. The
    /// caller owns the parse, the line-start computation and the caching; this
    /// only seals the pairing.
    pub fn new(
        source: PreparedSyntaxSource,
        tree: Tree,
        line_starts: Vec<usize>,
        dialect: LanguageDialect,
        origin: PreparedSourceOrigin,
        overlay_revision: Option<OverlayRevision>,
    ) -> Self {
        #[cfg(debug_assertions)]
        let source_key = {
            let bytes = source.source();
            (bytes.as_ptr() as usize, bytes.len())
        };
        Self {
            source,
            source_sha256: OnceLock::new(),
            source_oid: OnceLock::new(),
            parse_variant: crate::gitblob::ParseVariant::Empty,
            #[cfg(debug_assertions)]
            source_key,
            tree: Arc::new(tree),
            preprocessor: None,
            line_starts,
            dialect,
            origin,
            overlay_revision,
            retention_charge: LazyRetentionCharge::default(),
        }
    }

    pub fn ensure_retention_charge(
        &self,
        owner_id: u64,
        acquire: impl FnOnce() -> AllocationCharge,
    ) -> bool {
        self.retention_charge.ensure_charged(owner_id, acquire)
    }

    pub fn with_parse_variant(mut self, variant: crate::gitblob::ParseVariant) -> Self {
        self.parse_variant = variant;
        self
    }

    pub fn parse_variant(&self) -> crate::gitblob::ParseVariant {
        self.parse_variant
    }

    pub fn with_preprocessor(mut self, preprocessor: Option<Arc<dyn SourcePreprocessor>>) -> Self {
        self.preprocessor = preprocessor;
        self
    }

    pub fn preprocessor(&self) -> Option<&Arc<dyn SourcePreprocessor>> {
        self.preprocessor.as_ref()
    }

    pub fn conditional_regions(
        &self,
    ) -> crate::analyzer::structural::conditional_regions::ConditionalRegions {
        self.preprocessor()
            .map(|p| p.conditional_regions(self.source()))
            .unwrap_or_default()
    }

    pub fn source(&self) -> &str {
        self.source.source()
    }

    /// SHA-256 of the exact immutable source bytes, computed once per prepared
    /// snapshot. Revalidating several nodes must not rehash the whole file.
    pub fn source_sha256(&self) -> [u8; 32] {
        self.assert_source_backing();
        *self
            .source_sha256
            .get_or_init(|| crate::analyzer::canonical_hash::sha256_bytes(self.source().as_bytes()))
    }

    /// Content identity of the exact prepared bytes, computed once per backing.
    pub fn source_oid(&self) -> git2::Oid {
        self.assert_source_backing();
        *self.source_oid.get_or_init(|| {
            git2::Oid::hash_object(git2::ObjectType::Blob, self.source().as_bytes())
                .expect("hashing an in-memory source blob")
        })
    }

    fn assert_source_backing(&self) {
        #[cfg(debug_assertions)]
        {
            let source = self.source();
            let key = (source.as_ptr() as usize, source.len());
            // Bind hits to the exact immutable backing without rehashing a file.
            debug_assert_eq!(
                key, self.source_key,
                "prepared source backing must stay immutable"
            );
        }
    }

    /// Which backing this tree was prepared from. An `Exact` snapshot carries
    /// no declaration facts, so [`Self::declaration_node`] and
    /// [`Self::direct_children`] answer emptily for it.
    pub fn backing(&self) -> &PreparedSyntaxSource {
        &self.source
    }

    pub fn tree(&self) -> &Tree {
        &self.tree
    }

    /// Share this exact tree, including its root identity. Tree::clone makes
    /// a new root and cannot share an inventory indexed by root node IDs.
    pub fn shared_tree(&self) -> Arc<Tree> {
        Arc::clone(&self.tree)
    }

    pub fn declaration_node(&self, code_unit: &CodeUnit) -> Option<Node<'_>> {
        let range = self
            .source
            .index()?
            .declaration_ranges(code_unit.physical_unit())?
            .first()?;
        self.tree
            .root_node()
            .descendant_for_byte_range(range.start_byte, range.end_byte)
    }

    pub fn direct_children(&self, owner: &CodeUnit) -> &[CodeUnit] {
        self.source
            .index()
            .and_then(|index| index.direct_children(owner.physical_unit()))
            .unwrap_or_default()
    }

    pub fn line_starts(&self) -> &[usize] {
        &self.line_starts
    }

    pub const fn dialect(&self) -> LanguageDialect {
        self.dialect
    }

    pub const fn origin(&self) -> PreparedSourceOrigin {
        self.origin
    }

    pub const fn overlay_revision(&self) -> Option<OverlayRevision> {
        self.overlay_revision
    }
}

impl SelfCharged for PreparedSyntaxTree {
    fn allocation_charge(&self) -> &AllocationCharge {
        self.retention_charge.allocation_charge()
    }
}
