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
use crate::retention_budget::{Accounted, AllocationCharge, LazyRetentionCharge, SelfCharged};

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
    fn try_conditional_regions(
        &self,
        source: &str,
        admission: &mut dyn crate::analyzer::structural::admission::StructuralAdmission,
    ) -> Result<
        crate::analyzer::structural::conditional_regions::ConditionalRegions,
        crate::execution_memory_budget::MemoryBudgetExceeded,
    >;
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
/// the analyzer. Every prepared tree is read from disk or a committed tree
/// snapshot (#16342 M2); the content digest remains authoritative.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PreparedSourceOrigin {
    Disk,
}

/// One statement whose source text occurs more than once in its file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct StatementOccurrence {
    start_byte: u32,
    end_byte: u32,
    /// Statements of the file with identical text that start earlier.
    occurrence: u32,
}

/// For each statement of a file whose source text occurs at least twice, the
/// number of earlier statements with identical text. A statement with unique
/// text has occurrence 0 and no entry. Entries are sorted by start, then end,
/// byte; statements with one span have consecutive entries.
#[derive(Debug)]
pub struct StatementOccurrences(Box<[StatementOccurrence]>);

impl StatementOccurrences {
    /// `statements` are `(start_byte, end_byte, occurrence)`, sorted by span.
    pub fn new(statements: impl IntoIterator<Item = (usize, usize, u32)>) -> Self {
        let narrow =
            |offset: usize| u32::try_from(offset).expect("a prepared source is under 4 GiB");
        Self(
            statements
                .into_iter()
                .map(|(start_byte, end_byte, occurrence)| StatementOccurrence {
                    start_byte: narrow(start_byte),
                    end_byte: narrow(end_byte),
                    occurrence,
                })
                .collect(),
        )
    }

    /// The occurrence of the statement spanning `start_byte..end_byte` that is
    /// the `same_span_before`-th of its span in walk order.
    pub fn occurrence(&self, start_byte: usize, end_byte: usize, same_span_before: usize) -> u32 {
        let (Ok(start_byte), Ok(end_byte)) = (u32::try_from(start_byte), u32::try_from(end_byte))
        else {
            return 0;
        };
        let first = self
            .0
            .partition_point(|entry| (entry.start_byte, entry.end_byte) < (start_byte, end_byte));
        self.0
            .get(first + same_span_before)
            .filter(|entry| (entry.start_byte, entry.end_byte) == (start_byte, end_byte))
            .map_or(0, |entry| entry.occurrence)
    }
}

impl crate::retention_budget::RetainedBytes for StatementOccurrences {
    fn retained_bytes(&self) -> usize {
        std::mem::size_of::<Self>() + std::mem::size_of_val(&*self.0)
    }
}

/// Immutable syntax prepared from one exact source snapshot. Keeping the
/// backing alive prevents the source bytes and tree from drifting apart while
/// concurrent queries reuse it.
#[derive(Debug)]
pub struct PreparedSyntaxTree {
    source: PreparedSyntaxSource,
    source_sha256: OnceLock<[u8; 32]>,
    source_oid: OnceLock<git2::Oid>,
    statement_occurrences: OnceLock<Accounted<StatementOccurrences>>,
    parse_variant: crate::gitblob::ParseVariant,
    #[cfg(debug_assertions)]
    source_key: (usize, usize),
    tree: Arc<Tree>,
    preprocessor: Option<Arc<dyn SourcePreprocessor>>,
    line_starts: Vec<usize>,
    dialect: LanguageDialect,
    origin: PreparedSourceOrigin,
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
            statement_occurrences: OnceLock::new(),
            parse_variant: crate::gitblob::ParseVariant::Empty,
            #[cfg(debug_assertions)]
            source_key,
            tree: Arc::new(tree),
            preprocessor: None,
            line_starts,
            dialect,
            origin,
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

    /// The tree pins this owner's charge until its last reference drops.
    pub fn is_charged_for(&self, owner_id: u64) -> bool {
        self.retention_charge.is_charged_for(owner_id)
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

    /// Bind the original raw-bytes blob identity before lossy source decoding,
    /// matching `ProjectSourceSnapshot::oid`.
    pub fn with_source_oid(mut self, oid: git2::Oid) -> Self {
        self.source_oid = OnceLock::from(oid);
        self
    }

    /// Original raw blob identity when bound, otherwise the prepared UTF-8 source hash.
    pub fn source_oid(&self) -> git2::Oid {
        self.assert_source_backing();
        *self.source_oid.get_or_init(|| {
            git2::Oid::hash_object(git2::ObjectType::Blob, self.source().as_bytes())
                .expect("hashing an in-memory source blob")
        })
    }

    /// Statement occurrences of this file, built once per prepared snapshot
    /// by `build` (the grammar's statement roles live in the analysis crate)
    /// and kept until the tree drops. `build` returns `None` when it is
    /// cancelled; nothing is cached then. The table is charged to the
    /// retention budget by `build` (`Accounted::charged_required`): the tree's
    /// own charge is a fixed multiple of the source size, calibrated on trees
    /// alone, so the table is accounted separately.
    pub fn statement_occurrences(
        &self,
        build: impl FnOnce() -> Option<Accounted<StatementOccurrences>>,
    ) -> Option<&StatementOccurrences> {
        self.assert_source_backing();
        if self.statement_occurrences.get().is_none() {
            let built = build()?;
            // A concurrent builder that won the race produced the same table;
            // dropping ours releases its charge.
            drop(self.statement_occurrences.set(built));
        }
        self.statement_occurrences.get().map(|table| &**table)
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
}

impl SelfCharged for PreparedSyntaxTree {
    fn allocation_charge(&self) -> &AllocationCharge {
        self.retention_charge.allocation_charge()
    }
}
// The #15255 glibc smaps measurements found Rust TSTrees used 29-37x
// their source size. This is an estimate, not a native allocation bound.
#[doc(hidden)]
pub const PREPARED_SYNTAX_BYTES_PER_SOURCE_BYTE: usize = 36;
#[doc(hidden)]
pub const PREPARED_SYNTAX_STORE_ENTRY_OVERHEAD_BYTES: usize = 512;

/// Estimate the retained source and native tree footprint for one backing.
#[doc(hidden)]
pub fn prepared_syntax_retained_bytes(source_bytes: usize) -> usize {
    source_bytes
        .saturating_mul(PREPARED_SYNTAX_BYTES_PER_SOURCE_BYTE)
        .saturating_add(PREPARED_SYNTAX_STORE_ENTRY_OVERHEAD_BYTES)
}

#[cfg(test)]
mod raw_blob_tests {
    use super::*;
    #[test]
    fn usage_handle_borrows_prepared_syntax_and_retains_one_charge() {
        use crate::analyzer::usages::parsed_tree::ParsedTreeHandle;
        use crate::retention_budget::{AllocationCharge, RetentionBudget};

        let source: Arc<str> = Arc::from("fn main() {}\n");
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&tree_sitter_rust::LANGUAGE.into())
            .unwrap();
        let tree = parser.parse(source.as_ref(), None).unwrap();
        let syntax = Arc::new(PreparedSyntaxTree::new(
            PreparedSyntaxSource::Exact(source),
            tree,
            vec![0, 13],
            LanguageDialect::Standard(crate::analyzer::model::Language::Rust),
            PreparedSourceOrigin::Disk,
        ));
        let budget = RetentionBudget::for_test_capacity(1_000_000);
        assert!(
            syntax.ensure_retention_charge(budget.owner_id(), || AllocationCharge::acquire(
                &budget, 100
            ))
        );
        let charged = budget.accounted_bytes();
        assert!(charged >= 100);
        let handle: Arc<dyn ParsedTreeHandle> = syntax.clone();
        assert_eq!(handle.source().as_ptr(), syntax.source().as_ptr());
        assert_eq!(handle.line_starts().as_ptr(), syntax.line_starts().as_ptr());
        assert!(std::ptr::eq(handle.tree(), syntax.tree()));
        assert_eq!(budget.accounted_bytes(), charged);
        drop(syntax);
        assert_eq!(budget.accounted_bytes(), charged);
        drop(handle);
        assert_eq!(budget.accounted_bytes(), 0);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#18492: lossy source decoding changed the resolution blob identity"
    )]
    fn bound_source_oid_preserves_raw_bytes() {
        let raw = b"// legacy \x97\nfn main() {}";
        let source = String::from_utf8_lossy(raw).into_owned();
        let oid = git2::Oid::hash_object(git2::ObjectType::Blob, raw).expect("raw blob hash");
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&tree_sitter_rust::LANGUAGE.into())
            .expect("Rust grammar");
        let tree = parser.parse(&source, None).expect("parse source");
        let syntax = PreparedSyntaxTree::new(
            PreparedSyntaxSource::Exact(Arc::from(source.as_str())),
            tree,
            vec![0],
            LanguageDialect::Standard(crate::analyzer::model::Language::Rust),
            PreparedSourceOrigin::Disk,
        );
        assert_ne!(syntax.source_oid(), oid);
        assert_eq!(syntax.with_source_oid(oid).source_oid(), oid);
    }
}
