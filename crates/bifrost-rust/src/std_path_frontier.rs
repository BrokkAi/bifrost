//! Shared seam between the standard-path decision (#16498, #14436) and the
//! frontier verdict producers (#16486, #16487). This module holds types only.

use crate::lexical_scope::RustPlainScope;
use brokk_bifrost_core::CancellationToken;
use brokk_bifrost_core::analyzer::ProjectFile;
use brokk_bifrost_core::analyzer::derivation_cause::{DerivationExecutionCause, reason};
use tree_sitter::Node;

/// The namespace a frontier question is asked in.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum RustFrontierNamespace {
    Type,
    Value,
    Macro,
}

// ---- Evidence (P3 owns, d726cfd6) ----

/// Bitmask over the 9 built-in Rust derive macros:
/// Clone, Copy, Debug, Default, Eq, Hash, Ord, PartialEq, PartialOrd.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct RustBuiltinDeriveMask(u16);
impl RustBuiltinDeriveMask {
    pub const EMPTY: Self = Self(0);
    pub const CLONE: Self = Self(1 << 0);
    pub const COPY: Self = Self(1 << 1);
    pub const DEBUG: Self = Self(1 << 2);
    pub const DEFAULT: Self = Self(1 << 3);
    pub const EQ: Self = Self(1 << 4);
    pub const HASH: Self = Self(1 << 5);
    pub const ORD: Self = Self(1 << 6);
    pub const PARTIAL_EQ: Self = Self(1 << 7);
    pub const PARTIAL_ORD: Self = Self(1 << 8);
    pub const fn from_bits(bits: u16) -> Self {
        Self(bits & 0x01ff)
    }
    pub const fn bits(self) -> u16 {
        self.0
    }
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }
    pub const fn contains(self, other: Self) -> bool {
        (self.0 & other.0) == other.0
    }
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }
}

/// Bitmask of standard crate roots (`std`, `core`, `alloc`).
/// Independent of `ownership::RustStandardRoot`, which lacks Alloc on master.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct RustStandardRootMask(u8);
impl RustStandardRootMask {
    pub const EMPTY: Self = Self(0);
    pub const STD: Self = Self(1 << 0);
    pub const CORE: Self = Self(1 << 1);
    pub const ALLOC: Self = Self(1 << 2);
    pub const fn from_bits(bits: u8) -> Self {
        Self(bits & 0x07)
    }
    pub const fn bits(self) -> u8 {
        self.0
    }
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }
    pub const fn contains(self, other: Self) -> bool {
        (self.0 & other.0) == other.0
    }
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }
}

/// Owned evidence that an attributed or derived item emits no items or bindings (#16486).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct RustItemFreeEvidence {
    pub item_byte_range: (usize, usize),
    pub builtin_derives: RustBuiltinDeriveMask,
    pub relies_on_standard_roots: RustStandardRootMask,
    pub crate_root_macro_use_absent: bool,
}

/// Owned evidence that one glob `use` leaf does not export `name` in `namespace` (#16487).
/// True only if each standard root the glob path passes through is the real crate, hence
/// `relies_on_standard_roots` (c43 S1). A glob into a crate that is neither a workspace crate
/// nor a standard root is never cleared: `Undecided` until exact extern-name facts exist (#16691).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct RustGlobAbsenceEvidence {
    pub declaration_start_byte: usize,
    pub path: Box<[Box<str>]>,
    pub namespace: RustFrontierNamespace,
    pub name: Box<str>,
    pub relies_on_standard_roots: RustStandardRootMask,
}

/// Why a stable `Undecided` holds (c43 S4 correction).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum RustFrontierStableClass {
    Content,
    Provider,
}

/// Owned evidence justifying part of a cleared opaque frontier region.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum RustFrontierEvidence {
    ItemFree(RustItemFreeEvidence),
    GlobAbsent(RustGlobAbsenceEvidence),
}

// ---- Seam (consumer contract, B2) ----

/// A region whose items or names the file-local binding proof cannot see.
#[derive(Clone, Debug)]
pub enum RustOpaqueRegion<'tree> {
    /// An item carrying an attribute outside the inert whitelist (a derive or an attribute
    /// macro), or a macro call in item position or in STATEMENT position of any enclosing
    /// block. A statement-position macro's items and `use` declarations are visible in the
    /// whole block, before and after the call. The verdict does not depend on the name.
    /// It answers only whether the item or call EMITS a binder into the enclosing scope. A use
    /// site INSIDE the attributed item is never cleared by `ItemFree` evidence; the attribute's
    /// expansion of the item itself is not proved by it.
    Item { node: Node<'tree> },
    /// One glob leaf of a `use` declaration; a grouped `use a::{b::*, c::*}` yields one region
    /// per leaf. The verdict depends on (name, namespace). `path` and `leading_absolute` are the
    /// written syntax; how they resolve depends on the unit's edition (in 2015, `use` paths start
    /// at the crate root), and the implementation resolves them by that edition.
    Glob {
        declaration: Node<'tree>,
        path: Box<[Box<str>]>,
        leading_absolute: bool,
    },
}

/// What `clear` may read. No root certificate: the consumer checks every evidence's
/// `relies_on_standard_roots` against its certificate.
pub struct RustFrontierContext<'tree, 'source> {
    pub file: &'source ProjectFile,
    pub source: &'source str,
    pub plain_scope: Option<&'source RustPlainScope<'tree>>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RustFrontierVerdict {
    /// Proven to bind nothing named `name` in `namespace`. Carries EVERY evidence the proof used,
    /// e.g. an Item region with derives carries its `ItemFree` plus the Macro-namespace
    /// `GlobAbsent` evidence that no glob in scope exports a macro named like a built-in derive
    /// (c43 S3). Never empty.
    Cleared(Box<[RustFrontierEvidence]>),
    /// Stable: the same recorded inputs give the same answer on every run. `class` says why:
    /// `Content` when the source itself leaves it open (e.g. a proc-macro attribute is opaque
    /// content), `Provider` when no provider can answer and that holds every run (e.g. a glob into
    /// a dependency the workspace does not index; an external non-standard crate until #16691).
    /// The consumer maps it to a stable, cacheable `Unknown`, never `NotStandard`.
    /// `cause` is a registered label.
    Undecided {
        cause: &'static str,
        class: RustFrontierStableClass,
    },
    /// Execution-dependent: cancellation, a budget stop, a failed or refused read of an index
    /// that exists, a snapshot that moved. The consumer maps it to an operational `Unknown`
    /// that is never cached, and to `Unknown(Cancelled)` when `class` is `Cancelled`
    /// (c43 S2, S4). `cause` is a registered label.
    Unavailable {
        cause: &'static str,
        class: DerivationExecutionCause,
    },
}

/// Decides whether an opaque region can hide a binder for `name`.
/// `name` is either the use-site head (e.g. "Mutex") or an import's root ("std"), compared
/// without any `r#` prefix. `&mut self` allows a memo: a memoized verdict must replay the reads
/// of its fill on every hit.
pub trait RustStandardPathFrontier {
    fn clear<'tree>(
        &mut self,
        context: &RustFrontierContext<'tree, '_>,
        region: &RustOpaqueRegion<'tree>,
        name: &str,
        namespace: RustFrontierNamespace,
        cancellation: &CancellationToken,
    ) -> RustFrontierVerdict;
}

/// Stage-1 default: no region is ever cleared.
#[derive(Clone, Copy, Debug, Default)]
pub struct UndecidedFrontier;
impl RustStandardPathFrontier for UndecidedFrontier {
    fn clear<'tree>(
        &mut self,
        _: &RustFrontierContext<'tree, '_>,
        _: &RustOpaqueRegion<'tree>,
        _: &str,
        _: RustFrontierNamespace,
        _: &CancellationToken,
    ) -> RustFrontierVerdict {
        RustFrontierVerdict::Undecided {
            cause: reason::RUST_STD_PATH_FRONTIER_NO_VERDICT,
            class: RustFrontierStableClass::Content,
        }
    }
}
