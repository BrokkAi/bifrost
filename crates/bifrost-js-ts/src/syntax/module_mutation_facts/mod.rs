//! File-local symbolic inputs for JS/TS module-member mutation proofs.
//!
//! Extraction is owner-independent. Events stay in deterministic traversal
//! order; all IDs are dense, file-local, and derived from source traversal,
//! never tree-sitter node identities. Persistence projects out positions while
//! retaining event order and all cross-event IDs.

mod codec;
mod extract;
mod fold;
pub use codec::{decode_projection, encode_projection};

pub use extract::extract;
pub use fold::{fold_base, fold_nested};

use brokk_bifrost_core::analyzer::Range;
use std::collections::HashMap;

/// A content-determined index into `Document::scopes`.
pub type ScopeId = u32;
/// A content-determined index into the binding events in document order.
pub type BindingId = u32;
/// A content-determined index into the pattern events in document order.
pub type PatternId = u32;
/// A content-determined index into `Document::paths`.
pub type PathId = u32;

/// Index of a unique source-local name.
pub type NameId = u32;

/// Names are interned once per document; hashing and copying their bytes is
/// proportional to the source, independent of the number of owner folds.
#[derive(Clone, Default, Eq, PartialEq)]
pub struct Names {
    values: Vec<String>,
    ids: HashMap<String, NameId>,
}
impl std::fmt::Debug for Names {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.values.fmt(f)
    }
}
impl Names {
    fn intern(&mut self, name: &str) -> NameId {
        if let Some(id) = self.ids.get(name) {
            return *id;
        }
        let id = self.values.len() as NameId;
        self.values.push(name.to_owned());
        self.ids.insert(name.to_owned(), id);
        id
    }
    fn get(&self, name: &str) -> Option<NameId> {
        self.ids.get(name).copied()
    }
    fn text(&self, id: NameId) -> &str {
        &self.values[id as usize]
    }
}

/// Content-determined upper bound on producer traversal work.
pub const PRODUCER_WORK_LIMIT: usize = 200_000;

// The serde names below are the compact, position-free v1 persistence codec.
// Keep the tags stable and retain strict decoding and ID validation in codec.rs.

/// The per-file producer result; fixed-cap facts prove nothing for any owner.
#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub enum Coverage {
    #[serde(rename = "a")]
    Complete,
    #[serde(rename = "b")]
    IncompleteSyntax,
    #[serde(rename = "c")]
    FixedCap,
}

/// A lexical environment. IDs are used for equality; no ancestry is stored.
#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Scope {
    #[serde(rename = "a")]
    pub environment: ScopeEnvironment,
    #[serde(rename = "b")]
    pub complete: bool,
}

/// Distinguishes semantic environments sharing one syntax owner.
#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub enum ScopeEnvironment {
    #[serde(rename = "a")]
    NamedExpressionSelf,
    #[serde(rename = "b")]
    FunctionParameters,
    #[serde(rename = "c")]
    FunctionBody,
    #[serde(rename = "d")]
    Ordinary,
}

/// Full local document. The persisted projection omits only position fields.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Document {
    pub coverage: Coverage,
    pub names: Names,
    pub scopes: Vec<Scope>,
    /// Shared access prefixes in extraction order; each parent precedes its child.
    pub paths: Vec<PathNode>,
    /// Traversal order is significant and is retained by the persisted array.
    pub events: Vec<Event>,
}

/// A source witness and its top-level execution-order classification.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Position {
    pub range: Range,
    /// `None` means always applicable; otherwise this is a program-child start.
    pub statement_start: Option<usize>,
}

// A missing key must not be confused with an explicitly encoded null.
fn required_option<'de, D: serde::Deserializer<'de>, T: serde::Deserialize<'de>>(
    deserializer: D,
) -> Result<Option<T>, D::Error> {
    serde::Deserialize::deserialize(deserializer)
}

/// A selected source-local value, with lexical and exact-import proofs distinct.
#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub enum Root {
    #[serde(rename = "a")]
    Identifier {
        #[serde(rename = "c")]
        name: NameId,
        #[serde(rename = "d")]
        #[serde(deserialize_with = "required_option")]
        scope: Option<ScopeId>,
        #[serde(rename = "e")]
        #[serde(deserialize_with = "required_option")]
        exact_import: Option<BindingId>,
    },
    #[serde(rename = "b")]
    Require {
        #[serde(rename = "f")]
        specifier: NameId,
    },
    #[serde(rename = "c")]
    Other,
}

/// A runtime access, retaining numeric indexes separately from dynamic keys.
#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub enum Access {
    #[serde(rename = "a")]
    Named(NameId),
    #[serde(rename = "b")]
    Index(u32),
    #[serde(rename = "c")]
    Dynamic,
    #[serde(rename = "d")]
    Unsupported,
}

/// A chain root or one access appended to a preceding path node.
#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub enum PathNode {
    #[serde(rename = "a")]
    Root(Root),
    #[serde(rename = "b")]
    Member {
        #[serde(rename = "g")]
        parent: PathId,
        #[serde(rename = "h")]
        access: Access,
    },
}

/// Import or synthetic binder kind, as represented by the existing binder.
#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub enum BindingKind {
    #[serde(rename = "a")]
    Namespace,
    #[serde(rename = "b")]
    Default,
    #[serde(rename = "c")]
    CommonJs,
    #[serde(rename = "d")]
    Named,
    #[serde(rename = "e")]
    Glob,
}

/// Why a binding exists; origin and imported kind are independent.
#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub enum BindingOrigin {
    #[serde(rename = "a")]
    Import,
    #[serde(rename = "b")]
    ScopedRequire,
    #[serde(rename = "c")]
    ImportEquals,
    #[serde(rename = "d")]
    TypeArgument,
}

/// Static module load classification, independent of a queried owner.
#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub enum ModuleLoadKind {
    #[serde(rename = "a")]
    StaticImport,
    #[serde(rename = "b")]
    RequireTracked,
    #[serde(rename = "c")]
    RequireUntracked,
    #[serde(rename = "d")]
    DynamicImport,
}

/// The context in which a tracked require value is observed.
#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub enum LoadContext {
    #[serde(rename = "a")]
    CommonlyFollowed,
    #[serde(rename = "b")]
    Spread,
    #[serde(rename = "c")]
    PatternValue(PatternId),
    #[serde(rename = "d")]
    Other,
}

/// Where a value occurs; pattern reachability is resolved by the owner fold.
#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub enum UseContext {
    #[serde(rename = "a")]
    Declaration,
    #[serde(rename = "b")]
    Import,
    /// `import_specifier` is excluded for named aliases but not object escapes.
    #[serde(rename = "c")]
    ImportSpecifier,
    #[serde(rename = "d")]
    MemberObject,
    #[serde(rename = "e")]
    DirectCallee,
    #[serde(rename = "f")]
    PatternValue(PatternId),
    #[serde(rename = "g")]
    PatternOther,
    #[serde(rename = "h")]
    AssignmentTarget,
    #[serde(rename = "i")]
    Value,
}

/// An object-pattern entry and its lexical destination, in AST entry order.
#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PatternEntry {
    #[serde(rename = "i")]
    pub key: Access,
    #[serde(rename = "j")]
    pub key_plain: bool,
    #[serde(rename = "k")]
    pub value_plain: bool,
    #[serde(rename = "l")]
    pub destination: PatternDestination,
}

/// Missing binders and missing lexical scopes have different fold behavior.
#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub enum PatternDestination {
    #[serde(rename = "a")]
    Bound {
        #[serde(rename = "c")]
        name: NameId,
        #[serde(rename = "d")]
        scope: ScopeId,
    },
    #[serde(rename = "b")]
    MissingBinder,
    #[serde(rename = "c")]
    MissingScope,
}

/// Deterministic owner-fold result. Work units count structural nodes, events,
/// states and edges; name bytes are interned once during extraction.
#[derive(Clone, Debug)]
pub struct FoldOutcome {
    pub writes: crate::syntax::JsTsModuleMemberWrites,
    pub work_units: usize,
}

/// One ordered, named-field event shared by local and workspace consumers.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Event {
    pub position: Position,
    pub kind: EventKind,
}

/// Owner-independent syntax and binder observations; the fold supplies owner.
#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub enum EventKind {
    #[serde(rename = "a")]
    ModuleLoad {
        #[serde(rename = "m")]
        kind: ModuleLoadKind,
        #[serde(rename = "f")]
        specifier: NameId,
        #[serde(rename = "n")]
        binding_ids: Vec<BindingId>,
        #[serde(rename = "o")]
        context: LoadContext,
    },
    /// Presence is separate from load escape, notably for shadowed `require`.
    #[serde(rename = "b")]
    ModulePresence {
        #[serde(rename = "f")]
        specifier: NameId,
    },
    #[serde(rename = "c")]
    Binding {
        #[serde(rename = "p")]
        id: BindingId,
        #[serde(rename = "c")]
        name: NameId,
        #[serde(rename = "d")]
        #[serde(deserialize_with = "required_option")]
        scope: Option<ScopeId>,
        #[serde(rename = "f")]
        specifier: NameId,
        #[serde(rename = "m")]
        kind: BindingKind,
        #[serde(rename = "q")]
        origin: BindingOrigin,
        #[serde(rename = "r")]
        #[serde(deserialize_with = "required_option")]
        imported_name: Option<NameId>,
    },
    #[serde(rename = "d")]
    Pattern {
        #[serde(rename = "p")]
        id: PatternId,
        /// Last prefix node, including the source root.
        #[serde(rename = "s")]
        path: PathId,
        #[serde(rename = "t")]
        path_ok: bool,
        #[serde(rename = "u")]
        escaped_path: bool,
        #[serde(rename = "v")]
        exported: bool,
        #[serde(rename = "w")]
        unsupported: bool,
        #[serde(rename = "x")]
        escape_free_shape: bool,
        #[serde(rename = "y")]
        entries: Vec<PatternEntry>,
    },
    #[serde(rename = "e")]
    Write {
        /// Last prefix node, including the value root.
        #[serde(rename = "s")]
        path: PathId,
        #[serde(rename = "t")]
        path_ok: bool,
        /// Immediate object when runtime-path recognition fails.
        #[serde(rename = "z")]
        #[serde(deserialize_with = "required_option")]
        fallback_root: Option<PathId>,
        #[serde(rename = "A")]
        #[serde(deserialize_with = "required_option")]
        fallback_access: Option<Access>,
    },
    #[serde(rename = "f")]
    Use {
        /// Last prefix node, including the value root.
        #[serde(rename = "s")]
        path: PathId,
        #[serde(rename = "t")]
        path_ok: bool,
        #[serde(rename = "o")]
        context: UseContext,
        /// The identifier kinds eligible for base/object escape.
        #[serde(rename = "B")]
        object_identifier: bool,
        /// The identifier kinds eligible for nested named-alias escape.
        #[serde(rename = "C")]
        named_identifier: bool,
    },
    /// An escaped identifier anywhere in a file with matching module presence.
    #[serde(rename = "g")]
    EscapedIdentifier,
}

impl Document {
    /// Heap retained by this document, excluding its inline struct.
    pub fn retained_heap_bytes(&self) -> usize {
        use brokk_bifrost_core::allocation_size::{allocation_size, hash_table_heap_bytes};
        use std::mem::size_of;

        fn vector<T>(values: &[T], capacity: usize) -> usize {
            let _ = values;
            allocation_size(capacity.saturating_mul(size_of::<T>()))
        }
        fn string(capacity: usize) -> usize {
            allocation_size(capacity)
        }
        let mut bytes = vector(&self.names.values, self.names.values.capacity())
            .saturating_add(hash_table_heap_bytes(
                self.names.ids.capacity(),
                size_of::<(String, NameId)>(),
            ))
            .saturating_add(
                self.names
                    .values
                    .iter()
                    .map(|s| string(s.capacity()))
                    .sum::<usize>(),
            )
            .saturating_add(
                self.names
                    .ids
                    .keys()
                    .map(|s| string(s.capacity()))
                    .sum::<usize>(),
            )
            .saturating_add(vector(&self.scopes, self.scopes.capacity()))
            .saturating_add(vector(&self.paths, self.paths.capacity()))
            .saturating_add(vector(&self.events, self.events.capacity()));
        for event in &self.events {
            bytes = bytes.saturating_add(match &event.kind {
                EventKind::ModuleLoad { binding_ids, .. } => {
                    vector(binding_ids, binding_ids.capacity())
                }
                EventKind::Pattern { entries, .. } => vector(entries, entries.capacity()),
                _ => 0,
            });
        }
        bytes
    }
}
