use brokk_bifrost_core::analyzer::capabilities::{
    ImportAnalysisProvider, TypeAliasProvider, TypeHierarchyProvider,
};
use brokk_bifrost_core::analyzer::prepared_syntax::PreparedSyntaxTree;
use brokk_bifrost_core::analyzer::project::SelectedSourceMembership;
use brokk_bifrost_core::analyzer::query_read_incomplete::QueryReadIncomplete;
use brokk_bifrost_core::analyzer::query_token::QueryToken;
use brokk_bifrost_core::analyzer::rust_facts::RUST_OCCURRENCE_MACRO;
use brokk_bifrost_core::analyzer::rust_facts::{
    RustDeclarationBoundary, RustDeclarationKind, RustImplSourceFact, RustSourceContextKind,
    RustTypeSourceFact, RustValueConstructorProperties,
};
use brokk_bifrost_core::analyzer::structural::rewrite_path::{
    ALIAS_SUBSTITUTION_RULE, RewriteOutcome, RewriteStep, RewriteTrace,
};
use brokk_bifrost_core::analyzer::symbol_path::parse_symbol_path;
use brokk_bifrost_core::analyzer::usages::model::{
    ExportEntry, ExportIndex, ImportBinder, ImportBinding, ImportKind, ReexportStar,
};
use brokk_bifrost_core::analyzer::{CodeUnit, Language, ProjectFile, Range};
use brokk_bifrost_core::analyzer::{CodeUnitIndex, default_parent_fq_name};
use brokk_bifrost_core::hash::{HashMap, HashSet};
use brokk_bifrost_core::profiling;
use std::cell::{OnceCell, RefCell};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tree_sitter::Node;

use crate::cargo_routes::{RustCargoTargetRelation, RustFileRoutes, RustUnscopedLibraries};
use crate::crate_naming;
use crate::declaration_rows::{RustDeclarationFacts, RustUsageQueries};
use crate::declarations::rust_node_text;
use crate::header_evidence::{CensusGap, Implements, SpellingSet};
use crate::hierarchy::{RustHierarchySourceFacts, source_type_identifier};
use crate::hierarchy_source_context::RustSourceContextIndex;
use crate::imports::{
    RustVisibility, resolve_rust_module_path_with_crate, resolve_rust_module_segments_with_crate,
    rust_item_has_attribute,
};
use crate::route_cache::RustWalkCaches;
use crate::rust_paths::RustReferenceNamespace;
use crate::usage::{exported_targets_from_files, exported_targets_from_files_answer_while};
use brokk_bifrost_core::analyzer::rust_facts::{RustDeclarationPropertyFact, RustUsageFacts};
use brokk_bifrost_core::analyzer::source_facts::{SourceDeclarationId, SourceOccurrenceId};
use brokk_bifrost_core::analyzer::usages::common::same_node;

/// Whether this node is the name token of a Rust declaration head.
///
/// Moved here with the R6.5 legacy deletion: the reference-candidate
/// classifier is its only caller now that the legacy Rust usage graph is gone.
pub fn is_rust_declaration_name(node: Node<'_>) -> bool {
    let Some(parent) = node.parent() else {
        return false;
    };
    matches!(
        parent.kind(),
        "function_item"
            | "struct_item"
            | "enum_item"
            | "trait_item"
            | "trait_alias"
            | "type_item"
            | "const_item"
            | "static_item"
            | "mod_item"
            | "field_declaration"
            | "enum_variant"
            | "function_signature_item"
    ) && parent.child_by_field_name("name") == Some(node)
}

/// Which Rust namespace a reference token names.
///
/// A macro path names the macro namespace whatever the token's own kind is; a
/// type identifier in call position names a value (a tuple-struct or variant
/// constructor); the qualifier of a scoped identifier names a path prefix.
pub fn rust_reference_namespace(node: Node<'_>) -> RustReferenceNamespace {
    let mut ancestor = Some(node);
    while let Some(current) = ancestor {
        if current.kind() == "macro_invocation"
            && current
                .child_by_field_name("macro")
                .is_some_and(|macro_path| {
                    macro_path.start_byte() <= node.start_byte()
                        && node.end_byte() <= macro_path.end_byte()
                })
        {
            return RustReferenceNamespace::Macro;
        }
        ancestor = current.parent();
    }

    if node.kind() == "type_identifier" && rust_type_identifier_is_call_target(node) {
        return RustReferenceNamespace::Value;
    }
    if matches!(node.kind(), "type_identifier" | "scoped_type_identifier") {
        return RustReferenceNamespace::Type;
    }
    if let Some(parent) = node.parent() {
        if parent.kind() == "scoped_type_identifier" {
            return RustReferenceNamespace::Type;
        }
        if parent.kind() == "scoped_identifier"
            && parent
                .child_by_field_name("path")
                .is_some_and(|path| same_node(path, node))
        {
            return RustReferenceNamespace::PathPrefix;
        }
    }
    RustReferenceNamespace::Value
}

fn rust_type_identifier_is_call_target(node: Node<'_>) -> bool {
    let mut expression = node;
    while let Some(parent) = expression.parent()
        && matches!(parent.kind(), "generic_function" | "generic_type")
    {
        expression = parent;
    }
    expression.parent().is_some_and(|parent| {
        parent.kind() == "call_expression"
            && parent
                .child_by_field_name("function")
                .is_some_and(|function| function.id() == expression.id())
    })
}

/// The identifier nodes of a Rust path, outermost qualifier first.
///
/// `None` for a node shape that is not a path: a caller must not fall back to
/// splitting the source text. A leading `::` ends the walk with the segments
/// gathered so far, because the absolute root has no node of its own.
pub fn rust_path_segments(node: Node<'_>) -> Option<Vec<Node<'_>>> {
    rust_path_segments_bounded(node, |_| Ok::<_, std::convert::Infallible>(()))
        .expect("infallible legacy path walk")
}

/// The same structured path walk, charged before visiting/retaining a segment.
/// Failure drops the partial vector; it never publishes a truncated path.
pub fn rust_path_segments_bounded<'tree, F, E>(
    node: Node<'tree>,
    mut charge: F,
) -> Result<Option<Vec<Node<'tree>>>, E>
where
    F: FnMut(usize) -> Result<(), E>,
{
    rust_path_segments_with_push(node, &mut charge, &mut |values, value| {
        values.push(value);
        Ok(())
    })
}

pub(crate) fn rust_path_segments_admitted<'tree>(
    node: Node<'tree>,
    admission: &mut dyn brokk_bifrost_core::analyzer::structural::admission::StructuralAdmission,
) -> Result<
    Option<Vec<Node<'tree>>>,
    brokk_bifrost_core::execution_memory_budget::MemoryBudgetExceeded,
> {
    rust_path_segments_with_push(node, &mut |_| Ok(()), &mut |values, value| {
        brokk_bifrost_core::analyzer::structural::admission::try_push(values, value, admission)
    })
}

fn rust_path_segments_with_push<'tree, F, E>(
    mut node: Node<'tree>,
    charge: &mut F,
    push: &mut impl FnMut(&mut Vec<Node<'tree>>, Node<'tree>) -> Result<(), E>,
) -> Result<Option<Vec<Node<'tree>>>, E>
where
    F: FnMut(usize) -> Result<(), E>,
{
    charge(0)?;
    let mut reversed = Vec::new();
    loop {
        charge(1)?;
        match node.kind() {
            "scoped_identifier" | "scoped_type_identifier" => {
                let Some(name) = node.child_by_field_name("name") else {
                    return Ok(None);
                };
                push(&mut reversed, name)?;
                let Some(path) = node.child_by_field_name("path") else {
                    if node.child(0).is_some_and(|child| child.kind() == "::") {
                        break;
                    }
                    return Ok(None);
                };
                node = path;
            }
            "generic_type" | "generic_function" => {
                let field = if node.kind() == "generic_type" {
                    "type"
                } else {
                    "function"
                };
                let Some(inner) = node.child_by_field_name(field) else {
                    return Ok(None);
                };
                node = inner;
            }
            "identifier" | "type_identifier" | "self" | "super" | "crate" => {
                push(&mut reversed, node)?;
                break;
            }
            _ => return Ok(None),
        }
    }
    charge(reversed.len())?;
    reversed.reverse();
    charge(0)?;
    Ok(Some(reversed))
}

/// Whether the path containing `node` is rooted at a leading `::`.
pub fn rust_path_is_leading_absolute(node: Node<'_>) -> bool {
    rust_path_is_leading_absolute_bounded(node, |_| Ok::<_, std::convert::Infallible>(()))
        .expect("infallible legacy absolute-path walk")
}

pub(crate) fn rust_path_is_leading_absolute_bounded<F, E>(
    mut node: Node<'_>,
    mut charge: F,
) -> Result<bool, E>
where
    F: FnMut(usize) -> Result<(), E>,
{
    charge(0)?;
    while let Some(parent) = node.parent()
        && matches!(
            parent.kind(),
            "scoped_identifier" | "scoped_type_identifier" | "generic_type" | "generic_function"
        )
    {
        charge(1)?;
        node = parent;
    }
    rust_outermost_path_is_leading_absolute_bounded(node, charge)
}

/// Whether `outermost`, a path node whose parent is not itself part of the
/// path, is rooted at a leading `::`. This never calls `Node::parent`, which
/// costs time proportional to the depth of the tree, so callers that already
/// hold the outermost node (the argument of a `use`, the `path` field of a
/// `scoped_use_list`) stay linear in deeply nested trees.
pub fn rust_outermost_path_is_leading_absolute(outermost: Node<'_>) -> bool {
    rust_outermost_path_is_leading_absolute_bounded(outermost, |_| {
        Ok::<_, std::convert::Infallible>(())
    })
    .expect("infallible legacy absolute-path walk")
}

fn rust_outermost_path_is_leading_absolute_bounded<F, E>(
    mut node: Node<'_>,
    mut charge: F,
) -> Result<bool, E>
where
    F: FnMut(usize) -> Result<(), E>,
{
    loop {
        charge(1)?;
        match node.kind() {
            "generic_type" | "generic_function" => {
                let field = if node.kind() == "generic_type" {
                    "type"
                } else {
                    "function"
                };
                let Some(inner) = node.child_by_field_name(field) else {
                    return Ok(false);
                };
                node = inner;
            }
            "scoped_identifier" | "scoped_type_identifier" => {
                if let Some(path) = node.child_by_field_name("path") {
                    node = path;
                } else {
                    let absolute = node.child(0).is_some_and(|child| child.kind() == "::");
                    charge(0)?;
                    return Ok(absolute);
                }
            }
            _ => {
                charge(0)?;
                return Ok(false);
            }
        }
    }
}

/// Whether `owner` is a trait declared in this workspace.
///
/// A declaration from outside the analyzed sources cannot be shown to be a
/// trait, so an owner the file's own declaration list does not contain answers
/// false rather than consulting a name-shaped guess.
pub fn is_trait_owner(
    rust: &dyn RustSource,
    owner: &CodeUnit,
) -> Result<bool, RustCargoRouteError> {
    let local = rust
        .declarations(owner.source())
        .into_iter()
        .any(|declaration| &declaration == owner);
    if !local {
        return Ok(false);
    }
    is_rust_trait_declaration(rust, owner)
}

/// Mounted declarations retain every exact source declaration's properties.
/// Repeated declarations sharing a CodeUnit are alternatives, not one row.
pub type RustDeclarationSourceProperties =
    HashMap<brokk_bifrost_core::analyzer::PhysicalDeclarationKey, Vec<RustDeclarationPropertyFact>>;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum RustCargoRouteError {
    Unavailable,
    Cancelled,
}

/// The bounded indexes Rust's language logic resolves through, plus the core
/// capability traits it reads declarations with. The analyzer implements this
/// by forwarding to its own accessors; every free
/// function in this module and its siblings sees only this surface, so none of
/// them can reach back into the analyzer type.
///
/// The persisted usage facts are deliberately absent: the Cargo route
/// composition and the declaration walk take this trait, so neither can reach
/// the rows whose extraction they precede. Code that answers a usage question
/// takes [`RustFactSource`].
pub trait RustSource:
    CodeUnitIndex + ImportAnalysisProvider + TypeAliasProvider + TypeHierarchyProvider
{
    /// Keep a request's selected read frame live for the complete usage walk.
    fn with_usage_read_frame(&self, f: &mut dyn FnMut()) {
        f();
    }
    /// Read membership from the live selection and record a certified absence.
    fn selected_source_membership(&self, file: &ProjectFile) -> SelectedSourceMembership;

    fn workspace_file_exists(&self, file: &ProjectFile) -> bool;

    fn crate_naming_caches(&self) -> &crate_naming::RustCrateNamingCaches;

    fn lexical_caches(&self) -> &crate::lexical_scope::RustLexicalCaches;

    /// The same index this trait already extends, for handing to the free
    /// functions whose whole input is a declaration store.
    fn code_units(&self) -> &dyn CodeUnitIndex;

    /// The declaration's syntactic owner, which unlike
    /// [`CodeUnitIndex::parent_of`] never falls back to a definition-row lookup.
    fn structural_parent_of(&self, code_unit: &CodeUnit) -> Option<CodeUnit>;

    /// Exact declaration candidates before display-oriented module deduplication.
    /// Cargo targets may share a module name and must be disambiguated afterward.
    #[track_caller]
    fn declaration_candidates_by_fqn_while(
        &self,
        fq_name: &str,
        keep_going: &dyn Fn() -> bool,
    ) -> ReferenceContextResult<RustRoutedAnswer<Vec<CodeUnit>>>;

    /// Route-free canonical source properties, with no syntax reconstruction.
    fn declaration_source_properties(
        &self,
        file: &ProjectFile,
        keep_going: &dyn Fn() -> bool,
    ) -> Result<
        Arc<brokk_bifrost_core::retention_budget::Accounted<RustDeclarationSourceProperties>>,
        RustCargoRouteError,
    >;

    /// Direct hierarchy edges from the canonical Rust hierarchy index. The
    /// index is a fallible published product: an unavailable Cargo route must
    /// not be represented as an empty ancestor set.
    fn direct_ancestors(&self, code_unit: &CodeUnit) -> Result<Vec<CodeUnit>, RustCargoRouteError>;

    /// The parsed tree and its source backing for `file`.
    ///
    /// The [`QueryToken`] is proof that a request scope is open, so the cache
    /// this reads is live (issue #2414 step 3).
    fn prepared_syntax(
        &self,
        token: QueryToken<'_>,
        file: &ProjectFile,
    ) -> Option<Arc<PreparedSyntaxTree>>;

    fn unscoped_libraries(
        &self,
        normalized_name: &str,
        progress: Option<&dyn Fn() -> bool>,
    ) -> Result<RustUnscopedLibraries, RustCargoRouteError>;
    fn files_that_can_reference_target_of(
        &self,
        file: &ProjectFile,
        progress: Option<&dyn Fn() -> bool>,
    ) -> Result<RustRoutedAnswer<Vec<ProjectFile>>, RustCargoRouteError>;
    fn file_routes(
        &self,
        file: &ProjectFile,
        progress: Option<&dyn Fn() -> bool>,
    ) -> Result<RustFileRoutes, RustCargoRouteError>;

    /// The member files whose path-derived package is `package`. An incomplete
    /// answer may omit members.
    fn package_files_of(
        &self,
        token: QueryToken<'_>,
        package: &str,
        progress: Option<&dyn Fn() -> bool>,
    ) -> Result<RustRoutedAnswer<Vec<ProjectFile>>, RustCargoRouteError>;

    /// Whether `file` is a member of some package listing. `false` proves
    /// absence only when the answer is complete.
    fn package_contains(
        &self,
        token: QueryToken<'_>,
        file: &ProjectFile,
        progress: Option<&dyn Fn() -> bool>,
    ) -> Result<RustRoutedAnswer<bool>, RustCargoRouteError>;

    /// Strict topology proofs require an implementation with certified inputs.
    fn certified_package_files_of(
        &self,
        _token: QueryToken<'_>,
        _package: &str,
        _progress: Option<&dyn Fn() -> bool>,
    ) -> Result<RustRoutedAnswer<Vec<ProjectFile>>, RustCargoRouteError> {
        Err(RustCargoRouteError::Unavailable)
    }

    fn certified_package_contains(
        &self,
        _token: QueryToken<'_>,
        _file: &ProjectFile,
        _progress: Option<&dyn Fn() -> bool>,
    ) -> Result<RustRoutedAnswer<bool>, RustCargoRouteError> {
        Err(RustCargoRouteError::Unavailable)
    }

    /// The packages that hold the library and binary roots named
    /// `import_name`. An incomplete answer may omit packages.
    fn crate_package_names(
        &self,
        token: QueryToken<'_>,
        import_name: &str,
        progress: Option<&dyn Fn() -> bool>,
    ) -> Result<RustRoutedAnswer<Vec<String>>, RustCargoRouteError>;

    fn import_binder_of(&self, file: &ProjectFile) -> ImportBinder;

    fn export_index_of(
        &self,
        file: &ProjectFile,
    ) -> ReferenceContextResult<Arc<brokk_bifrost_core::retention_budget::Accounted<ExportIndex>>>;

    /// Progress-aware export-index lookup for bounded reference walks. The
    /// implementation must pass the predicate through any lazy parent/Cargo
    /// resolution instead of loading an unbounded route index first.
    fn export_index_of_while(
        &self,
        file: &ProjectFile,
        keep_going: &dyn Fn() -> bool,
    ) -> ReferenceContextResult<Arc<brokk_bifrost_core::retention_budget::Accounted<ExportIndex>>>;

    fn note_module_file_resolution(&self);

    /// Narrow instrumentation hook for the streaming reference-resolution
    /// complexity pins. Implementations count one requested export-name walk.
    fn note_export_name_canonicalization(&self);
}

pub fn with_usage_read_frame<T>(analyzer: &dyn RustSource, f: impl FnOnce() -> T) -> T {
    let mut f = Some(f);
    let mut result = None;
    analyzer.with_usage_read_frame(&mut || {
        result = Some(f.take().expect("usage frame callback called once")());
    });
    result.expect("usage frame callback was called")
}

/// The file-to-blob mapping in both directions, as an object-safe view.
///
/// A store-backed Rust answer starts from a blob oid an inverted lookup
/// returned and has to reach the live `ProjectFile`s that currently hold those
/// bytes, and the reverse. The mapping itself is `LiveSnapshot`, which lives in
/// `brokk-bifrost-analysis` and cannot be named here, so the analyzer hands
/// this view down instead.
pub trait RustLiveBlobs: Send + Sync {
    fn oid_for_path(&self, file: &ProjectFile) -> Option<git2::Oid>;
    fn paths_for_oid(&self, oid: git2::Oid) -> Vec<ProjectFile>;
}

/// One declaration as the crate rows place it: the file a crate places it in,
/// the blob that file held when the rows were derived, and the declaration's
/// id in that blob.
///
/// `(blob, declaration)` alone is content-addressed, so two byte-identical
/// files declare the same pair; the file is what tells their declarations
/// apart, as a resolution mount does. `rel_path` is spelled the way
/// `rust_crate_container_sources` spells it, `path_utils::rel_path_string`.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct RustPlacedDeclaration {
    pub rel_path: String,
    pub blob: git2::Oid,
    pub declaration: u32,
}

/// One impl of a trait as a crate row states it: the file the impl is placed
/// in and that file's blob, the impl item's source declaration there, and the
/// placed declaration of its subject. The declaration and the subject are
/// `None` when the derivation could not bridge them; the reader then resolves
/// that impl's header itself.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct RustTraitImplRow {
    pub impl_blob: git2::Oid,
    pub impl_rel_path: String,
    pub impl_declaration: Option<u32>,
    pub subject: Option<RustPlacedDeclaration>,
}

/// One proof answer: every positive the proof established on its own, and
/// whether the enumeration behind it was closed.
///
/// A positive in `value` is never dropped because a later gap opened the
/// answer. An open answer is not an absence: it says the negatives are not
/// proved. Cancellation and operational failures stay `Err` beside this type,
/// so a caller never has to tell an operational stop from a content gap.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RustProofAnswer<T> {
    /// Every positive the proof established independently of any gap.
    pub value: T,
    pub completion: RustProofCompletion,
}

/// Whether the enumeration behind a [`RustProofAnswer`] is closed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RustProofCompletion {
    /// The enumeration was closed: the answer's negatives are proved.
    Complete,
    /// The enumeration is open. The answer keeps its positives and names
    /// every cause that left it open.
    ///
    /// `first` is a cause rather than a `Vec` element so that an open
    /// enumeration always names at least one: a caller that discards
    /// `completion` can then never read an empty `Open` as a proved absence.
    Open {
        first: RustProofCause,
        rest: Vec<RustProofCause>,
    },
}

/// Why a proof enumeration is open.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum RustProofCause {
    /// The declaration may have generated trait implementations.
    GeneratedSurface(RustGeneratedSurfaceReason),
    /// Union query roots are not yet fully supported by the hierarchy.
    UnsupportedUnionRoot,
    /// Trait supertype clauses have not yet been resolved by this hierarchy.
    UnsupportedTraitSupertypes,
}

/// Recorded facts that leave a declaration's generated surface open.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum RustGeneratedSurfaceReason {
    GeneratedSurface,
    MissingProperty,
    AmbiguousDeclarationKind,
    /// An unexpanded macro may introduce an impl anywhere in the workspace.
    UnexpandedImplBoundary,
}

impl RustProofCompletion {
    /// Combine independent causes in deterministic order.
    pub fn merge(&mut self, other: Self) {
        let mut causes = Vec::new();
        for completion in [std::mem::replace(self, Self::Complete), other] {
            if let Self::Open { first, rest } = completion {
                causes.push(first);
                causes.extend(rest);
            }
        }
        causes.sort();
        causes.dedup();
        if !causes.is_empty() {
            let first = causes.remove(0);
            *self = Self::Open {
                first,
                rest: causes,
            };
        }
    }
}

impl<T> RustProofAnswer<T> {
    /// A closed answer: nothing left the enumeration open.
    pub fn complete(value: T) -> Self {
        Self {
            value,
            completion: RustProofCompletion::Complete,
        }
    }
}

/// One item-position macro invocation a file writes: its invocation, its
/// unqualified name when it has one, and what crate derivation decided about
/// its expansion.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RustItemMacroDecision {
    pub invocation: SourceOccurrenceId,
    pub name: Option<String>,
    pub decided: RustItemMacroDecided,
}

/// What the crates that place a file decided about one of its item-position
/// macro invocations.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RustItemMacroDecided {
    /// Some such crate did not decide it, so its expansion is unknown.
    Undecided,
    /// Every such crate decided it a passthrough: the expansion is the
    /// arguments' items and nothing else, each under the definition's `cfg`
    /// decoration. `compiled` is false only when that decoration is inactive
    /// in every such crate.
    Passthrough { compiled: bool },
}

/// One blob whose item macros could expand to an item that names an asked
/// name: it writes the name inside a macro token tree (`via` is `None`), or it
/// writes the name of a macro defined in such a blob (`via` names the macro and
/// its defining blob).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct RustMacroExpansionBlob {
    pub blob: git2::Oid,
    pub via: Option<(String, git2::Oid)>,
}

/// One impl that named a trait spelling and did not become a relation row:
/// its file, that file's blob, and its source declaration when the derivation
/// could bridge it.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct RustUnresolvedImpl {
    pub impl_blob: git2::Oid,
    pub impl_rel_path: String,
    pub impl_declaration: Option<u32>,
}

/// Whether the file's declarations sit in more than one Cargo placement. A
/// path-level read (a persisted row or a native point) cannot say which
/// mount's trait a header names, so no such read may stand in for one mount.
pub fn rust_file_is_multi_mounted(rust: &dyn RustFactSource, file: &ProjectFile) -> bool {
    let mut first: Option<CodeUnit> = None;
    for unit in rust.code_units().declarations(file) {
        if unit.rust_placement_crate().is_none() {
            continue;
        }
        match &first {
            None => first = Some(unit),
            Some(first) if !first.at_same_rust_placement(&unit) => return true,
            Some(_) => {}
        }
    }
    false
}

/// Whether each file is multi-mounted, computed once per request: the answer
/// rebuilds the file's placed declaration set, so asking it per impl is
/// quadratic in a file's impls. A request owns one memo and never shares it
/// with another request. The first ask of a file reads what it always did and
/// repeats record nothing new.
#[derive(Default)]
pub struct MountMemo(HashMap<ProjectFile, bool>);

impl MountMemo {
    pub fn is_multi_mounted(&mut self, rust: &dyn RustFactSource, file: &ProjectFile) -> bool {
        *self.0.entry(file.clone()).or_insert_with(|| {
            #[cfg(any(test, feature = "test-support"))]
            MOUNT_COMPUTES.with(|count| count.set(count.get() + 1));
            rust_file_is_multi_mounted(rust, file)
        })
    }
}

#[cfg(any(test, feature = "test-support"))]
thread_local! {
    static MOUNT_COMPUTES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Placement computations through any [`MountMemo`] since the last call on
/// this thread.
#[cfg(any(test, feature = "test-support"))]
pub fn take_mount_computes_for_test() -> usize {
    MOUNT_COMPUTES.with(|count| count.replace(0))
}

/// What one impl's trait header proves, read natively from its trait reference.
///
/// Every value is decided by the selected native answer and nothing else: a
/// workspace trait needs one complete, resolved, trait-kind definition in a
/// workspace source unit; an external trait needs the same closed-world
/// entitlement `get_definition` demands before it calls a name external.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RustImplTraitHeader {
    Workspace(CodeUnit),
    /// A trait outside the workspace (standard library, dependency, pack).
    External,
    /// The selected placement is proved inactive; the source header still
    /// carries its own trait identity for navigation.
    ProvedInactive(RustInactiveTrait),
    /// Not proved, and the cause says why. Never an absence or a trait.
    Open(RustImplHeaderOpen),
}

/// The source trait identity of an inactive impl, independent of its activity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RustInactiveTrait {
    Workspace(CodeUnit),
    External,
    Open(RustImplHeaderOpen),
}

/// Why an impl's trait header is not proved. Typed so consumers can tell a
/// structural gap from an operational one; none of these is "no such trait".
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RustImplHeaderOpen {
    /// A complete selection found no such name in scope (an unproved header
    /// that a per-impl consumer must not read as an external trait).
    Unresolved,
    /// The file is mounted more than once and a path-level read cannot say
    /// which mount's trait the header names.
    MultiMounted,
    /// The selected operation, the file's prepared syntax or an import
    /// inventory was not available (operational, retryable).
    Unavailable,
    /// The header has no site in the file's primary syntax tree (an impl an
    /// item macro expands to, or an embedded tree): a content property.
    NoSyntaxSite,
    /// The resolution exceeded its work budget.
    BudgetExceeded,
    /// The file's prepared source is not the selected blob the facts and the
    /// operation describe (an edit raced the query).
    StaleSource,
    /// Incomplete evidence: a macro frontier, a stored gap or a partial route.
    Incomplete,
    /// More than one declaration answers the header.
    Ambiguous,
    /// The header resolves to something that is not a workspace trait: a
    /// non-trait kind, a modeled or pack definition, or a non-workspace unit.
    NotWorkspaceTrait,
}

/// One request's read context for impl trait headers.
///
/// The context owns, for the whole request: the ONE selected operation every
/// residual header is read through (borrowed from the caller's live operation
/// when it has one, opened lazily by the first header otherwise, so a request
/// with no residual header opens nothing), and the request's cancellation. A
/// consumer takes its `keep_going` from the context, never from an always-true
/// predicate or the analyzer's global token. Callers batch the headers of one
/// file in a single call.
pub trait HierarchyReadContext<'a> {
    /// The request's cancellation: false once the request is cancelled.
    fn keep_going(&self) -> &'a (dyn Fn() -> bool + 'a);

    /// The first operational gap (unavailable, budget, stale) any header read
    /// of this request answered with. The request's own stop was recorded once,
    /// by the reader, when it was answered; a consumer that renders the
    /// request's reason asks here instead of recording again.
    fn operational_gap(&self) -> Option<crate::header_evidence::HeaderGap>;

    /// One answer per entry of `impls`, in order. `impls` are primary impl
    /// declarations of `file` that state a trait; `facts` are that file's
    /// canonical hierarchy facts. Every answer is read only if `facts` were
    /// read for the exact blob the context's operation selected for `file`;
    /// otherwise it is `Open(StaleSource)`.
    fn read(
        &mut self,
        file: &ProjectFile,
        facts: &RustHierarchySourceFacts,
        impls: &[SourceDeclarationId],
    ) -> Result<Vec<RustImplTraitHeader>, RustCargoRouteError>;

    /// The subset of `impls` whose own or enclosing cfg is not always active
    /// (or that have no readable syntax node, or whose facts are not the
    /// bytes of the file's current tree). A row cannot say which cfg world
    /// binds such an impl, so no consumer may take its trait from one.
    fn cfg_conditional(
        &mut self,
        file: &ProjectFile,
        facts: &RustHierarchySourceFacts,
        impls: &[SourceDeclarationId],
    ) -> Result<HashSet<SourceDeclarationId>, RustCargoRouteError>;
}

/// The context of a source that cannot open a selected operation.
pub struct UnavailableHierarchyContext<'a>(pub &'a (dyn Fn() -> bool + 'a));

impl<'a> HierarchyReadContext<'a> for UnavailableHierarchyContext<'a> {
    fn keep_going(&self) -> &'a (dyn Fn() -> bool + 'a) {
        self.0
    }

    fn operational_gap(&self) -> Option<crate::header_evidence::HeaderGap> {
        None
    }

    fn read(
        &mut self,
        _file: &ProjectFile,
        _facts: &RustHierarchySourceFacts,
        impls: &[SourceDeclarationId],
    ) -> Result<Vec<RustImplTraitHeader>, RustCargoRouteError> {
        Ok(vec![
            RustImplTraitHeader::Open(
                RustImplHeaderOpen::Unavailable
            );
            impls.len()
        ])
    }

    fn cfg_conditional(
        &mut self,
        _file: &ProjectFile,
        _facts: &RustHierarchySourceFacts,
        impls: &[SourceDeclarationId],
    ) -> Result<HashSet<SourceDeclarationId>, RustCargoRouteError> {
        Ok(impls.iter().copied().collect())
    }
}

/// The live file a placed row names: the file at `rel_path`, provided it
/// still holds `blob`. A file edited since the rows were derived holds another
/// blob, and the row's declaration ids do not describe it, so it names nothing.
pub fn live_file_at(
    rust: &dyn RustFactSource,
    blob: git2::Oid,
    rel_path: &str,
) -> Option<ProjectFile> {
    rust.live_blobs()
        .paths_for_oid(blob)
        .into_iter()
        .find(|file| brokk_bifrost_core::path_utils::rel_path_string(file) == rel_path)
}

/// [`RustSource`] plus the persisted per-file Rust usage facts, the bounded
/// caches the cross-file walks memoize into, and the facts query-scoped
/// reference contexts resolve lazily.
///
/// Everything here is something only the analyzer can answer: the store handle
/// behind the four inverted lookups, the live blob mapping, the caches it owns,
/// the catch-up that guarantees the rows exist before a walk reads them. Code
/// that runs before any of that
/// exists -- the Cargo route composition, the declaration walk -- takes
/// [`RustSource`] instead, so it cannot re-enter what it is filling.
/// Rust namespaces used by negative primitive and standard macro proofs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RustGlobNamespace {
    Type,
    Macro,
}
impl RustGlobNamespace {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Type => "type",
            Self::Macro => "macro",
        }
    }
}

/// Result of a selected namespace/name absence question for one glob import.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RustGlobNameAbsence {
    ClosedAbsent,
    Present,
    Incomplete,
    ExternalGlobInventoryUnavailable,
    SelectedGlobRouteMissing,
}

impl RustGlobNameAbsence {
    /// Both origins represent the same externally observable inventory refusal.
    pub const fn is_inventory_unavailable(self) -> bool {
        matches!(
            self,
            Self::ExternalGlobInventoryUnavailable | Self::SelectedGlobRouteMissing
        )
    }
}

impl brokk_bifrost_core::retention_budget::RetainedBytes for RustGlobNameAbsence {
    fn retained_bytes(&self) -> usize {
        std::mem::size_of::<Self>()
    }
}

/// Preserve the typed gap before a caller drops an unavailable candidate.
pub(crate) fn source_membership_with_completion(
    analyzer: &dyn RustFactSource,
    file: &ProjectFile,
) -> SelectedSourceMembership {
    let membership = analyzer.selected_source_membership(file);
    if membership == SelectedSourceMembership::Unavailable {
        analyzer.replay_route_failure(&[QueryReadIncomplete::StructureUnavailable(file.clone())]);
    }
    membership
}

pub trait RustFactSource: RustSource {
    /// Forward macro identity from the caller's selected read frame. The meter
    /// admits each inventory statement before it executes; refusal is Unknown.
    fn selected_standard_macro_identity(
        &self,
        _file: &ProjectFile,
        _invocation: &crate::macro_matcher::StandardMacroInvocation<'_, '_>,
        _charge: &mut dyn FnMut(usize) -> bool,
    ) -> crate::macro_matcher::StandardMacroIdentity {
        crate::macro_matcher::StandardMacroIdentity::Unknown(
            crate::macro_matcher::StandardMacroIdentityUnknown::Unresolved,
        )
    }

    /// File-wide parent lookup. Missing entries in a returned map are
    /// authoritative for the requested file's declarations.
    fn structural_parents_in_file(
        &self,
        _file: &ProjectFile,
        _declarations: &BTreeSet<CodeUnit>,
        _keep_going: &dyn Fn() -> bool,
    ) -> Result<Option<HashMap<CodeUnit, CodeUnit>>, RustCargoRouteError> {
        Ok(None)
    }

    /// Capture completion without creating another input-read owner. Calls
    /// `build` exactly once; operational causes abort the capture. A completed
    /// capture without a live binding can be returned to its own caller but
    /// cannot authorize retention.
    fn capture_walk_completion(
        &self,
        build: &mut dyn FnMut(),
    ) -> Option<crate::route_cache::WalkCompletion>;

    /// Capture one leaf route read. A Closed leaf owns no receipt: only an Open
    /// completion is ever observed, so a Closed read builds no binding check,
    /// cause set or digest. Operational causes still abort.
    fn capture_leaf_completion(
        &self,
        build: &mut dyn FnMut(),
    ) -> crate::route_cache::LeafCompletion;

    /// Replay a request-local failed route's original typed causes through the
    /// current completion owner. This does not re-demand the failed producer.
    fn replay_route_failure(
        &self,
        reasons: &[brokk_bifrost_core::analyzer::query_read_incomplete::QueryReadIncomplete],
    );

    /// Attribute the selected source of a demand-projected import inventory,
    /// including a negative answer served from decoded import rows.
    fn record_import_binding_inputs(&self, file: &ProjectFile) -> Result<(), RustCargoRouteError>;

    /// Exact live-reader validation only. Cross-binding verification belongs
    /// to the separate warm-request reuse layer.
    fn walk_completion_is_current(&self, completion: &crate::route_cache::WalkCompletion) -> bool;

    /// This question must record its answer in the calling consumer's ledger.
    fn local_glob_name_absence(
        &self,
        _file: &ProjectFile,
        _declaration_start_byte: usize,
        _segments: &[String],
        _namespace: RustGlobNamespace,
        _name: &str,
    ) -> RustGlobNameAbsence {
        RustGlobNameAbsence::ExternalGlobInventoryUnavailable
    }

    /// Measurement-only Cargo evidence; this is not a tracked proof receipt.
    #[cfg(any(test, feature = "test-support"))]
    fn external_macro_dependency(
        &self,
        _file: &ProjectFile,
        _exposed: &str,
        _member: &str,
    ) -> Result<
        crate::external_macro_identity::GraphQuestion,
        crate::external_macro_identity::GraphFailure,
    > {
        Err(crate::external_macro_identity::GraphFailure {
            outcome: crate::external_macro_identity::GraphFailureKind::Stopped(
                crate::external_macro_identity::Stop::Provider,
            ),
            reads: Vec::new(),
        })
    }

    /// Selected dependency package identity, with complete route evidence.
    /// An error must fail standard macro identity closed as Unknown(Route),
    /// never establish a standard identity or a negative identity claim.
    fn selected_dependency_package(
        &self,
        _file: &ProjectFile,
        _exposed: &str,
    ) -> Result<String, String> {
        Err("selected dependency package capability unavailable".to_owned())
    }

    /// Whether any selected Cargo unit owning `file` declares an explicit
    /// non-standard dependency (workspace or registry) under extern name
    /// `exposed`. Fails closed as `Unavailable` when unit/dependency evidence
    /// is incomplete.
    fn selected_declares_non_standard_dependency(
        &self,
        _file: &ProjectFile,
        _exposed: &str,
    ) -> Result<bool, RustCargoRouteError> {
        Err(RustCargoRouteError::Unavailable)
    }

    /// This generation's read recorder. A walk cache entry keeps the reads its
    /// fill made and replays them through this capability on every hit, so a
    /// consumer that hits records what the fill read.
    fn read_capability(&self) -> brokk_bifrost_core::analyzer::project_reads::ReadCapability;

    /// One published blob's persisted facts.
    ///
    /// A known blob with no fact rows is unavailable, not a successful
    /// no-facts answer: the Rust producer always writes the file-root module
    /// witness. Explicit warming may repair that state before a retry.
    fn rust_usage_facts_of_blob(
        &self,
        oid: git2::Oid,
    ) -> Result<
        Arc<brokk_bifrost_core::retention_budget::Accounted<RustUsageFacts>>,
        RustCargoRouteError,
    >;

    /// Blobs that import `module_path`, spelled exactly as written. Candidates,
    /// never answers -- see `usage_queries.rs` for the contract. An empty
    /// successful result means no candidates; a failed indexed read is
    /// unavailable.
    fn rust_import_target_blobs(
        &self,
        module_path: &str,
    ) -> Result<Vec<git2::Oid>, RustCargoRouteError>;

    /// Candidates for written ancestor-relative imports, including repeated super.
    fn rust_parent_import_target_blobs(&self) -> Result<Vec<git2::Oid>, RustCargoRouteError>;

    /// Blobs whose structured imports name `component` as an imported module
    /// or as the last component of the module path. Candidates, never answers;
    /// an empty successful result is distinct from an unavailable read.
    fn rust_module_import_candidate_blobs(
        &self,
        component: &str,
    ) -> Result<Vec<git2::Oid>, RustCargoRouteError>;

    /// Alias spellings in the selected import inventory for this component.
    fn rust_module_import_candidate_aliases(
        &self,
        _component: &str,
    ) -> Result<(Vec<git2::Oid>, Vec<String>), RustCargoRouteError> {
        Err(RustCargoRouteError::Unavailable)
    }

    /// Blobs that re-export `exported_name`. An empty successful result is
    /// distinct from an unavailable read.
    fn rust_export_blobs(&self, exported_name: &str)
    -> Result<Vec<git2::Oid>, RustCargoRouteError>;

    /// The traits one placed type declaration implements, as placed
    /// declarations, with the completeness of the proof. Crate derivation
    /// bound both ends of every reachable `impl Trait for Type`, so this is an
    /// index seek rather than a walk of the workspace's impls.
    ///
    /// A proof read and a navigation read are separate reads, never one read
    /// under a mode: the proof read returns what the selected build proves
    /// together with the completeness of that proof, and it may later refuse
    /// a positive that only the source states.
    fn rust_traits_implemented_by_proof(
        &self,
        declaration: &RustPlacedDeclaration,
    ) -> Result<RustProofAnswer<Vec<RustPlacedDeclaration>>, RustCargoRouteError>;

    /// The types that implement one placed trait declaration, with the
    /// completeness of the proof. The reverse direction of
    /// [`RustFactSource::rust_traits_implemented_by_proof`].
    fn rust_types_implementing_proof(
        &self,
        declaration: &RustPlacedDeclaration,
    ) -> Result<RustProofAnswer<Vec<RustPlacedDeclaration>>, RustCargoRouteError>;

    /// Navigation read: every impl of one placed trait declaration as the
    /// crate rows state it, for a consumer that navigates to source impls and
    /// keeps every source candidate.
    ///
    /// The bound on every member-level walk across a trait: without it the walk
    /// reads every analyzed file to find the handful that implement the trait,
    /// and resolves every impl header in them to find which are this trait's.
    /// See [`RustFactSource::rust_trait_impl_rows_proof`] for why the two are
    /// separate reads.
    fn rust_trait_impl_rows_navigation(
        &self,
        declaration: &RustPlacedDeclaration,
    ) -> Result<Vec<RustTraitImplRow>, RustCargoRouteError>;

    /// Proof read: every impl of one placed trait declaration the selected
    /// build proves, with the completeness of that proof.
    ///
    /// This read wraps [`RustFactSource::rust_trait_impl_rows_navigation`]:
    /// the impl rows are one statement, read once, and the proof is what the
    /// selected build makes of them. Navigation keeps the source identity of
    /// every impl, including one the selected build excludes.
    fn rust_trait_impl_rows_proof(
        &self,
        declaration: &RustPlacedDeclaration,
    ) -> Result<RustProofAnswer<Vec<RustTraitImplRow>>, RustCargoRouteError>;

    /// The placed traits the selected build proves one placed impl item
    /// states: the impl's blob, its file, and its source declaration there.
    fn rust_traits_of_impl_proof(
        &self,
        impl_item: &RustPlacedDeclaration,
    ) -> Result<RustProofAnswer<Vec<RustPlacedDeclaration>>, RustCargoRouteError>;

    /// Every item-position macro invocation one live file writes, with what
    /// crate derivation decided about it.
    fn rust_item_macro_decisions(
        &self,
        file: &ProjectFile,
    ) -> Result<Vec<RustItemMacroDecision>, RustCargoRouteError>;

    /// The blobs whose item macros could expand to an item that names one of
    /// `names`: each writes a name inside a macro token tree, or writes the
    /// name of a macro defined in such a blob. File granularity; see
    /// [`RustMacroExpansionBlob`].
    fn rust_macro_expansion_blobs(
        &self,
        names: &[String],
    ) -> Result<Vec<RustMacroExpansionBlob>, RustCargoRouteError>;

    /// The names the impl rows of one placed trait declaration spelled it
    /// with: its identifier, and any name an import or re-export renamed it
    /// to. A header spelled any other way cannot name the trait.
    fn rust_trait_impl_spellings(
        &self,
        declaration: &RustPlacedDeclaration,
    ) -> Result<Vec<String>, RustCargoRouteError>;

    /// Blobs that both declare a Rust type alias and mention `identifier`.
    ///
    /// The candidate set for "which alias denotes this type", which the
    /// ancestor direction needs because the trait-implementation rows name
    /// whichever spelling the `impl` wrote.
    fn rust_alias_blobs_mentioning(
        &self,
        identifier: &str,
    ) -> Result<Vec<git2::Oid>, RustCargoRouteError>;

    /// The placed files holding `impl`s that named this trait spelling and did
    /// not become a trait-implementation row, as `(blob, rel_path)`.
    ///
    /// An impl whose trait reference never bound has no declaration to be
    /// sought by, so the relation cannot point at it, yet it still decides
    /// whether that trait's implementations are exhaustively known. This is how
    /// a reader is told where those impls are, so that it can judge them with
    /// the same resolver the rest of the walk uses rather than refusing the
    /// question on the strength of a spelling.
    fn rust_unresolved_trait_impl_files(
        &self,
        spelling: &str,
    ) -> Result<Vec<RustUnresolvedImpl>, RustCargoRouteError>;

    /// Blobs whose text mentions `identifier`, with the occurrence-context
    /// bitmask each one carries. An empty successful result is distinct from
    /// an unavailable read.
    fn rust_identifier_occurrence_blobs(
        &self,
        identifier: &str,
    ) -> Result<Vec<(git2::Oid, u32)>, RustCargoRouteError>;

    /// Blobs with an `include!` whose literal's last path component is
    /// `file_name`. The inverted direction of `rust_include_edges`, and the
    /// seed of an include-route walk. An empty successful result is distinct
    /// from an unavailable read.
    fn rust_include_blobs(&self, file_name: &str) -> Result<Vec<git2::Oid>, RustCargoRouteError>;

    /// Every blob that writes at least one `include!`. Bounded by the number of
    /// files that use the macro, not by the workspace. An empty successful
    /// result is distinct from an unavailable read.
    fn rust_include_host_blobs(&self) -> Result<Vec<git2::Oid>, RustCargoRouteError>;

    /// One file's declaration identities and their visibility domains, derived
    /// once per file and then served from the analyzer's bounded cache.
    fn rust_declaration_facts_of(
        &self,
        file: &ProjectFile,
    ) -> Result<Arc<RustDeclarationFacts>, RustCargoRouteError>;

    /// One mounted file's complete canonical hierarchy input. The source rows
    /// are published facts; the declaration-to-`CodeUnit` bridge is retained
    /// with every link because one source declaration may have alternatives.
    fn canonical_rust_hierarchy_source_facts(
        &self,
        file: &ProjectFile,
        keep_going: &dyn Fn() -> bool,
    ) -> Result<
        Arc<brokk_bifrost_core::retention_budget::Accounted<RustHierarchySourceFacts>>,
        RustCargoRouteError,
    >;

    /// The read context of one request, with the request's own `keep_going`.
    /// Each impl header is read through the selected native resolver, never
    /// the binder/export walk, and the context opens at most one selected
    /// operation for all of them.
    fn hierarchy_read_context<'a>(
        &'a self,
        keep_going: &'a (dyn Fn() -> bool + 'a),
    ) -> Box<dyn HierarchyReadContext<'a> + 'a> {
        Box::new(UnavailableHierarchyContext(keep_going))
    }

    fn live_blobs(&self) -> Arc<dyn RustLiveBlobs>;

    fn walk_caches(&self) -> &Arc<RustWalkCaches>;

    fn reference_context_of<'a>(
        &'a self,
        token: QueryToken<'a>,
        file: &ProjectFile,
    ) -> RustReferenceContext<'a>;

    fn reference_context_of_with_progress<'a>(
        &'a self,
        token: QueryToken<'a>,
        file: &ProjectFile,
        progress: &'a dyn Fn() -> bool,
    ) -> Option<RustReferenceContext<'a>>;
}

/// Read the canonical import binder for the mounted file root.
///
/// Target-file import walks need the module-level binder, not a binder guessed
/// from a source byte offset. The primary parentless `FileRoot` is the
/// canonical anchor; embedded roots are intentionally excluded.
pub fn canonical_rust_file_import_binder(
    rust: &dyn RustFactSource,
    file: &ProjectFile,
    keep_going: &dyn Fn() -> bool,
) -> Result<ImportBinder, RustCargoRouteError> {
    let facts = rust.canonical_rust_hierarchy_source_facts(file, keep_going)?;
    let mut root = None;
    for context in &facts.items.contexts {
        if !keep_going() {
            return Err(RustCargoRouteError::Cancelled);
        }
        if context.kind == RustSourceContextKind::FileRoot && context.parent.is_none() {
            assert!(
                root.replace(context.context).is_none(),
                "published Rust source facts have one primary file root"
            );
        }
    }
    let root = root.expect("published Rust source facts have one primary file root");
    let contexts = RustSourceContextIndex::new(facts.as_ref(), keep_going)?;
    let binder = contexts.visible_import_binder(facts.as_ref(), root, keep_going)?;
    if !keep_going() {
        return Err(RustCargoRouteError::Cancelled);
    }
    Ok(binder)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReferenceContextError {
    Interrupted,
    CargoRoutes(RustCargoRouteError),
}

impl From<RustCargoRouteError> for ReferenceContextError {
    fn from(error: RustCargoRouteError) -> Self {
        Self::CargoRoutes(error)
    }
}

impl From<ReferenceContextError> for RustCargoRouteError {
    fn from(error: ReferenceContextError) -> Self {
        match error {
            ReferenceContextError::Interrupted => Self::Cancelled,
            ReferenceContextError::CargoRoutes(error) => error,
        }
    }
}

pub type ReferenceContextResult<T> = Result<T, ReferenceContextError>;

pub fn reference_context_checkpoint(progress: &dyn Fn() -> bool) -> ReferenceContextResult<()> {
    progress()
        .then_some(())
        .ok_or(ReferenceContextError::Interrupted)
}

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
enum RustReferenceQuery {
    Bare(String),
    ScopedOwner(String),
}

#[derive(Default)]
struct RustFileBindings {
    names: HashSet<String>,
    any_item_macro: bool,
    any_nested_glob: bool,
}

/// Query-scoped reference resolution for Rust. Construction is deliberately
/// near-free; imports, declarations, and export closures are read only for the
/// names a caller actually asks about.
///
/// Rust node fqns are file-independent dotted module paths (`util.format_value`),
/// so a resolved value *is* the graph node key — projecting to the node fqn is the
/// identity. (For JS/TS, where fqns are bare, the resolved value must carry the
/// file; see the execplan's "Identity model".)
pub struct RustReferenceContext<'a> {
    rust: &'a dyn RustFactSource,
    /// Proof that the request scope this context serves is open. The context
    /// is per-query and per-file, so it carries the proof for the syntax reads
    /// its resolutions make (issue #2414 step 3).
    token: QueryToken<'a>,
    file: ProjectFile,
    keep_going: Box<dyn Fn() -> bool + 'a>,
    package: String,
    crate_package: String,
    binder: OnceCell<ImportBinder>,
    same_file: OnceCell<HashMap<String, String>>,
    memo: RefCell<HashMap<RustReferenceQuery, Option<String>>>,
    file_bindings: RefCell<HashMap<ProjectFile, RustFileBindings>>,
}

impl std::fmt::Debug for RustReferenceContext<'_> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("RustReferenceContext")
            .field("file", &self.file)
            .field("package", &self.package)
            .field("crate_package", &self.crate_package)
            .field("memo", &self.memo)
            .finish_non_exhaustive()
    }
}

impl<'a> RustReferenceContext<'a> {
    pub fn new(
        rust: &'a dyn RustFactSource,
        token: QueryToken<'a>,
        file: &ProjectFile,
        keep_going: Box<dyn Fn() -> bool + 'a>,
    ) -> Self {
        Self {
            rust,
            token,
            file: file.clone(),
            keep_going,
            package: crate::declarations::rust_package_name_with(rust.crate_naming_caches(), file),
            crate_package: crate::imports::rust_crate_root_package_with(
                rust.crate_naming_caches(),
                file,
            ),
            binder: OnceCell::new(),
            same_file: OnceCell::new(),
            memo: RefCell::new(HashMap::default()),
            file_bindings: RefCell::new(HashMap::default()),
        }
    }

    /// The request-scope proof this context was built with (issue #2414 step 3).
    pub fn token(&self) -> QueryToken<'a> {
        self.token
    }

    fn resolve_module_package(
        &self,
        module_specifier: &str,
    ) -> ReferenceContextResult<Option<String>> {
        resolve_module_package_while(
            self.rust,
            self.token,
            &self.file,
            module_specifier,
            &*self.keep_going,
        )
    }

    fn resolve_module_files(
        &self,
        module_specifier: &str,
    ) -> ReferenceContextResult<RustRoutedAnswer<Vec<ProjectFile>>> {
        resolve_module_files_answer_with_progress(
            self.rust,
            self.token,
            &self.file,
            module_specifier,
            Some(&*self.keep_going),
        )
    }

    fn binder(&self) -> &ImportBinder {
        self.binder
            .get_or_init(|| self.rust.import_binder_of(&self.file))
    }

    fn same_file(&self) -> &HashMap<String, String> {
        self.same_file.get_or_init(|| {
            self.rust
                .declarations(&self.file)
                .into_iter()
                .map(|unit| (unit.identifier().to_string(), unit.fq_name()))
                .collect()
        })
    }

    /// The callee fqn a bare `name` refers to: a named import, a same-file item,
    /// or a free function imported via `use path::func;` (the binder classifies
    /// the latter as a namespace whose resolved value is the function's own fqn).
    pub fn resolve_bare(&self, name: &str) -> ReferenceContextResult<Option<String>> {
        self.answer(RustReferenceQuery::Bare(name.to_string()))
    }

    pub fn bare_names_resolving_to(
        &self,
        target_fqn: &str,
    ) -> ReferenceContextResult<HashSet<String>> {
        let terminal = target_fqn.rsplit('.').next().unwrap_or(target_fqn);
        let mut candidates = HashSet::from_iter([terminal.to_string()]);
        candidates.extend(
            self.same_file()
                .iter()
                .filter(|(_, fqn)| *fqn == target_fqn)
                .map(|(name, _)| name.clone()),
        );
        candidates.extend(
            self.binder()
                .bindings
                .iter()
                .filter(|(_, binding)| {
                    matches!(binding.kind, ImportKind::Named | ImportKind::Namespace)
                })
                .map(|(local, _)| local.clone()),
        );
        let export_index = self
            .rust
            .export_index_of_while(&self.file, &*self.keep_going)?;
        candidates.extend(
            export_index
                .exports_by_name
                .iter()
                .filter(|(exported, entry)| {
                    exported.as_str() == terminal
                        || matches!(entry, ExportEntry::ReexportedNamed { imported_name, .. } if imported_name == terminal)
                })
                .map(|(exported, _)| exported.clone()),
        );
        let mut result = HashSet::default();
        for name in candidates {
            if self.binds_target(name.as_str(), target_fqn)? {
                result.insert(name);
            }
        }
        Ok(result)
    }

    /// The callee fqn a `path::name` refers to: a module function via a namespace
    /// import, or an associated function on an imported / same-file type.
    pub fn resolve_scoped(&self, path: &str, name: &str) -> ReferenceContextResult<Option<String>> {
        self.resolve_scoped_owner(path)
            .map(|owner| owner.map(|owner| join_rust_fqn(&owner, name)))
    }

    /// The owner fqn a scoped `path::name` begins from: a namespace import, a
    /// rooted module path, or an imported / same-file type.
    pub fn resolve_scoped_owner(&self, path: &str) -> ReferenceContextResult<Option<String>> {
        self.answer(RustReferenceQuery::ScopedOwner(path.to_string()))
    }

    fn answer(&self, query: RustReferenceQuery) -> ReferenceContextResult<Option<String>> {
        if let Some(cached) = self.memo.borrow().get(&query) {
            return Ok(cached.clone());
        }
        let answer = match &query {
            RustReferenceQuery::Bare(name) => self.compute_bare(name),
            RustReferenceQuery::ScopedOwner(path) => self.compute_scoped_owner(path),
        };
        if let Ok(value) = &answer {
            self.memo.borrow_mut().insert(query, value.clone());
        }
        answer
    }

    fn compute_bare(&self, name: &str) -> ReferenceContextResult<Option<String>> {
        reference_context_checkpoint(&*self.keep_going)?;
        if let Some(value) = self.named_binding(name)? {
            return Ok(Some(value));
        }
        if let Some(value) = self.namespace_binding(name)? {
            return Ok(Some(value));
        }
        if let Some(value) = self.same_file().get(name).cloned() {
            return Ok(Some(value));
        }
        self.glob_binding(name)
    }

    fn compute_scoped_owner(&self, path: &str) -> ReferenceContextResult<Option<String>> {
        reference_context_checkpoint(&*self.keep_going)?;
        if let Some(canonical) = self.scoped_binding(path)? {
            return Ok(Some(canonical));
        }
        if let Some((module_path, item_name)) = path.rsplit_once("::")
            && let Some(package) = self.resolve_scoped_owner(module_path)?
        {
            let resolved = join_rust_fqn(&package, item_name);
            // Direct Cargo test/bench/example targets own a private `crate::`
            // root, while `mod common;` can be physically shared at the target
            // kind root. Apply that fallback only to a rooted module prefix
            // with no private backing. Item paths continue through the normal
            // recursive owner/reexport tiers instead of being mistaken for a
            // complete module package.
            if is_rooted_rust_module_path(path)
                && let Some(shared) = resolve_target_kind_root_module_with_progress(
                    self.rust,
                    self.token,
                    &self.file,
                    &resolved,
                    Some(&*self.keep_going),
                )?
            {
                return Ok(Some(shared));
            }
            return Ok(Some(resolved));
        }
        if let Some(package) = self.namespace_binding(path)? {
            return Ok(Some(package));
        }
        if is_rooted_rust_module_path(path)
            && let Some(package) =
                resolve_rust_module_path_with_crate(&self.package, &self.crate_package, path)
        {
            return Ok(Some(package));
        }
        let named = self.named_binding(path)?;
        if named.is_some() {
            return Ok(named);
        }
        if let Some(value) = self.same_file().get(path).cloned() {
            return Ok(Some(value));
        }
        self.glob_binding(path)
    }

    fn binds_target(&self, name: &str, target_fqn: &str) -> ReferenceContextResult<bool> {
        if self.named_binding(name)?.as_deref() == Some(target_fqn)
            || self.namespace_binding(name)?.as_deref() == Some(target_fqn)
        {
            return Ok(true);
        }
        if self.same_file().get(name).map(String::as_str) == Some(target_fqn) {
            return Ok(true);
        }
        Ok(self.glob_binding(name)?.as_deref() == Some(target_fqn))
    }

    fn named_binding(&self, name: &str) -> ReferenceContextResult<Option<String>> {
        if let Some(binding) = self.binder().bindings.get(name)
            && binding.kind == ImportKind::Named
            && let Some(imported) = binding.imported_name.as_deref()
        {
            let module_files = self.resolve_module_files(&binding.module_specifier)?;
            if !module_files.complete {
                return Err(RustCargoRouteError::Unavailable.into());
            }
            let mut resolved = self.canonical_export_fqn(&module_files.value, imported)?;
            if resolved.is_none() {
                resolved = resolve_exported_module_item_fqn(
                    self.rust,
                    self.token,
                    &self.file,
                    &binding.module_specifier,
                    imported,
                    Some(&*self.keep_going),
                )?;
            }
            if resolved.is_some() {
                return Ok(resolved);
            }
            if let Some(package) = self.resolve_module_package(&binding.module_specifier)? {
                return Ok(Some(join_rust_fqn(&package, imported)));
            }
        }
        self.reexported_binding(name)
    }

    fn namespace_binding(&self, name: &str) -> ReferenceContextResult<Option<String>> {
        let Some(binding) = self.binder().bindings.get(name) else {
            return Ok(None);
        };
        if binding.kind != ImportKind::Namespace {
            return Ok(None);
        }
        let segments = parse_symbol_path(Language::Rust, &binding.module_specifier);
        if segments.len() > 1 {
            let parent = segments[..segments.len() - 1].join("::");
            let terminal = segments.last().expect("non-empty parsed Rust path");
            if let Some(fqn) = resolve_exported_module_item_fqn(
                self.rust,
                self.token,
                &self.file,
                &parent,
                terminal,
                Some(&*self.keep_going),
            )? {
                return Ok(Some(fqn));
            }
        }
        if let Some(package) = resolve_exported_module_package(
            self.rust,
            self.token,
            &self.file,
            &binding.module_specifier,
            Some(&*self.keep_going),
        )? {
            return Ok(Some(package));
        }
        self.resolve_module_package(&binding.module_specifier)
    }

    fn reexported_binding(&self, name: &str) -> ReferenceContextResult<Option<String>> {
        let export_index = self
            .rust
            .export_index_of_while(&self.file, &*self.keep_going)?;
        if let Some(ExportEntry::ReexportedNamed {
            module_specifier,
            imported_name,
        }) = export_index.exports_by_name.get(name)
        {
            let module_files = self.resolve_module_files(module_specifier)?;
            if !module_files.complete {
                return Err(RustCargoRouteError::Unavailable.into());
            }
            let target_answer = self.exported_targets(&module_files.value, imported_name)?;
            if !target_answer.complete {
                return Err(RustCargoRouteError::Unavailable.into());
            }
            let mut targets = target_answer.value;
            if targets.is_empty() {
                targets.extend(rust_member_reexport_targets_while(
                    self.rust,
                    self.token,
                    &self.file,
                    module_specifier,
                    imported_name,
                    &*self.keep_going,
                )?);
            }
            if targets.is_empty() {
                targets.extend(self.declaration_targets(&module_files.value, imported_name)?);
            }
            if let Some(fqn) = single_reexport_target_fqn(self.rust, targets) {
                return Ok(Some(fqn));
            }
        }
        for star in &export_index.reexport_stars {
            reference_context_checkpoint(&*self.keep_going)?;
            let module_files = self.resolve_module_files(&star.module_specifier)?;
            if !module_files.complete {
                return Err(RustCargoRouteError::Unavailable.into());
            }
            if !self.export_closure_may_export(&module_files.value, name)? {
                continue;
            }
            let target_answer = self.exported_targets(&module_files.value, name)?;
            if !target_answer.complete {
                return Err(RustCargoRouteError::Unavailable.into());
            }
            let mut targets = target_answer.value;
            if targets.is_empty() {
                targets.extend(self.declaration_targets(&module_files.value, name)?);
            }
            if let Some(fqn) = single_reexport_target_fqn(self.rust, targets) {
                return Ok(Some(fqn));
            }
        }
        Ok(None)
    }

    /// Query the selected crate and module prelude through the shared route walk.
    pub fn implicit_prelude_contains_type(&self, name: &str) -> ReferenceContextResult<bool> {
        with_usage_read_frame(self.rust, || {
            let proof = crate::owner_proof::RustOwnerProof::new(self.rust, self.token)?;
            Ok(proof.implicit_prelude_contains_type(&self.file, name)?)
        })
    }

    /// A glob can shadow a type name only when its workspace export closure
    /// may contain that name. Unknown external modules remain possible shadows.
    pub fn glob_may_bind_name(
        &self,
        binding: &ImportBinding,
        name: &str,
    ) -> ReferenceContextResult<bool> {
        let files = self.resolve_module_files(&binding.module_specifier)?;
        Ok(!files.complete
            || files.value.is_empty()
            || self.export_closure_may_export(&files.value, name)?)
    }

    fn glob_binding(&self, name: &str) -> ReferenceContextResult<Option<String>> {
        let mut candidates = HashSet::default();
        for binding in self.binder().bindings.values() {
            if binding.kind != ImportKind::Glob {
                continue;
            }
            reference_context_checkpoint(&*self.keep_going)?;
            let module_files = self.resolve_module_files(&binding.module_specifier)?;
            if !module_files.complete {
                return Err(RustCargoRouteError::Unavailable.into());
            }
            if self.export_closure_may_export(&module_files.value, name)?
                && let Some(fqn) = self.canonical_export_fqn(&module_files.value, name)?
            {
                candidates.insert(fqn);
            }
        }
        Ok((candidates.len() == 1)
            .then(|| candidates.into_iter().next())
            .flatten())
    }

    fn scoped_binding(&self, path: &str) -> ReferenceContextResult<Option<String>> {
        let Some((local, name)) = path.split_once("::") else {
            return Ok(None);
        };
        if name.contains("::") {
            return Ok(None);
        }
        let Some(binding) = self.binder().bindings.get(local) else {
            return Ok(None);
        };
        if binding.kind != ImportKind::Namespace {
            return Ok(None);
        }
        let module_files = self.resolve_module_files(&binding.module_specifier)?;
        if !module_files.complete {
            return Err(RustCargoRouteError::Unavailable.into());
        }
        if !self.export_closure_may_export(&module_files.value, name)? {
            return Ok(None);
        }
        self.canonical_export_fqn(&module_files.value, name)
    }

    fn canonical_export_fqn(
        &self,
        module_files: &[ProjectFile],
        name: &str,
    ) -> ReferenceContextResult<Option<String>> {
        canonical_export_fqn_from_files(
            self.rust,
            self.token,
            module_files,
            name,
            &*self.keep_going,
        )
    }

    fn exported_targets(
        &self,
        module_files: &[ProjectFile],
        name: &str,
    ) -> ReferenceContextResult<RustRoutedAnswer<BTreeSet<(ProjectFile, String)>>> {
        reference_context_checkpoint(&*self.keep_going)?;
        exported_targets_from_files_answer_while(
            self.rust,
            self.token,
            module_files,
            name,
            &*self.keep_going,
        )
        .map_err(Into::into)
    }

    fn declaration_targets(
        &self,
        module_files: &[ProjectFile],
        name: &str,
    ) -> ReferenceContextResult<Vec<(ProjectFile, String)>> {
        rust_declaration_targets_in_files_with_progress(
            self.rust.code_units(),
            module_files,
            name,
            &*self.keep_going,
        )
    }

    fn export_closure_may_export(
        &self,
        module_files: &[ProjectFile],
        name: &str,
    ) -> ReferenceContextResult<bool> {
        let mut visited = HashSet::default();
        let mut pending = module_files.to_vec();
        while let Some(file) = pending.pop() {
            reference_context_checkpoint(&*self.keep_going)?;
            if !visited.insert(file.clone()) {
                continue;
            }
            let index = self.rust.export_index_of_while(&file, &*self.keep_going)?;
            if index.exports_by_name.contains_key(name) {
                return Ok(true);
            }
            // File exports alone cannot certify absence in inline module contexts.
            if !self.file_bindings.borrow().contains_key(&file) {
                let syntax = self
                    .rust
                    .prepared_syntax(self.token, &file)
                    .ok_or(RustCargoRouteError::Unavailable)?;
                let mut summary = RustFileBindings::default();
                let mut pending = vec![(syntax.tree().root_node(), false)];
                while let Some((raw, inline)) = pending.pop() {
                    reference_context_checkpoint(&*self.keep_going)?;
                    // An attribute that may expand (a procedural attribute macro, a
                    // non-inert derive, an unknown name) can generate any item, so it
                    // counts like an item macro with unknown expansion.
                    let mut wrapper = Some(raw);
                    while let Some(node) = wrapper {
                        if let Some(group) = node.child_by_field_name("attributes") {
                            let mut cursor = group.walk();
                            let attributes: Vec<_> = if group.kind() == "attribute_item" {
                                vec![group]
                            } else {
                                group
                                    .named_children(&mut cursor)
                                    .filter(|child| child.kind() == "attribute_item")
                                    .collect()
                            };
                            for attribute in attributes {
                                summary.any_item_macro |=
                                    crate::resolution::rust_attribute_item_can_expand(
                                        attribute,
                                        syntax.source(),
                                    );
                            }
                        }
                        wrapper = crate::syntax::attribute_payload(node);
                    }
                    let item = crate::syntax::unwrap_attributes(raw);
                    summary.any_item_macro |=
                        crate::lexical_scope::rust_item_macro_invocation(item);
                    if matches!(
                        item.kind(),
                        "struct_item"
                            | "enum_item"
                            | "union_item"
                            | "type_item"
                            | "function_item"
                            | "const_item"
                            | "static_item"
                            | "trait_item"
                            | "mod_item"
                            | "extern_crate_declaration"
                    ) && let Some(identifier) = item
                        .child_by_field_name("alias")
                        .or_else(|| item.child_by_field_name("name"))
                    {
                        summary.names.insert(
                            brokk_bifrost_core::analyzer::symbol_path::strip_raw_identifier_prefix(
                                rust_node_text(identifier, syntax.source()),
                            )
                            .to_owned(),
                        );
                    }
                    if item.kind() == "use_declaration" {
                        for import in
                            crate::imports::rust_imports_with_visibility_from_use_declaration(
                                item,
                                syntax.source(),
                            )
                        {
                            let binding = crate::imports::rust_import_binding_name(&import.info);
                            summary.any_nested_glob |= inline && binding.is_glob();
                            if let Some(name) = binding.named() {
                                summary.names.insert(name.to_owned());
                            }
                        }
                    }
                    let inline = inline
                        || (item.kind() == "mod_item"
                            && item.child_by_field_name("body").is_some());
                    let mut cursor = item.walk();
                    pending.extend(
                        item.named_children(&mut cursor)
                            .map(|child| (child, inline)),
                    );
                }
                self.file_bindings
                    .borrow_mut()
                    .insert(file.clone(), summary);
            }
            let summaries = self.file_bindings.borrow();
            let summary = &summaries[&file];
            if summary.any_item_macro
                || summary.any_nested_glob
                || summary.names.contains(
                    brokk_bifrost_core::analyzer::symbol_path::strip_raw_identifier_prefix(name),
                )
            {
                return Ok(true);
            }
            for star in &index.reexport_stars {
                let files = resolve_module_files_with_progress(
                    self.rust,
                    self.token,
                    &file,
                    &star.module_specifier,
                    Some(&*self.keep_going),
                )?;
                if files.is_empty() {
                    return Ok(true);
                }
                pending.extend(files);
            }
        }
        Ok(false)
    }
}

pub fn reference_context_of<'a>(
    rust: &'a dyn RustFactSource,
    token: QueryToken<'a>,
    file: &ProjectFile,
) -> RustReferenceContext<'a> {
    RustReferenceContext::new(rust, token, file, Box::new(|| true))
}

pub fn reference_context_of_while<'a>(
    rust: &'a dyn RustFactSource,
    token: QueryToken<'a>,
    file: &ProjectFile,
    keep_going: impl Fn() -> bool + 'a,
) -> RustReferenceContext<'a> {
    RustReferenceContext::new(rust, token, file, Box::new(keep_going))
}

pub(crate) fn join_rust_fqn(package: &str, name: &str) -> String {
    brokk_bifrost_core::analyzer::common::qualify_dotted_name(package, name)
}

/// An answer composed from per-unit kinds, and whether it is complete. An
/// incomplete answer may omit members, so a negative or universal claim drawn
/// from it is unknown; a positive claim survives.
#[derive(Debug, Clone)]
pub struct RustRoutedAnswer<T> {
    pub value: T,
    pub complete: bool,
}

impl<T> RustRoutedAnswer<T> {
    pub fn complete(value: T) -> Self {
        Self {
            value,
            complete: true,
        }
    }

    pub fn incomplete(value: T) -> Self {
        Self {
            value,
            complete: false,
        }
    }
}

/// One package-membership question: general or certified, chosen at construction.
type RustPackageMembershipQuery = fn(
    &dyn RustSource,
    QueryToken<'_>,
    &ProjectFile,
    Option<&dyn Fn() -> bool>,
) -> Result<RustRoutedAnswer<bool>, RustCargoRouteError>;

/// One package file-list question: general or certified, chosen at construction.
type RustPackageFilesQuery = fn(
    &dyn RustSource,
    QueryToken<'_>,
    &str,
    Option<&dyn Fn() -> bool>,
) -> Result<RustRoutedAnswer<Vec<ProjectFile>>, RustCargoRouteError>;

/// The package and member questions of one query, answered lazily from the
/// source's per-question kinds instead of from an index of every analyzed file.
/// Each answer carries its completeness, and the source records a route
/// evidence gap for a partial one, so a caller that draws a negative or
/// universal claim from an incomplete answer reports it as unknown.
///
/// The view borrows its source. An owned handle to an analyzer would open a
/// fresh read cache and lose the request scope, its memos and its cancellation
/// predicate, so the view lives inside the borrow it was given.
#[derive(Clone, Copy)]
pub struct RustPackageFileIndex<'a> {
    membership: RustPackageMembershipQuery,
    package_files: RustPackageFilesQuery,
    rust: &'a dyn RustSource,
    token: QueryToken<'a>,
    progress: Option<&'a dyn Fn() -> bool>,
}

impl<'a> RustPackageFileIndex<'a> {
    pub fn new(
        rust: &'a dyn RustSource,
        token: QueryToken<'a>,
        progress: Option<&'a dyn Fn() -> bool>,
    ) -> Self {
        Self {
            membership: |rust, token, file, progress| rust.package_contains(token, file, progress),
            package_files: |rust, token, package, progress| {
                rust.package_files_of(token, package, progress)
            },
            rust,
            token,
            progress,
        }
    }

    pub fn certified(
        rust: &'a dyn RustSource,
        token: QueryToken<'a>,
        progress: Option<&'a dyn Fn() -> bool>,
    ) -> Self {
        Self {
            rust,
            token,
            progress,
            membership: |rust, token, file, progress| {
                rust.certified_package_contains(token, file, progress)
            },
            package_files: |rust, token, package, progress| {
                rust.certified_package_files_of(token, package, progress)
            },
        }
    }

    /// Whether `file` is a member of some package listing.
    pub fn contains(
        &self,
        file: &ProjectFile,
    ) -> Result<RustRoutedAnswer<bool>, RustCargoRouteError> {
        (self.membership)(self.rust, self.token, file, self.progress)
    }

    /// The member files whose path-derived package is `package`.
    pub fn files_in_package(
        &self,
        package: &str,
    ) -> Result<RustRoutedAnswer<Vec<ProjectFile>>, RustCargoRouteError> {
        (self.package_files)(self.rust, self.token, package, self.progress)
    }

    /// The packages that hold the library and binary roots named
    /// `import_name`.
    pub fn crate_packages(
        &self,
        import_name: &str,
    ) -> Result<RustRoutedAnswer<Vec<String>>, RustCargoRouteError> {
        self.rust
            .crate_package_names(self.token, import_name, self.progress)
    }
}

#[derive(Debug, Clone)]
pub struct RustPackageFileRow {
    pub file: ProjectFile,
    pub package_components: Vec<String>,
    pub crate_name: String,
    pub target_kind: String,
    pub is_root_member: bool,
}

fn single_reexport_target_fqn(
    rust: &dyn RustSource,
    targets: impl IntoIterator<Item = (ProjectFile, String)>,
) -> Option<String> {
    let mut targets = targets.into_iter();
    let (target_file, target_name) = targets.next()?;
    targets.next().is_none().then(|| {
        join_rust_fqn(
            &crate::declarations::rust_package_name_with(rust.crate_naming_caches(), &target_file),
            &target_name,
        )
    })
}

fn single_rust_target_fqn(
    rust: &dyn RustSource,
    targets: BTreeSet<(ProjectFile, String)>,
    progress: &dyn Fn() -> bool,
) -> ReferenceContextResult<Option<String>> {
    let mut fq_names = Vec::new();
    for (target_file, target_name) in targets {
        reference_context_checkpoint(progress)?;
        let properties = declaration_source_properties_while(rust, &target_file, progress)?;
        for unit in rust.declarations(&target_file) {
            reference_context_checkpoint(progress)?;
            if unit.identifier() == target_name {
                let rows = properties
                    .get(&unit.physical_declaration_key())
                    .ok_or(RustCargoRouteError::Unavailable)?;
                if declaration_properties_are_export_visible(rows, progress)? {
                    fq_names.push(unit.fq_name());
                }
            }
        }
    }
    fq_names.sort();
    fq_names.dedup();
    reference_context_checkpoint(progress)?;
    Ok((fq_names.len() == 1).then(|| fq_names.remove(0)))
}

pub fn is_rooted_rust_module_path(path: &str) -> bool {
    path == "crate"
        || path == "self"
        || path == "super"
        || path.starts_with("crate::")
        || path.starts_with("self::")
        || path.starts_with("super::")
}

/// Resolve a forward route for `file` through its units, asking the
/// crate-name question for a file that no unit's target holds (the whole
/// index's unscoped-library fallback). `resolve` receives the file's routes
/// and the question and calls one of the `RustFileRoutes::*_or_unscoped`
/// forms.
///
/// A route error from the question propagates; it is never read as "no
/// libraries". A partial answer returns no target, because an omitted unit can
/// add the second candidate that makes an observed unique target wrong, so a
/// `None` value is complete only when every question the resolution asked was.
pub fn with_unscoped_libraries<T>(
    rust: &dyn RustSource,
    file: &ProjectFile,
    progress: Option<&dyn Fn() -> bool>,
    resolve: impl FnOnce(&RustFileRoutes, &dyn Fn(&str) -> RustUnscopedLibraries) -> Option<T>,
) -> Result<RustRoutedAnswer<Option<T>>, RustCargoRouteError> {
    let routes = rust.file_routes(file, progress)?;
    let failure = std::cell::Cell::new(None);
    let unscoped_complete = std::cell::Cell::new(true);
    let value = resolve(
        &routes,
        &|normalized| match rust.unscoped_libraries(normalized, progress) {
            Ok(libraries) => {
                unscoped_complete.set(unscoped_complete.get() && libraries.complete);
                libraries
            }
            Err(error) => {
                failure.set(Some(error));
                RustUnscopedLibraries::incomplete(Vec::new())
            }
        },
    );
    if let Some(error) = failure.take() {
        return Err(error);
    }
    let complete = value.is_some() || (routes.is_complete() && unscoped_complete.get());
    Ok(RustRoutedAnswer { value, complete })
}

fn route_progress_checkpoint(progress: Option<&dyn Fn() -> bool>) -> ReferenceContextResult<()> {
    progress.map_or(Ok(()), reference_context_checkpoint)
}

fn resolve_declared_local_module_package_with_progress(
    rust: &dyn RustSource,
    importing_file: &ProjectFile,
    module_specifier: &str,
    progress: Option<&dyn Fn() -> bool>,
) -> ReferenceContextResult<Option<String>> {
    // `ImportBinder` supplies one AST-derived path. A Namespace binding for a
    // function import retains the terminal (`dep::target`), so establish local
    // authority from its first parsed segment and only then anchor the complete
    // path under the importing module.
    let segments = parse_symbol_path(Language::Rust, module_specifier);
    if segments.is_empty()
        || matches!(
            segments.first().map(String::as_str),
            Some("crate" | "self" | "super")
        )
    {
        return Ok(None);
    }
    let package =
        crate::declarations::rust_package_name_with(rust.crate_naming_caches(), importing_file);
    let crate_package =
        crate::imports::rust_crate_root_package_with(rust.crate_naming_caches(), importing_file);
    let routes = rust.file_routes(importing_file, progress)?;
    // The edition is a universal claim over the file's units: an omitted unit
    // can hold the file under another edition, so a partial answer names no
    // local module.
    if !routes.is_complete() {
        return Err(RustCargoRouteError::Unavailable.into());
    }
    let local_anchor = if routes.uses_rust_2015_edition(importing_file) {
        "crate"
    } else {
        "self"
    };
    let mut root_segments = vec![local_anchor.to_string()];
    root_segments.push(segments[0].clone());
    let Some(local_root) =
        resolve_rust_module_segments_with_crate(&package, &crate_package, root_segments.as_slice())
    else {
        return Ok(None);
    };
    let mut has_module = false;
    let declarations =
        rust.declaration_candidates_by_fqn_while(&local_root, progress.unwrap_or(&|| true))?;
    if !declarations.complete {
        return Err(RustCargoRouteError::Unavailable.into());
    }
    for unit in declarations.value {
        route_progress_checkpoint(progress)?;
        if unit.is_module() {
            let unit_routes = rust.file_routes(unit.source(), progress)?;
            if routes.target_relation(importing_file, &unit_routes, unit.source())
                != RustCargoTargetRelation::Disjoint
            {
                has_module = true;
                break;
            }
        }
    }
    if !has_module {
        return Ok(None);
    }
    let mut local_segments = Vec::with_capacity(segments.len() + 1);
    local_segments.push(local_anchor.to_string());
    local_segments.extend(segments);
    Ok(resolve_rust_module_segments_with_crate(
        &package,
        &crate_package,
        local_segments.as_slice(),
    ))
}

fn rust_declaration_targets_in_files_with_progress(
    index: &dyn CodeUnitIndex,
    files: &[ProjectFile],
    name: &str,
    progress: &dyn Fn() -> bool,
) -> ReferenceContextResult<Vec<(ProjectFile, String)>> {
    let mut targets = Vec::new();
    for file in files {
        reference_context_checkpoint(progress)?;
        for unit in index.declarations(file) {
            reference_context_checkpoint(progress)?;
            if unit.identifier() == name {
                targets.push((file.clone(), unit.identifier().to_string()));
            }
        }
    }
    targets.sort();
    targets.dedup();
    Ok(targets)
}

fn declaration_source_properties_while(
    rust: &dyn RustSource,
    file: &ProjectFile,
    progress: &dyn Fn() -> bool,
) -> ReferenceContextResult<
    Arc<brokk_bifrost_core::retention_budget::Accounted<RustDeclarationSourceProperties>>,
> {
    match rust.declaration_source_properties(file, progress) {
        Ok(properties) => Ok(properties),
        Err(RustCargoRouteError::Cancelled) => Err(ReferenceContextError::Interrupted),
        Err(error) => Err(error.into()),
    }
}

fn declaration_properties_are_export_visible(
    properties: &[RustDeclarationPropertyFact],
    progress: &dyn Fn() -> bool,
) -> ReferenceContextResult<bool> {
    for property in properties {
        reference_context_checkpoint(progress)?;
        let visible = match &property.visibility {
            RustVisibility::Public | RustVisibility::Crate => true,
            RustVisibility::InPath(path) => path.first().is_some_and(|segment| segment == "crate"),
            RustVisibility::Private | RustVisibility::SelfModule | RustVisibility::SuperModule => {
                false
            }
        };
        if visible {
            return Ok(true);
        }
    }
    Ok(false)
}

fn export_visible_declarations_from_properties(
    rust: &dyn RustSource,
    file: &ProjectFile,
    declarations: &BTreeSet<CodeUnit>,
    progress: &dyn Fn() -> bool,
) -> ReferenceContextResult<HashSet<CodeUnit>> {
    let properties = declaration_source_properties_while(rust, file, progress)?;
    let mut visible = HashSet::default();
    for declaration in declarations {
        reference_context_checkpoint(progress)?;
        let rows = properties
            .get(&declaration.physical_declaration_key())
            .ok_or(RustCargoRouteError::Unavailable)?;
        if declaration_properties_are_export_visible(rows, progress)? {
            visible.insert(declaration.clone());
        }
    }
    Ok(visible)
}

pub fn export_index_of_declarations_while(
    rust: &dyn RustFactSource,
    file: &ProjectFile,
    declarations: &BTreeSet<CodeUnit>,
    progress: &dyn Fn() -> bool,
) -> ReferenceContextResult<ExportIndex> {
    let _scope = profiling::scope("RustAnalyzer::export_index_of_declarations");
    let mut index = ExportIndex::empty();
    reference_context_checkpoint(progress)?;
    // Re-exports consume the coordinated producer's import properties. The
    // local export set uses the same exact source-declaration properties, so
    // repeated embedded CodeUnits retain existential visibility alternatives.
    let facts = RustUsageQueries::new(rust).facts_of(file)?;
    reference_context_checkpoint(progress)?;
    let export_visible =
        export_visible_declarations_from_properties(rust, file, declarations, progress)?;
    let mut external_visibility = HashMap::default();

    for code_unit in declarations {
        reference_context_checkpoint(progress)?;
        let identifier = code_unit.identifier().trim();
        if identifier.is_empty() || identifier.starts_with('_') {
            continue;
        }
        if !is_module_export_candidate_while(
            rust,
            file,
            code_unit,
            &export_visible,
            &mut external_visibility,
            progress,
        )? {
            continue;
        }
        index.exports_by_name.insert(
            identifier.to_string(),
            ExportEntry::Local {
                local_name: identifier.to_string(),
            },
        );
    }

    for import in facts.iter().flat_map(|facts| &facts.import_targets) {
        reference_context_checkpoint(progress)?;
        if !import.owner_module.is_empty()
            || import.local_extent.is_some()
            || import.is_extern_crate
            || matches!(
                import.visibility,
                RustVisibility::Private | RustVisibility::SelfModule
            )
        {
            continue;
        }
        if import.is_glob {
            if !import.module_path.is_empty() {
                index.reexport_stars.push(ReexportStar {
                    module_specifier: import.module_path.join("::"),
                });
            }
            continue;
        }
        let (Some(imported_name), Some(local_name)) = (&import.imported_name, &import.bound_name)
        else {
            continue;
        };
        index.exports_by_name.insert(
            local_name.clone(),
            ExportEntry::ReexportedNamed {
                module_specifier: import.module_path.join("::"),
                imported_name: imported_name.clone(),
            },
        );
    }

    reference_context_checkpoint(progress)?;
    Ok(index)
}

/// The named/namespace/glob binder walk shared by the forward and inverted
/// export resolvers. `forward` selects which export walk answers a binding; the
/// rest of the traversal is identical, so the two entry points below wrap this
/// rather than duplicating it.
fn resolve_imported_export_from_binder_with_mode(
    rust: &dyn RustFactSource,
    token: QueryToken<'_>,
    file: &ProjectFile,
    binder: &ImportBinder,
    reference: &str,
    forward: bool,
) -> ReferenceContextResult<Vec<(ProjectFile, String)>> {
    let index = rust.code_units();
    let mut targets = HashSet::default();
    let mut saw_explicit_binding = false;
    for (local_name, binding) in &binder.bindings {
        match binding.kind {
            ImportKind::Named if local_name == reference => {
                saw_explicit_binding = true;
                let imported = binding.imported_name.as_deref().unwrap_or(reference);
                let files = resolve_module_files(rust, token, file, &binding.module_specifier)?;
                let exported = if forward {
                    forward_imported_targets(
                        rust,
                        token,
                        file,
                        &binding.module_specifier,
                        imported,
                    )?
                } else {
                    exported_targets_from_files(rust, token, &files, imported)?
                };
                targets.extend(exported);
                if targets.is_empty() {
                    targets.extend(rust_declaration_targets_in_files_with_progress(
                        index,
                        &files,
                        imported,
                        &|| true,
                    )?);
                }
            }
            ImportKind::Namespace if local_name == reference => {
                saw_explicit_binding = true;
                let segments = parse_symbol_path(Language::Rust, &binding.module_specifier);
                let Some((imported, module_segments)) = segments.split_last() else {
                    continue;
                };
                let module_specifier = module_segments.join("::");
                let files = resolve_module_files(rust, token, file, &module_specifier)?;
                let exported = if forward {
                    forward_imported_targets(rust, token, file, &module_specifier, imported)?
                } else {
                    exported_targets_from_files(rust, token, &files, imported)?
                };
                targets.extend(exported);
                if targets.is_empty() {
                    targets.extend(rust_declaration_targets_in_files_with_progress(
                        index,
                        &files,
                        imported,
                        &|| true,
                    )?);
                }
            }
            ImportKind::Named
            | ImportKind::Namespace
            | ImportKind::Default
            | ImportKind::CommonJsRequire
            | ImportKind::Glob => {}
        }
    }
    if saw_explicit_binding {
        let mut sorted: Vec<_> = targets.into_iter().collect();
        sorted.sort();
        return Ok(sorted);
    }
    for binding in binder.bindings.values() {
        if matches!(binding.kind, ImportKind::Glob) {
            let files = resolve_module_files(rust, token, file, &binding.module_specifier)?;
            let exported = if forward {
                forward_imported_targets(rust, token, file, &binding.module_specifier, reference)?
            } else {
                exported_targets_from_files(rust, token, &files, reference)?
            };
            targets.extend(exported);
        }
    }
    let mut sorted: Vec<_> = targets.into_iter().collect();
    sorted.sort();
    Ok(sorted)
}

/// Compose imports against module identities, including namespaces brought into
/// scope by another import. A file-only export walk loses inline module scope
/// and cannot follow a crate namespace re-exported through a prelude (#3186).
fn forward_imported_targets(
    rust: &dyn RustFactSource,
    token: QueryToken<'_>,
    file: &ProjectFile,
    module_specifier: &str,
    name: &str,
) -> ReferenceContextResult<BTreeSet<(ProjectFile, String)>> {
    Ok(forward_imported_identities(
        rust,
        token,
        file,
        &crate::declarations::rust_package_name_with(rust.crate_naming_caches(), file),
        module_specifier,
        name,
    )?
    .into_iter()
    .map(|identity| (identity.file, identity.name))
    .collect())
}

/// Canonical declarations bound by a module import, with the original module
/// and namespace retained for consumers that must validate exact identities.
pub fn forward_imported_identities(
    rust: &dyn RustFactSource,
    token: QueryToken<'_>,
    file: &ProjectFile,
    package: &str,
    module_specifier: &str,
    name: &str,
) -> ReferenceContextResult<HashSet<crate::rust_paths::RustSymbolIdentity>> {
    with_usage_read_frame(rust, || {
        let walks = crate::usage_walks::RustUsageWalks::new(rust, token)?;
        let importer = walks.queries().module_key_of(file, package);
        let segments = parse_symbol_path(Language::Rust, module_specifier);
        let mut targets = HashSet::default();
        for route in walks.resolve_segments(file, package, &segments)? {
            for binding in walks
                .bindings_at(&route.target_file, &route.target_module)?
                .iter()
            {
                if binding.name == name && binding.domain.contains_module(&importer) {
                    targets.insert(binding.origin.clone());
                }
            }
        }
        Ok(targets)
    })
}

pub fn resolve_imported_export_from_binder_forward(
    rust: &dyn RustFactSource,
    token: QueryToken<'_>,
    file: &ProjectFile,
    binder: &ImportBinder,
    reference: &str,
) -> ReferenceContextResult<Vec<(ProjectFile, String)>> {
    resolve_imported_export_from_binder_with_mode(rust, token, file, binder, reference, true)
}

pub fn resolve_imported_export_from_binder(
    rust: &dyn RustFactSource,
    token: QueryToken<'_>,
    file: &ProjectFile,
    binder: &ImportBinder,
    reference: &str,
) -> ReferenceContextResult<Vec<(ProjectFile, String)>> {
    resolve_imported_export_from_binder_with_mode(rust, token, file, binder, reference, false)
}

/// Resolve a `use`-path module specifier (e.g. `crate::util`, `crate::svc`)
/// to the dotted package it names, relative to `importing_file`. This is the
/// `package_name` half of a `CodeUnit::fq_name()` for items in that module, so
/// the inverted usage-graph builder can turn `(module_specifier, name)` into a
/// callee fqn without re-deriving the path arithmetic.
pub fn resolve_module_package(
    rust: &dyn RustSource,
    token: QueryToken<'_>,
    importing_file: &ProjectFile,
    module_specifier: &str,
) -> ReferenceContextResult<Option<String>> {
    resolve_module_package_traced(rust, token, importing_file, module_specifier, None)
}

/// Progress-aware module-package resolution for bounded callers. The route
/// producer uses the supplied predicate for its cold Cargo/index reads and
/// every alias/export walk; it never falls back to the unbounded route entry
/// point.
pub fn resolve_module_package_while(
    rust: &dyn RustSource,
    token: QueryToken<'_>,
    importing_file: &ProjectFile,
    module_specifier: &str,
    progress: &dyn Fn() -> bool,
) -> ReferenceContextResult<Option<String>> {
    resolve_module_package_traced_with_progress(
        rust,
        token,
        importing_file,
        module_specifier,
        None,
        Some(progress),
    )
}

/// [`resolve_module_package`], recording the import-alias chase into `trace`.
///
/// This is the *same* resolution: `resolve_module_package` is this function
/// with no collector, so an instrumented run takes exactly the branches a
/// production run takes. Every recording site is a no-op when `trace` is
/// `None`, so an uninstrumented resolution allocates nothing for it.
///
/// The chase is the bounded rewrite domain `rust_import_alias` (#1480): the
/// semantic state key is the specifier's root (the rewrite replaces only the
/// root, so the specifier grows every hop and can never repeat), the declared
/// bound is the binder's rewritable root count, and the terminal outcome is
/// converged, cycle, or exceeded-budget.
pub fn resolve_module_package_traced(
    rust: &dyn RustSource,
    token: QueryToken<'_>,
    importing_file: &ProjectFile,
    module_specifier: &str,
    trace: Option<&mut RewriteTrace>,
) -> ReferenceContextResult<Option<String>> {
    resolve_module_package_traced_with_progress(
        rust,
        token,
        importing_file,
        module_specifier,
        trace,
        None,
    )
}

/// Progress-aware form of [`resolve_module_package_traced`]. The trace remains
/// the same production chase; `progress` only controls whether the shared
/// route reads may continue.
pub fn resolve_module_package_traced_while(
    rust: &dyn RustSource,
    token: QueryToken<'_>,
    importing_file: &ProjectFile,
    module_specifier: &str,
    trace: Option<&mut RewriteTrace>,
    progress: &dyn Fn() -> bool,
) -> ReferenceContextResult<Option<String>> {
    resolve_module_package_traced_with_progress(
        rust,
        token,
        importing_file,
        module_specifier,
        trace,
        Some(progress),
    )
}

fn resolve_module_package_traced_with_progress(
    rust: &dyn RustSource,
    token: QueryToken<'_>,
    importing_file: &ProjectFile,
    module_specifier: &str,
    mut trace: Option<&mut RewriteTrace>,
    progress: Option<&dyn Fn() -> bool>,
) -> ReferenceContextResult<Option<String>> {
    route_progress_checkpoint(progress)?;
    let package =
        crate::declarations::rust_package_name_with(rust.crate_naming_caches(), importing_file);
    let crate_package =
        crate::imports::rust_crate_root_package_with(rust.crate_naming_caches(), importing_file);
    if is_rooted_rust_module_path(module_specifier) {
        return Ok(resolve_rust_module_path_with_crate(
            &package,
            &crate_package,
            module_specifier,
        ));
    }
    if let Some(package) = resolve_declared_local_module_package_with_progress(
        rust,
        importing_file,
        module_specifier,
        progress,
    )? {
        return Ok(Some(package));
    }
    let routed = with_unscoped_libraries(rust, importing_file, progress, |routes, unscoped| {
        routes.resolve_module_package_or_unscoped(importing_file, module_specifier, unscoped)
    })?;
    if !routed.complete {
        return Err(RustCargoRouteError::Unavailable.into());
    }
    if let Some(package) = routed.value {
        return Ok(Some(package));
    }
    // Only after cargo routing fails — the miss path, not the hot path — try
    // a `use <crate> as <alias>` module alias so the binder is built solely
    // for unresolved roots (issue #1089). Chained renames in one file can
    // cycle (`use a::b as c` plus `use c::d as a`: zellij overflowed the
    // rayon worker stack recursing through them, #1347). The rewrite
    // replaces only the root, so the specifier grows every hop and a
    // whole-string visited set never trips; the cycle lives in root space
    // (the binder maps each root to exactly one target, so revisiting a
    // root is deterministically an infinite loop). Chase iteratively,
    // bounded by the binder's root count; a repeated root stops expanding
    // and the last specifier falls through to the path arithmetic.
    let mut seen_roots = HashSet::default();
    // The visited roots in order, so a cycle can report the sequence that
    // closes it. Only filled while tracing; an uninstrumented run leaves this
    // an unallocated `Vec`.
    let mut visited_order: Vec<String> = Vec::new();
    // The binder's rewritable root count: the finite state space this chase
    // walks, and therefore its declared bound. Computed on the first rewrite
    // rather than up front, so a specifier that never engages the alias rule
    // pays nothing for it.
    let mut declared_bound: Option<usize> = None;
    let mut steps_taken = 0usize;
    let mut current = module_specifier.to_string();
    loop {
        route_progress_checkpoint(progress)?;
        let root = current.split("::").next().unwrap_or(current.as_str());
        if !seen_roots.insert(root.to_string()) {
            if let Some(trace) = trace.as_deref_mut() {
                trace.finish(RewriteOutcome::Cycle {
                    witness: cycle_witness(&visited_order, root),
                });
            }
            break;
        }
        if trace.is_some() {
            visited_order.push(root.to_string());
        }
        let Some(aliased) = rust_apply_import_alias(rust, importing_file, &current) else {
            if let Some(trace) = trace.as_deref_mut() {
                trace.finish(RewriteOutcome::Converged {
                    fixed_point: current.clone(),
                });
            }
            break;
        };
        // Each rewrite consumes one distinct binder root, so `steps_taken`
        // can never pass the bound while the visited set still admits a hop;
        // this guard is the contract's explicit budget terminal rather than a
        // reachable branch. Keeping it in the production path is deliberate:
        // the instrumented chase and the production chase are one loop.
        let bound = *declared_bound
            .get_or_insert_with(|| rust.import_binder_of(importing_file).bindings.len());
        if steps_taken >= bound {
            if let Some(trace) = trace.as_deref_mut() {
                trace.finish(RewriteOutcome::ExceededBudget {
                    explored: steps_taken,
                });
            }
            break;
        }
        steps_taken += 1;
        if let Some(trace) = trace.as_deref_mut() {
            trace.declare_bound(bound);
            trace.record_step(RewriteStep {
                state_key: root.to_string(),
                input: current.clone(),
                output: aliased.clone(),
                rule: ALIAS_SUBSTITUTION_RULE,
            });
        }
        if let Some(package) = resolve_import_alias_exported_module_package_with_progress(
            rust,
            token,
            importing_file,
            &aliased,
            progress,
        )? {
            finish_converged(trace, &aliased);
            return Ok(Some(package));
        }
        if is_rooted_rust_module_path(&aliased) {
            finish_converged(trace, &aliased);
            return Ok(resolve_rust_module_path_with_crate(
                &package,
                &crate_package,
                &aliased,
            ));
        }
        let routed =
            with_unscoped_libraries(rust, importing_file, progress, |routes, unscoped| {
                routes.resolve_module_package_or_unscoped(importing_file, &aliased, unscoped)
            })?;
        if !routed.complete {
            return Err(RustCargoRouteError::Unavailable.into());
        }
        if let Some(package) = routed.value {
            finish_converged(trace, &aliased);
            return Ok(Some(package));
        }
        current = aliased;
    }
    Ok(resolve_rust_module_path_with_crate(
        &package,
        &crate_package,
        &current,
    ))
}

/// The ordered state sequence that closes a cycle: the visited roots from the
/// first occurrence of the repeated root onwards, with that root appended so
/// the sequence's last state is the one it repeats.
fn cycle_witness(visited_order: &[String], repeated: &str) -> Vec<String> {
    let start = visited_order
        .iter()
        .position(|state| state == repeated)
        .unwrap_or(0);
    let mut witness: Vec<String> = visited_order[start..].to_vec();
    witness.push(repeated.to_string());
    witness
}

/// Record convergence on `fixed_point` when the chase is instrumented.
///
/// A chase that returns from inside the loop converged just as much as one
/// that falls through: it reached a specifier the routing resolved, and no
/// further rewrite was applied.
fn finish_converged(trace: Option<&mut RewriteTrace>, fixed_point: &str) {
    if let Some(trace) = trace {
        trace.finish(RewriteOutcome::Converged {
            fixed_point: fixed_point.to_string(),
        });
    }
}

fn resolve_import_alias_exported_module_package_with_progress(
    rust: &dyn RustSource,
    token: QueryToken<'_>,
    importing_file: &ProjectFile,
    aliased_specifier: &str,
    progress: Option<&dyn Fn() -> bool>,
) -> ReferenceContextResult<Option<String>> {
    let package_files = RustPackageFileIndex::new(rust, token, progress);
    match run_module_resolution(
        rust,
        token,
        &package_files,
        ModuleResolutionTask::AliasPackage {
            importing_file: importing_file.clone(),
            module_specifier: aliased_specifier.to_string(),
        },
        progress,
    )? {
        ModuleResolutionValue::Package(package) => Ok(package),
        _ => unreachable!("alias package resolution returns a package result"),
    }
}

/// Resolve one export name after the caller has resolved the module files.
/// split out so callers that resolve every export name of *one* module
/// specifier route the invariant `resolve_module_files` once instead of once
/// per name (#1230 item 4).
#[doc(hidden)]
pub fn canonical_export_fqn_from_files(
    rust: &dyn RustFactSource,
    token: QueryToken<'_>,
    module_files: &[ProjectFile],
    name: &str,
    progress: &dyn Fn() -> bool,
) -> ReferenceContextResult<Option<String>> {
    rust.note_export_name_canonicalization();
    let targets =
        exported_targets_from_files_answer_while(rust, token, module_files, name, progress)?;
    if !targets.complete {
        return Err(RustCargoRouteError::Unavailable.into());
    }
    single_rust_target_fqn(rust, targets.value, progress)
}

fn rust_member_reexport_targets_while(
    rust: &dyn RustSource,
    token: QueryToken<'_>,
    file: &ProjectFile,
    owner_path: &str,
    member_name: &str,
    progress: &dyn Fn() -> bool,
) -> ReferenceContextResult<BTreeSet<(ProjectFile, String)>> {
    let Some(owner_fqn) = resolve_module_package_while(rust, token, file, owner_path, progress)?
    else {
        return Ok(BTreeSet::new());
    };
    let target_fqn = join_rust_fqn(&owner_fqn, member_name);
    let mut targets = BTreeSet::new();
    for candidate in rust.definitions(&target_fqn) {
        reference_context_checkpoint(progress)?;
        targets.insert((
            candidate.source().clone(),
            candidate.identifier().to_string(),
        ));
    }
    Ok(targets)
}

/// Rewrite a leading aliased `use` segment in `module_specifier` to the
/// imported path. `use forc_pkg::{self as pkg}` makes `pkg` (and `pkg::Item`)
/// mean `forc_pkg` (`forc_pkg::Item`), while `use a::b as c` makes `c` mean
/// `a::b`. Every module resolver must first substitute the alias before
/// routing; otherwise the alias root is unknown and draws a false "not
/// indexed" boundary even though the path is in the workspace (issue #1089).
pub fn rust_apply_import_alias(
    rust: &dyn RustSource,
    importing_file: &ProjectFile,
    module_specifier: &str,
) -> Option<String> {
    let (root, rest) = module_specifier
        .split_once("::")
        .map_or((module_specifier, None), |(root, rest)| (root, Some(rest)));
    if root.is_empty() || matches!(root, "crate" | "self" | "super") {
        return None;
    }
    let binder = rust.import_binder_of(importing_file);
    let binding = binder.bindings.get(root)?;
    rewrite_import_alias_binding(root, rest, binding)
}

fn rewrite_import_alias_binding(
    root: &str,
    rest: Option<&str>,
    binding: &ImportBinding,
) -> Option<String> {
    let imported_name = match binding.kind {
        ImportKind::Namespace if binding.imported_name.is_none() => None,
        ImportKind::Named => Some(binding.imported_name.as_deref()?),
        _ => return None,
    };
    let target = binding.module_specifier.as_str();
    // Only a genuine rename (`use path as alias`) where the alias spelling
    // differs from the imported module's own last segment; an ordinary
    // `use a::b` binding names its own last segment and must not be rewritten
    // (that would loop or mis-route).
    let target_last_segment = imported_name.or_else(|| target.rsplit("::").next());
    if target.is_empty() || target == root || target_last_segment == Some(root) {
        return None;
    }
    Some(match (imported_name, rest) {
        (Some(imported_name), Some(rest)) => format!("{target}::{imported_name}::{rest}"),
        (Some(imported_name), None) => format!("{target}::{imported_name}"),
        (None, Some(rest)) => format!("{target}::{rest}"),
        (None, None) => target.to_string(),
    })
}

pub fn resolve_module_files(
    rust: &dyn RustSource,
    token: QueryToken<'_>,
    importing_file: &ProjectFile,
    module_specifier: &str,
) -> ReferenceContextResult<Vec<ProjectFile>> {
    resolve_module_files_with_progress(rust, token, importing_file, module_specifier, None)
}

/// Progress-aware form of [`resolve_module_files`] for bounded consumers.
pub fn resolve_module_files_while(
    rust: &dyn RustSource,
    token: QueryToken<'_>,
    importing_file: &ProjectFile,
    module_specifier: &str,
    progress: &dyn Fn() -> bool,
) -> ReferenceContextResult<Vec<ProjectFile>> {
    resolve_module_files_with_progress(
        rust,
        token,
        importing_file,
        module_specifier,
        Some(progress),
    )
}

fn resolve_module_files_with_progress(
    rust: &dyn RustSource,
    token: QueryToken<'_>,
    importing_file: &ProjectFile,
    module_specifier: &str,
    progress: Option<&dyn Fn() -> bool>,
) -> ReferenceContextResult<Vec<ProjectFile>> {
    let answer = resolve_module_files_answer_with_progress(
        rust,
        token,
        importing_file,
        module_specifier,
        progress,
    )?;
    if !answer.complete {
        return Err(RustCargoRouteError::Unavailable.into());
    }
    Ok(answer.value)
}

fn resolve_module_files_answer_with_progress(
    rust: &dyn RustSource,
    token: QueryToken<'_>,
    importing_file: &ProjectFile,
    module_specifier: &str,
    progress: Option<&dyn Fn() -> bool>,
) -> ReferenceContextResult<RustRoutedAnswer<Vec<ProjectFile>>> {
    let package_files = RustPackageFileIndex::new(rust, token, progress);
    match run_module_resolution(
        rust,
        token,
        &package_files,
        ModuleResolutionTask::Files {
            importing_file: importing_file.clone(),
            module_specifier: module_specifier.to_string(),
        },
        progress,
    )? {
        ModuleResolutionValue::Files(files) => Ok(files),
        _ => unreachable!("module-file resolution returns a file result"),
    }
}

fn resolved_module_files_with_progress(
    rust: &dyn RustSource,
    _token: QueryToken<'_>,
    package_files: &RustPackageFileIndex<'_>,
    importing_file: &ProjectFile,
    resolved_module: &str,
    progress: Option<&dyn Fn() -> bool>,
) -> ReferenceContextResult<RustRoutedAnswer<Vec<ProjectFile>>> {
    route_progress_checkpoint(progress)?;
    // An incomplete listing may omit members. Its files are positives, and the
    // source recorded the route evidence gap when it built the answer.
    let answer = package_files.files_in_package(resolved_module)?;
    let mut files = answer.value;
    // Only units that *are* the module's definition back it. A bodiless
    // `mod svc;` item is a forwarder living in the declaring file, so
    // extending with its source handed every consumer lib.rs alongside the
    // real content file (#1342). An inline `mod svc { ... }` keeps its own
    // file: there the declaring file genuinely is the defining file.
    let declarations =
        rust.declaration_candidates_by_fqn_while(resolved_module, progress.unwrap_or(&|| true))?;
    for code_unit in declarations.value {
        route_progress_checkpoint(progress)?;
        if code_unit.is_module()
            && !is_external_module_declaration(rust, &code_unit)?
            && (code_unit.source() == importing_file
                || is_visible_module_path_while(rust, &code_unit, progress.unwrap_or(&|| true))?)
        {
            files.push(code_unit.source().clone());
        }
    }
    files.sort();
    files.dedup();
    Ok(RustRoutedAnswer {
        value: files,
        complete: answer.complete && declarations.complete,
    })
}

enum ModuleResolutionTask {
    Files {
        importing_file: ProjectFile,
        module_specifier: String,
    },
    ExportedPackage {
        importing_file: ProjectFile,
        module_specifier: String,
    },
    AliasPackage {
        importing_file: ProjectFile,
        module_specifier: String,
    },
    ForwardFqn {
        module_files: Vec<ProjectFile>,
        name: String,
    },
}

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
enum ModuleResolutionTaskKey {
    Files {
        importing_file: ProjectFile,
        module_specifier: String,
    },
    ExportedPackage {
        importing_file: ProjectFile,
        module_specifier: String,
    },
    AliasPackage {
        importing_file: ProjectFile,
        module_specifier: String,
    },
    ForwardFqn {
        module_files: Vec<ProjectFile>,
        name: String,
    },
}

impl ModuleResolutionTask {
    fn key(&self) -> ModuleResolutionTaskKey {
        match self {
            Self::Files {
                importing_file,
                module_specifier,
            } => ModuleResolutionTaskKey::Files {
                importing_file: importing_file.clone(),
                module_specifier: module_specifier.clone(),
            },
            Self::ExportedPackage {
                importing_file,
                module_specifier,
            } => ModuleResolutionTaskKey::ExportedPackage {
                importing_file: importing_file.clone(),
                module_specifier: module_specifier.clone(),
            },
            Self::AliasPackage {
                importing_file,
                module_specifier,
            } => ModuleResolutionTaskKey::AliasPackage {
                importing_file: importing_file.clone(),
                module_specifier: module_specifier.clone(),
            },
            Self::ForwardFqn { module_files, name } => {
                let mut module_files = module_files.clone();
                module_files.sort();
                module_files.dedup();
                ModuleResolutionTaskKey::ForwardFqn {
                    module_files,
                    name: name.clone(),
                }
            }
        }
    }

    fn cycle_value(&self) -> ModuleResolutionValue {
        match self {
            // The active frame will contribute its own results; revisiting it
            // contributes nothing new and does not make the walk incomplete.
            Self::Files { .. } => {
                ModuleResolutionValue::Files(RustRoutedAnswer::complete(Vec::new()))
            }
            Self::ExportedPackage { .. } | Self::AliasPackage { .. } => {
                ModuleResolutionValue::Package(None)
            }
            Self::ForwardFqn { .. } => ModuleResolutionValue::Fqn(None),
        }
    }
}

#[derive(Clone)]
enum ModuleResolutionValue {
    Files(RustRoutedAnswer<Vec<ProjectFile>>),
    Package(Option<String>),
    Fqn(Option<String>),
}

enum ModuleResolutionAction {
    Continue,
    Push(ModuleResolutionTask),
    Complete(ModuleResolutionValue),
}

enum ModuleResolutionFrame {
    Files(ResolveModuleFilesFrame),
    ExportedPackage(ExportedModulePackageFrame),
    AliasPackage(AliasModulePackageFrame),
    ForwardFqn(ForwardModuleFqnFrame),
}

fn run_module_resolution(
    rust: &dyn RustSource,
    token: QueryToken<'_>,
    package_files: &RustPackageFileIndex<'_>,
    task: ModuleResolutionTask,
    progress: Option<&dyn Fn() -> bool>,
) -> ReferenceContextResult<ModuleResolutionValue> {
    let root_key = task.key();
    // These sets describe only this resolver query. The vector stores the
    // active path, so a repeated active key closes a cycle and a completed key
    // reuses its exact value; no workspace-scale state escapes this call.
    let mut active = HashSet::from_iter([root_key.clone()]);
    let mut completed = HashMap::default();
    let mut frames = vec![(root_key.clone(), ModuleResolutionFrame::new(task))];
    loop {
        debug_assert_eq!(frames.len(), active.len());
        let action = frames
            .last_mut()
            .expect("module resolution keeps a root frame until completion")
            .1
            .step(rust, token, package_files, progress)?;
        match action {
            ModuleResolutionAction::Continue => {}
            ModuleResolutionAction::Push(task) => {
                let key = task.key();
                let cached = completed.get(&key).cloned();
                let active_cycle = active.contains(&key);
                debug_assert!(!(cached.is_some() && active_cycle));
                if let Some(value) = cached {
                    route_progress_checkpoint(progress)?;
                    frames
                        .last_mut()
                        .expect("module resolution keeps a parent for every child request")
                        .1
                        .accept(value, rust, token, package_files, progress)?;
                } else if active_cycle {
                    route_progress_checkpoint(progress)?;
                    frames
                        .last_mut()
                        .expect("module resolution keeps a parent for every child request")
                        .1
                        .accept(task.cycle_value(), rust, token, package_files, progress)?;
                } else {
                    assert!(active.insert(key.clone()));
                    frames.push((key, ModuleResolutionFrame::new(task)));
                }
            }
            ModuleResolutionAction::Complete(value) => {
                let (key, _) = frames
                    .pop()
                    .expect("module resolution keeps a root frame until completion");
                assert!(active.remove(&key));
                let Some(parent) = frames.last_mut() else {
                    return Ok(value);
                };
                assert!(completed.insert(key, value.clone()).is_none());
                parent
                    .1
                    .accept(value, rust, token, package_files, progress)?;
            }
        }
    }
}

impl ModuleResolutionFrame {
    fn new(task: ModuleResolutionTask) -> Self {
        match task {
            ModuleResolutionTask::Files {
                importing_file,
                module_specifier,
            } => Self::Files(ResolveModuleFilesFrame {
                importing_file,
                module_specifier,
                stage: FilesStage::Start,
                files: Vec::new(),
                complete: true,
                local_target: false,
            }),
            ModuleResolutionTask::ExportedPackage {
                importing_file,
                module_specifier,
            } => Self::ExportedPackage(ExportedModulePackageFrame {
                importing_file,
                module_specifier,
                stage: PackageStage::Start,
                segments: Vec::new(),
                next_segment: 0,
                files: Vec::new(),
                package: None,
                _guard: None,
            }),
            ModuleResolutionTask::AliasPackage {
                importing_file,
                module_specifier,
            } => Self::AliasPackage(AliasModulePackageFrame {
                importing_file,
                module_specifier,
                stage: AliasPackageStage::Start,
                root: String::new(),
                suffix: Vec::new(),
                next_segment: 0,
                files: Vec::new(),
                package: None,
            }),
            ModuleResolutionTask::ForwardFqn { module_files, name } => {
                Self::ForwardFqn(ForwardModuleFqnFrame {
                    pending: module_files
                        .into_iter()
                        .map(|file| (file, name.clone(), false))
                        .collect(),
                    visited: HashSet::default(),
                    targets: BTreeSet::new(),
                    complete: true,
                    child_requests: Vec::new(),
                    child_results: Vec::new(),
                    awaiting: None,
                })
            }
        }
    }

    fn step(
        &mut self,
        rust: &dyn RustSource,
        token: QueryToken<'_>,
        package_files: &RustPackageFileIndex<'_>,
        progress: Option<&dyn Fn() -> bool>,
    ) -> ReferenceContextResult<ModuleResolutionAction> {
        match self {
            Self::Files(frame) => frame.step(rust, token, package_files, progress),
            Self::ExportedPackage(frame) => frame.step(rust, token, package_files, progress),
            Self::AliasPackage(frame) => frame.step(rust, token, progress),
            Self::ForwardFqn(frame) => frame.step(rust, token, progress),
        }
    }

    fn accept(
        &mut self,
        value: ModuleResolutionValue,
        rust: &dyn RustSource,
        token: QueryToken<'_>,
        package_files: &RustPackageFileIndex<'_>,
        progress: Option<&dyn Fn() -> bool>,
    ) -> ReferenceContextResult<()> {
        match self {
            Self::Files(frame) => frame.accept(value, rust, token, package_files, progress),
            Self::ExportedPackage(frame) => {
                frame.accept(value, rust, token, package_files, progress)
            }
            Self::AliasPackage(frame) => frame.accept(value),
            Self::ForwardFqn(frame) => frame.accept(value),
        }
    }
}

enum FilesStage {
    Start,
    AwaitExport,
    Finalize,
}

struct ResolveModuleFilesFrame {
    importing_file: ProjectFile,
    module_specifier: String,
    stage: FilesStage,
    files: Vec<ProjectFile>,
    complete: bool,
    local_target: bool,
}

impl ResolveModuleFilesFrame {
    fn step(
        &mut self,
        rust: &dyn RustSource,
        token: QueryToken<'_>,
        package_files: &RustPackageFileIndex<'_>,
        progress: Option<&dyn Fn() -> bool>,
    ) -> ReferenceContextResult<ModuleResolutionAction> {
        match self.stage {
            FilesStage::Start => {
                let direct = resolve_module_files_direct_with_progress(
                    rust,
                    token,
                    package_files,
                    &self.importing_file,
                    &self.module_specifier,
                    progress,
                )?;
                self.files = direct.files;
                self.complete = direct.complete;
                self.local_target = direct.local_target;
                if direct.follow_exports && direct.complete {
                    self.stage = FilesStage::AwaitExport;
                    Ok(ModuleResolutionAction::Push(
                        ModuleResolutionTask::ExportedPackage {
                            importing_file: self.importing_file.clone(),
                            module_specifier: self.module_specifier.clone(),
                        },
                    ))
                } else {
                    self.stage = FilesStage::Finalize;
                    Ok(ModuleResolutionAction::Continue)
                }
            }
            FilesStage::AwaitExport => {
                unreachable!("an exported package child must complete before its parent steps")
            }
            FilesStage::Finalize => {
                let answer = disambiguate_local_module_files(
                    rust,
                    &self.importing_file,
                    std::mem::take(&mut self.files),
                    self.local_target,
                    progress,
                )?;
                Ok(ModuleResolutionAction::Complete(
                    ModuleResolutionValue::Files(RustRoutedAnswer {
                        value: answer.value,
                        complete: self.complete && answer.complete,
                    }),
                ))
            }
        }
    }

    fn accept(
        &mut self,
        value: ModuleResolutionValue,
        rust: &dyn RustSource,
        token: QueryToken<'_>,
        package_files: &RustPackageFileIndex<'_>,
        progress: Option<&dyn Fn() -> bool>,
    ) -> ReferenceContextResult<()> {
        assert!(matches!(self.stage, FilesStage::AwaitExport));
        let ModuleResolutionValue::Package(package) = value else {
            unreachable!("module file fallback receives an exported package result")
        };
        if let Some(package) = package {
            let answer = resolved_module_files_with_progress(
                rust,
                token,
                package_files,
                &self.importing_file,
                &package,
                progress,
            )?;
            self.files = answer.value;
            self.complete &= answer.complete;
        }
        self.stage = FilesStage::Finalize;
        Ok(())
    }
}

struct DirectModuleFiles {
    files: Vec<ProjectFile>,
    complete: bool,
    local_target: bool,
    follow_exports: bool,
}

fn resolve_module_files_direct_with_progress(
    rust: &dyn RustSource,
    token: QueryToken<'_>,
    package_files: &RustPackageFileIndex<'_>,
    importing_file: &ProjectFile,
    module_specifier: &str,
    progress: Option<&dyn Fn() -> bool>,
) -> ReferenceContextResult<DirectModuleFiles> {
    route_progress_checkpoint(progress)?;
    rust.note_module_file_resolution();
    let package =
        crate::declarations::rust_package_name_with(rust.crate_naming_caches(), importing_file);
    let crate_package =
        crate::imports::rust_crate_root_package_with(rust.crate_naming_caches(), importing_file);
    let rooted = is_rooted_rust_module_path(module_specifier);
    let declared_local_module = if rooted {
        None
    } else {
        resolve_declared_local_module_package_with_progress(
            rust,
            importing_file,
            module_specifier,
            progress,
        )?
    };
    let local_target = rooted || declared_local_module.is_some();
    let Some(resolved_module) = (if rooted {
        resolve_rust_module_path_with_crate(&package, &crate_package, module_specifier)
    } else if let Some(module) = declared_local_module {
        Some(module)
    } else {
        resolve_module_package_traced_with_progress(
            rust,
            token,
            importing_file,
            module_specifier,
            None,
            progress,
        )?
    }) else {
        return Ok(DirectModuleFiles {
            files: rust_module_files_from_path(
                rust,
                rust.crate_naming_caches(),
                importing_file,
                module_specifier,
            ),
            complete: true,
            local_target: false,
            follow_exports: false,
        });
    };

    let answer = resolved_module_files_with_progress(
        rust,
        token,
        package_files,
        importing_file,
        &resolved_module,
        progress,
    )?;
    let mut files = answer.value;
    let mut complete = answer.complete;
    if !rooted && files.is_empty() {
        let root = with_unscoped_libraries(rust, importing_file, progress, |routes, unscoped| {
            routes.resolve_crate_root_file_or_unscoped(importing_file, module_specifier, unscoped)
        })?;
        complete &= root.complete;
        if let Some(root_file) = root.value {
            // An incomplete listing does not disprove a named root.
            let member = package_files.contains(&root_file)?;
            complete &= member.complete;
            if member.value || !member.complete {
                files.push(root_file);
            }
        }
    }
    files.extend(rust_module_files_from_path(
        rust,
        rust.crate_naming_caches(),
        importing_file,
        module_specifier,
    ));
    files.sort();
    files.dedup();
    let follow_exports = files.is_empty();
    Ok(DirectModuleFiles {
        files,
        complete,
        local_target,
        follow_exports,
    })
}

fn disambiguate_local_module_files(
    rust: &dyn RustSource,
    importing_file: &ProjectFile,
    files: Vec<ProjectFile>,
    local_target: bool,
    progress: Option<&dyn Fn() -> bool>,
) -> ReferenceContextResult<RustRoutedAnswer<Vec<ProjectFile>>> {
    if !local_target || files.len() <= 1 {
        return Ok(RustRoutedAnswer::complete(files));
    }
    let routes = rust.file_routes(importing_file, progress)?;
    let mut shared = Vec::new();
    let mut unknown = Vec::new();
    for candidate in files {
        route_progress_checkpoint(progress)?;
        let candidate_routes = rust.file_routes(&candidate, progress)?;
        match routes.target_relation(importing_file, &candidate_routes, &candidate) {
            RustCargoTargetRelation::Shared => shared.push(candidate),
            RustCargoTargetRelation::Unknown => unknown.push(candidate),
            RustCargoTargetRelation::Disjoint => {}
        }
    }
    let complete = unknown.is_empty();
    Ok(RustRoutedAnswer {
        value: if shared.is_empty() { unknown } else { shared },
        complete,
    })
}

enum PackageStage {
    Start,
    Walk,
    AwaitFqn,
    Done(Option<String>),
}

struct ExportedModulePackageFrame {
    importing_file: ProjectFile,
    module_specifier: String,
    stage: PackageStage,
    segments: Vec<String>,
    next_segment: usize,
    files: Vec<ProjectFile>,
    package: Option<String>,
    _guard: Option<ExportedModuleWalkGuard>,
}

impl ExportedModulePackageFrame {
    fn step(
        &mut self,
        rust: &dyn RustSource,
        _token: QueryToken<'_>,
        _package_files: &RustPackageFileIndex<'_>,
        progress: Option<&dyn Fn() -> bool>,
    ) -> ReferenceContextResult<ModuleResolutionAction> {
        match std::mem::replace(&mut self.stage, PackageStage::AwaitFqn) {
            PackageStage::Start => {
                route_progress_checkpoint(progress)?;
                let segments = parse_symbol_path(Language::Rust, &self.module_specifier);
                let Some((root, nested)) = segments.split_first() else {
                    self.stage = PackageStage::Done(None);
                    return Ok(ModuleResolutionAction::Continue);
                };
                if nested.is_empty() || matches!(root.as_str(), "self" | "super") {
                    self.stage = PackageStage::Done(None);
                    return Ok(ModuleResolutionAction::Continue);
                }
                self.files = if root == "crate" {
                    let routes = rust.file_routes(&self.importing_file, progress)?;
                    if !routes.is_complete() {
                        return Err(RustCargoRouteError::Unavailable.into());
                    }
                    let mut roots = routes.target_roots(&self.importing_file);
                    if roots.is_empty()
                        && rust.is_analyzed(&self.importing_file)
                        && crate::declarations::rust_package_name_with(
                            rust.crate_naming_caches(),
                            &self.importing_file,
                        ) == crate::imports::rust_crate_root_package_with(
                            rust.crate_naming_caches(),
                            &self.importing_file,
                        )
                    {
                        roots.push(self.importing_file.clone());
                    }
                    roots
                } else {
                    let root_answer = with_unscoped_libraries(
                        rust,
                        &self.importing_file,
                        progress,
                        |routes, unscoped| {
                            routes.resolve_crate_root_file_or_unscoped(
                                &self.importing_file,
                                root,
                                unscoped,
                            )
                        },
                    )?;
                    if !root_answer.complete {
                        return Err(RustCargoRouteError::Unavailable.into());
                    }
                    let Some(root_file) = root_answer.value else {
                        self.stage = PackageStage::Done(None);
                        return Ok(ModuleResolutionAction::Continue);
                    };
                    vec![root_file]
                };
                self.files.retain(|file| rust.is_analyzed(file));
                self.files.sort();
                self.files.dedup();
                self._guard =
                    ExportedModuleWalkGuard::enter(&self.importing_file, &self.module_specifier);
                if self._guard.is_none() {
                    self.stage = PackageStage::Done(None);
                } else {
                    self.segments = nested.to_vec();
                    self.stage = PackageStage::Walk;
                }
                Ok(ModuleResolutionAction::Continue)
            }
            PackageStage::Walk => {
                if self.next_segment == self.segments.len() {
                    self.stage = PackageStage::Done(self.package.take());
                    return Ok(ModuleResolutionAction::Continue);
                }
                route_progress_checkpoint(progress)?;
                let name = self.segments[self.next_segment].clone();
                self.next_segment += 1;
                self.stage = PackageStage::AwaitFqn;
                Ok(ModuleResolutionAction::Push(
                    ModuleResolutionTask::ForwardFqn {
                        module_files: self.files.clone(),
                        name,
                    },
                ))
            }
            PackageStage::AwaitFqn => {
                unreachable!("an exported module FQN child must complete before its parent steps")
            }
            PackageStage::Done(package) => Ok(ModuleResolutionAction::Complete(
                ModuleResolutionValue::Package(package),
            )),
        }
    }

    fn accept(
        &mut self,
        value: ModuleResolutionValue,
        rust: &dyn RustSource,
        token: QueryToken<'_>,
        package_files: &RustPackageFileIndex<'_>,
        progress: Option<&dyn Fn() -> bool>,
    ) -> ReferenceContextResult<()> {
        assert!(matches!(self.stage, PackageStage::AwaitFqn));
        let ModuleResolutionValue::Fqn(resolved) = value else {
            unreachable!("exported package walk receives a module FQN")
        };
        let Some(resolved) = resolved else {
            self.stage = PackageStage::Done(None);
            return Ok(());
        };
        let answer = resolved_module_files_with_progress(
            rust,
            token,
            package_files,
            &self.importing_file,
            &resolved,
            progress,
        )?;
        self.files = answer.value;
        if !answer.complete {
            return Err(RustCargoRouteError::Unavailable.into());
        }
        if self.files.is_empty() {
            self.stage = PackageStage::Done(None);
        } else {
            self.package = Some(resolved);
            self.stage = PackageStage::Walk;
        }
        Ok(())
    }
}

enum AliasPackageStage {
    Start,
    RootFiles,
    AwaitRootFiles,
    Walk,
    AwaitFqn,
    TargetFiles(String),
    AwaitTargetFiles,
    Done(Option<String>),
}

struct AliasModulePackageFrame {
    importing_file: ProjectFile,
    module_specifier: String,
    stage: AliasPackageStage,
    root: String,
    suffix: Vec<String>,
    next_segment: usize,
    files: Vec<ProjectFile>,
    package: Option<String>,
}

impl AliasModulePackageFrame {
    fn step(
        &mut self,
        rust: &dyn RustSource,
        _token: QueryToken<'_>,
        progress: Option<&dyn Fn() -> bool>,
    ) -> ReferenceContextResult<ModuleResolutionAction> {
        match &self.stage {
            AliasPackageStage::Start => {
                route_progress_checkpoint(progress)?;
                let segments = parse_symbol_path(Language::Rust, &self.module_specifier);
                let Some((root, suffix)) = segments.split_first() else {
                    self.stage = AliasPackageStage::Done(None);
                    return Ok(ModuleResolutionAction::Continue);
                };
                if suffix.is_empty()
                    || rust_apply_import_alias(rust, &self.importing_file, root).is_some()
                {
                    self.stage = AliasPackageStage::Done(None);
                } else {
                    self.root = root.clone();
                    self.suffix = suffix.to_vec();
                    self.stage = AliasPackageStage::RootFiles;
                }
                Ok(ModuleResolutionAction::Continue)
            }
            AliasPackageStage::RootFiles => {
                self.stage = AliasPackageStage::AwaitRootFiles;
                Ok(ModuleResolutionAction::Push(ModuleResolutionTask::Files {
                    importing_file: self.importing_file.clone(),
                    module_specifier: self.root.clone(),
                }))
            }
            AliasPackageStage::AwaitRootFiles => {
                unreachable!("alias root files must complete before the parent steps")
            }
            AliasPackageStage::Walk => {
                if self.next_segment == self.suffix.len() {
                    self.stage = AliasPackageStage::Done(self.package.take());
                    return Ok(ModuleResolutionAction::Continue);
                }
                route_progress_checkpoint(progress)?;
                let name = self.suffix[self.next_segment].clone();
                self.next_segment += 1;
                self.stage = AliasPackageStage::AwaitFqn;
                Ok(ModuleResolutionAction::Push(
                    ModuleResolutionTask::ForwardFqn {
                        module_files: self.files.clone(),
                        name,
                    },
                ))
            }
            AliasPackageStage::AwaitFqn => {
                unreachable!("alias module FQN must complete before the parent steps")
            }
            AliasPackageStage::TargetFiles(target) => {
                let target = target.clone();
                self.stage = AliasPackageStage::AwaitTargetFiles;
                Ok(ModuleResolutionAction::Push(ModuleResolutionTask::Files {
                    importing_file: self.importing_file.clone(),
                    module_specifier: target,
                }))
            }
            AliasPackageStage::AwaitTargetFiles => {
                unreachable!("alias target files must complete before the parent steps")
            }
            AliasPackageStage::Done(package) => Ok(ModuleResolutionAction::Complete(
                ModuleResolutionValue::Package(package.clone()),
            )),
        }
    }

    fn accept(&mut self, value: ModuleResolutionValue) -> ReferenceContextResult<()> {
        match self.stage {
            AliasPackageStage::AwaitRootFiles => {
                let ModuleResolutionValue::Files(files) = value else {
                    unreachable!("alias root lookup returns files")
                };
                if !files.complete {
                    return Err(RustCargoRouteError::Unavailable.into());
                }
                if files.value.is_empty() {
                    self.stage = AliasPackageStage::Done(None);
                } else {
                    self.files = files.value;
                    self.stage = AliasPackageStage::Walk;
                }
            }
            AliasPackageStage::AwaitFqn => {
                let ModuleResolutionValue::Fqn(package) = value else {
                    unreachable!("alias path walk returns an FQN")
                };
                if let Some(package) = package {
                    self.package = Some(package.clone());
                    self.stage = AliasPackageStage::TargetFiles(package);
                } else {
                    self.stage = AliasPackageStage::Done(None);
                }
            }
            AliasPackageStage::AwaitTargetFiles => {
                let ModuleResolutionValue::Files(files) = value else {
                    unreachable!("alias target lookup returns files")
                };
                if !files.complete {
                    return Err(RustCargoRouteError::Unavailable.into());
                }
                if files.value.is_empty() {
                    self.stage = AliasPackageStage::Done(None);
                } else {
                    self.files = files.value;
                    self.stage = AliasPackageStage::Walk;
                }
            }
            _ => unreachable!("alias package child returned while no child was pending"),
        }
        Ok(())
    }
}

struct ForwardModuleFqnFrame {
    pending: Vec<(ProjectFile, String, bool)>,
    visited: HashSet<(ProjectFile, String, bool)>,
    targets: BTreeSet<String>,
    complete: bool,
    child_requests: Vec<(ProjectFile, String, String)>,
    child_results: Vec<(Vec<ProjectFile>, String, bool)>,
    awaiting: Option<(String, bool)>,
}

impl ForwardModuleFqnFrame {
    fn step(
        &mut self,
        rust: &dyn RustSource,
        _token: QueryToken<'_>,
        progress: Option<&dyn Fn() -> bool>,
    ) -> ReferenceContextResult<ModuleResolutionAction> {
        if let Some((importing_file, module_specifier, target_name)) = self.child_requests.pop() {
            self.awaiting = Some((target_name, true));
            return Ok(ModuleResolutionAction::Push(ModuleResolutionTask::Files {
                importing_file,
                module_specifier,
            }));
        }
        for (files, name, reached_through_reexport) in self.child_results.drain(..) {
            self.pending.extend(
                files
                    .into_iter()
                    .map(|file| (file, name.clone(), reached_through_reexport)),
            );
        }
        let Some((file, name, reached_through_reexport)) = self.pending.pop() else {
            if !self.complete {
                return Err(RustCargoRouteError::Unavailable.into());
            }
            let fqn = (self.complete && self.targets.len() == 1).then(|| {
                self.targets
                    .iter()
                    .next()
                    .expect("one target exists")
                    .clone()
            });
            return Ok(ModuleResolutionAction::Complete(
                ModuleResolutionValue::Fqn(fqn),
            ));
        };
        route_progress_checkpoint(progress)?;
        if !self
            .visited
            .insert((file.clone(), name.clone(), reached_through_reexport))
        {
            return Ok(ModuleResolutionAction::Continue);
        }
        let export_index = match progress {
            Some(progress) => rust.export_index_of_while(&file, progress)?,
            None => rust.export_index_of(&file)?,
        };
        match export_index.exports_by_name.get(&name) {
            Some(ExportEntry::Local { local_name }) => {
                let answer = rust.declaration_candidates_by_fqn_while(
                    &format!(
                        "{}.{}",
                        crate::declarations::rust_package_name_with(
                            rust.crate_naming_caches(),
                            &file
                        ),
                        local_name
                    ),
                    progress.unwrap_or(&|| true),
                )?;
                self.complete &= answer.complete;
                self.targets.extend(
                    answer
                        .value
                        .into_iter()
                        .filter(|unit| unit.is_module())
                        .map(|unit| unit.fq_name()),
                );
            }
            Some(ExportEntry::ReexportedNamed {
                module_specifier,
                imported_name,
            }) => self.child_requests.push((
                file.clone(),
                module_specifier.clone(),
                imported_name.clone(),
            )),
            Some(ExportEntry::Default { .. } | ExportEntry::ReexportedModule { .. }) => {}
            None if reached_through_reexport => {
                let answer = rust.declaration_candidates_by_fqn_while(
                    &format!(
                        "{}.{}",
                        crate::declarations::rust_package_name_with(
                            rust.crate_naming_caches(),
                            &file
                        ),
                        name
                    ),
                    progress.unwrap_or(&|| true),
                )?;
                self.complete &= answer.complete;
                self.targets.extend(
                    answer
                        .value
                        .into_iter()
                        .filter(|unit| unit.is_module())
                        .map(|unit| unit.fq_name()),
                );
            }
            None => {}
        }
        for ReexportStar { module_specifier } in &export_index.reexport_stars {
            self.child_requests
                .push((file.clone(), module_specifier.clone(), name.clone()));
        }
        self.child_requests.reverse();
        Ok(ModuleResolutionAction::Continue)
    }

    fn accept(&mut self, value: ModuleResolutionValue) -> ReferenceContextResult<()> {
        let awaiting = self
            .awaiting
            .take()
            .expect("forward module child result has a request");
        let ModuleResolutionValue::Files(files) = value else {
            unreachable!("forward module walk child lookup returns files")
        };
        self.complete &= files.complete;
        self.child_results
            .push((files.value, awaiting.0, awaiting.1));
        Ok(())
    }
}

/// Follow a crate-root or dependency-crate module path through public facade
/// exports. The crate-root helper above is retained for the explicit `crate::`
/// path used by local module resolution; this variant also admits a routed
/// dependency root such as `facade::api`.
fn resolve_exported_module_package(
    rust: &dyn RustSource,
    token: QueryToken<'_>,
    importing_file: &ProjectFile,
    module_specifier: &str,
    progress: Option<&dyn Fn() -> bool>,
) -> ReferenceContextResult<Option<String>> {
    let package_files = RustPackageFileIndex::new(rust, token, progress);
    match run_module_resolution(
        rust,
        token,
        &package_files,
        ModuleResolutionTask::ExportedPackage {
            importing_file: importing_file.clone(),
            module_specifier: module_specifier.to_string(),
        },
        progress,
    )? {
        ModuleResolutionValue::Package(package) => Ok(package),
        _ => unreachable!("exported-module resolution returns a package result"),
    }
}

/// Resolve an item below a module path whose public spelling reaches the
/// module through one or more structured facade re-exports. The final module
/// package is physical, so its export index no longer carries the fact that
/// the path entered through a glob. Use the item's own public declaration as
/// the terminal proof; a private intermediary module is precisely what the
/// facade walk is permitted to hide.
fn resolve_exported_module_item_fqn(
    rust: &dyn RustSource,
    token: QueryToken<'_>,
    importing_file: &ProjectFile,
    module_specifier: &str,
    item_name: &str,
    progress: Option<&dyn Fn() -> bool>,
) -> ReferenceContextResult<Option<String>> {
    let Some(module_package) =
        resolve_exported_module_package(rust, token, importing_file, module_specifier, progress)?
    else {
        return Ok(None);
    };
    let target_fqn = join_rust_fqn(&module_package, item_name);
    let mut targets = BTreeSet::new();
    let declarations =
        rust.declaration_candidates_by_fqn_while(&target_fqn, progress.unwrap_or(&|| true))?;
    if !declarations.complete {
        return Err(RustCargoRouteError::Unavailable.into());
    }
    for unit in declarations.value {
        route_progress_checkpoint(progress)?;
        if unit.identifier() == item_name && is_rust_export_visible_declaration(rust, &unit)? {
            targets.insert(unit.fq_name());
        }
    }
    Ok((targets.len() == 1)
        .then(|| targets.into_iter().next())
        .flatten())
}

thread_local! {
    /// The (importing file, module specifier) pairs whose crate-root export
    /// walk is in progress on this thread. The iterative resolver keeps one
    /// active walk per frame stack, and walks run on rayon workers in parallel.
    static EXPORTED_MODULE_WALKS: RefCell<HashSet<(ProjectFile, String)>> =
        RefCell::new(HashSet::default());
}

/// Marks one crate-root export walk as active until its resolver frame drops.
/// [`ExportedModuleWalkGuard::enter`] answers `None` when the same walk is
/// already running, which is the cycle.
struct ExportedModuleWalkGuard {
    key: (ProjectFile, String),
}

impl ExportedModuleWalkGuard {
    fn enter(importing_file: &ProjectFile, module_specifier: &str) -> Option<Self> {
        let key = (importing_file.clone(), module_specifier.to_string());
        EXPORTED_MODULE_WALKS
            .with(|walks| walks.borrow_mut().insert(key.clone()))
            .then_some(Self { key })
    }
}

impl Drop for ExportedModuleWalkGuard {
    fn drop(&mut self) {
        EXPORTED_MODULE_WALKS.with(|walks| {
            let removed = walks.borrow_mut().remove(&self.key);
            debug_assert!(removed, "an entered export walk must still be recorded");
        });
    }
}

/// Re-spell one rooted module prefix under a Cargo target's shared kind root.
/// The private target spelling wins whenever it has a physical file or an
/// inline declaration in the importing file. The shared spelling must be
/// backed by a file Cargo classifies as shared; unknown and disjoint roots are
/// never admitted here.
fn resolve_target_kind_root_module_with_progress(
    rust: &dyn RustSource,
    token: QueryToken<'_>,
    importing_file: &ProjectFile,
    resolved: &str,
    progress: Option<&dyn Fn() -> bool>,
) -> ReferenceContextResult<Option<String>> {
    route_progress_checkpoint(progress)?;
    let files = RustPackageFileIndex::new(rust, token, progress);
    let routes = rust.file_routes(importing_file, progress)?;
    let private_files = files.files_in_package(resolved)?;
    if !private_files.value.is_empty() {
        return Ok(None);
    }
    // The private spelling wins whenever it has a file. A partial listing does
    // not show that it has none, so the shared spelling is not admitted.
    if !private_files.complete {
        return Err(RustCargoRouteError::Unavailable.into());
    }
    let mut has_inline_module = false;
    let mut declares_external_module = false;
    let declarations =
        rust.declaration_candidates_by_fqn_while(resolved, progress.unwrap_or(&|| true))?;
    if !declarations.complete {
        return Err(RustCargoRouteError::Unavailable.into());
    }
    for unit in declarations.value {
        route_progress_checkpoint(progress)?;
        if !unit.is_module() || unit.source() != importing_file {
            continue;
        }
        if is_external_module_declaration(rust, &unit)? {
            declares_external_module = true;
        } else {
            has_inline_module = true;
        }
    }
    if has_inline_module {
        return Ok(None);
    }
    if !declares_external_module {
        return Ok(None);
    }
    let Some(alternative) = crate::imports::rust_target_kind_root_alternative_with(
        rust.crate_naming_caches(),
        importing_file,
        resolved,
    ) else {
        return Ok(None);
    };
    let mut has_shared_file = false;
    let shared_files = files.files_in_package(&alternative)?;
    if !shared_files.complete {
        return Err(RustCargoRouteError::Unavailable.into());
    }
    for candidate in shared_files.value {
        route_progress_checkpoint(progress)?;
        let candidate_routes = rust.file_routes(&candidate, progress)?;
        if routes.target_relation(importing_file, &candidate_routes, &candidate)
            == RustCargoTargetRelation::Shared
        {
            has_shared_file = true;
            break;
        }
    }
    Ok(has_shared_file.then_some(alternative))
}

pub fn exact_member(
    index: &dyn CodeUnitIndex,
    source_file: &ProjectFile,
    owner_name: &str,
    member_name: &str,
    _instance_receiver: bool,
) -> Option<CodeUnit> {
    index
        .declarations(source_file)
        .into_iter()
        .find(|code_unit| {
            code_unit.identifier() == member_name
                && index
                    .parent_of(code_unit)
                    .map(|parent| parent.identifier() == owner_name)
                    .unwrap_or(false)
        })
}

pub fn rust_usage_candidate_files(
    rust: &dyn RustSource,
    export_names: HashSet<String>,
    target: &CodeUnit,
) -> HashSet<ProjectFile> {
    let owner_source = rust
        .parent_of(target)
        .map(|owner| owner.source().clone())
        .unwrap_or_else(|| target.source().clone());
    let member_name = target.identifier().to_string();

    let project = rust.project();
    rust.referencing_files_of(&owner_source)
        .into_iter()
        .filter(|file| {
            project.read_source(file).ok().is_some_and(|source| {
                export_names.iter().any(|name| source.contains(name))
                    || source.contains(&member_name)
            })
        })
        .collect()
}

fn rust_hierarchy_types_by_occurrence(
    facts: &RustHierarchySourceFacts,
) -> HashMap<SourceOccurrenceId, &RustTypeSourceFact> {
    let mut types = HashMap::default();
    for ty in &facts.types {
        assert!(
            types.insert(ty.occurrence, ty).is_none(),
            "one source occurrence cannot own two Rust type facts"
        );
    }
    types
}

/// The files that hold an `impl` of one trait.
///
/// Every member-level walk across a trait used to read `get_analyzed_files()`
/// and resolve each impl it found, which is a whole-workspace pass per
/// question. The trait-implementation rows already name the blobs, so the walk
/// reads those and applies the same filter to a strictly smaller set: every
/// file the old pass would have kept is still here, because a file with no
/// bound impl of the trait contributed nothing to the answer.
///
/// One blob can be mounted at more than one path, so each blob contributes
/// every path it is mounted at.
///
/// `spellings` is every name the trait can be written as in an impl header:
/// its own name and each alias that a `use ... as` import or re-export
/// introduces. Impls the relation could not bind, and impls whose subject has
/// no nominal path (`impl Trait for u16`), are found only by those spellings,
/// so a renamed import must be in the set for its impls to be nominated.
///
/// The impl rows come from the proof read, so a row the selected build does
/// not prove never nominates a file. See
/// [`RustFactSource::rust_trait_impl_rows_proof`].
#[doc(hidden)]
pub fn impl_files_of_trait_proof(
    rust: &dyn RustFactSource,
    trait_owner: &CodeUnit,
    spellings: &SpellingSet,
) -> Result<RustProofAnswer<Vec<ProjectFile>>, RustCargoRouteError> {
    impl_files_of_trait_proof_while(rust, trait_owner, spellings, &|| true)
}

/// [`impl_files_of_trait_proof`] under a request's cancellation, checked
/// between the rows and spellings it materialises.
#[doc(hidden)]
pub fn impl_files_of_trait_proof_while(
    rust: &dyn RustFactSource,
    trait_owner: &CodeUnit,
    spellings: &SpellingSet,
    keep_going: &dyn Fn() -> bool,
) -> Result<RustProofAnswer<Vec<ProjectFile>>, RustCargoRouteError> {
    // A trait-applicability question: no header is read and no operation is
    // opened. The caller bails on a partial census, so the files are the
    // names' own nomination.
    let completion = std::cell::RefCell::new(RustProofCompletion::Complete);
    let value = impl_files_and_bound_impls_of_trait(
        rust,
        trait_owner,
        &spellings.names,
        keep_going,
        &mut MountMemo::default(),
        &|placed| {
            let answer = rust.rust_trait_impl_rows_proof(placed)?;
            completion.borrow_mut().merge(answer.completion);
            Ok(answer.value)
        },
    )?
    .0;
    Ok(RustProofAnswer {
        value,
        completion: completion.into_inner(),
    })
}

/// The files holding impls of a trait, and the impls its rows bind, as
/// `(file, source impl declaration)`.
type ImplFilesAndBoundImpls = (Vec<ProjectFile>, HashSet<(ProjectFile, u32)>);

/// The impl files of a trait together with the impls the crate rows bind to
/// the trait, as `(file, source impl declaration)`. A bound impl already
/// states this trait, so its header needs no read.
///
/// `impl_rows` is the read the caller routes this nomination through, a proof
/// read or a navigation read: which rows nominate a file is the caller's
/// question, and the walk over them is the same either way.
fn impl_files_and_bound_impls_of_trait(
    rust: &dyn RustFactSource,
    trait_owner: &CodeUnit,
    spellings: &[String],
    keep_going: &dyn Fn() -> bool,
    mounts: &mut MountMemo,
    impl_rows: &dyn Fn(
        &RustPlacedDeclaration,
    ) -> Result<Vec<RustTraitImplRow>, RustCargoRouteError>,
) -> Result<ImplFilesAndBoundImpls, RustCargoRouteError> {
    debug_assert!(
        spellings
            .iter()
            .any(|spelling| spelling == trait_owner.identifier()),
        "the spelling set {spellings:?} includes the trait's own name {}",
        trait_owner.identifier()
    );
    let live = rust.live_blobs();
    let mut files = Vec::new();
    let mut bound = HashSet::default();

    // The trait's source can contain impls whose self type has no indexed
    // nominal identity, so no trait-impl row names that file. It is still a
    // bounded source candidate and the caller resolves each impl structurally.
    if live.oid_for_path(trait_owner.source()).is_some() {
        files.push(trait_owner.source().clone());
    }

    // Impls the relation bound: found by the trait's own placed declaration.
    // A multi-mounted trait file has one row set for its several placements,
    // so no row says which mount an impl binds: the rows still nominate the
    // impl files, but no impl is bound and each header is read natively.
    let rows_are_placed = !mounts.is_multi_mounted(rust, trait_owner.source());
    if let Some(blob) = live.oid_for_path(trait_owner.source()) {
        let facts = rust.canonical_rust_hierarchy_source_facts(trait_owner.source(), keep_going)?;
        let rel_path = brokk_bifrost_core::path_utils::rel_path_string(trait_owner.source());
        for (declaration, unit) in &facts.declaration_units {
            if unit != trait_owner.physical_unit() {
                continue;
            }
            let placed = RustPlacedDeclaration {
                rel_path: rel_path.clone(),
                blob,
                declaration: declaration.get(),
            };
            for row in impl_rows(&placed)? {
                nomination_checkpoint(keep_going)?;
                let Some(file) = live_file_at(rust, row.impl_blob, &row.impl_rel_path) else {
                    continue;
                };
                if let Some(impl_declaration) = row.impl_declaration
                    && rows_are_placed
                {
                    bound.insert((file.clone(), impl_declaration));
                }
                files.push(file);
            }
        }
    }

    // Impls the relation could not bind: found by the name they wrote. These
    // have no declaration to be sought by, which is the whole reason their
    // spelling is a row. Handing their files to the same walk lets its own
    // resolver decide them, instead of the caller refusing the question
    // because a spelling somewhere failed.
    // The same rows also hold impls whose subject has no nominal path: they
    // persist in the structural impl family and are found by spelling too.
    for spelling in spellings {
        nomination_checkpoint(keep_going)?;
        for unresolved in rust.rust_unresolved_trait_impl_files(spelling)? {
            nomination_checkpoint(keep_going)?;
            files.extend(live_file_at(
                rust,
                unresolved.impl_blob,
                &unresolved.impl_rel_path,
            ));
        }
    }

    files.extend(macro_impl_files_of_trait(rust, spellings, keep_going)?);
    files.sort();
    files.dedup();
    Ok((files, bound))
}

/// The nomination's cancellation check, between rows and between spellings.
fn nomination_checkpoint(keep_going: &dyn Fn() -> bool) -> Result<(), RustCargoRouteError> {
    if keep_going() {
        Ok(())
    } else {
        Err(RustCargoRouteError::Cancelled)
    }
}

/// The files that could hold an impl of one trait inside a macro's token tree.
///
/// Such an `impl` is not an item until the macro is replayed, so no producer
/// fact and no row describes it. It still decides enumerability -- a macro that
/// can contribute an implementation means the trait's implementations are not
/// exhaustively known -- so the files that could hold one have to be offered
/// to the walk. Each visible spelling and the macro bit nominate files whose
/// invocations could name the trait.
pub(crate) fn macro_impl_files_of_trait(
    rust: &dyn RustFactSource,
    spellings: &[String],
    keep_going: &dyn Fn() -> bool,
) -> Result<Vec<ProjectFile>, RustCargoRouteError> {
    let live = rust.live_blobs();
    let mut files = Vec::new();
    for spelling in spellings {
        nomination_checkpoint(keep_going)?;
        for (blob, context) in rust.rust_identifier_occurrence_blobs(spelling)? {
            nomination_checkpoint(keep_going)?;
            if context & RUST_OCCURRENCE_MACRO != 0 {
                files.extend(live.paths_for_oid(blob));
            }
        }
    }
    Ok(files)
}

/// Positive members and source impls whose members lack declaration identities.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RustTraitMemberImplementations {
    pub implementations: Vec<CodeUnit>,
    pub gaps: Vec<RustImplMemberIdentityGap>,
    pub header_gaps: Vec<RustImplHeaderGap>,
    pub completion: RustProofCompletion,
    /// Set when the spelling census was partial: the scan read only the names
    /// it had, claims no exclusion for any other impl, and this is the one gap
    /// that says so.
    pub census: Option<CensusGap>,
}

pub const IMPL_MEMBER_WITHOUT_DECLARATION_IDENTITY: &str =
    "impl member without declaration identity";

/// An impl whose trait header is written as one of the trait's spellings and
/// whose trait the native read could not prove. It may implement the trait, so
/// the family is not exhaustively known.
pub const IMPL_TRAIT_HEADER_NOT_PROVED: &str = "impl trait header not proved";

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct RustImplHeaderGap {
    pub file: ProjectFile,
    pub start_byte: usize,
    pub end_byte: usize,
    pub cause: RustImplHeaderOpen,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RustImplMemberIdentityGap {
    pub file: ProjectFile,
    pub start_byte: usize,
    pub end_byte: usize,
}

/// The workspace members that implement `trait_member`, read through the
/// request's `headers` context: its cancellation and its one selected
/// operation serve every file. `admits` is the request's file scope, applied
/// before a file is read.
pub fn rust_trait_member_implementations<'a>(
    rust: &dyn RustFactSource,
    headers: &mut dyn HierarchyReadContext<'a>,
    trait_member: &CodeUnit,
    trait_spellings: &dyn Fn(&CodeUnit) -> Result<SpellingSet, RustCargoRouteError>,
    admits: &dyn Fn(&ProjectFile) -> bool,
) -> ReferenceContextResult<Option<RustTraitMemberImplementations>> {
    let completion = std::cell::RefCell::new(RustProofCompletion::Complete);
    let mut result = rust_trait_member_implementations_walk(
        rust,
        headers,
        trait_member,
        trait_spellings,
        admits,
        &|placed| {
            let answer = rust.rust_trait_impl_rows_proof(placed)?;
            completion.borrow_mut().merge(answer.completion);
            Ok(answer.value)
        },
        &|header, owner| header.implements(owner),
    )?;
    if let Some(found) = &mut result {
        found.completion = completion.into_inner();
    }
    Ok(result)
}

/// Find source implementations, including candidates from inactive placements.
pub fn rust_trait_member_implementations_navigation<'a>(
    rust: &dyn RustFactSource,
    headers: &mut dyn HierarchyReadContext<'a>,
    trait_member: &CodeUnit,
    trait_spellings: &dyn Fn(&CodeUnit) -> Result<SpellingSet, RustCargoRouteError>,
    admits: &dyn Fn(&ProjectFile) -> bool,
) -> ReferenceContextResult<Option<RustTraitMemberImplementations>> {
    rust_trait_member_implementations_walk(
        rust,
        headers,
        trait_member,
        trait_spellings,
        admits,
        &|placed| rust.rust_trait_impl_rows_navigation(placed),
        &|header, owner| header.navigation_implements(owner),
    )
}

fn rust_trait_member_implementations_walk<'a>(
    rust: &dyn RustFactSource,
    headers: &mut dyn HierarchyReadContext<'a>,
    trait_member: &CodeUnit,
    trait_spellings: &dyn Fn(&CodeUnit) -> Result<SpellingSet, RustCargoRouteError>,
    admits: &dyn Fn(&ProjectFile) -> bool,
    rows: &dyn Fn(&RustPlacedDeclaration) -> Result<Vec<RustTraitImplRow>, RustCargoRouteError>,
    project: &dyn Fn(&RustImplTraitHeader, &CodeUnit) -> Implements,
) -> ReferenceContextResult<Option<RustTraitMemberImplementations>> {
    let keep_going = headers.keep_going();
    let Some(trait_owner) = rust.parent_of(trait_member) else {
        return Ok(None);
    };
    if !is_trait_owner(rust, &trait_owner)? {
        return Ok(None);
    }
    let Some(member_kind) = rust_trait_member_kind(rust, trait_member)? else {
        return Ok(None);
    };
    let member_name = trait_member.identifier();

    let mut implementations = Vec::new();
    let mut gaps = Vec::new();
    // The gaps in the order they were found, and the set that dedups them.
    let mut header_gaps = Vec::new();
    let mut header_gap_set = HashSet::default();
    let mut seen = HashSet::default();
    // A partial census keeps the names it read (the trait's own name is always
    // among them) and claims no exclusion; cancellation is an error.
    let set = trait_spellings(&trait_owner)?;
    let census = set.gap();
    let mut spellings = set.names;
    if !spellings
        .iter()
        .any(|spelling| spelling == trait_owner.identifier())
    {
        spellings.push(trait_owner.identifier().to_owned());
    }
    let mut mounts = MountMemo::default();
    let (files, bound) = impl_files_and_bound_impls_of_trait(
        rust,
        &trait_owner,
        &spellings,
        keep_going,
        &mut mounts,
        rows,
    )?;
    for file in files {
        reference_context_checkpoint(keep_going)?;
        // The request's scope is applied before anything of the file is read:
        // an excluded file contributes no fact read, no header read and no gap.
        if !admits(&file) {
            continue;
        }
        let facts = rust.canonical_rust_hierarchy_source_facts(&file, keep_going)?;
        let contexts = RustSourceContextIndex::new(facts.as_ref(), keep_going)?;
        let types = rust_hierarchy_types_by_occurrence(facts.as_ref());
        let mut declarations: HashMap<SourceDeclarationId, Vec<&CodeUnit>> = HashMap::default();
        for (declaration, unit) in &facts.declaration_units {
            declarations.entry(*declaration).or_default().push(unit);
        }

        // The rows already bind some impls to this trait, unless a row cannot
        // be trusted: a multi-mounted file's row carries one placement's unit
        // and a cfg-conditional impl's row cannot say which world binds it.
        // Every other impl is read natively only if it is spelled as the
        // trait (or has no nominal spelling); any other spelling cannot be
        // this trait's impl and is excluded before the read.
        let multi_mounted = mounts.is_multi_mounted(rust, &file);
        let bound_here: Vec<_> = facts
            .items
            .impls
            .iter()
            .filter(|fact| bound.contains(&(file.clone(), fact.declaration.get())))
            .map(|fact| fact.declaration)
            .collect();
        let conditional = if multi_mounted {
            bound_here.iter().copied().collect()
        } else {
            headers.cfg_conditional(&file, facts.as_ref(), &bound_here)?
        };
        let is_bound = |impl_fact: &RustImplSourceFact| {
            !multi_mounted
                && bound.contains(&(file.clone(), impl_fact.declaration.get()))
                && !conditional.contains(&impl_fact.declaration)
        };
        let spelling_set: HashSet<&str> = spellings.iter().map(String::as_str).collect();
        let mut residual = Vec::new();
        for impl_fact in &facts.items.impls {
            reference_context_checkpoint(keep_going)?;
            let Some(trait_occurrence) = impl_fact.trait_type else {
                continue;
            };
            if impl_fact.negation.is_none()
                && !is_bound(impl_fact)
                && source_type_identifier(types[&trait_occurrence])
                    .is_none_or(|name| spelling_set.contains(name))
                && contexts.is_primary(facts.as_ref(), impl_fact.context)?
            {
                residual.push(impl_fact.declaration);
            }
        }
        let read = headers.read(&file, facts.as_ref(), &residual)?;
        assert_eq!(read.len(), residual.len(), "one header answer per impl");
        let answers: HashMap<_, _> = residual.into_iter().zip(read).collect();

        for impl_fact in &facts.items.impls {
            if !contexts.is_primary(facts.as_ref(), impl_fact.context)?
                || impl_fact.negation.is_some()
            {
                continue;
            }
            if impl_fact.trait_type.is_none() {
                continue;
            }
            if !is_bound(impl_fact) {
                // Not read: spelled as another trait, so not this one's impl.
                let Some(header) = answers.get(&impl_fact.declaration) else {
                    continue;
                };
                match project(header, &trait_owner) {
                    Implements::Proved => {}
                    // Proved another trait or an external one: not this
                    // trait's impl, and no gap.
                    Implements::Excluded => continue,
                    // Unproved, and spelled as the trait: it may be this
                    // trait's impl, so the family is not exhaustively known.
                    Implements::Gap(gap) => {
                        let (start_byte, end_byte) =
                            facts.declaration_spans[impl_fact.declaration.index()];
                        let gap = RustImplHeaderGap {
                            file: file.clone(),
                            start_byte,
                            end_byte,
                            cause: gap.cause,
                        };
                        if header_gap_set.insert(gap.clone()) {
                            header_gaps.push(gap);
                        }
                        continue;
                    }
                }
            }
            let expected_syntax_kind = match member_kind {
                RustTraitMemberKind::AssociatedType => "type_item",
                RustTraitMemberKind::Method => "function_item",
            };
            for child in &impl_fact.body_children {
                if child.syntax_kind != expected_syntax_kind {
                    continue;
                }
                let Some(candidates) = child.declaration.and_then(|d| declarations.get(&d)) else {
                    if !child.declaration.is_some_and(|declaration| {
                        facts
                            .lexical_identifiers
                            .iter()
                            .any(|(id, identifier)| *id == declaration && identifier == member_name)
                    }) {
                        continue;
                    }
                    let (start_byte, end_byte) =
                        facts.declaration_spans[impl_fact.declaration.index()];
                    let gap = RustImplMemberIdentityGap {
                        file: file.clone(),
                        start_byte,
                        end_byte,
                    };
                    if !gaps.contains(&gap) {
                        gaps.push(gap);
                    }
                    continue;
                };
                for candidate in candidates {
                    if candidate.identifier() != member_name
                        || !rust_code_unit_kind_matches(candidate, member_kind)
                    {
                        continue;
                    }
                    let candidate = (**candidate).clone();
                    if seen.insert(candidate.clone()) {
                        implementations.push(candidate);
                    }
                }
            }
        }
    }
    Ok(Some(RustTraitMemberImplementations {
        implementations,
        gaps,
        header_gaps,
        census,
        completion: RustProofCompletion::Complete,
    }))
}

fn any_canonical_declaration_property(
    rust: &dyn RustSource,
    code_unit: &CodeUnit,
    predicate: impl FnMut(&RustDeclarationPropertyFact) -> bool,
) -> Result<bool, RustCargoRouteError> {
    let properties = rust.declaration_source_properties(code_unit.source(), &|| true)?;
    let rows = properties
        .get(&code_unit.physical_declaration_key())
        .ok_or(RustCargoRouteError::Unavailable)?;
    Ok(rows.iter().any(predicate))
}

pub fn is_rust_trait_declaration(
    rust: &dyn RustSource,
    code_unit: &CodeUnit,
) -> Result<bool, RustCargoRouteError> {
    any_canonical_declaration_property(rust, code_unit, |property| {
        property.kind == RustDeclarationKind::Trait
    })
}

pub fn is_rust_trait_impl_member_declaration(
    rust: &dyn RustSource,
    code_unit: &CodeUnit,
) -> Result<bool, RustCargoRouteError> {
    any_canonical_declaration_property(rust, code_unit, |property| property.trait_impl_member)
}

pub fn is_rust_struct_declaration(
    rust: &dyn RustSource,
    code_unit: &CodeUnit,
) -> Result<bool, RustCargoRouteError> {
    any_canonical_declaration_property(rust, code_unit, |property| {
        property.kind == RustDeclarationKind::Struct
    })
}

/// Whether any source alternative supplies a tuple or unit value constructor.
/// Access constraints remain on the canonical constructor properties; missing
/// declaration publication is an error, not evidence that no constructor exists.
pub fn has_rust_value_constructor(
    rust: &dyn RustSource,
    code_unit: &CodeUnit,
) -> Result<bool, RustCargoRouteError> {
    any_canonical_declaration_property(rust, code_unit, |property| {
        property.value_constructor.is_some()
    })
}

pub fn is_rust_enum_declaration(
    rust: &dyn RustSource,
    code_unit: &CodeUnit,
) -> Result<bool, RustCargoRouteError> {
    any_canonical_declaration_property(rust, code_unit, |property| {
        property.kind == RustDeclarationKind::Enum
    })
}

pub fn is_rust_union_declaration(
    rust: &dyn RustSource,
    code_unit: &CodeUnit,
) -> Result<bool, RustCargoRouteError> {
    any_canonical_declaration_property(rust, code_unit, |property| {
        property.kind == RustDeclarationKind::Union
    })
}

pub fn is_rust_enum_variant_declaration(
    rust: &dyn RustSource,
    code_unit: &CodeUnit,
) -> Result<bool, RustCargoRouteError> {
    any_canonical_declaration_property(rust, code_unit, |property| {
        property.kind == RustDeclarationKind::EnumVariant
    })
}

pub fn is_rust_const_or_static_declaration(
    rust: &dyn RustSource,
    code_unit: &CodeUnit,
) -> Result<bool, RustCargoRouteError> {
    any_canonical_declaration_property(rust, code_unit, |property| {
        matches!(
            property.kind,
            RustDeclarationKind::Const | RustDeclarationKind::Static
        )
    })
}

pub fn is_rust_type_alias_declaration(
    rust: &dyn RustSource,
    code_unit: &CodeUnit,
) -> Result<bool, RustCargoRouteError> {
    any_canonical_declaration_property(rust, code_unit, |property| {
        property.kind == RustDeclarationKind::TypeAlias
    })
}

pub fn is_rust_type_member_declaration(
    rust: &dyn RustSource,
    code_unit: &CodeUnit,
) -> Result<bool, RustCargoRouteError> {
    any_canonical_declaration_property(rust, code_unit, |property| {
        property.has_impl_or_trait_ancestor && rust_declaration_kind_is_type_member(&property.kind)
    })
}

fn rust_declaration_kind_is_type_member(kind: &RustDeclarationKind) -> bool {
    matches!(
        kind,
        RustDeclarationKind::TypeAlias | RustDeclarationKind::AssociatedType
    )
}

pub fn is_rust_free_function_declaration(
    rust: &dyn RustSource,
    code_unit: &CodeUnit,
) -> Result<bool, RustCargoRouteError> {
    any_canonical_declaration_property(rust, code_unit, |property| {
        property.kind == RustDeclarationKind::Function && !property.has_impl_or_trait_ancestor
    })
}

pub fn is_rust_module_value_declaration(
    rust: &dyn RustSource,
    code_unit: &CodeUnit,
) -> Result<bool, RustCargoRouteError> {
    any_canonical_declaration_property(rust, code_unit, |property| {
        matches!(
            property.kind,
            RustDeclarationKind::Const | RustDeclarationKind::Static
        ) && matches!(
            property.nearest_declaration_boundary,
            RustDeclarationBoundary::ModuleOrFile | RustDeclarationBoundary::LocalBlockOrFunction
        )
    })
}

pub fn is_rust_macro_export_declaration(
    rust: &dyn RustSource,
    code_unit: &CodeUnit,
) -> Result<bool, RustCargoRouteError> {
    if !code_unit.is_macro() {
        return Ok(false);
    }
    any_canonical_declaration_property(rust, code_unit, |property| {
        property.kind == RustDeclarationKind::Macro && property.macro_exported
    })
}

pub fn is_rust_public_like_declaration(
    rust: &dyn RustSource,
    code_unit: &CodeUnit,
) -> Result<bool, RustCargoRouteError> {
    let properties = rust.declaration_source_properties(code_unit.source(), &|| true)?;
    let rows = properties
        .get(&code_unit.physical_declaration_key())
        .ok_or(RustCargoRouteError::Unavailable)?;
    Ok(rows
        .iter()
        .any(|property| property.visibility != RustVisibility::Private))
}

/// Whether any source alternative has public, crate, or crate-rooted restricted
/// visibility. Unlike `is_rust_public_like_declaration`, this excludes `pub(self)`
/// and `pub(super)`. Missing source facts are unavailable, never private.
pub fn is_rust_export_visible_declaration(
    rust: &dyn RustSource,
    code_unit: &CodeUnit,
) -> Result<bool, RustCargoRouteError> {
    let properties = rust.declaration_source_properties(code_unit.source(), &|| true)?;
    let rows = properties
        .get(&code_unit.physical_declaration_key())
        .ok_or(RustCargoRouteError::Unavailable)?;
    declaration_properties_are_export_visible(rows, &|| true).map_err(Into::into)
}

fn is_module_export_candidate_while(
    rust: &dyn RustSource,
    file: &ProjectFile,
    code_unit: &CodeUnit,
    export_visible: &HashSet<CodeUnit>,
    external_visibility: &mut HashMap<CodeUnit, bool>,
    progress: &dyn Fn() -> bool,
) -> ReferenceContextResult<bool> {
    reference_context_checkpoint(progress)?;
    if !export_visible.contains(code_unit) {
        return Ok(false);
    }
    walk_export_module_ancestors(
        rust,
        code_unit.clone(),
        progress,
        |_| {
            reference_context_checkpoint(progress)?;
            Ok(true)
        },
        |parent| {
            let parent_is_export_visible = if parent.source() == file {
                export_visible.contains(parent)
            } else if let Some(visible) = external_visibility.get(parent) {
                *visible
            } else {
                let properties =
                    declaration_source_properties_while(rust, parent.source(), progress)?;
                let rows = properties
                    .get(&parent.physical_declaration_key())
                    .ok_or(RustCargoRouteError::Unavailable)?;
                let visible = declaration_properties_are_export_visible(rows, progress)?;
                external_visibility.insert(parent.clone(), visible);
                visible
            };
            Ok(parent.is_module() && parent_is_export_visible)
        },
    )
}

enum RustExportParent {
    Parent(CodeUnit),
    Root,
    Ambiguous,
}

fn rust_export_parent_while(
    rust: &dyn RustSource,
    code_unit: &CodeUnit,
    progress: &dyn Fn() -> bool,
) -> ReferenceContextResult<RustExportParent> {
    reference_context_checkpoint(progress)?;
    if let Some(parent) = rust.structural_parent_of(code_unit) {
        return Ok(RustExportParent::Parent(parent));
    }
    let Some(owner_fq_name) = default_parent_fq_name(code_unit) else {
        return Ok(RustExportParent::Root);
    };
    let answer = rust.declaration_candidates_by_fqn_while(&owner_fq_name, progress)?;
    if !answer.complete {
        return Err(RustCargoRouteError::Unavailable.into());
    }
    let mut candidates = answer.value;
    if candidates.is_empty() {
        return Ok(RustExportParent::Root);
    }
    reference_context_checkpoint(progress)?;
    let routes = rust.file_routes(code_unit.source(), Some(progress))?;
    let mut candidate_routes = HashMap::default();
    for candidate in &candidates {
        reference_context_checkpoint(progress)?;
        if !candidate_routes.contains_key(candidate.source()) {
            candidate_routes.insert(
                candidate.source().clone(),
                rust.file_routes(candidate.source(), Some(progress))?,
            );
        }
    }
    if let Some(local) = routes.candidates_in_same_target_root(
        code_unit.source(),
        candidates.clone(),
        &candidate_routes,
    ) {
        candidates = local;
    }
    candidates.sort();
    candidates.dedup();
    Ok(match candidates.as_slice() {
        [] => RustExportParent::Root,
        [parent] => RustExportParent::Parent(parent.clone()),
        _ => RustExportParent::Ambiguous,
    })
}

fn is_visible_module_path_while(
    rust: &dyn RustSource,
    code_unit: &CodeUnit,
    progress: &dyn Fn() -> bool,
) -> ReferenceContextResult<bool> {
    walk_export_module_ancestors(
        rust,
        code_unit.clone(),
        progress,
        |current| {
            reference_context_checkpoint(progress)?;
            if !current.is_module() {
                return Ok(false);
            }
            let properties = declaration_source_properties_while(rust, current.source(), progress)?;
            let rows = properties
                .get(&current.physical_declaration_key())
                .ok_or(RustCargoRouteError::Unavailable)?;
            declaration_properties_are_export_visible(rows, progress)
        },
        |_| Ok(true),
    )
}

fn walk_export_module_ancestors(
    rust: &dyn RustSource,
    mut current: CodeUnit,
    progress: &dyn Fn() -> bool,
    mut visible_current: impl FnMut(&CodeUnit) -> ReferenceContextResult<bool>,
    mut accept_parent: impl FnMut(&CodeUnit) -> ReferenceContextResult<bool>,
) -> ReferenceContextResult<bool> {
    loop {
        if !visible_current(&current)? {
            return Ok(false);
        }
        current = match rust_export_parent_while(rust, &current, progress)? {
            RustExportParent::Parent(parent) if accept_parent(&parent)? => parent,
            RustExportParent::Parent(_) | RustExportParent::Ambiguous => return Ok(false),
            RustExportParent::Root => return Ok(true),
        };
    }
}

/// Whether this module unit is a bodiless `mod x;` item, which forwards to a
/// definition in another file rather than being one.
///
/// Reads the canonical declaration property rather than reparsing syntax:
/// `resolve_module_files` asks this per resolution, and the property cache
/// keeps that path bounded.
pub fn is_external_module_declaration(
    rust: &dyn RustSource,
    code_unit: &CodeUnit,
) -> Result<bool, RustCargoRouteError> {
    if !code_unit.is_module() {
        return Ok(false);
    }
    any_canonical_declaration_property(rust, code_unit, |property| {
        property.kind == RustDeclarationKind::ExternalModule
    })
}

/// Inspect the syntax node for a declaration, including an item written inside
/// one or more item-position macro invocations.
///
/// The ordinary Rust tree parses a macro argument as a token tree. The
/// declaration collector reparses item-shaped arguments and stores their exact
/// source ranges, so metadata readers must repeat that structured reparse. Each
/// loop reparses a smaller enclosing token tree. This keeps nested item macros
/// stack safe and preserves the original byte offsets.
pub fn inspect_rust_named_declaration_node<T>(
    index: &dyn CodeUnitIndex,
    code_unit: &CodeUnit,
    root: Node<'_>,
    source: &str,
    inspect: impl for<'tree> Fn(Node<'tree>, &str) -> T,
) -> Option<T> {
    let range = index.ranges(code_unit).into_iter().next()?;
    inspect_rust_named_declaration_node_at_range(code_unit, root, source, range, &|| true, &inspect)
        .flatten()
}

fn inspect_rust_named_declaration_node_at_range<T>(
    code_unit: &CodeUnit,
    root: Node<'_>,
    source: &str,
    range: Range,
    keep_going: &impl Fn() -> bool,
    inspect: &impl for<'tree> Fn(Node<'tree>, &str) -> T,
) -> Option<Option<T>> {
    if let Some(node) = rust_named_declaration_node_at_range(code_unit, root, source, range) {
        return Some(Some(inspect(node, source)));
    }

    let Some(mut region) =
        enclosing_macro_token_tree_interior(root, range.start_byte, range.end_byte)
    else {
        return Some(None);
    };
    loop {
        if !keep_going() {
            return None;
        }
        let Some(tree) = crate::lexical_scope::parse_rust_region_tree(source, region.0, region.1)
        else {
            return Some(None);
        };
        let reparsed_root = tree.root_node();
        if let Some(node) =
            rust_named_declaration_node_at_range(code_unit, reparsed_root, source, range)
        {
            return Some(Some(inspect(node, source)));
        }
        let Some(next) =
            enclosing_macro_token_tree_interior(reparsed_root, range.start_byte, range.end_byte)
        else {
            return Some(None);
        };
        if next == region {
            return Some(None);
        }
        region = next;
    }
}

fn enclosing_macro_token_tree_interior(
    root: Node<'_>,
    start_byte: usize,
    end_byte: usize,
) -> Option<(usize, usize)> {
    let mut node = root.descendant_for_byte_range(start_byte, end_byte)?;
    loop {
        if node.kind() == "macro_invocation" {
            let arguments = crate::declarations::rust_macro_invocation_arguments(node)?;
            let open = arguments.child(0)?;
            let close = arguments.child(arguments.child_count().checked_sub(1)?)?;
            if matches!(open.kind(), "(" | "[" | "{")
                && matches!(close.kind(), ")" | "]" | "}")
                && open.end_byte() <= start_byte
                && end_byte <= close.start_byte()
            {
                return Some((open.end_byte(), close.start_byte()));
            }
        }
        node = node.parent()?;
    }
}

fn rust_named_declaration_node_at_range<'tree>(
    code_unit: &CodeUnit,
    root: Node<'tree>,
    source: &str,
    range: Range,
) -> Option<Node<'tree>> {
    let mut node = root.descendant_for_byte_range(range.start_byte, range.end_byte)?;
    loop {
        if node
            .child_by_field_name("name")
            .is_some_and(|name| rust_declaration_name_matches(name, source, code_unit.identifier()))
        {
            return Some(node);
        }
        node = node.parent()?;
    }
}

fn rust_declaration_name_matches(name: Node<'_>, source: &str, identifier: &str) -> bool {
    rust_node_text(name, source).trim() == identifier
}

/// The visibility constraints on the value constructor introduced by a tuple
/// or unit struct. Named-field structs are constructed in the type namespace
/// and therefore return `None`.
///
/// Extract only the value-constructor constraints beyond the declaration's
/// own visibility. The declaration producer stores that visibility separately,
/// so canonical property rows do not duplicate it as the first vector entry.
pub fn rust_value_constructor_properties(
    node: Node<'_>,
    source: &str,
) -> Option<RustValueConstructorProperties> {
    if node.kind() != "struct_item" {
        return None;
    }

    let mut field_visibilities = Vec::new();
    match node.child_by_field_name("body") {
        None => {}
        Some(body) if body.kind() == "ordered_field_declaration_list" => {
            for (_, visibility) in crate::syntax::rust_positional_fields(body) {
                field_visibilities.push(
                    visibility
                        .map(|node| rust_visibility_modifier(node, source))
                        .unwrap_or(RustVisibility::Private),
                );
            }
        }
        Some(_) => return None,
    }

    Some(RustValueConstructorProperties {
        field_visibilities,
        non_exhaustive: rust_item_has_attribute(node, source, "non_exhaustive"),
    })
}

fn rust_visibility_modifier(node: Node<'_>, source: &str) -> RustVisibility {
    crate::imports::rust_visibility_from_modifier(node, source)
}

#[derive(Clone, Copy)]
enum RustTraitMemberKind {
    AssociatedType,
    Method,
}

fn rust_trait_member_kind(
    rust: &dyn RustFactSource,
    trait_member: &CodeUnit,
) -> Result<Option<RustTraitMemberKind>, RustCargoRouteError> {
    if trait_member.is_function() {
        return Ok(Some(RustTraitMemberKind::Method));
    }
    if (trait_member.is_field() || trait_member.is_class())
        && any_canonical_declaration_property(rust, trait_member, |property| {
            rust_declaration_kind_is_type_member(&property.kind)
        })?
    {
        return Ok(Some(RustTraitMemberKind::AssociatedType));
    }
    Ok(None)
}

fn rust_code_unit_kind_matches(code_unit: &CodeUnit, member_kind: RustTraitMemberKind) -> bool {
    match member_kind {
        RustTraitMemberKind::AssociatedType => code_unit.is_class(),
        RustTraitMemberKind::Method => code_unit.is_function(),
    }
}

/// The files that can back the module at `relative_module`, relative to
/// `file`'s own directory: `name.rs`, `name/mod.rs`, and the two `src/`-rooted
/// forms a crate root uses.
pub fn rust_module_files_at(
    file: &ProjectFile,
    relative_module: &Path,
    exists: impl Fn(&ProjectFile) -> bool,
) -> Vec<ProjectFile> {
    let mut files = Vec::new();
    for rel_path in [
        relative_module.with_extension("rs"),
        relative_module.join("mod.rs"),
        Path::new("src").join(relative_module).with_extension("rs"),
        Path::new("src").join(relative_module).join("mod.rs"),
    ] {
        let candidate = file.with_rel_path(rel_path);
        if exists(&candidate) {
            files.push(candidate);
        }
    }
    files
}

pub fn rust_module_files_from_path(
    rust: &dyn RustSource,
    caches: &crate_naming::RustCrateNamingCaches,
    file: &ProjectFile,
    module_specifier: &str,
) -> Vec<ProjectFile> {
    let Some(relative_module) = rust_relative_module_path(caches, file, module_specifier) else {
        return Vec::new();
    };
    rust_module_files_at(file, &relative_module, |candidate| {
        rust.workspace_file_exists(candidate)
    })
}

/// The relative module path that `segments` name from `file`. A leading crate
/// name is recognized through the owner's manifest source, `caches`.
pub fn rust_relative_module_segments(
    caches: &crate_naming::RustCrateNamingCaches,
    file: &ProjectFile,
    segments: &[String],
) -> Option<PathBuf> {
    let (first, rest) = segments.split_first()?;
    let append = |base: &mut PathBuf, parts: &[String]| {
        for part in parts {
            base.push(part);
        }
    };
    let mut module = match first.as_str() {
        "crate" | "self" => {
            let mut path = PathBuf::new();
            append(&mut path, rest);
            path
        }
        "super" => {
            let mut path = file
                .parent()
                .parent()
                .unwrap_or(Path::new(""))
                .to_path_buf();
            let mut index = 0;
            while rest.get(index).is_some_and(|part| part == "super") {
                path.pop();
                index += 1;
            }
            append(&mut path, &rest[index..]);
            path
        }
        crate_name
            if Some(crate_name)
                == crate_naming::rust_file_crate_name_with(caches, file).as_deref() =>
        {
            let mut path = PathBuf::new();
            append(&mut path, rest);
            path
        }
        _ => {
            let parent = file.rel_path().parent().unwrap_or(Path::new(""));
            let stem = file.rel_path().file_stem()?.to_str()?;
            let mut path = if matches!(stem, "lib" | "main" | "mod") {
                parent.to_path_buf()
            } else {
                parent.join(stem)
            };
            append(&mut path, segments);
            path
        }
    };
    (!module.as_os_str().is_empty()).then_some(std::mem::take(&mut module))
}

pub fn rust_relative_module_path(
    caches: &crate_naming::RustCrateNamingCaches,
    file: &ProjectFile,
    module_specifier: &str,
) -> Option<PathBuf> {
    let module = module_specifier
        .strip_prefix("crate::")
        .or_else(|| module_specifier.strip_prefix("self::"))
        .map(PathBuf::from)
        .or_else(|| {
            module_specifier
                .strip_prefix("super::")
                .map(|rest| file.parent().parent().unwrap_or(Path::new("")).join(rest))
        })
        .or_else(|| {
            let (crate_name, rest) = module_specifier.split_once("::")?;
            (Some(crate_name) == crate_naming::rust_file_crate_name_with(caches, file).as_deref())
                .then(|| rest.into())
        })
        .or_else(|| {
            let relative = PathBuf::from(module_specifier);
            if relative.as_os_str().is_empty() {
                return None;
            }
            let parent = file.rel_path().parent().unwrap_or(Path::new(""));
            let stem = file.rel_path().file_stem()?.to_str()?;
            let module_root = if matches!(stem, "lib" | "main" | "mod") {
                parent.to_path_buf()
            } else {
                parent.join(stem)
            };
            Some(module_root.join(relative))
        })?;
    Some(module.to_string_lossy().replace("::", "/").into())
}

pub fn resolve_direct_import_files(
    package_files: &RustPackageFileIndex<'_>,
    importing_file: &ProjectFile,
    segments: &[String],
) -> Result<RustRoutedAnswer<Vec<ProjectFile>>, RustCargoRouteError> {
    // Standalone entry without a RustSource owner.
    let caches = crate::crate_naming::RustCrateNamingCaches::new(
        &brokk_bifrost_core::retention_budget::RetentionBudget::retain_nothing(),
    );
    resolve_direct_import_files_with(&caches, package_files, importing_file, segments)
}

/// The files that the longest resolvable prefix of an import path names. The
/// files are positives. The answer is incomplete when a package question that
/// decided the result was: an empty prefix whose listing is incomplete is not
/// shown to be empty, so the search stops there instead of settling on a
/// shorter prefix.
pub fn resolve_direct_import_files_with(
    caches: &crate_naming::RustCrateNamingCaches,
    package_files: &RustPackageFileIndex<'_>,
    importing_file: &ProjectFile,
    segments: &[String],
) -> Result<RustRoutedAnswer<Vec<ProjectFile>>, RustCargoRouteError> {
    let package = crate::declarations::rust_package_name_with(caches, importing_file);
    let crate_package = crate::imports::rust_crate_root_package_with(caches, importing_file);

    for end in (1..=segments.len()).rev() {
        let prefix = &segments[..end];
        let module_specifier = prefix.join("::");
        let rooted = is_rooted_rust_module_path(&module_specifier);
        let mut complete = true;
        let resolved_modules = if rooted {
            resolve_rust_module_path_with_crate(&package, &crate_package, &module_specifier)
                .into_iter()
                .collect::<Vec<_>>()
        } else {
            let (root, nested) = prefix
                .split_first()
                .expect("a prefix has at least one segment");
            let crate_packages = package_files.crate_packages(root)?;
            complete &= crate_packages.complete;
            if !crate_packages.value.is_empty() {
                let suffix = nested.join(".");
                crate_packages
                    .value
                    .iter()
                    .map(|package| {
                        if suffix.is_empty() {
                            package.clone()
                        } else {
                            format!("{package}.{suffix}")
                        }
                    })
                    .collect()
            } else if complete {
                resolve_rust_module_path_with_crate(&package, &crate_package, &module_specifier)
                    .into_iter()
                    .collect()
            } else {
                // Not a crate name is a negative; a partial answer leaves the
                // prefix unknown, and the path arithmetic below would name a
                // module the crate-name route may have shadowed.
                Vec::new()
            }
        };
        let mut files = Vec::new();
        for module in resolved_modules {
            let in_package = package_files.files_in_package(&module)?;
            complete &= in_package.complete;
            files.extend(in_package.value);
        }
        if !files.is_empty() {
            return Ok(RustRoutedAnswer {
                value: files,
                complete,
            });
        }
        if !complete {
            return Ok(RustRoutedAnswer {
                value: files,
                complete,
            });
        }
    }

    Ok(RustRoutedAnswer::complete(Vec::new()))
}

#[cfg(test)]
mod proof_completion_tests {
    use super::{
        RustGeneratedSurfaceReason as Reason, RustProofCause as Cause,
        RustProofCompletion as Completion,
    };

    #[test]
    fn independent_open_causes_are_unique_and_deterministic() {
        let missing = Cause::GeneratedSurface(Reason::MissingProperty);
        let generated = Cause::GeneratedSurface(Reason::GeneratedSurface);
        let open = |first| Completion::Open {
            first,
            rest: Vec::new(),
        };
        let mut left = open(missing.clone());
        left.merge(open(generated.clone()));
        left.merge(open(missing.clone()));
        let mut right = open(generated);
        right.merge(open(missing));
        assert_eq!(left, right);
        assert!(matches!(left, Completion::Open { rest, .. } if rest.len() == 1));
    }
}

#[cfg(test)]
mod fact_source_coverage_guard {
    // Every set-membership read needs wrapper recording or a documented enclosing
    // recompute-verified lookup. Other methods name their content/capability cover.
    const COVERAGE: &[(&str, &str)] = &[
        (
            "selected_standard_macro_identity",
            "(b) Forward selected identity: records the invoking File plus RustFileUnits and every selected dependency-closure RustUnitInputs derivation through the borrowed usage read frame. Syntax-only shadow answers depend on the recorded File. Rootless reason refinement uses the recorded forward file_routes owner. No reverse importer enumeration.",
        ),
        (
            "capture_walk_completion",
            "(b) Completion capture only: it records no input read of its own and creates no read owner; the walk entry that wraps it retains the named reads.",
        ),
        (
            "capture_leaf_completion",
            "(b) The leaf form of capture_walk_completion: a Closed leaf returns no receipt, an Open one the same typed-cause receipt. No read owner is created.",
        ),
        (
            "replay_route_failure",
            "(b) Replays original request-local typed failure causes through completion routing; reads no workspace input and creates no cache owner.",
        ),
        (
            "walk_completion_is_current",
            "(b) Exact live-reader validation of a receipt's binding; reads nothing from the workspace.",
        ),
        (
            "local_glob_name_absence",
            "(a) RustLocalGlobNameAbsence: the selected-closure bridge records the question receipt and replays it after the operation frame is restored. Callers certify primitive and standard-macro shadow absence.",
        ),
        (
            "external_macro_dependency",
            "(b) Test-support measurement only: returns a descriptive input set, not a verified receipt; no production proof or memo can consume it.",
        ),
        (
            "selected_dependency_package",
            "(b) Forwards RustAnalyzer::selected_dependency_package (rust-analysis mod.rs): reads go through the RustFileUnits derivation demand under the selected Rust route inventory, whose receipts record them. Callers: the shared standard_macro_identity qualified-root shadowing helper and the logging dependency proof; an error makes identity Unknown.",
        ),
        (
            "selected_declares_non_standard_dependency",
            "(b) Forwards RustAnalyzer::selected_declares_non_standard_dependency (rust-analysis mod.rs): reads go through RustFileUnits, RustUnitDependencyIdentities, and RustUnitRoutes derivation demands under the selected Rust route inventory, whose receipts record them. Callers: rust_standard_macro_root_is_shadowed_in_scopes and unenumerated_macro_use_extern_crates; an error fails closed as Unavailable.",
        ),
        (
            "read_capability",
            "(b) Recorder capability, no workspace-set answer.",
        ),
        (
            "record_import_binding_inputs",
            "(a) Records the selected File key and its naming inputs before a projected forward edge question, including empty results and hits on decoded import rows.",
        ),
        (
            "rust_usage_facts_of_blob",
            "(b) Content-addressed facts of a given blob, no workspace-set enumeration.",
        ),
        (
            "rust_import_target_blobs",
            "(b) usage_queries.rs:544 candidate selection; Usages / Importers recomputation (analysis read_verification.rs:1687,1724).",
        ),
        (
            "rust_parent_import_target_blobs",
            "(b) Ancestor-relative candidate selection in usage_queries.rs. Usages / Importers recomputation covers the verified bindings, as for rust_import_target_blobs.",
        ),
        (
            "rust_module_import_candidate_aliases",
            "(a) RustModuleImportCandidateInventory records and replays selected alias spellings together with candidate blobs.",
        ),
        (
            "rust_module_import_candidate_blobs",
            "(a) RustModuleImportCandidateInventory, M:2366; shared reader store/rust_inventory.rs:131.",
        ),
        (
            "rust_export_blobs",
            "(b) No production caller found by repository-wide name search; trait and implementation only.",
        ),
        (
            "rust_traits_implemented_by_proof",
            "(a) RustTraitsImplementedByInventory: wrapper records the subject placed-declaration question; shared selected bound endpoint reader reverses trait/subject endpoint roles, uses topology/context completeness readiness, and owned replay verifies the same digest. Sole caller rust_direct_ancestors_answer.",
        ),
        (
            "rust_types_implementing_proof",
            "(b) Derived from rust_trait_impl_rows_proof's recorded RustBoundTraitImplInventory rows. Sole production caller rust_direct_descendants -> RustAnalyzer hierarchy provider -> MultiAnalyzer complete_workspace_descendants; records Descendants at multi_analyzer.rs:1405, recomputed at read_verification.rs:1708.",
        ),
        (
            "rust_trait_impl_rows_navigation",
            "(a) RustBoundTraitImplInventory: shared selected-summary reader records the placed trait question and sorted bound rows at this wrapper. Navigation caller: impl_files_and_bound_impls_of_trait (rust_trait_member_implementations), where a row-bound impl of a single-mounted file needs no header read.",
        ),
        (
            "rust_trait_impl_rows_proof",
            "(a) Wraps rust_trait_impl_rows_navigation, so it records the same RustBoundTraitImplInventory question and replays the same digest. Proof callers: TraitImplPlan (family walk, owner selection) and impl_files_of_trait_proof (trait applicability).",
        ),
        (
            "rust_traits_of_impl_proof",
            "(b) Sole production caller row_trait_of_impl_member -> owning_trait_of_member -> rust_member_family_of; ProcedureDispatch boundary traced below.",
        ),
        (
            "rust_item_macro_decisions",
            "(b) Per-file facts, not candidate workspace enumeration; used by member-family dispatch.",
        ),
        (
            "rust_macro_expansion_blobs",
            "RustMacroExpansionInventory recorded at wrapper; selected-live per-name replay",
        ),
        (
            "rust_trait_impl_spellings",
            "(b) TraitImplPlan serves member-family and owner-selection; its bound-impl inventory records impl blob identities, which detect changed bound impl spellings. Member-family dispatch also has the ProcedureDispatch boundary.",
        ),
        (
            "rust_alias_blobs_mentioning",
            "(a) RustAliasBlobInventory: wrapper records Rust Name question; shared reader includes all matching live published alias blobs without requiring placement, with publication readiness and owned replay. Sole caller hierarchy.rs:317.",
        ),
        (
            "rust_unresolved_trait_impl_files",
            "(a) RustUnresolvedTraitImplInventory, M:2568.",
        ),
        (
            "rust_identifier_occurrence_blobs",
            "(a) RustIdentifierOccurrenceInventory, M:2591.",
        ),
        (
            "rust_include_blobs",
            "(b) usage_queries.rs:597; Usages / Importers recomputation.",
        ),
        (
            "rust_include_host_blobs",
            "(b) usage_includes.rs:156 include-route walk; Usages / Importers recomputation.",
        ),
        (
            "structural_parents_in_file",
            "(b) Per-file structural edges are covered by File; mounted parent selection records RustDeclarationPlacements. Foreign declarations use the standalone DeclarationFacts lookup.",
        ),
        (
            "rust_declaration_facts_of",
            "(b) Per-file declaration facts, no workspace-set membership answer.",
        ),
        (
            "canonical_rust_hierarchy_source_facts",
            "(b) Per-file source facts, not workspace candidate enumeration.",
        ),
        (
            "hierarchy_read_context",
            "(b) Request-local read context of impl trait headers. Each header is one selected native point answer in the reader's single lazily opened operation; the operation-open receipt is replayed into the calling ledger on every read and the point reads go through the operation read frame. Callers: hierarchy.rs residual impl headers, graph_support rust_trait_member_implementations, owner_selection, std_types trait_signature_target.",
        ),
        (
            "live_blobs",
            "(b) Returns snapshot accessor. Its membership operations need enclosing lookup coverage; no set is enumerated by this method itself.",
        ),
        (
            "walk_caches",
            "(b) Cache handle; trait documentation S:528 requires read replay on hits.",
        ),
        (
            "reference_context_of",
            "(b) Constructs per-file resolver, not workspace candidate enumeration. Subreads require enclosing or individual recorded coverage.",
        ),
        (
            "reference_context_of_with_progress",
            "(b) Same resolver with cancellation.",
        ),
    ];

    fn trait_methods(source: &str) -> Vec<&str> {
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&tree_sitter_rust::LANGUAGE.into())
            .unwrap();
        let tree = parser.parse(source, None).unwrap();
        let root = tree.root_node();
        assert!(!root.has_error(), "could not parse RustFactSource source");
        let mut cursor = root.walk();
        let contract = root
            .named_children(&mut cursor)
            .find(|node| {
                node.kind() == "trait_item"
                    && node.child_by_field_name("name").is_some_and(|name| {
                        name.utf8_text(source.as_bytes()).unwrap() == "RustFactSource"
                    })
            })
            .unwrap();
        let body = contract.child_by_field_name("body").unwrap();
        let mut cursor = body.walk();
        body.named_children(&mut cursor)
            .map(|node| {
                if node.kind() == "declaration_with_attribute" {
                    node.child_by_field_name("declaration").unwrap()
                } else {
                    node
                }
            })
            .filter(|node| matches!(node.kind(), "function_signature_item" | "function_item"))
            .map(|node| {
                node.child_by_field_name("name")
                    .unwrap()
                    .utf8_text(source.as_bytes())
                    .unwrap()
            })
            .collect()
    }

    #[test]
    fn trait_methods_include_attributed_methods() {
        let source = r#"
            trait RustFactSource {
                fn plain(&self);
                #[cfg(any())]
                fn conditional(&self) {}
                #[allow(unused)]
                fn attributed_signature(&self);
            }
        "#;
        assert_eq!(
            trait_methods(source),
            ["plain", "conditional", "attributed_signature"]
        );
    }

    #[test]
    fn every_rust_fact_source_method_has_read_coverage_classification() {
        let mut actual = trait_methods(include_str!("graph_support.rs"));
        let mut classified: Vec<_> = COVERAGE
            .iter()
            .map(|(name, coverage)| {
                assert!(!coverage.is_empty(), "{name} has no read coverage");
                *name
            })
            .collect();
        actual.sort_unstable();
        classified.sort_unstable();
        assert_eq!(
            actual, classified,
            "classify every RustFactSource method before adding a read channel"
        );
    }
}

#[cfg(test)]
mod module_probe_tests {
    use super::*;

    #[test]
    fn module_probe_uses_selected_membership() {
        let file = ProjectFile::new(
            brokk_bifrost_core::test_support::absolute_test_root("synthetic/tree"),
            "src/lib.rs",
        );
        let files = rust_module_files_at(&file, Path::new("nested"), |candidate| {
            candidate.rel_path() == Path::new("src/nested/mod.rs")
        });
        assert_eq!(
            files,
            vec![ProjectFile::new(
                brokk_bifrost_core::test_support::absolute_test_root("synthetic/tree"),
                "src/nested/mod.rs"
            )]
        );
    }
}
