//! The language half of Java's name resolution: package and import tiers,
//! visible-type lookup, the import-resolution map and the same-package
//! reference index, written as free functions over a source trait instead of as
//! methods on `JavaAnalyzer`.
//!
//! `JavaAnalyzer` owns the lazy cells (five moka caches, one `OnceLock` and two
//! `PoolSafeMemo`s) and implements [`JavaSource`] out of its own accessors, so
//! the functions below reach back for the memoized products they need without
//! naming the analyzer type.
//!
//! One tier is enough here, unlike Rust's `RustSource`/`RustFactSource`
//! split: no cell in the Java memo web re-enters the cell it is filling.
//! `resolved_imports` is the deepest, and its builder resolves through the
//! workspace definition index rather than through another cell.
//!
//! Two members carry more than their signature:
//!
//! * [`JavaSource::trace_type_name_tier`] and
//!   [`JavaSource::trace_explicit_import_win`] hand a resolution decision to the
//!   definition route's trace recorder, whose candidate vocabulary is
//!   analysis-owned. Which tier decided is language knowledge and stays here;
//!   how a decision is recorded does not.
//! * [`JavaSource::all_files`] is `TreeSitterAnalyzer::all_files`, the
//!   analyzed *live* file set. `CodeUnitIndex::analyzed_files` is a different
//!   query, so this is spelled out rather than inferred from the supertrait.
//!
//! `JavaAnalyzer` lives in `brokk-bifrost-analysis`; this crate never names it.

use brokk_bifrost_core::analyzer::capabilities::{ImportAnalysisProvider, TypeHierarchyProvider};
use brokk_bifrost_core::analyzer::fq_name::{FqName, SegmentKind, segment_interner};
use brokk_bifrost_core::analyzer::model::{CallableArity, ImportInfo, JavaTypeConstructorShape};
use brokk_bifrost_core::analyzer::prepared_syntax::PreparedSyntaxTree;
use brokk_bifrost_core::analyzer::query_token::QueryToken;
use brokk_bifrost_core::analyzer::resolution_facts::ResolutionCallableReceiverOrigin;
use brokk_bifrost_core::analyzer::structural::resolution::PrecedenceTier;
use brokk_bifrost_core::analyzer::{
    BoundedDefinitionLookup, CodeUnit, CodeUnitIndex, DefinitionLanguageScope, ProjectFile,
    RelationalDefinitionFrontier, RelationalDefinitionQuery, RelationalDefinitionQuestion,
    RelationalDefinitionValue, RelationalName,
};
use brokk_bifrost_core::hash::{HashMap, HashSet};
use std::collections::BTreeSet;
use std::sync::Arc;
use tree_sitter::Node;

use crate::java::declarations::{collect_type_identifiers, java_package_fq, parse_tree};
use crate::java::import_split::{
    JavaImportInventory, JavaImportSplitGap, prove_java_single_type_import,
};
use crate::java::imports::{non_static_import_path, static_import_path};
use crate::proof::JvmRetainedExternalIndex;

/// The package whose types every Java file sees without importing them.
const JAVA_IMPLICIT_IMPORT_PACKAGE: &str = "java.lang";

/// Each callback may stop a tier even without a target (for example, a
/// single-type import whose declaration is unavailable).
#[derive(Clone, Copy)]
pub(crate) enum JavaTypeTier {
    Lexical,
    SingleImport,
    SamePackage,
    OnDemand,
    JavaLang,
}

pub(crate) fn resolve_java_type_tiers<T>(
    mut resolve: impl FnMut(JavaTypeTier) -> Option<T>,
) -> Option<T> {
    use JavaTypeTier::*;
    for tier in [Lexical, SingleImport, SamePackage, OnDemand, JavaLang] {
        if let Some(result) = resolve(tier) {
            return Some(result);
        }
    }
    None
}

/// Exclude only a proven inaccessible top-level type. Missing or conflicting
/// visibility facts keep the candidate in the tier.
pub(crate) fn java_on_demand_type_accessible(
    source: &dyn CodeUnitIndex,
    importing_package: Option<&str>,
    unit: &CodeUnit,
) -> bool {
    use brokk_bifrost_core::analyzer::structural::resolution::DeclaredVisibility;
    if unit.declaration_segment_count() != 1
        || importing_package.is_none_or(|p| p == unit.package_name())
    {
        return true;
    }
    let metadata = source.signature_metadata(unit);
    if metadata.is_empty() {
        return true;
    }
    !metadata.iter().all(|m| {
        matches!(
            m.callable_declared_visibility(),
            Some(
                DeclaredVisibility::PackagePrivate
                    | DeclaredVisibility::Private
                    | DeclaredVisibility::Protected
            )
        )
    })
}

/// Visibility only distinguishes competing bindings; a lone indexed type
/// retains the original answer without a metadata read.
fn java_has_multiple_type_bindings<'a>(units: impl IntoIterator<Item = &'a CodeUnit>) -> bool {
    let mut units = units.into_iter();
    let Some(first) = units.next() else {
        return false;
    };
    units.any(|unit| unit.fq() != first.fq())
}

/// The analyzer-resident products Java's language logic resolves through, on
/// top of the three core capability traits it reads declarations, imports and
/// supertypes with. The analyzer is the only implementor and every method
/// forwards to one of its own accessors or memo cells, so the cells stay where
/// they are and no free function below can reach past this surface.
///
/// `TypeHierarchyProvider` is a supertrait because the analyzer answers
/// `Some(self)` to `IAnalyzer::type_hierarchy_provider`, and the target-spec
/// and receiver-compatibility paths that hold only the concrete Java analyzer
/// used it in both roles.
/// What a file declares under one class fq name (see
/// [`JavaSource::unique_class_by_fqn_in_file`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UniqueClassInFile {
    None,
    Unique(CodeUnit),
    /// More than one distinct unit under the name: the lexical walk fails
    /// closed rather than pick one.
    Ambiguous,
}

/// Select one class declaration when every candidate has the same identity.
pub fn unique_class_from_candidates<'a>(
    candidates: impl IntoIterator<Item = &'a CodeUnit>,
) -> UniqueClassInFile {
    let mut candidates = candidates.into_iter();
    let Some(first) = candidates.next() else {
        return UniqueClassInFile::None;
    };
    if candidates.any(|candidate| candidate != first) {
        return UniqueClassInFile::Ambiguous;
    }
    UniqueClassInFile::Unique(first.clone())
}

use super::graph::return_type::LexicalTypeResolution;
use brokk_bifrost_core::analyzer::java_facts::JavaLocalTypeFact;
use brokk_bifrost_core::retention_budget::BudgetedValue;

#[derive(Clone)]
struct JavaLocalSite {
    identity: JavaLocalTypeFact,
    start: usize,
    scope: std::ops::Range<usize>,
}

/// A request-local projection of the file's canonical local declarations.
/// Keep source-fact order and duplicate bridge rows for header lookup.
#[derive(Default)]
pub struct JavaLocalClassIndex {
    sites: HashMap<CodeUnit, Vec<JavaLocalSite>>,
    missing: Vec<JavaLocalSite>,
}

// The analyzer reads the canonical input on every hit. Building this projection
// from that input makes no additional reads that need replay.
impl brokk_bifrost_core::domain_memo::ReplayEntry for JavaLocalClassIndex {}
impl brokk_bifrost_core::retention_budget::RetainedBytes for JavaLocalClassIndex {
    fn retained_bytes(&self) -> usize {
        use brokk_bifrost_core::hash::{map_of_vec_slot_bytes, vec_slot_bytes};
        self.sites.keys().map(CodeUnit::allocated_bytes).fold(
            map_of_vec_slot_bytes(&self.sites).saturating_add(vec_slot_bytes(&self.missing)),
            usize::saturating_add,
        )
    }
}

impl JavaLocalClassIndex {
    /// Both producers validate links against these source rows. Java declaration
    /// extraction asserts them in declarations.rs and the store rejects invalid
    /// links at decode in source_facts/java.rs. Only visit local rows here.
    pub fn build(mounted: &super::source_facts::JavaFileSourceFacts) -> Self {
        let mut index = Self::default();
        for &identity in &mounted.facts.local_types {
            debug_assert!(identity.declaration.index() < mounted.source.declaration_count());
            debug_assert!(identity.lexical_scope.index() < mounted.source.occurrence_count());
            let row = mounted.source.declaration(identity.declaration);
            let decl = mounted.source.occurrence(row.occurrence).range;
            let block = mounted.source.occurrence(identity.lexical_scope).range;
            debug_assert!(block.contains(&decl));
            let site = JavaLocalSite {
                identity,
                start: decl.start_byte,
                scope: block.start_byte..block.end_byte,
            };
            let Some(units) = mounted.declaration_units.get(&identity.declaration) else {
                // No name is persisted. A visible unbridged local can shadow any name.
                index.missing.push(site);
                continue;
            };
            for unit in units {
                index
                    .sites
                    .entry(unit.clone())
                    .or_default()
                    .push(site.clone());
            }
        }
        index
    }

    /// A tie matters only if no narrower visible scope supersedes it.
    fn unique_narrowest<T>(sites: impl Iterator<Item = (usize, T)>) -> Result<Option<T>, ()> {
        let mut nearest = None;
        let mut tied = false;
        for (width, value) in sites {
            match nearest {
                Some((best, _)) if best < width => {}
                Some((best, _)) if best == width => tied = true,
                _ => {
                    nearest = Some((width, value));
                    tied = false;
                }
            }
        }
        if tied {
            Err(())
        } else {
            Ok(nearest.map(|(_, value)| value))
        }
    }

    fn nearest_header_candidate(
        &self,
        candidates: &[CodeUnit],
        site_start_byte: usize,
    ) -> LexicalTypeResolution {
        use LexicalTypeResolution::*;
        let visible = |site: &JavaLocalSite| {
            site.start <= site_start_byte && site.scope.contains(&site_start_byte)
        };
        if self.missing.iter().any(visible) {
            return Blocked;
        }
        // Each child consumes the next bridge for its own unit even when that
        // site is invisible. Distinct units cannot consume each other's rows.
        let mut consumed = HashMap::default();
        let mut matches = Vec::new();
        for unit in candidates {
            let next = consumed.entry(unit).or_insert(0);
            let Some(site) = self.sites.get(unit).and_then(|sites| sites.get(*next)) else {
                return Blocked;
            };
            *next += 1;
            if visible(site) {
                matches.push((site.scope.len(), unit));
            }
        }
        match Self::unique_narrowest(matches.into_iter()) {
            Err(()) => Blocked,
            Ok(None) => NotFound,
            Ok(Some(unit)) => Resolved(unit.clone()),
        }
    }

    pub fn candidate_visible(&self, candidate: &CodeUnit, site_start_byte: usize) -> bool {
        let visible = |site: &JavaLocalSite| {
            site.start < site_start_byte && site.scope.contains(&site_start_byte)
        };
        if self.missing.iter().any(visible) {
            return false;
        }
        let Some(sites) = self.sites.get(candidate) else {
            return false;
        };
        let mut seen = HashSet::default();
        let distinct = sites.iter().filter_map(|site| {
            let id = site.identity;
            (visible(site) && seen.insert((id.declaration, id.lexical_scope)))
                .then(|| (site.scope.len(), ()))
        });
        matches!(Self::unique_narrowest(distinct), Ok(Some(())))
    }
}

pub trait JavaSource: CodeUnitIndex + ImportAnalysisProvider + TypeHierarchyProvider {
    /// Whether the current read frame has stopped on an unprepared provider.
    fn provider_not_prepared(&self) -> bool {
        false
    }

    /// Completeness of the import-split inventory. Analyzer implementations
    /// certify the inventory even when an import proof performs no name seek.
    fn import_inventory_is_complete(&self) -> bool {
        self.has_complete_symbol_lookup_index()
    }

    /// Resolve one written type name through this file's imports and package.
    /// The analyzer certifies the candidate answer, including absence and
    /// on-demand import ambiguity, without reading the whole class inventory.
    fn resolve_imported_type_name(
        &self,
        token: QueryToken<'_>,
        file: &ProjectFile,
        raw_name: &str,
    ) -> Option<CodeUnit>;

    fn declaration_source_facts(
        &self,
        token: QueryToken<'_>,
        file: &ProjectFile,
    ) -> Option<Arc<crate::java::source_facts::JavaFileSourceFacts>>;

    fn java_local_class_index(
        &self,
        token: QueryToken<'_>,
        file: &ProjectFile,
    ) -> Option<BudgetedValue<JavaLocalClassIndex>>;

    /// The analyzed live file set (`TreeSitterAnalyzer::all_files`).
    fn all_files(&self) -> Vec<ProjectFile>;

    /// The file's `package` declaration, memoized by the analyzer.
    fn cached_package_name(&self, file: &ProjectFile) -> Option<Arc<str>>;

    /// The file's single-type and on-demand imports resolved to declarations,
    /// keyed by the simple name each binds. Memoized by the analyzer; the
    /// uncached build is [`resolve_java_import_infos`].
    fn resolved_imports(
        &self,
        file: &ProjectFile,
    ) -> Result<Arc<HashMap<String, CodeUnit>>, crate::ExternalDataStop>;

    /// Declarations this analyzer indexes under the fully qualified name `fqn`,
    /// answered forward without building the workspace usage index.
    fn forward_definition_fqn(&self, fqn: &str) -> Vec<CodeUnit>;

    /// Run one synchronous resolution step against a step-local bounded
    /// definition lookup. The callback keeps the lookup owned by the analysis
    /// implementation instead of publishing it as analyzer-generation state.
    fn with_usage_definitions(
        &self,
        token: QueryToken<'_>,
        read: &mut dyn FnMut(&dyn BoundedDefinitionLookup),
    );

    /// Every type in each requested package, sorted and deduplicated per
    /// package. The implementation executes the whole slice as one relational
    /// batch; one package is the same operation at arity one.
    fn source_types_in_packages(
        &self,
        token: QueryToken<'_>,
        package_names: &[String],
    ) -> HashMap<String, Vec<CodeUnit>>;

    /// The type identifiers a file spells, from the analyzer's persisted parse.
    fn type_identifiers_of(&self, file: &ProjectFile) -> Option<HashSet<String>>;

    /// The one class declared in `file` under exactly `fqn`. Answered from
    /// the in-memory declaration index, never a definition query: the lexical
    /// type walk asks this once per enclosing scope of every type reference,
    /// and a request-scoped per-file index keeps that O(1) on a 50k-line
    /// generated class instead of rebuilding the file's sorted declaration
    /// set per ask.
    fn unique_class_by_fqn_in_file(&self, fqn: &str, file: &ProjectFile) -> UniqueClassInFile {
        let units = self.declarations(file);
        unique_class_from_candidates(
            units
                .iter()
                .filter(|unit| unit.is_class() && unit.fq_name() == fqn),
        )
    }

    /// The supertype names written on `code_unit`, unresolved.
    fn raw_supertypes_of(&self, code_unit: &CodeUnit) -> Vec<String>;

    /// The request-scoped prepared syntax tree for `file`, when one is available.
    /// The [`QueryToken`] is proof that a request scope is open, so the cache
    /// this reads is live (issue #2414 step 3).
    fn prepared_syntax(
        &self,
        token: QueryToken<'_>,
        file: &ProjectFile,
    ) -> Option<Arc<PreparedSyntaxTree>>;

    /// What the analyzer has retained of the JVM dependency surface, read
    /// without building it. See [`crate::proof`] on why a diagnostic peeks.
    fn retained_external_index(&self) -> JvmRetainedExternalIndex;

    /// Whether the retained external index holds `fqn` visibly from
    /// `access_package`. Reads; never builds. Answers `false` for an unbuilt
    /// index, which [`Self::retained_external_index`] reports separately so the
    /// caller can tell "not there" from "nothing to look in".
    fn retained_external_holds_qualified_name(&self, fqn: &str, access_package: &str) -> bool;

    /// Stage `tier` as the tier a type-name lookup for `normalized` resolved at.
    fn trace_type_name_tier(&self, normalized: &str, units: &[CodeUnit], tier: PrecedenceTier);

    /// Record Java's strongest import tier winning for `normalized`, together
    /// with the on-demand import routes that were therefore never consulted.
    fn trace_explicit_import_win(
        &self,
        file: &ProjectFile,
        normalized: &str,
        unit: Option<&CodeUnit>,
        imports: &[ImportInfo],
    );

    /// Whether `creation`'s own constructor call is proven to have no
    /// applicable target. Such an erroneous creation has no value, so it
    /// types no receiver (#10089). An undecided call is not refused.
    fn creation_constructor_refused(
        &self,
        file: &ProjectFile,
        source: &str,
        creation: Node<'_>,
    ) -> bool;
}

// ---------------------------------------------------------------------------
// Package and file facts
// ---------------------------------------------------------------------------

pub fn java_package_name_of(source: &dyn JavaSource, file: &ProjectFile) -> Option<String> {
    source
        .cached_package_name(file)
        .map(|package| package.to_string())
}

pub fn java_same_package_fqn(source: &dyn JavaSource, file: &ProjectFile, name: &str) -> String {
    let package_name = source
        .cached_package_name(file)
        .unwrap_or_else(|| Arc::from(""));
    if package_name.is_empty() {
        name.to_string()
    } else {
        format!("{}.{}", package_name, name)
    }
}

pub fn java_file_is_in_default_package(source: &dyn JavaSource, file: &ProjectFile) -> bool {
    source
        .cached_package_name(file)
        .is_none_or(|package| package.is_empty())
}

/// The nominal class name a persisted declared-type text spells.
///
/// A declaration's recorded type text keeps what the source wrote, so it can
/// carry type arguments and array brackets that name no class of their own.
/// Both directions of the field-type question read the same persisted text --
/// the forward field-access typing (#2043) and the inverse receiver matcher
/// (#2162) -- so they share this one reading of it.
pub fn normalize_java_type_text(raw: &str) -> &str {
    raw.split('<')
        .next()
        .unwrap_or(raw)
        .trim()
        .trim_end_matches("[]")
        .trim()
}

/// The expression a case label's switch selects on: the `condition` of the
/// nearest enclosing `switch_expression`, stripped of its parentheses.
///
/// JLS 14.11 binds a case label written as a simple name in the selector type's
/// scope, so both directions of the usage relation ask this question: the
/// forward definition lookup to find the enum a label names, and the usage scan
/// to decide whether a label occurrence is a use of the enum constant it is
/// looking for (#2043).
///
/// tree-sitter-java spells a switch statement and a switch expression with the
/// same `switch_expression` node, so one walk serves both. Taking the *nearest*
/// enclosing switch is what makes a switch written inside a case body read its
/// own selector rather than the outer one.
pub fn java_switch_selector_expression<'tree>(label: Node<'tree>) -> Option<Node<'tree>> {
    let mut current = label;
    let switch = loop {
        current = current.parent()?;
        if current.kind() == "switch_expression" {
            break current;
        }
    };
    let mut selector = switch.child_by_field_name("condition")?;
    while selector.kind() == "parenthesized_expression" {
        // A comment is a named child here and is never the selector.
        selector = brokk_bifrost_core::analyzer::tree_walk::named_children_iter(selector)
            .find(|child| !child.is_extra())?;
    }
    Some(selector)
}

/// The `type_parameter` declaration for `name` that is in scope at `node`.
///
/// A Java type parameter is scoped to the declaration that writes it, and an
/// inner declaration's parameter shadows an enclosing one of the same spelling
/// (JLS 6.4), so the walk runs outward from `node` and stops at the first
/// declaration that writes the name. `type_parameters` is a field on every
/// declaration that can write one -- class, interface, record, method and
/// constructor -- so no kind list is needed here.
pub fn java_type_parameter_in_scope<'tree>(
    node: Node<'tree>,
    source: &str,
    name: &str,
) -> Option<Node<'tree>> {
    let mut current = Some(node);
    while let Some(scope) = current {
        if let Some(parameters) = scope.child_by_field_name("type_parameters")
            && let Some(parameter) = java_type_parameters(parameters)
                .into_iter()
                .find(|parameter| java_type_parameter_name(*parameter, source) == Some(name))
        {
            return Some(parameter);
        }
        current = scope.parent();
    }
    None
}

/// The type parameters `declaration` writes, in declaration order. Empty when
/// the declaration is not generic.
pub fn java_declared_type_parameters<'tree>(declaration: Node<'tree>) -> Vec<Node<'tree>> {
    declaration
        .child_by_field_name("type_parameters")
        .map(java_type_parameters)
        .unwrap_or_default()
}

fn java_type_parameters<'tree>(parameters: Node<'tree>) -> Vec<Node<'tree>> {
    let mut cursor = parameters.walk();
    parameters
        .named_children(&mut cursor)
        .filter(|child| child.kind() == "type_parameter")
        .collect()
}

/// The node a `type_parameter` declares its name at. A `type_parameter` writes
/// its annotations first and its name as the only `type_identifier`.
pub fn java_type_parameter_name_node<'tree>(parameter: Node<'tree>) -> Option<Node<'tree>> {
    let mut cursor = parameter.walk();
    parameter
        .named_children(&mut cursor)
        .find(|child| child.kind() == "type_identifier")
}

/// The spelling a `type_parameter` declares.
pub fn java_type_parameter_name<'a>(parameter: Node<'_>, source: &'a str) -> Option<&'a str> {
    java_type_parameter_name_node(parameter)
        .and_then(|child| source.get(child.start_byte()..child.end_byte()))
}

/// The written upper bounds of a `type_parameter`, in declaration order.
///
/// An empty result is a parameter with no `extends` clause, whose only bound is
/// `java.lang.Object`. Several results are an intersection bound
/// (`T extends A & B`), which gives the parameter every bound's member surface.
pub fn java_type_parameter_bounds<'tree>(parameter: Node<'tree>) -> Vec<Node<'tree>> {
    let mut cursor = parameter.walk();
    let Some(bound) = parameter
        .named_children(&mut cursor)
        .find(|child| child.kind() == "type_bound")
    else {
        return Vec::new();
    };
    let mut bounds = bound.walk();
    bound
        .named_children(&mut bounds)
        .filter(|child| !brokk_bifrost_core::analyzer::tree_walk::is_comment_kind(child.kind()))
        .collect()
}

/// Receiver and terminal token of a Java method or constructor reference.
/// Explicit type arguments sit between them, and `new` is an unnamed token.
pub fn java_method_reference_parts(node: Node<'_>) -> Option<(Node<'_>, Node<'_>)> {
    if node.kind() != "method_reference" {
        return None;
    }
    let receiver = node
        .named_children(&mut node.walk())
        .find(|child| !child.is_extra())?;
    let terminal = node.children(&mut node.walk()).find(|child| {
        child.start_byte() >= receiver.end_byte()
            && matches!(child.kind(), "identifier" | "new")
            && !child.is_missing()
    })?;
    Some((receiver, terminal))
}

/// The type arguments a type spelling supplies, in written order.
///
/// Only a `generic_type` carries arguments; an annotated or array spelling
/// wraps one, so the walk steps through those wrappers to reach it.
pub fn java_type_argument_nodes<'tree>(type_node: Node<'tree>) -> Vec<Node<'tree>> {
    let mut current = type_node;
    loop {
        match current.kind() {
            "generic_type" => {
                let Some(arguments) = current
                    .named_children(&mut current.walk())
                    .find(|child| child.kind() == "type_arguments")
                else {
                    return Vec::new();
                };
                let mut cursor = arguments.walk();
                return arguments
                    .named_children(&mut cursor)
                    .filter(|child| {
                        !brokk_bifrost_core::analyzer::tree_walk::is_comment_kind(child.kind())
                    })
                    .collect();
            }
            "array_type" => match current.child_by_field_name("element") {
                Some(element) => current = element,
                None => return Vec::new(),
            },
            "annotated_type" => match current.named_children(&mut current.walk()).last() {
                Some(inner) => current = inner,
                None => return Vec::new(),
            },
            _ => return Vec::new(),
        }
    }
}

/// The type identifiers spelled in a Java source snippet.
pub fn java_extract_type_identifiers(source: &str) -> BTreeSet<String> {
    let Some(tree) = parse_tree(source) else {
        return BTreeSet::new();
    };
    let mut identifiers = HashSet::default();
    collect_type_identifiers(tree.root_node(), source, &mut identifiers);
    identifiers.into_iter().collect()
}

// ---------------------------------------------------------------------------
// Type-name resolution
// ---------------------------------------------------------------------------

/// Resolve a source type for a forward definition/type request without
/// constructing the workspace-wide usage index.
pub fn resolve_java_forward_type_name(
    source: &dyn JavaSource,
    token: QueryToken<'_>,
    file: &ProjectFile,
    raw_name: &str,
) -> Option<CodeUnit> {
    unique_candidate(resolve_java_forward_type_name_candidates(
        source, token, file, raw_name,
    ))
}

/// Resolve a simple type name through the lexical scopes that enclose `owner`.
/// Java checks these nested scopes before package and import tiers. The
/// hierarchy walker uses this for a nested `extends Base` declaration; member
/// lookup then sees the same ancestor edge (#1905).
///
/// A Java lexical type scope is not broken by the callable, lambda, or
/// anonymous body a declaration is written in: an anonymous `new SetView() {}`
/// body and a class local to a method are both indexed under that method
/// (#2045), so their written supertype is still a nested type of the class
/// that encloses the method. Stopping the walk at the first owner that is not
/// a class left every such declaration with no ancestor at all, which is what
/// kept a member the body inherits from resolving (#2046). Only a package ends
/// the chain: packages are module parents in the analyzer graph, not lexical
/// type scopes. This is the same chain `java_nested_type_in_scope` walks for a
/// written type reference (#2161).
pub fn resolve_java_lexical_type_name(
    source: &dyn JavaSource,
    owner: &CodeUnit,
    raw_name: &str,
) -> Option<CodeUnit> {
    let normalized = raw_name.trim();
    if normalized.is_empty() || normalized.contains('.') {
        return None;
    }

    let mut enclosing = source.parent_of(owner).filter(|unit| !unit.is_module());
    while let Some(current) = enclosing {
        if let Some(unit) = java_member_type(source, owner, &current, normalized) {
            return Some(unit);
        }
        enclosing = source.parent_of(&current).filter(|unit| !unit.is_module());
    }
    None
}

fn java_member_type(
    source: &dyn JavaSource,
    owner: &CodeUnit,
    current: &CodeUnit,
    normalized: &str,
) -> Option<CodeUnit> {
    let fqn = format!("{}.{}", current.fq_name(), normalized);
    let candidates = source
        .forward_definition_fqn(&fqn)
        .into_iter()
        .filter(|unit| unit.is_class() && unit.fq_name() == fqn)
        .collect();
    unique_candidate(java_same_file_candidates(candidates, owner.source()))
}

/// Resolve a simple supertype at the declaration header, interleaving member
/// scopes with locals from innermost out (JLS 6.4.1). Local L is visible at
/// D when L.start <= D.start and scope(L) contains D.start (JLS 6.3 includes
/// D in its own scope). The nearest scope wins. A tie, missing facts or
/// declaration bridge, or self edge blocks fallback. Qualified anonymous
/// creations select through their primary, never through method locals.
///
/// Inherited member types are not searched (#22282). A local reached only
/// after crossing an enclosing class, named or anonymous, that writes a
/// supertype is therefore Blocked: that supertype may declare a member type
/// of the same name, which would hide the local. Initializer-block locals
/// still have member-shaped names without a visibility check (#23672).
pub fn resolve_java_header_type_name(
    source: &dyn JavaSource,
    token: QueryToken<'_>,
    owner: &CodeUnit,
    raw: &str,
) -> super::graph::return_type::LexicalTypeResolution {
    use super::graph::return_type::LexicalTypeResolution::*;
    let name = raw.trim();
    if name.is_empty() || name.contains('.') {
        return NotFound;
    }
    let file = owner.source();
    let mut crossed_supertypes = false;
    let mut enclosing = source.parent_of(owner);
    while let Some(scope) = enclosing.filter(|unit| !unit.is_module()) {
        enclosing = source.parent_of(&scope);
        if scope.is_class() {
            if let Some(unit) = java_member_type(source, owner, &scope, name) {
                return Resolved(unit);
            }
            crossed_supertypes |= !source.raw_supertypes_of(&scope).is_empty();
            continue;
        }
        let candidates: Vec<_> = source
            .direct_children_in_file(&scope)
            .into_iter()
            .filter(|u| u.is_class() && u.identifier() == name && u.source() == file)
            .collect();
        if candidates.is_empty() {
            continue;
        }
        let Some(range) = source.ranges_of(owner).first().copied() else {
            return Blocked;
        };
        if owner.is_synthetic() {
            // The type field alone loses the primary in host.new Base() {}.
            let Some(tree) = source.prepared_syntax(token, file) else {
                return Blocked;
            };
            let Some(body) = tree
                .tree()
                .root_node()
                .descendant_for_byte_range(range.start_byte, range.end_byte)
            else {
                return Blocked;
            };
            let Some(creation) = body
                .parent()
                .filter(|n| n.kind() == "object_creation_expression")
            else {
                continue;
            };
            let Some(ty) = creation.child_by_field_name("type") else {
                return Blocked;
            };
            if java_object_creation_enclosing_expression(creation, ty).is_some() {
                continue;
            }
        }
        let Some(index) = source.java_local_class_index(token, file) else {
            return Blocked;
        };
        match index.nearest_header_candidate(&candidates, range.start_byte) {
            NotFound => continue,
            Resolved(unit) if &unit == owner || crossed_supertypes => return Blocked,
            resolution => return resolution,
        }
    }
    NotFound
}

/// A written supertype: the header resolution when it is `Resolved`, `None`
/// without the import tier when it is `Blocked`, and the import tier when no
/// lexical scope declares the name.
pub fn resolve_java_supertype(
    source: &dyn JavaSource,
    token: QueryToken<'_>,
    owner: &CodeUnit,
    raw: &str,
) -> Option<CodeUnit> {
    use super::graph::return_type::LexicalTypeResolution::*;
    match resolve_java_header_type_name(source, token, owner, raw) {
        Resolved(unit) => Some(unit),
        Blocked | Stopped => None,
        NotFound => source.resolve_imported_type_name(token, owner.source(), raw),
    }
}

/// Narrow a candidate set to the declarations physically written in `file`,
/// when that leaves anything at all.
///
/// A mirrored source tree indexes one fully qualified name twice: Guava ships
/// `guava/src` and `android/guava/src` copies of the same package, and every
/// nested type inside them collides. The two copies are not peers to a
/// declaration written in one of the files: a Java class body lives in exactly
/// one compilation unit, so a lexically enclosing type named from inside a
/// file is the copy in that same file. Narrowing here is what keeps the
/// mirrored pair from looking like an unresolvable ambiguity (#2045).
///
/// When no candidate is in `file` the set is returned untouched, so a genuine
/// collision between two unrelated declarations stays ambiguous.
pub fn java_same_file_candidates(candidates: Vec<CodeUnit>, file: &ProjectFile) -> Vec<CodeUnit> {
    if candidates.len() < 2 {
        return candidates;
    }
    let same_file = candidates
        .iter()
        .filter(|unit| unit.source() == file)
        .cloned()
        .collect::<Vec<_>>();
    if same_file.is_empty() {
        candidates
    } else {
        same_file
    }
}

/// The full candidate set a forward type-name lookup produces. More than
/// one entry means colliding on-demand imports: each candidate is a peer
/// no wildcard tier can prove unique, and the ambiguity stays explicit as
/// multiple rows (issue #1602) rather than as a silent first-route win.
pub fn resolve_java_forward_type_name_candidates(
    source: &dyn JavaSource,
    token: QueryToken<'_>,
    file: &ProjectFile,
    raw_name: &str,
) -> Vec<CodeUnit> {
    let classes_at = |fqn: &str| forward_source_classes_by_fqn(source, file, fqn);
    resolve_java_type_name_with(
        source,
        token,
        file,
        raw_name,
        java_import_inventory(source, &classes_at),
    )
}

/// Resolve parser-derived Java type components through the workspace
/// relational frontier.
///
/// Every visibility tier yields a component vector, not a rendered FQN. All
/// candidates for one written name share a terminal identifier, so the
/// frontier deduplicates them into one indexed identifier seek. Candidate
/// selection then compares semantic segment text and never guesses where a
/// package path becomes a nested type path.
///
/// This keeps only a unique answer; [`resolve_java_usage_type_resolution_in`]
/// also reports the competing candidates of an ambiguous tier.
pub fn resolve_java_usage_type_components_in(
    source: &dyn JavaSource,
    token: QueryToken<'_>,
    definitions: &dyn RelationalDefinitionFrontier,
    file: &ProjectFile,
    components: &[String],
) -> Option<CodeUnit> {
    match resolve_java_usage_type_resolution_in(source, token, definitions, file, components) {
        JavaUsageTypeResolution::Unique(unit) => Some(unit),
        JavaUsageTypeResolution::Ambiguous(_) | JavaUsageTypeResolution::Missing => None,
    }
}

pub use crate::graph_hits::UsageTypeResolution as JavaUsageTypeResolution;

/// Resolve a class by the fully qualified name an import spells. An import
/// name is canonical: it is read from the root of the declaration index, never
/// through the file's single-type imports, package or on-demand imports, so a
/// package component that shares a simple name with an imported type is not
/// ambiguous.
pub fn resolve_java_canonical_type_components_in(
    definitions: &dyn RelationalDefinitionFrontier,
    components: &[String],
) -> JavaUsageTypeResolution {
    JavaUsageTypeResolution::from_candidates(java_usage_type_candidates_at(definitions, components))
}

/// See [`resolve_java_usage_type_components_in`].
pub fn resolve_java_usage_type_resolution_in(
    source: &dyn JavaSource,
    token: QueryToken<'_>,
    definitions: &dyn RelationalDefinitionFrontier,
    file: &ProjectFile,
    components: &[String],
) -> JavaUsageTypeResolution {
    use JavaUsageTypeResolution::{Ambiguous, Missing};
    if components.is_empty() {
        return Missing;
    }

    let candidate = |segments: &[String]| java_usage_type_candidates_at(definitions, segments);

    let imports = source.import_info_of(token, file);
    resolve_java_type_tiers(|tier| match tier {
        JavaTypeTier::SingleImport => {
            let mut explicit_routes = Vec::new();
            for import in &imports {
                let Some(import_path) = non_static_import_path(import) else {
                    continue;
                };
                if import.is_wildcard
                    || import.identifier.as_deref() != components.first().map(String::as_str)
                {
                    continue;
                }
                let mut imported = import_path.segments.clone();
                imported.extend_from_slice(&components[1..]);
                if !explicit_routes.contains(&imported) {
                    explicit_routes.push(imported);
                }
            }
            if !explicit_routes.is_empty() {
                // Two written single-type imports that bind the same simple name stay
                // ambiguous even if only one route currently has an indexed target.
                if explicit_routes.len() != 1 {
                    return Some(Ambiguous(
                        explicit_routes
                            .iter()
                            .flat_map(|route| candidate(route))
                            .collect(),
                    ));
                }
                return Some(JavaUsageTypeResolution::from_candidates(candidate(
                    &explicit_routes[0],
                )));
            }

            None
        }
        JavaTypeTier::SamePackage => {
            if components.len() > 1 {
                let qualified = candidate(components);
                if !qualified.is_empty() {
                    return Some(JavaUsageTypeResolution::from_candidates(qualified));
                }
            }

            let package_name = source
                .cached_package_name(file)
                .unwrap_or_else(|| Arc::from(""));
            let package = java_package_fq(&package_name);
            let interner = segment_interner();
            let mut same_package = package;
            for (ordinal, component) in components.iter().enumerate() {
                let kind = if ordinal == 0 {
                    SegmentKind::Type
                } else {
                    SegmentKind::Nested
                };
                same_package.push(interner.intern(component, kind));
            }
            let same_package_segments = same_package
                .segments()
                .iter()
                .map(|&segment| interner.resolve(segment).0.to_owned())
                .collect::<Vec<_>>();
            let same_package = candidate(&same_package_segments);
            if !same_package.is_empty() {
                return Some(JavaUsageTypeResolution::from_candidates(same_package));
            }

            None
        }
        JavaTypeTier::OnDemand => {
            let mut wildcard_routes = Vec::new();
            for import in &imports {
                let Some(import_path) = non_static_import_path(import) else {
                    continue;
                };
                if !import.is_wildcard {
                    continue;
                }
                let mut imported = import_path.segments.clone();
                imported.extend_from_slice(components);
                if !wildcard_routes.contains(&imported) {
                    wildcard_routes.push(imported);
                }
            }
            let mut route_candidates = wildcard_routes
                .iter()
                .map(|route| candidate(route))
                .collect::<Vec<_>>();
            if java_has_multiple_type_bindings(route_candidates.iter().flatten()) {
                let package = source.cached_package_name(file);
                for candidates in &mut route_candidates {
                    candidates.retain(|unit| {
                        java_on_demand_type_accessible(source, package.as_deref(), unit)
                    });
                }
            }
            let wildcard_candidates: Vec<CodeUnit> =
                route_candidates.into_iter().flatten().collect();
            if wildcard_candidates.is_empty() {
                None
            } else {
                Some(JavaUsageTypeResolution::from_candidates(
                    wildcard_candidates,
                ))
            }
        }
        JavaTypeTier::Lexical | JavaTypeTier::JavaLang => None,
    })
    .unwrap_or(Missing)
}

/// Read every declaration indexed under the terminal type identifier, then
/// retain only classes whose structured components match the requested route.
/// This bounded frontier operation is shared by ordinary usage resolution and
/// the stricter annotation candidate resolver.
fn java_usage_type_candidates_at(
    definitions: &dyn RelationalDefinitionFrontier,
    segments: &[String],
) -> Vec<CodeUnit> {
    let Some(terminal) = segments.last() else {
        return Vec::new();
    };
    let mut expected = FqName::new();
    for segment in segments {
        expected.push(segment_interner().intern(segment, SegmentKind::Type));
    }
    java_class_identifier_candidates(definitions, terminal)
        .into_iter()
        .filter(|unit| unit.fq().same_segment_texts(&expected))
        .collect()
}

/// Every workspace class whose terminal name is `terminal`: the identifier
/// question [`java_usage_type_candidates_at`] narrows to one route.
pub(super) fn java_class_identifier_candidates(
    definitions: &dyn RelationalDefinitionFrontier,
    terminal: &str,
) -> Vec<CodeUnit> {
    let mut identifier_name = FqName::new();
    identifier_name.push(segment_interner().intern(terminal, SegmentKind::Type));
    let question = RelationalDefinitionQuestion {
        language_scope: DefinitionLanguageScope::Workspace,
        name: RelationalName::stable(identifier_name),
        query: RelationalDefinitionQuery::Identifier { file: None },
    };
    let RelationalDefinitionValue::Definitions(identifier_candidates) = definitions.ask(&question)
    else {
        panic!("a Java identifier question returned the wrong shape")
    };
    identifier_candidates
        .into_iter()
        .filter(CodeUnit::is_class)
        .collect()
}

/// Whether `unit` is a member type: a class declared inside another. A token
/// that follows a type prefix can only name one, never a top-level class.
pub fn is_java_member_type(unit: &CodeUnit) -> bool {
    unit.is_class() && unit.declaration_segment_count() != 1
}

/// Every member type spelled `name`, whatever its owner. These are the readings
/// of a token after an ambiguous type prefix, whose owner is not known.
pub fn java_member_types_named(
    definitions: &dyn RelationalDefinitionFrontier,
    name: &str,
) -> Vec<CodeUnit> {
    java_class_identifier_candidates(definitions, name)
        .into_iter()
        .filter(is_java_member_type)
        .collect()
}

/// The deciding type tier retains peers and missing dependency routes.
pub enum JavaSourceTypeCandidates {
    Resolved(CodeUnit),
    Ambiguous(Vec<CodeUnit>),
    Incomplete(Vec<CodeUnit>),
    /// The deciding tier is a written route -- one single-type import, or a
    /// qualified name whose head no workspace type tier binds -- that no
    /// workspace declaration reads and no workspace type owns a prefix of.
    /// The route's segments therefore spell the type's qualified name; whether
    /// a declaration exists for it is external evidence the caller weighs.
    Route(Vec<String>),
    Unresolved,
}

pub fn resolve_java_usage_type_component_candidates_in(
    source: &dyn JavaSource,
    token: QueryToken<'_>,
    definitions: &dyn RelationalDefinitionFrontier,
    file: &ProjectFile,
    components: &[String],
) -> JavaSourceTypeCandidates {
    if components.is_empty() {
        return JavaSourceTypeCandidates::Unresolved;
    }
    let candidate = |segments: &[String]| java_usage_type_candidates_at(definitions, segments);
    let proven_route = |segments: &[String]| {
        // The shared proof asks only for the full route and structured
        // prefixes of that route. Render those existing components to match
        // its inventory API; never parse a dotted spelling back into syntax.
        let classes_at = |rendered: &str| {
            let prefix_len = (1..=segments.len())
                .find(|length| segments[..*length].join(".") == rendered)
                .expect("the import proof asks only for structured route prefixes");
            candidate(&segments[..prefix_len])
        };
        match prove_java_single_type_import(segments, java_import_inventory(source, &classes_at)) {
            crate::java::import_split::JavaSingleTypeImportProof::Proven(unit) => {
                JavaSourceTypeCandidates::Resolved(unit)
            }
            crate::java::import_split::JavaSingleTypeImportProof::Open { targets, .. } => {
                if targets.len() > 1 {
                    JavaSourceTypeCandidates::Ambiguous(targets)
                } else {
                    JavaSourceTypeCandidates::Incomplete(targets)
                }
            }
        }
    };

    // A route spells a qualified name only when no workspace type owns one of
    // its strict prefixes: an owner could supply the tail as an inherited
    // member type, whose qualified name is its declaring type's, not the
    // route's. Absence is proof only from an exhaustive inventory.
    let unowned_route = |route: &[String]| {
        source.has_complete_symbol_lookup_index()
            && (1..route.len()).all(|length| candidate(&route[..length]).is_empty())
    };

    let imports = source.import_info_of(token, file);
    let mut explicit_routes = Vec::new();
    for import in &imports {
        let Some(import_path) = non_static_import_path(import) else {
            continue;
        };
        if import.is_wildcard
            || import.identifier.as_deref() != components.first().map(String::as_str)
        {
            continue;
        }
        let mut imported = import_path.segments.clone();
        imported.extend_from_slice(&components[1..]);
        if !explicit_routes.contains(&imported) {
            explicit_routes.push(imported);
        }
    }
    if !explicit_routes.is_empty() {
        let mut targets = Vec::new();
        for route in &explicit_routes {
            for unit in candidate(route) {
                if !targets.contains(&unit) {
                    targets.push(unit);
                }
            }
        }
        if explicit_routes.len() > 1 {
            return JavaSourceTypeCandidates::Ambiguous(targets);
        }
        let route = explicit_routes.remove(0);
        if targets.is_empty() && unowned_route(&route) {
            return JavaSourceTypeCandidates::Route(route);
        }
        return proven_route(&route);
    }

    if components.len() > 1 {
        let qualified = candidate(components);
        if !qualified.is_empty() {
            return proven_route(components);
        }
    }

    let package_name = source
        .cached_package_name(file)
        .unwrap_or_else(|| Arc::from(""));
    let package = java_package_fq(&package_name);
    let interner = segment_interner();
    let mut same_package = package;
    for (ordinal, component) in components.iter().enumerate() {
        let kind = if ordinal == 0 {
            SegmentKind::Type
        } else {
            SegmentKind::Nested
        };
        same_package.push(interner.intern(component, kind));
    }
    let same_package_segments = same_package
        .segments()
        .iter()
        .map(|&segment| interner.resolve(segment).0.to_owned())
        .collect::<Vec<_>>();
    let same_package = candidate(&same_package_segments);
    if !same_package.is_empty() {
        return java_source_type_candidates(same_package);
    }

    let mut wildcard_candidates = Vec::new();
    let mut missing_route = false;
    for import in &imports {
        let Some(import_path) = non_static_import_path(import) else {
            continue;
        };
        if !import.is_wildcard {
            continue;
        }
        let mut imported = import_path.segments.clone();
        imported.extend_from_slice(components);
        let targets = candidate(&imported);
        missing_route |= targets.is_empty();
        for unit in targets {
            if !wildcard_candidates.contains(&unit) {
                wildcard_candidates.push(unit);
            }
        }
    }
    if java_has_multiple_type_bindings(&wildcard_candidates) {
        let package = source.cached_package_name(file);
        wildcard_candidates
            .retain(|unit| java_on_demand_type_accessible(source, package.as_deref(), unit));
    }
    if !wildcard_candidates.is_empty() {
        if wildcard_candidates.len() == 1 {
            // java.lang is an implicit peer in this tier. The source-only
            // frontier cannot prove the selected JDK's absence, so one
            // workspace hit is not a unique annotation-type proof.
            return JavaSourceTypeCandidates::Incomplete(wildcard_candidates);
        }
        return java_source_type_candidates(wildcard_candidates);
    }

    // A qualified name whose head no same-package or on-demand workspace type
    // binds reads its head as a package. The lexical, single-type import and
    // static-import tiers are the caller's and this function's earlier tiers.
    if components.len() > 1 {
        let mut head_package_type =
            same_package_segments[..same_package_segments.len() - components.len()].to_vec();
        head_package_type.push(components[0].clone());
        let head_is_workspace_type = !candidate(&head_package_type).is_empty()
            || imports.iter().any(|import| {
                import.is_wildcard
                    && non_static_import_path(import).is_some_and(|path| {
                        let mut head = path.segments.clone();
                        head.push(components[0].clone());
                        !candidate(&head).is_empty()
                    })
            });
        if !head_is_workspace_type && unowned_route(components) {
            return JavaSourceTypeCandidates::Route(components.to_vec());
        }
    }

    if missing_route {
        JavaSourceTypeCandidates::Incomplete(same_package)
    } else {
        java_source_type_candidates(same_package)
    }
}

fn java_source_type_candidates(mut candidates: Vec<CodeUnit>) -> JavaSourceTypeCandidates {
    match candidates.len() {
        0 => JavaSourceTypeCandidates::Unresolved,
        1 => JavaSourceTypeCandidates::Resolved(candidates.remove(0)),
        _ => JavaSourceTypeCandidates::Ambiguous(candidates),
    }
}

/// Every candidate the deciding type-name tier produced for `raw_name`,
/// resolved against a realm-wide declaration index.
///
/// More than one entry means colliding on-demand imports supplied the same
/// simple name, so no candidate is provably unique (issue #1602).
pub fn resolve_java_type_name_candidates_in_realm(
    source: &dyn JavaSource,
    token: QueryToken<'_>,
    index: &dyn BoundedDefinitionLookup,
    file: &ProjectFile,
    raw_name: &str,
) -> Vec<CodeUnit> {
    let classes_at = lookup_classes_at(index, |unit| !unit.is_synthetic());
    resolve_java_type_name_with(
        source,
        token,
        file,
        raw_name,
        java_import_inventory(source, &classes_at),
    )
}

/// The classes one bounded definition lookup holds under a rendered name.
///
/// The filter runs inside the lookup so a caller that excludes synthetic
/// declarations excludes them from every tier the walk below reads, exactly as
/// the single-candidate closure it replaces did.
fn lookup_classes_at<'a>(
    index: &'a dyn BoundedDefinitionLookup,
    keep: impl Fn(&CodeUnit) -> bool + 'a,
) -> impl Fn(&str) -> Vec<CodeUnit> + 'a {
    move |fqn: &str| {
        index
            .fqn(fqn)
            .into_iter()
            .filter(|unit| unit.is_class() && unit.fq_name() == fqn && keep(unit))
            .collect()
    }
}

/// The import-split inventory a Java resolution reads from `classes_at`.
///
/// Closing an alternative package-prefix split claims that a package holds no
/// top-level type under a name, which only an index that covers every
/// declaration of its scope can say. A bounded, budgeted or suppressed index
/// answers with what it found, and the proof then keeps every alternative
/// split open instead of promoting one reading of the rendered name.
fn java_import_inventory<'a>(
    source: &dyn JavaSource,
    classes_at: &'a dyn Fn(&str) -> Vec<CodeUnit>,
) -> JavaImportInventory<'a> {
    if source.import_inventory_is_complete() {
        JavaImportInventory::exhaustive(classes_at)
    } else {
        JavaImportInventory::partial(classes_at)
    }
}

/// Walk Java's type-name tiers and return every candidate the deciding
/// tier produced.
///
/// Every tier but one is unique by construction, so the result is almost
/// always zero or one unit. The exceptions are the single-type import tier,
/// where [`prove_java_single_type_import`] keeps every distinct reading of a
/// package-prefix split that it cannot close, and the on-demand tier, where two
/// wildcard imports can both supply the simple name. All peers are returned so
/// the caller can report the ambiguity, mirroring what
/// `resolve_external_imports` already expresses for external targets by
/// refusing to pick one (issue #1602).
///
/// `inventory` is the declaration index every tier reads. It carries whether
/// an empty answer proves absence, which is what lets the import tier close an
/// alternative split; see [`JavaImportInventory`].
pub fn resolve_java_type_name_with(
    source: &dyn JavaSource,
    token: QueryToken<'_>,
    file: &ProjectFile,
    raw_name: &str,
    inventory: JavaImportInventory<'_>,
) -> Vec<CodeUnit> {
    let normalized = raw_name.trim();
    if normalized.is_empty() {
        return Vec::new();
    }

    if normalized.contains('.')
        && let Some(unit) = inventory.classes_at(normalized).into_iter().next()
    {
        return vec![unit];
    }

    let imports = source.import_info_of(token, file);
    resolve_java_type_tiers(|tier| match tier {
        JavaTypeTier::SingleImport => {
            for import in &imports {
                let Some(import_path) = non_static_import_path(import) else {
                    continue;
                };
                if import.is_wildcard {
                    continue;
                }
                let Some(imported_name) = import.identifier.as_deref() else {
                    continue;
                };
                // A matching single-type import constrains this name even when its
                // declaration is outside the indexed workspace. The path's
                // package-prefix splits decide which declaration it means: a proven
                // split answers with its top-level type, and an unproven one keeps
                // every reading as a peer (issue #1602) instead of promoting whichever
                // declaration the rendered lookup listed first.
                if normalized == imported_name {
                    let proof = prove_java_single_type_import(&import_path.segments, inventory);
                    source.trace_explicit_import_win(
                        file,
                        normalized,
                        proof.single_target().as_ref(),
                        &imports,
                    );
                    return Some(proof.targets());
                }
                if let Some(rest) = normalized
                    .strip_prefix(imported_name)
                    .and_then(|rest| rest.strip_prefix('.'))
                {
                    let nested_fqn = format!("{}.{rest}", import_path.render_segments("."));
                    let unit = inventory.classes_at(&nested_fqn).into_iter().next();
                    source.trace_explicit_import_win(file, normalized, unit.as_ref(), &imports);
                    return Some(unit.into_iter().collect());
                }
            }

            None
        }
        JavaTypeTier::SamePackage => {
            let same_package_fqn = java_same_package_fqn(source, file, normalized);
            let unit = inventory
                .classes_at(&same_package_fqn)
                .into_iter()
                .next()
                .or_else(|| {
                    java_file_is_in_default_package(source, file)
                        .then(|| inventory.classes_at(normalized).into_iter().next())
                        .flatten()
                });
            if let Some(unit) = unit.as_ref() {
                source.trace_type_name_tier(
                    normalized,
                    std::slice::from_ref(unit),
                    PrecedenceTier::PackageOrModule,
                );
            }
            unit.map(|unit| vec![unit])
        }
        JavaTypeTier::OnDemand => {
            let mut routes = Vec::new();
            for import in &imports {
                let Some(import_path) = non_static_import_path(import) else {
                    continue;
                };
                if !import.is_wildcard {
                    continue;
                }
                let fqn = format!("{}.{normalized}", import_path.render_segments("."));
                routes.push(inventory.classes_at(&fqn));
            }
            let tied = java_has_multiple_type_bindings(routes.iter().flatten());
            let package = tied.then(|| source.cached_package_name(file)).flatten();
            let mut wildcard_candidates: Vec<CodeUnit> = Vec::new();
            for route in routes {
                if let Some(unit) = route.into_iter().find(|unit| {
                    !tied || java_on_demand_type_accessible(source, package.as_deref(), unit)
                }) && !wildcard_candidates.contains(&unit)
                {
                    wildcard_candidates.push(unit);
                }
            }
            if !wildcard_candidates.is_empty() {
                source.trace_type_name_tier(
                    normalized,
                    &wildcard_candidates,
                    PrecedenceTier::WildcardImport,
                );
                return Some(wildcard_candidates);
            }

            None
        }
        JavaTypeTier::Lexical | JavaTypeTier::JavaLang => None,
    })
    .unwrap_or_default()
}

/// Every fully-qualified name Java's type-name tiers could give `raw_name` at
/// `file`, strongest tier first.
///
/// [`resolve_java_type_name_with`] answers with workspace [`CodeUnit`]s. An
/// external surface has no `CodeUnit` and must never be handed a fabricated one
/// (#1619), so this walks the same tiers and yields the spellings themselves,
/// leaving the caller to ask whichever index it holds. The single-type import
/// tier is terminal here exactly as it is there: an explicit import claims the
/// spelling whether or not its target is indexed, so the tiers below it are
/// never reachable for that name.
///
/// The last entry is the `java.lang` type of the same name. The `CodeUnit`
/// walker has no such tier because a workspace does not declare `java.lang`;
/// an external surface is precisely where those types live.
pub fn java_type_name_candidate_fqns(
    source: &dyn JavaSource,
    token: QueryToken<'_>,
    file: &ProjectFile,
    raw_name: &str,
) -> Vec<String> {
    let normalized = raw_name.trim();
    if normalized.is_empty() {
        return Vec::new();
    }

    let mut candidates = Vec::new();
    if normalized.contains('.') {
        candidates.push(normalized.to_string());
    }

    let imports = source.import_info_of(token, file);
    for import in &imports {
        let Some(import_path) = non_static_import_path(import) else {
            continue;
        };
        if import.is_wildcard {
            continue;
        }
        let Some(imported_name) = import.identifier.as_deref() else {
            continue;
        };
        if normalized == imported_name {
            candidates.push(import_path.render_segments("."));
            return candidates;
        }
        if let Some(rest) = normalized
            .strip_prefix(imported_name)
            .and_then(|rest| rest.strip_prefix('.'))
        {
            candidates.push(format!("{}.{rest}", import_path.render_segments(".")));
            return candidates;
        }
    }

    for import in &imports {
        let Some(import_path) = non_static_import_path(import) else {
            continue;
        };
        if !import.is_wildcard {
            continue;
        }
        candidates.push(format!("{}.{normalized}", import_path.render_segments(".")));
    }

    candidates.push(java_same_package_fqn(source, file, normalized));
    if java_file_is_in_default_package(source, file) {
        candidates.push(normalized.to_string());
    }
    candidates.push(format!("{JAVA_IMPLICIT_IMPORT_PACKAGE}.{normalized}"));
    candidates.dedup();
    candidates
}

/// Every class the forward index holds under `fqn`, seen from `file`.
///
/// A mirrored source tree indexes one fully qualified name more than once, and
/// which row comes back first is a store-order accident. The referring file
/// decides: when that file declares `fqn` itself, its own copy is the one the
/// compilation unit sees, so a supertype named from inside it anchors on the
/// same physical declaration the descendant index already anchors on
/// (`same_source_hierarchy_identity`, #2045). It leads the list; the rest stay
/// behind it for the import-split proof, which needs every reading of a name
/// rather than the tier's one pick.
pub fn forward_source_classes_by_fqn(
    source: &dyn JavaSource,
    file: &ProjectFile,
    fqn: &str,
) -> Vec<CodeUnit> {
    let mut candidates = source
        .forward_definition_fqn(fqn)
        .into_iter()
        .filter(|unit| unit.is_class() && unit.fq_name() == fqn)
        .collect::<Vec<_>>();
    // The referring file decides: when that file declares `fqn` itself, its
    // own copy is the one the compilation unit sees, so a supertype named from
    // inside it anchors on the same physical declaration the descendant index
    // already anchors on (`same_source_hierarchy_identity`, #2045). Every other
    // candidate stays behind it, in index order, for the import-split proof.
    if let Some(index) = candidates.iter().position(|unit| unit.source() == file) {
        candidates.swap(0, index);
    }
    candidates
}

/// The single answer of a candidate set, or `None` when the set is empty or
/// holds ambiguous peers no tier could prove unique.
pub fn unique_candidate(mut candidates: Vec<CodeUnit>) -> Option<CodeUnit> {
    (candidates.len() == 1).then(|| candidates.remove(0))
}

/// The workspace class declared under exactly `fqn`, if any.
///
/// This is the source half of every Java type-name tier: the analysis-side
/// ladder in `JavaAnalyzer::resolve_type_name_at` asks it once per candidate
/// fully qualified name (a single-type import's target, a same-package name, an
/// on-demand package's member, a nested type of a bound owner).
pub fn java_source_class_by_fqn(
    source: &dyn JavaSource,
    token: QueryToken<'_>,
    fqn: &str,
) -> Option<CodeUnit> {
    let mut result = None;
    source.with_usage_definitions(token, &mut |definitions| {
        result = usage_source_type_by_fqn_in(definitions, fqn);
    });
    result
}

/// Look up an on-demand source type within the caller's bounded definition
/// realm, excluding only a proven inaccessible top-level declaration.
pub fn java_source_on_demand_class_by_fqn(
    source: &dyn JavaSource,
    token: QueryToken<'_>,
    importing_package: Option<&str>,
    fqn: &str,
) -> Option<CodeUnit> {
    let mut result = None;
    source.with_usage_definitions(token, &mut |definitions| {
        result = definitions
            .fqn(fqn)
            .iter()
            .find(|unit| {
                unit.is_class() && java_on_demand_type_accessible(source, importing_package, unit)
            })
            .cloned();
    });
    result
}

/// A Java type name as the resolution ladder reads it: its identifier segments
/// in order. `Map.Entry` is `["Map", "Entry"]`.
///
/// Java binds the first segment of a dotted name first (JLS 6.5.2): the name is
/// a member-type chain when the first segment names a type in scope, and a
/// package-qualified name otherwise. The ladder therefore needs the segments,
/// not the spelling, and takes them from here so no tier splits text itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JavaTypeName {
    segments: Vec<String>,
}

impl JavaTypeName {
    /// The segments of a name already read from its AST, for example with
    /// [`crate::java::graph::return_type::java_type_name_components`]. Type
    /// arguments, annotations and array dimensions are not segments.
    pub fn from_components(segments: Vec<String>) -> Option<Self> {
        (!segments.is_empty() && segments.iter().all(|segment| !segment.is_empty()))
            .then_some(Self { segments })
    }

    /// A name that is already a plain dot-joined identifier path: a canonical
    /// fully qualified name an index produced, or the spelling a caller that
    /// holds no node has already normalized with [`normalize_java_type_text`].
    /// This is a value, not source syntax; a caller that holds the node uses
    /// [`Self::from_node`].
    pub fn from_normalized_spelling(spelling: &str) -> Option<Self> {
        let segments = spelling
            .trim()
            .split('.')
            .map(|segment| segment.trim().to_owned())
            .collect::<Vec<_>>();
        segments
            .iter()
            .all(|segment| !segment.is_empty())
            .then_some(Self { segments })
    }

    pub fn first(&self) -> &str {
        &self.segments[0]
    }

    pub fn rest(&self) -> &[String] {
        &self.segments[1..]
    }

    pub fn is_dotted(&self) -> bool {
        self.segments.len() > 1
    }

    pub fn render(&self) -> String {
        self.segments.join(".")
    }
}

fn usage_source_type_by_fqn_in(
    definitions: &dyn BoundedDefinitionLookup,
    fqn: &str,
) -> Option<CodeUnit> {
    definitions
        .fqn(fqn)
        .iter()
        .find(|code_unit| code_unit.is_class())
        .cloned()
}

// ---------------------------------------------------------------------------
// Import resolution
// ---------------------------------------------------------------------------

/// The package-prefix split gap of the single-type import that binds
/// `raw_name` in `file`, or `None` when no such import exists or its split is
/// proven.
///
/// This is the strict telemetry half of the proof: a caller that already has
/// the declaration the name resolves to still needs to know that the route to
/// it was not *proven*, because an alternative split that the inventory cannot
/// close may hold a different declaration.
pub fn java_single_type_import_gap(
    source: &dyn JavaSource,
    token: QueryToken<'_>,
    index: &dyn BoundedDefinitionLookup,
    file: &ProjectFile,
    raw_name: &str,
) -> Option<JavaImportSplitGap> {
    let normalized = raw_name.trim();
    if normalized.is_empty() {
        return None;
    }
    let imports = source.import_info_of(token, file);
    let path = imports.iter().find_map(|import| {
        (!import.is_wildcard)
            .then(|| non_static_import_path(import))
            .flatten()
            .filter(|_| import.identifier.as_deref() == Some(normalized))
    })?;
    let classes_at = lookup_classes_at(index, |_| true);
    prove_java_single_type_import(&path.segments, java_import_inventory(source, &classes_at)).gap()
}

/// The uncached half of the analyzer's `resolve_imports`: the simple names a
/// file's imports bind, resolved to workspace declarations.
pub fn resolve_java_import_infos(
    source: &dyn JavaSource,
    token: QueryToken<'_>,
    imports: &[ImportInfo],
) -> HashMap<String, CodeUnit> {
    let mut resolved = HashMap::default();
    let mut wildcard_resolved = HashMap::<String, CodeUnit>::default();

    source.with_usage_definitions(token, &mut |definitions| {
        let classes_at = lookup_classes_at(definitions, |_| true);
        let inventory = java_import_inventory(source, &classes_at);
        for import in imports {
            let Some(import_path) = non_static_import_path(import) else {
                continue;
            };
            if import.is_wildcard {
                continue;
            }
            // The split proof decides which declaration the path means. Its
            // first target uses the ordered inventory's representative when no
            // split is proven, and the exact top-level type when one is.
            if let Some(code_unit) =
                prove_java_single_type_import(&import_path.segments, inventory).single_target()
            {
                resolved.insert(code_unit.identifier().to_string(), code_unit);
            }
        }
    });

    let wildcard_packages = imports
        .iter()
        .filter_map(|import| {
            import
                .is_wildcard
                .then(|| non_static_import_path(import))
                .flatten()
                .map(|path| path.render_segments("."))
        })
        .collect::<Vec<_>>();
    let types_by_package = source.source_types_in_packages(token, &wildcard_packages);

    for import in imports {
        let Some(import_path) = non_static_import_path(import) else {
            continue;
        };

        if !import.is_wildcard {
            continue;
        }

        let package_name = import_path.render_segments(".");
        for code_unit in types_by_package.get(&package_name).into_iter().flatten() {
            let identifier = code_unit.identifier().to_string();
            if resolved.contains_key(&identifier) && !wildcard_resolved.contains_key(&identifier) {
                continue;
            }
            if wildcard_resolved.contains_key(&identifier) {
                continue;
            }
            wildcard_resolved.insert(identifier.clone(), code_unit.clone());
            resolved.insert(identifier, code_unit.clone());
        }
    }

    resolved
}

pub fn java_could_import_file(
    source: &dyn JavaSource,
    source_file: &ProjectFile,
    imports: &[ImportInfo],
    target: &ProjectFile,
) -> bool {
    if source_file == target {
        return false;
    }

    let source_package = java_package_name_of(source, source_file).unwrap_or_default();
    let target_package = java_package_name_of(source, target).unwrap_or_default();
    if source_package == target_package {
        return true;
    }

    java_could_import_file_without_source(source, imports, target)
}

pub fn java_could_import_file_without_source(
    source: &dyn JavaSource,
    imports: &[ImportInfo],
    target: &ProjectFile,
) -> bool {
    let target_package = java_package_name_of(source, target).unwrap_or_default();
    let mut target_name = target
        .rel_path()
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or_default()
        .to_string();
    if let Some(stripped) = target_name.strip_suffix(".java") {
        target_name = stripped.to_string();
    }

    let target_type_fqn = if target_package.is_empty() {
        target_name.clone()
    } else {
        format!("{target_package}.{target_name}")
    };

    for import in imports {
        if let Some(path) = static_import_path(import) {
            let owner_len = path
                .segments
                .len()
                .saturating_sub(usize::from(!import.is_wildcard));
            let target_types = source
                .get_declarations(target)
                .into_iter()
                .filter(|declaration| declaration.is_class())
                .map(|declaration| declaration.fq_name())
                .collect::<HashSet<_>>();
            if target_types.is_empty() {
                return true;
            }
            // Every structured owner prefix is a possible enclosing type.
            // Keep the filename-based inference as a conservative fallback for
            // declarations whose structure is unavailable.
            let mut prefix = String::new();
            for segment in &path.segments[..owner_len] {
                if !prefix.is_empty() {
                    prefix.push('.');
                }
                prefix.push_str(segment);
                if target_types.contains(&prefix) || prefix == target_type_fqn {
                    return true;
                }
            }
            continue;
        }
        let Some(path) = non_static_import_path(import) else {
            continue;
        };

        if !import.is_wildcard {
            if import.identifier.as_deref() == Some(target_name.as_str()) {
                return true;
            }
            // An interior segment (neither the leading package root nor
            // the imported terminal) naming the target type marks a
            // nested-type import through it.
            let segments = &path.segments;
            if segments.len() > 2 && segments[1..segments.len() - 1].contains(&target_name) {
                return true;
            }
            continue;
        }

        let import_package = path.render_segments(".");
        if import_package == target_package
            || import_package == format!("{}.{}", target_package, target_name)
        {
            return true;
        }
    }

    false
}

/// The uncached half of the analyzer's `same_package_reference_index`: which
/// files name a type declared in another file of the same package, which Java
/// makes visible without an import.
pub fn compute_java_same_package_reference_index(
    source: &dyn JavaSource,
    parallel: bool,
) -> HashMap<ProjectFile, Arc<HashSet<ProjectFile>>> {
    let files: Vec<_> = source.all_files();
    crate::same_package_reference_index(
        &files,
        |file| {
            let package = java_package_name_of(source, file).unwrap_or_default();
            let names = source
                .top_level_declarations(file)
                .into_iter()
                .filter(|declaration| declaration.is_class() || declaration.is_module())
                .map(|declaration| declaration.identifier().to_string())
                .collect();
            Some((package, names))
        },
        |candidate| {
            let package = java_package_name_of(source, candidate).unwrap_or_default();
            source
                .type_identifiers_of(candidate)
                .map(|identifiers| (package, identifiers.into_iter().collect()))
        },
        parallel,
    )
}

// ---------------------------------------------------------------------------
// Constructors
// ---------------------------------------------------------------------------

/// The callable facts a Java consumer may use to distinguish overloads and
/// constructors. A unit can have several persisted metadata alternatives (for
/// example, repeated metadata alternatives for one CodeUnit), so this value is
/// returned only when every alternative agrees. In particular, an unrecorded
/// modifier is not a proof that a callable is an instance method or an ordinary
/// method.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JavaCallableFacts {
    pub arity: CallableArity,
    pub parameter_types: Option<Vec<String>>,
    pub is_static: bool,
    pub is_constructor: bool,
}

/// Read the complete canonical callable metadata for `unit`.
pub fn java_callable_facts(source: &dyn JavaSource, unit: &CodeUnit) -> Option<JavaCallableFacts> {
    let alternatives = source.signature_metadata(unit);
    let metadata = alternatives.first()?;
    let arity = metadata.callable_arity()?;
    if !metadata.callable_modifiers_recorded() {
        return None;
    }
    let parameter_types = metadata.callable_parameter_types().map(<[String]>::to_vec);
    let is_static = metadata.callable_is_static();
    let is_constructor = metadata.callable_is_constructor();
    if alternatives.iter().any(|alternative| {
        !alternative.callable_modifiers_recorded()
            || alternative.callable_arity() != Some(arity)
            || alternative.callable_parameter_types() != metadata.callable_parameter_types()
            || alternative.callable_is_static() != is_static
            || alternative.callable_is_constructor() != is_constructor
    }) {
        return None;
    }
    Some(JavaCallableFacts {
        arity,
        parameter_types,
        is_static,
        is_constructor,
    })
}

fn java_constructor_shape(
    source: &dyn JavaSource,
    owner: &CodeUnit,
) -> Option<JavaTypeConstructorShape> {
    let alternatives = source.signature_metadata(owner);
    let shape = alternatives.first()?.java_type_constructor_shape()?;
    alternatives
        .iter()
        .all(|metadata| metadata.java_type_constructor_shape() == Some(shape))
        .then_some(shape)
}

/// The direct explicit constructors and source-owned fallback shape for a
/// Java type. `None` means that canonical source facts were absent or
/// conflicting; it is deliberately different from a known shape that rejects
/// a call, so callers do not turn an unavailable read into a false negative.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JavaConstructorContext {
    pub constructors: Vec<CodeUnit>,
    pub owner_shape_accepts: bool,
}

/// Classify exact-FQN callable candidates and the source-level constructor
/// shape from canonical indexed facts.
///
/// Java permits an ordinary method to have the same simple name as its
/// enclosing class, so FQN and arity alone cannot distinguish the two.
pub fn java_constructor_context(
    source: &dyn JavaSource,
    owner: &CodeUnit,
    candidates: Vec<CodeUnit>,
    call_arity: Option<usize>,
) -> Option<JavaConstructorContext> {
    let owner_children = source.direct_children(owner);
    let mut has_explicit_constructor = false;
    let mut constructor_children = HashSet::default();
    for child in &owner_children {
        if !child.is_function() {
            continue;
        }
        let facts = java_callable_facts(source, child)?;
        if facts.is_constructor {
            has_explicit_constructor = true;
            constructor_children.insert(child.clone());
        }
    }
    let direct_children = owner_children.iter().collect::<HashSet<_>>();
    let constructors = candidates
        .into_iter()
        .filter(|candidate| direct_children.contains(candidate))
        .filter(|candidate| constructor_children.contains(candidate))
        .collect::<Vec<_>>();
    let owner_shape_accepts = match java_constructor_shape(source, owner)? {
        JavaTypeConstructorShape::NoImplicit => false,
        JavaTypeConstructorShape::Default => {
            !has_explicit_constructor && call_arity.is_none_or(|arity| arity == 0)
        }
        JavaTypeConstructorShape::RecordCanonical(arity) => {
            call_arity.is_none_or(|call_arity| arity.accepts(call_arity))
        }
    };
    Some(JavaConstructorContext {
        constructors,
        owner_shape_accepts,
    })
}

/// The type qualifier of `Q.this`, selected from grammar fields.
pub fn java_qualified_this_qualifier(node: Node<'_>) -> Option<Node<'_>> {
    if node.kind() == "field_access"
        && !node.has_error()
        && node.child_by_field_name("field")?.kind() == "this"
    {
        node.child_by_field_name("object")
    } else {
        None
    }
}

/// Classify a method invocation receiver from Java grammar fields and children.
pub fn java_callable_receiver_origin(node: Node<'_>) -> ResolutionCallableReceiverOrigin {
    let Some(object) = node.child_by_field_name("object") else {
        return ResolutionCallableReceiverOrigin::Implicit;
    };
    match object.kind() {
        "this" => ResolutionCallableReceiverOrigin::CurrentInstance,
        "super" => ResolutionCallableReceiverOrigin::Super,
        _ => {
            // The grammar represents `Outer.super.method()` with `Outer` as
            // the object field and a second, direct `super` child. It is still
            // a superclass dispatch rather than an ordinary explicit value.
            let mut cursor = node.walk();
            if node
                .named_children(&mut cursor)
                .any(|child| child.kind() == "super")
            {
                ResolutionCallableReceiverOrigin::Super
            } else {
                ResolutionCallableReceiverOrigin::ExplicitExpression
            }
        }
    }
}

/// Whether a creation declares an anonymous class body.
pub fn java_has_anonymous_class_body(node: Node<'_>) -> bool {
    let mut cursor = node.walk();
    node.named_children(&mut cursor)
        .any(|child| child.kind() == "class_body")
}

/// The enclosing instance of a qualified creation, selected from grammar children.
pub fn java_object_creation_enclosing_expression<'tree>(
    node: Node<'tree>,
    type_node: Node<'tree>,
) -> Option<Node<'tree>> {
    let arguments = node
        .child_by_field_name("arguments")
        .map(|child| child.id());
    let type_arguments = node
        .child_by_field_name("type_arguments")
        .map(|child| child.id());
    let mut candidates = brokk_bifrost_core::analyzer::tree_walk::named_children(node)
        .into_iter()
        .filter(|child| {
            child.end_byte() <= type_node.start_byte()
                && !child.is_extra()
                && Some(child.id()) != arguments
                && Some(child.id()) != type_arguments
                && !matches!(child.kind(), "annotation" | "marker_annotation")
        });
    let enclosing = candidates.next();
    assert!(
        candidates.next().is_none(),
        "Java object creation has at most one leading primary expression"
    );
    enclosing
}

#[test]
fn local_class_index_preserves_header_and_use_site_rules() {
    use super::source_facts::JavaFileSourceFacts;
    use LexicalTypeResolution::*;
    use brokk_bifrost_core::analyzer::Range;
    use brokk_bifrost_core::analyzer::model::CodeUnitType;
    use brokk_bifrost_core::analyzer::source_facts::{
        SourceDeclaration, SourceDeclarationId, SourceFactRows, SourceOccurrence,
        SourceOccurrenceId, SourceOccurrenceProvenance,
    };

    let mut fq = FqName::new();
    fq.push(segment_interner().intern("Local", SegmentKind::Type));
    let unit = CodeUnit::from_fq(
        ProjectFile::new(std::env::temp_dir(), "Host.java"),
        CodeUnitType::Class,
        fq,
        0,
        None,
        false,
    );
    let occurrence = |start_byte, end_byte| SourceOccurrence {
        range: Range {
            start_byte,
            end_byte,
            start_line: 1,
            end_line: 1,
        },
        provenance: SourceOccurrenceProvenance::PrimaryNode,
    };
    let id = SourceDeclarationId::new;
    let occ = SourceOccurrenceId::new;
    let local = |declaration, scope| JavaLocalTypeFact {
        declaration: id(declaration),
        lexical_scope: occ(scope),
    };
    let mut mounted = JavaFileSourceFacts {
        source: SourceFactRows::new(
            vec![
                occurrence(0, 100),
                occurrence(20, 60),
                occurrence(10, 15),
                occurrence(25, 30),
                occurrence(35, 40),
            ],
            (2..=4)
                .map(|i| SourceDeclaration {
                    occurrence: occ(i),
                    name: None,
                })
                .collect(),
        ),
        facts: Default::default(),
        declaration_units: HashMap::default(),
        retention_charge: Default::default(),
    };
    mounted.facts.local_types = vec![local(1, 1), local(0, 0)];
    for i in 0..2 {
        mounted.declaration_units.insert(id(i), vec![unit.clone()]);
    }
    let one = std::slice::from_ref(&unit);
    let two = [unit.clone(), unit.clone()];
    let index = JavaLocalClassIndex::build(&mounted);
    // The first child consumes the currently invisible inner declaration.
    assert!(matches!(index.nearest_header_candidate(one, 10), NotFound));
    assert!(matches!(index.nearest_header_candidate(&two, 10), Resolved(u) if u == unit));
    assert!(!index.candidate_visible(&unit, 10));
    assert!(index.candidate_visible(&unit, 11));
    assert!(matches!(
        index.nearest_header_candidate(&two, 25),
        Resolved(_)
    ));
    assert!(index.candidate_visible(&unit, 26));
    assert!(matches!(index.nearest_header_candidate(one, 60), NotFound));
    assert!(!index.candidate_visible(&unit, 100));

    mounted.facts.local_types.push(local(2, 1));
    let missing = JavaLocalClassIndex::build(&mounted);
    assert!(matches!(
        missing.nearest_header_candidate(&two, 35),
        Blocked
    ));
    assert!(missing.candidate_visible(&unit, 35));
    assert!(!missing.candidate_visible(&unit, 36));
    assert!(missing.candidate_visible(&unit, 60));

    mounted.declaration_units.insert(id(2), vec![unit.clone()]);
    let tied = JavaLocalClassIndex::build(&mounted);
    let three = [unit.clone(), unit.clone(), unit.clone()];
    assert!(matches!(tied.nearest_header_candidate(&three, 36), Blocked));
    assert!(!tied.candidate_visible(&unit, 36));

    mounted.facts.local_types = vec![local(0, 0)];
    mounted.declaration_units.insert(id(0), two.to_vec());
    let duplicate = JavaLocalClassIndex::build(&mounted);
    assert!(matches!(
        duplicate.nearest_header_candidate(&two, 11),
        Blocked
    ));
    assert!(matches!(
        duplicate.nearest_header_candidate(&three, 9),
        Blocked
    ));
    assert!(duplicate.candidate_visible(&unit, 11));
}
