use crate::analyzer::scala::syntax::{enclosing_template, template_kind};
use crate::analyzer::usages::get_definition::scala;
use brokk_bifrost_core::analyzer::capabilities::ImportAnalysisProvider;

use brokk_bifrost_analysis::analyzer::CodeUnit;
use brokk_bifrost_analysis::analyzer::IAnalyzer;
use brokk_bifrost_analysis::analyzer::Language;
use brokk_bifrost_analysis::analyzer::ProjectFile;
use brokk_bifrost_analysis::analyzer::Range;
use brokk_bifrost_analysis::analyzer::common::language_for_file;
use brokk_bifrost_analysis::analyzer::resolve_analyzer;
use brokk_bifrost_analysis::analyzer::usages::get_definition::*;
use brokk_bifrost_analysis::analyzer::usages::receiver_analysis::ReceiverAnalysisBudget;
use brokk_bifrost_analysis::analyzer::usages::reference_site::ResolvedReferenceSite;
use brokk_bifrost_analysis::cancellation::CancellationToken;
use brokk_bifrost_analysis::hash::HashSet;
use brokk_bifrost_core::analyzer::definition_lookup::BoundedDefinitionLookup;
use brokk_bifrost_core::analyzer::definition_lookup::sort_units;
use brokk_bifrost_core::analyzer::memo_attribution::{ReplayingMemo, ReplayingMemoEntry};
use brokk_bifrost_core::analyzer::project_reads::OpaqueReadReceipt;
use brokk_bifrost_core::analyzer::usages::local_inference::LocalInferenceConfig;
use brokk_bifrost_core::analyzer::usages::local_inference::LocalInferenceEngine;
use brokk_bifrost_core::analyzer::usages::resolution_session::BoundedResolution;
use brokk_bifrost_core::analyzer::usages::resolution_session::ResolutionSession;
use std::ops::ControlFlow;
use std::sync::Arc;
use tree_sitter::Node;
use tree_sitter::Tree;

use crate::analyzer::ScalaAnalyzer;

use brokk_bifrost_jvm::scala::graph::resolver::package_name_of as scala_package_name_of;
use brokk_bifrost_jvm::scala::graph::syntax::ScalaPackageContextIndex;

#[derive(Clone)]
pub(crate) struct ScalaDefinitionContext {
    pub(crate) file: ProjectFile,
    pub(crate) package: Arc<str>,
    pub(crate) imports: Arc<Vec<ImportInfo>>,
}

#[derive(Default)]
pub(crate) struct ScalaDefinitionState {
    scala_contexts: HashMap<ProjectFile, ScalaDefinitionContext>,
    scala_package_contexts: HashMap<ProjectFile, ScalaPackageContextIndex>,
    pub(crate) scala_lookup_cache: ScalaLookupCache,
}

impl brokk_bifrost_analysis::analyzer::usages::get_definition::DefinitionLanguageState
    for ScalaDefinitionState
{
    fn retention_bytes(&self) -> Option<usize> {
        Some(brokk_bifrost_core::retention_budget::RetainedBytes::retained_bytes(self))
    }
}

impl brokk_bifrost_core::retention_budget::RetainedBytes for ScalaDefinitionState {
    /// Conservative: charge complete shared immutable imports per context.
    fn retained_bytes(&self) -> usize {
        std::mem::size_of::<Self>()
            + brokk_bifrost_core::hash::allocated_table_slot_bytes::<(
                ProjectFile,
                ScalaDefinitionContext,
            )>(self.scala_contexts.capacity())
            + self
                .scala_contexts
                .iter()
                .map(|(file, context)| {
                    file.retained_bytes()
                        + context.file.retained_bytes()
                        + context.package.retained_bytes()
                        + context.imports.as_ref().retained_bytes()
                        + 4 * std::mem::size_of::<usize>()
                })
                .sum::<usize>()
            + brokk_bifrost_core::hash::allocated_table_slot_bytes::<(
                ProjectFile,
                ScalaPackageContextIndex,
            )>(self.scala_package_contexts.capacity())
            + self
                .scala_package_contexts
                .iter()
                .map(|(file, context)| file.retained_bytes() + context.retained_bytes())
                .sum::<usize>()
            + self.scala_lookup_cache.retained_bytes()
    }
}

impl ScalaDefinitionState {
    pub(crate) fn scala_context(
        &mut self,
        token: QueryToken<'_>,
        scala: &ScalaAnalyzer,
        file: &ProjectFile,
    ) -> ScalaDefinitionContext {
        self.scala_contexts
            .entry(file.clone())
            .or_insert_with(|| ScalaDefinitionContext {
                file: file.clone(),
                package: Arc::from(scala_package_name_of(scala, file).unwrap_or_default()),
                imports: Arc::new(scala.import_info_of(token, file)),
            })
            .clone()
    }

    pub(crate) fn scala_package_prefixes(
        &mut self,
        file: &ProjectFile,
        root: Node<'_>,
        source: &str,
        byte: usize,
    ) -> Vec<String> {
        self.scala_package_contexts
            .entry(file.clone())
            .or_insert_with(|| ScalaPackageContextIndex::new(root, source))
            .prefixes_at(byte)
            .to_vec()
    }

    #[cfg(test)]
    pub(crate) fn scala_lookup_cache_counts(&self) -> (usize, usize) {
        (
            self.scala_lookup_cache.direct_children_builds_for_test(),
            self.scala_lookup_cache.direct_ancestor_builds_for_test(),
        )
    }
}

use crate::analyzer::JavaAnalyzer;

use brokk_bifrost_jvm::scala::graph::resolver::import_candidate_fq_names;

use brokk_bifrost_jvm::scala::graph::resolver::import_candidate_owner_fq_names;

use brokk_bifrost_jvm::scala::graph::resolver::scala_builtin_type_name;

use brokk_bifrost_jvm::scala::graph::resolver::scala_extension_receiver_matches_resolved;

use brokk_bifrost_jvm::scala::graph::resolver::scala_literal_type_name;

use brokk_bifrost_jvm::scala::graph::syntax::node_text as scala_node_text;

use brokk_bifrost_jvm::scala::graph::resolver::scala_normalized_fq_name;

use brokk_bifrost_core::analyzer::code_unit_index::CodeUnitIndex;

use brokk_bifrost_jvm::scala::imports::scala_import_infos_from_node;

use brokk_bifrost_core::analyzer::model::ScalaExportSelector;

use brokk_bifrost_jvm::scala::supertypes::ScalaSupertypeLookupPath;

use brokk_bifrost_jvm::scala::wildcard_imports::ScalaWildcardImportEnvironment;

use brokk_bifrost_jvm::scala::wildcard_imports::ScalaWildcardOwnerFacts;

use brokk_bifrost_jvm::scala::wildcard_imports::resolve_scala_wildcard_import_environment;

use brokk_bifrost_jvm::scala::wildcard_imports::scala_enclosing_package_root_candidates;

use brokk_bifrost_jvm::scala::imports::scala_enclosing_template_owner_fq_names;

use crate::analyzer::scala::scala_generated_companion_owner;

use brokk_bifrost_jvm::scala::wildcard_imports::scala_import_path;

use brokk_bifrost_jvm::scala::wildcard_imports::scala_import_path_candidates;

use brokk_bifrost_jvm::scala::wildcard_imports::scala_import_visible_at;

use brokk_bifrost_jvm::scala::imports::scala_lexical_scope_path_at;

use brokk_bifrost_jvm::scala::imports::scala_lexical_scope_path_checked;

use brokk_bifrost_jvm::scala::scala_nested_type_candidates;

use brokk_bifrost_jvm::scala::wildcard_imports::scala_package_prefixes_at;

use brokk_bifrost_jvm::scala::wildcard_imports::scala_package_prefixes_at_checked;

use brokk_bifrost_jvm::scala::scala_simple_type_name;

use brokk_bifrost_jvm::scala::supertypes::scala_type_lookup_segments;

use brokk_bifrost_core::analyzer::structural::resolution::HierarchyRelation;

use brokk_bifrost_core::analyzer::structural::resolution::MemberDispatchTier;

use brokk_bifrost_core::analyzer::structural::resolution::PrecedenceTier;

use brokk_bifrost_core::analyzer::structural::resolution::RejectionReason;

use brokk_bifrost_analysis::analyzer::usages::applicability::ApplicabilityOutcome;

use brokk_bifrost_analysis::analyzer::usages::applicability::CandidateApplicability;

use brokk_bifrost_core::analyzer::usages::reference_site::node_range;

use brokk_bifrost_analysis::analyzer::usages::target_kind::TypeLookupTargetKind;

use brokk_bifrost_analysis::analyzer::analyzer_definition_lookup::ForwardQueryProvider;

use brokk_bifrost_core::analyzer::model::ImportInfo;

use brokk_bifrost_core::analyzer::model::SignatureMetadata;

use brokk_bifrost_core::analyzer::model::StructuredImportPath;

use brokk_bifrost_core::analyzer::model::StructuredImportScope;
use brokk_bifrost_core::analyzer::query_token::QueryToken;
use brokk_bifrost_core::analyzer::scala_facts::scala_callable_role_for_parent;
use brokk_bifrost_core::analyzer::structural::callable::ApplicabilityVerdict;
use brokk_bifrost_core::analyzer::structural::callable::CallableRejectionReason;
use brokk_bifrost_jvm::java::graph::resolver::java_callable_arity;
use brokk_bifrost_jvm::scala::graph::inverted::scala_named_template_owner;
pub(super) use brokk_bifrost_jvm::scala::graph::inverted::scala_postfix_operator_node as scala_postfix_method_node;
use brokk_bifrost_jvm::scala::graph::inverted::scala_postfix_receiver_node;
use brokk_bifrost_jvm::scala::graph::local::{
    ScalaLocalBinding, precise_scala_binding, seed_scala_binding,
    seed_scala_binding_with_receiver_declaration,
};
use brokk_bifrost_jvm::scala::graph::namespace::{
    ScalaDirectAncestorResolution, ScalaTiedSupertypes, ScalaTypeNamespaceResolution,
    ScalaUnindexedTypeBinding, resolve_exact_lexical_type_namespace,
    scala_anonymous_instance_for_template, scala_nearest_unindexed_type_binding,
    scala_qualified_type_root, scala_tied_tier_declarations, scala_type_reference_is_singleton,
    scala_unindexed_type_binding_shadows,
};
use brokk_bifrost_jvm::scala::graph::resolver::{
    method_signature_arity, resolved_extension_receiver_type,
};
use brokk_bifrost_jvm::scala::graph::syntax::{
    ScalaCallArgumentListKind, ScalaCallShapeMismatch, ScalaCallSiteShape, ScalaCallableMismatch,
    ScalaCallableParameterList, ScalaCallableRole, ScalaCallableSiteRole,
    ScalaCallableSourceAlternative, ScalaDeclaredResult, ScalaFunctionParameterShape,
    ScalaParameterListKind, ScalaParameterTypeIdentity, ScalaQualifiedStableTypeRole,
    applied_expression_for_reference, call_arities_for_reference, call_site_shape_for_reference,
    enclosing_template_declarations, is_enclosing_template_qualifier_reference,
    is_extractor_reference, is_infix_type_operator_reference, is_scala_case_pattern_binder,
    is_scala_class_reference, is_scala_named_argument_assignment, is_semantic_call_argument,
    named_argument_label_owner, qualified_stable_type_reference,
    scala_callable_alternative_is_candidate, scala_callable_alternative_matches,
    scala_callable_alternative_mismatch, scala_callable_completes_call,
    scala_definition_binder_names, scala_method_value_site, scala_pattern_binder_names,
    template_self_types,
};
use brokk_bifrost_jvm::scala::scala_normalize_fq_name;
use brokk_bifrost_jvm::scala::supertypes::scala_type_lookup_segments_with;
use brokk_bifrost_jvm::scala::wildcard_imports::ScalaWildcardImportOwner;
use std::cell::{Cell, RefCell};
use std::collections::{HashMap, VecDeque};

struct ForwardScalaExtensionMethod {
    fqn: String,
    receiver_type: Option<String>,
    /// The declaration whose signature stated `receiver_type`. A Scala
    /// extension fq name can name several overloads with different declared
    /// receivers, so the exact declaration is what attribution needs (#1477).
    declaration: CodeUnit,
}

#[derive(Clone)]
struct ForwardScalaCallableAlternative {
    role: ScalaCallableRole,
    shape: Vec<ScalaCallableParameterList>,
    result: ScalaDeclaredResult,
    parameter_types: Vec<Vec<Option<ScalaParameterTypeIdentity>>>,
    parameter_function_shapes: Vec<Vec<Option<ScalaFunctionParameterShape>>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum ScalaOwnerKind {
    Class,
    SingletonObject,
    TypeNamespace,
}

impl ScalaOwnerKind {
    fn exact_name(self, candidate: String) -> String {
        match self {
            Self::Class => candidate.trim_end_matches('$').to_string(),
            Self::SingletonObject if candidate.ends_with('$') => candidate,
            Self::SingletonObject => format!("{candidate}$"),
            Self::TypeNamespace => candidate,
        }
    }
}

fn scala_unit_matches_owner_kind(
    scala: &ScalaAnalyzer,
    unit: &CodeUnit,
    kind: ScalaOwnerKind,
) -> bool {
    // Every Scala type-namespace declaration is a `Class` unit, aliases
    // included (#2878), so each owner kind states which of them it admits: a
    // `Class` owner is a declared class, trait, or enum and never an alias,
    // while `TypeNamespace` is the kind that does admit one.
    match kind {
        ScalaOwnerKind::Class => {
            unit.is_class() && !unit.short_name().ends_with('$') && !scala.is_type_alias(unit)
        }
        ScalaOwnerKind::SingletonObject => {
            unit.is_class() && unit.short_name().ends_with('$') && !scala.is_type_alias(unit)
        }
        ScalaOwnerKind::TypeNamespace => {
            unit.is_class() && !unit.short_name().ends_with('$') || scala.is_type_alias(unit)
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct ScalaOwnerIdentity {
    fqn: String,
    kind: ScalaOwnerKind,
    _declaration: CodeUnit,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum ScalaReceiverOwner {
    Exact(CodeUnit),
    Logical(String),
}

impl ScalaReceiverOwner {
    fn fq_name(&self) -> String {
        match self {
            Self::Exact(owner) => owner.fq_name(),
            Self::Logical(owner_fqn) => owner_fqn.clone(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum ScalaNameResolution {
    Resolved(ScalaOwnerIdentity),
    MissingExplicitImport,
    Ambiguous(Vec<ScalaOwnerIdentity>),
    Unresolved,
}

/// Answer a Scala ambiguity under the diagnostic kind that names the tier where
/// the tie arose, carrying the declarations the resolver was choosing between.
///
/// `contenders` must hold declarations the REFERENCE could denote. A tie at an
/// intermediate tier -- an owner segment, a companion, a supertype whose own
/// name is ambiguous -- holds no declaration of the referenced name, so it
/// passes an empty list and the answer stays a plain miss under the same kind:
/// naming an owner as if it were the target would assert something the resolver
/// did not find, and the reference's real target may well live under exactly
/// one of the tied owners, which is a gap worth grading (#2167).
fn scala_ambiguous_outcome(
    kind: &'static str,
    contenders: Vec<CodeUnit>,
    message: String,
) -> DefinitionLookupOutcome {
    if contenders.is_empty() {
        return no_definition(kind, message);
    }
    ambiguous_candidates_outcome_of_kind(contenders, kind, message)
}

/// The physical declarations behind a tie between owner identities.
fn scala_owner_declarations(owners: Vec<ScalaOwnerIdentity>) -> Vec<CodeUnit> {
    owners
        .into_iter()
        .map(|owner| owner._declaration)
        .collect::<Vec<_>>()
}

/// Request-scoped, candidate-query replacement for Scala's global inverted
/// graph resolver.  It resolves only names visible from one file and never
/// enumerates a package or builds `ProjectTypes`.
struct ForwardScalaNameResolver<'a> {
    scala: &'a ScalaAnalyzer,
    support: &'a dyn BoundedDefinitionLookup,
    file: ProjectFile,
    package: Arc<str>,
    package_prefixes: Arc<Vec<String>>,
    lexical_scopes: Arc<Vec<StructuredImportScope>>,
    reference_byte: Option<usize>,
    imports: Arc<Vec<ImportInfo>>,
}

type ScalaNameResolver<'a> = ForwardScalaNameResolver<'a>;

// One definition batch resolves several requests under sibling captures.
// Each query-owned projection must replay the inputs of its completed value.
type ScalaLookupMemo<V> =
    ReplayingMemo<RefCell<HashMap<CodeUnit, Arc<ReplayingMemoEntry<V, OpaqueReadReceipt>>>>>;

fn scala_lookup_value<V: Clone>(
    memo: &ScalaLookupMemo<V>,
    scala: &ScalaAnalyzer,
    owner: &CodeUnit,
    build: impl FnOnce() -> V,
) -> V {
    let value = memo
        .read(
            &scala
                .tree_sitter_analyzer()
                .read_capability()
                .memo_attribution(),
            |rows, capture| {
                if let Some(value) = rows.borrow().get(owner).cloned() {
                    return Ok::<_, std::convert::Infallible>(value);
                }
                let value = Arc::new(capture.build(build));
                if value.retainable_in(
                    brokk_bifrost_core::analyzer::reuse_verdict::MemoRetentionScope::Run,
                ) {
                    Ok(Arc::clone(
                        rows.borrow_mut().entry(owner.clone()).or_insert(value),
                    ))
                } else {
                    brokk_bifrost_core::profile_count!("memo.not_retained.run", 1);
                    Ok(value)
                }
            },
        )
        .expect("infallible Scala lookup projection");
    (*value).clone()
}

#[derive(Default)]
pub(crate) struct ScalaLookupCache {
    direct_children_by_owner: ScalaLookupMemo<Vec<CodeUnit>>,
    direct_ancestors_by_owner: ScalaLookupMemo<ScalaDirectAncestorResolution>,
    #[cfg(test)]
    direct_children_builds: Cell<usize>,
    #[cfg(test)]
    direct_ancestor_builds: Cell<usize>,
}

impl brokk_bifrost_core::retention_budget::RetainedBytes for ScalaLookupCache {
    fn retained_bytes(&self) -> usize {
        let key_bytes = |key: &OpaqueReadReceipt| key.retained_bytes();
        std::mem::size_of::<Self>()
            + self.direct_children_by_owner.account(|memo| {
                let values = memo.borrow();
                brokk_bifrost_core::hash::allocated_table_slot_bytes::<(CodeUnit, Arc<ReplayingMemoEntry<Vec<CodeUnit>, OpaqueReadReceipt>>)>(values.capacity())
                    + values.iter().map(|(owner, entry)| owner.retained_bytes() + entry.retained_bytes(key_bytes) + entry.value().retained_bytes() + 2 * std::mem::size_of::<usize>()).sum::<usize>()
            })
            + self.direct_ancestors_by_owner.account(|memo| {
                let values = memo.borrow();
                brokk_bifrost_core::hash::allocated_table_slot_bytes::<(CodeUnit, Arc<ReplayingMemoEntry<ScalaDirectAncestorResolution, OpaqueReadReceipt>>)>(values.capacity())
                    + values.iter().map(|(owner, entry)| {
                        let value_bytes = match entry.value() {
                            ScalaDirectAncestorResolution::Resolved(values) | ScalaDirectAncestorResolution::Incomplete(values) => values.retained_bytes(),
                            ScalaDirectAncestorResolution::Ambiguous { resolved, tied } => resolved.retained_bytes() + match tied {
                                brokk_bifrost_jvm::scala::graph::namespace::ScalaTiedSupertypes::Named(values) => values.retained_bytes(),
                                brokk_bifrost_jvm::scala::graph::namespace::ScalaTiedSupertypes::Unnamed => 0,
                            },
                        };
                        owner.retained_bytes() + entry.retained_bytes(key_bytes) + value_bytes + 2 * std::mem::size_of::<usize>()
                    }).sum::<usize>()
            })
    }
}

impl ScalaLookupCache {
    fn direct_children(
        &self,
        scala: &ScalaAnalyzer,
        support: &dyn BoundedDefinitionLookup,
        owner: &CodeUnit,
    ) -> Vec<CodeUnit> {
        scala_lookup_value(&self.direct_children_by_owner, scala, owner, || {
            #[cfg(test)]
            self.direct_children_builds
                .set(self.direct_children_builds.get() + 1);
            support.fqn_direct_children(&owner.fq_name())
        })
    }

    fn direct_ancestors(
        &self,
        token: QueryToken<'_>,
        scala: &ScalaAnalyzer,
        support: &dyn BoundedDefinitionLookup,
        owner: &CodeUnit,
    ) -> ScalaDirectAncestorResolution {
        scala_lookup_value(&self.direct_ancestors_by_owner, scala, owner, || {
            #[cfg(test)]
            self.direct_ancestor_builds
                .set(self.direct_ancestor_builds.get() + 1);
            scala_forward_direct_ancestor_resolution(scala, token, support, owner)
        })
    }

    #[cfg(test)]
    pub(crate) fn direct_children_builds_for_test(&self) -> usize {
        self.direct_children_builds.get()
    }

    #[cfg(test)]
    pub(crate) fn direct_ancestor_builds_for_test(&self) -> usize {
        self.direct_ancestor_builds.get()
    }
}

pub(crate) struct ScalaDefinitionProvider<'a> {
    scala: &'a ScalaAnalyzer,
    java: Option<&'a JavaAnalyzer>,
    session: &'a ResolutionSession,
}

impl<'a> ScalaDefinitionProvider<'a> {
    pub(crate) fn new(
        scala: &'a ScalaAnalyzer,
        java: Option<&'a JavaAnalyzer>,
        session: &'a ResolutionSession,
    ) -> Self {
        Self {
            scala,
            java,
            session,
        }
    }

    fn direct_children(&self, owner: &CodeUnit) -> Vec<CodeUnit> {
        if owner.source().language() == Language::Java {
            return self
                .java
                .map(|java| self.session.query_rows(|| java.direct_children(owner)))
                .unwrap_or_default();
        }
        self.session
            .query_limited_rows(|limit| self.scala.direct_children_limited(owner, limit))
    }

    fn imports(&self, token: QueryToken<'_>, file: &ProjectFile) -> Vec<ImportInfo> {
        self.session
            .query_limited_rows(|limit| self.scala.import_info_of_limited(token, file, limit))
    }

    fn ranges(&self, unit: &CodeUnit) -> Vec<Range> {
        if unit.source().language() == Language::Java {
            return self
                .java
                .map(|java| self.session.query_rows(|| java.ranges(unit)))
                .unwrap_or_default();
        }
        self.session
            .query_limited_rows(|limit| self.scala.ranges_limited(unit, limit))
    }

    fn signature_metadata(&self, unit: &CodeUnit) -> Vec<SignatureMetadata> {
        if unit.source().language() == Language::Java {
            return self
                .java
                .map(|java| self.session.query_rows(|| java.signature_metadata(unit)))
                .unwrap_or_default();
        }
        self.session
            .query_limited_rows(|limit| self.scala.signature_metadata_limited(unit, limit))
    }

    fn supertype_lookup_paths(&self, unit: &CodeUnit) -> Vec<String> {
        self.session
            .query_limited_rows(|limit| self.scala.supertype_lookup_paths_limited(unit, limit))
    }

    fn raw_supertypes(&self, unit: &CodeUnit) -> Vec<String> {
        self.session
            .query_limited_rows(|limit| self.scala.raw_supertypes_limited(unit, limit))
    }
}

impl BoundedDefinitionLookup for ScalaDefinitionProvider<'_> {
    fn fqn(&self, fqn: &str) -> Vec<CodeUnit> {
        let mut units = self.session.query_limited_rows(|limit| {
            self.scala
                .declaration_candidates_by_fqn_limited(fqn, false, limit, || {
                    self.session.observe_cancellation()
                })
        });
        if units.is_empty() && self.session.observe_cancellation() {
            units = self.session.query_limited_rows(|limit| {
                self.scala
                    .declaration_candidates_by_fqn_limited(fqn, true, limit, || {
                        self.session.observe_cancellation()
                    })
            });
        }
        if units.is_empty()
            && self.session.observe_cancellation()
            // Scala identifiers never contain a literal `.`, so the shared
            // structured splitter's terminal segment reproduces
            // `rsplit('.').next()` exactly.
            && let Some(terminal) =
                brokk_bifrost_core::analyzer::symbol_path::parse_symbol_path(Language::Scala, fqn)
                    .pop()
                    .filter(|name| !name.is_empty())
        {
            let normalized = brokk_bifrost_jvm::scala::scala_normalize_full_name(fqn);
            let plain = terminal.trim_end_matches('$').to_string();
            let mut identifiers = vec![terminal.clone()];
            if !plain.is_empty() && plain != terminal {
                identifiers.push(plain);
            }
            for identifier in identifiers {
                units.extend(
                    self.session
                        .query_limited_rows(|limit| {
                            self.scala.declaration_candidates_by_identifier_limited(
                                &identifier,
                                limit,
                                || self.session.observe_cancellation(),
                            )
                        })
                        .into_iter()
                        .filter(|unit| {
                            unit.fq_name() == fqn
                                || brokk_bifrost_jvm::scala::scala_normalize_full_name(
                                    &unit.fq_name(),
                                ) == normalized
                        }),
                );
            }
        }
        sort_units(&mut units);
        units.dedup();
        units
    }

    fn fqn_in_language(&self, fqn: &str, language: Language) -> Vec<CodeUnit> {
        match language {
            Language::Scala => self.fqn(fqn),
            Language::Java => {
                let Some(java) = self.java else {
                    return Vec::new();
                };
                let mut units = self.session.query_rows(|| java.forward_definition_fqn(fqn));
                sort_units(&mut units);
                units.dedup();
                units
            }
            _ => {
                // The bounded receiver path does not materialize another
                // language's provider speculatively. An absent cross-language
                // candidate is a resolution boundary, not resource exhaustion.
                Vec::new()
            }
        }
    }

    fn file_identifier(&self, _file: &ProjectFile, _ident: &str) -> Vec<CodeUnit> {
        // Bounded Scala resolution requires a parser-derived lexical/import
        // path or an exact FQN. It intentionally exposes no same-file
        // identifier fallback through the shared lookup trait.
        Vec::new()
    }

    fn fqn_direct_children(&self, fqn: &str) -> Vec<CodeUnit> {
        brokk_bifrost_analysis::analyzer::usages::get_definition::fqn_direct_children(
            self.fqn(fqn),
            |owner| self.direct_children(owner),
            || self.session.observe_cancellation(),
        )
    }

    fn package_exists(&self, package: &str) -> bool {
        self.session
            .query(|| self.scala.workspace_package_exists(package))
            .unwrap_or(false)
    }

    fn package_exists_in_language(&self, package: &str, language: Language) -> bool {
        crate::analyzer::scala::scala_package_exists_in_language(language, package, |package| {
            self.package_exists(package)
        })
    }

    fn fqn_prefix_exists(&self, prefix: &str) -> bool {
        self.session
            .query(|| self.scala.workspace_fqn_prefix_exists(prefix))
            .unwrap_or(false)
    }
}

fn scala_name_resolver_for_unit<'a>(
    scala: &'a ScalaAnalyzer,
    token: QueryToken<'a>,
    support: &'a dyn BoundedDefinitionLookup,
    unit: &CodeUnit,
) -> ScalaNameResolver<'a> {
    let resolver = ScalaNameResolver::for_file(scala, token, support, unit.source());
    let Some((package_prefixes, lexical_scopes, reference_byte)) =
        scala.import_lexical_context_for_unit(unit)
    else {
        return resolver;
    };
    resolver.with_lexical_context(package_prefixes, lexical_scopes, reference_byte)
}

impl<'a> ForwardScalaNameResolver<'a> {
    fn for_file(
        scala: &'a ScalaAnalyzer,
        token: QueryToken<'_>,
        support: &'a dyn BoundedDefinitionLookup,
        file: &ProjectFile,
    ) -> Self {
        Self::for_batch(
            scala,
            support,
            &ScalaDefinitionContext {
                file: file.clone(),
                package: Arc::from(scala_package_name_of(scala, file).unwrap_or_default()),
                imports: Arc::new(scala.import_info_of(token, file)),
            },
        )
    }

    fn for_batch(
        scala: &'a ScalaAnalyzer,
        support: &'a dyn BoundedDefinitionLookup,
        batch: &ScalaDefinitionContext,
    ) -> Self {
        Self {
            scala,
            support,
            file: batch.file.clone(),
            package: Arc::clone(&batch.package),
            package_prefixes: Arc::new(vec![batch.package.to_string()]),
            lexical_scopes: Arc::new(Vec::new()),
            reference_byte: None,
            imports: Arc::clone(&batch.imports),
        }
    }

    fn with_lexical_context(
        mut self,
        package_prefixes: Vec<String>,
        lexical_scopes: Vec<StructuredImportScope>,
        reference_byte: usize,
    ) -> Self {
        if !package_prefixes.is_empty() {
            self.package_prefixes = Arc::new(package_prefixes);
        }
        self.lexical_scopes = Arc::new(lexical_scopes);
        self.reference_byte = Some(reference_byte);
        self
    }

    fn visible_imports(&self) -> impl Iterator<Item = &ImportInfo> {
        self.imports.iter().filter(|import| {
            self.reference_byte.is_none_or(|reference_byte| {
                scala_import_visible_at(
                    import,
                    &self.package_prefixes,
                    &self.lexical_scopes,
                    reference_byte,
                )
            })
        })
    }

    fn resolve(&self, raw: &str) -> Option<String> {
        scala_resolved_owner_fqn(self.resolve_owner(raw, ScalaOwnerKind::Class))
    }

    fn resolve_singleton(&self, raw: &str) -> Option<String> {
        scala_resolved_owner_fqn(self.resolve_owner(raw, ScalaOwnerKind::SingletonObject))
    }

    fn resolve_explicit_singleton(&self, raw: &str) -> ScalaNameResolution {
        let simple = raw.trim();
        if simple.is_empty() {
            return ScalaNameResolution::Unresolved;
        }
        self.resolve_explicit_owner_segments(&[simple.to_string()], ScalaOwnerKind::SingletonObject)
    }

    fn resolve_owner(&self, raw: &str, kind: ScalaOwnerKind) -> ScalaNameResolution {
        let simple = raw.trim();
        if simple.is_empty() {
            return ScalaNameResolution::Unresolved;
        }
        self.resolve_owner_segments(&[simple.to_string()], kind)
    }

    /// Resolve only bindings that legally precede Scala's implicit `scala.*`
    /// namespace. Compiler lattice types have no source declaration, but a
    /// lexical/current-package type or an explicit import with the same local
    /// spelling still has ordinary Scala shadowing semantics.
    fn resolve_intrinsic_shadow(&self, name: &str, kind: ScalaOwnerKind) -> ScalaNameResolution {
        let segments = [name.to_string()];
        match self.resolve_explicit_owner_segments(&segments, kind) {
            ScalaNameResolution::Resolved(owner)
                if scala_normalized_fq_name(&owner.fqn) != format!("scala.{name}") =>
            {
                return ScalaNameResolution::Resolved(owner);
            }
            ScalaNameResolution::MissingExplicitImport => {
                let has_non_intrinsic_import = self.visible_imports().any(|import| {
                    if import.is_wildcard {
                        return false;
                    }
                    let Some(path) = scala_import_path(import) else {
                        return false;
                    };
                    // `ImportInfo::local_name` is the shared `alias ?? identifier
                    // ?? tail-of-structured-path` desugar; scala's `identifier` is
                    // already alias-resolved at construction, so this agrees with
                    // the old `identifier ?? terminal-of(path)` fallback exactly,
                    // without rejoining then re-splitting `path`.
                    import.local_name() == Some(name)
                        && scala_normalized_fq_name(&path) != format!("scala.{name}")
                });
                if has_non_intrinsic_import {
                    return ScalaNameResolution::MissingExplicitImport;
                }
            }
            ScalaNameResolution::Ambiguous(owners) => {
                return ScalaNameResolution::Ambiguous(owners);
            }
            ScalaNameResolution::Resolved(_) | ScalaNameResolution::Unresolved => {}
        }

        let wildcard = self.resolve_wildcard_owner_segments(&segments, kind);
        if wildcard != ScalaNameResolution::Unresolved {
            return wildcard;
        }

        for package_prefix in self
            .package_prefixes
            .iter()
            .rev()
            .filter(|prefix| !prefix.is_empty() && prefix.as_str() != "scala")
        {
            let outcome = self.resolve_candidate_tier(
                scala_nested_type_candidates(package_prefix.clone(), &segments, false),
                kind,
            );
            if outcome != ScalaNameResolution::Unresolved {
                return outcome;
            }
        }
        ScalaNameResolution::Unresolved
    }

    /// Owner-qualified spellings of `segments` reached through each visible
    /// wildcard import's relative base, qualified by that import's own
    /// lexically enclosing object/class/trait scopes (innermost first).
    ///
    /// Mirrors the plain package-qualified tier built inline just above (and
    /// in `resolve_owner_segments`) — `import_candidate_fq_names(...)`
    /// flat-mapped through `scala_nested_type_candidates` — but resolves the
    /// import's relative base against its enclosing template scopes first,
    /// exactly like the import-token click path
    /// (`scala_import_reference_outcome`) and the wildcard-imported-member
    /// usage path (`scala_wildcard_imported_member_outcome`) already do.
    /// Without this, `object Status { import Registry._; def f = X.y }`
    /// left the qualified-path root `X` unresolved even though `Registry` is
    /// indexed as a sibling of `Status`.
    fn enclosing_owner_qualified_wildcard_candidates<'imports>(
        &self,
        segments: &[String],
        imports: impl Iterator<Item = &'imports ImportInfo>,
    ) -> Vec<String> {
        let mut candidates = Vec::new();
        for import in imports.filter(|import| import.is_wildcard) {
            let Some(structured_path) = import.path.as_ref() else {
                continue;
            };
            let owners = scala_enclosing_template_owner_fq_names(
                self.scala,
                self.scala,
                &self.file,
                structured_path.declaration_start_byte,
            );
            for owner_base in
                scala_owner_qualified_import_candidate_tiers(&owners, &structured_path.segments)
                    .into_iter()
                    .flatten()
            {
                // `owner_base` names the wildcard-imported singleton itself
                // (e.g. `org.http4s.Status$.Registry`); `segments` is looked
                // up *inside* it, so it is used as an owner needing its own
                // `$` decoration here, exactly like any other owner prefix
                // fed into `scala_nested_type_candidates`.
                candidates.extend(scala_nested_type_candidates(owner_base, segments, true));
            }
        }
        candidates
    }

    fn resolve_lookup_path(
        &self,
        path: &ScalaSupertypeLookupPath,
        kind: ScalaOwnerKind,
    ) -> ScalaNameResolution {
        self.resolve_owner_segments(path.segments(), kind)
    }

    fn resolve_type_node(
        &self,
        node: Node<'_>,
        source: &str,
        kind: ScalaOwnerKind,
    ) -> ScalaNameResolution {
        self.resolve_owner_segments(&scala_type_lookup_segments(node, source), kind)
    }

    fn resolve_owner_segments(
        &self,
        segments: &[String],
        kind: ScalaOwnerKind,
    ) -> ScalaNameResolution {
        if segments.is_empty() {
            return ScalaNameResolution::Unresolved;
        }
        if segments.first().is_some_and(|segment| segment == "_root_") {
            return if segments.len() == 1 {
                ScalaNameResolution::Unresolved
            } else {
                self.resolve_absolute_owner_segments(&segments[1..], kind)
            };
        }
        match self.resolve_explicit_owner_segments(segments, kind) {
            ScalaNameResolution::Unresolved => {}
            outcome => return outcome,
        }

        let wildcard = self.resolve_wildcard_owner_segments(segments, kind);
        if wildcard != ScalaNameResolution::Unresolved {
            return wildcard;
        }

        for package_prefix in self
            .package_prefixes
            .iter()
            .rev()
            .filter(|prefix| !prefix.is_empty())
        {
            let outcome = self.resolve_candidate_tier(
                scala_nested_type_candidates(package_prefix.clone(), segments, false),
                kind,
            );
            if outcome != ScalaNameResolution::Unresolved {
                return outcome;
            }
        }

        let package_root = segments.first().expect("non-empty Scala type path");
        let package_tail = &segments[1..];
        for package in scala_enclosing_package_root_candidates(&self.package_prefixes, package_root)
        {
            if !self.support.package_exists(&package) {
                continue;
            }
            let outcome = self.resolve_candidate_tier(
                scala_nested_type_candidates(package, package_tail, false),
                kind,
            );
            if outcome != ScalaNameResolution::Unresolved {
                return outcome;
            }
        }

        // `scala.*` is imported by every Scala compilation unit. Keep this
        // below explicit, wildcard, current-package, and qualified-package
        // tiers, but above the root namespace so an unrelated workspace
        // fixture cannot capture an ordinary `Seq`/`List` type or companion.
        if segments.len() == 1 {
            let outcome = self.resolve_candidate_tier(
                scala_nested_type_candidates("scala".to_string(), segments, false),
                kind,
            );
            if outcome != ScalaNameResolution::Unresolved {
                return outcome;
            }
        }

        if segments.len() > 1 || self.package_prefixes.iter().all(String::is_empty) {
            return self.resolve_candidate_tier(
                scala_nested_type_candidates(String::new(), segments, false),
                kind,
            );
        }
        ScalaNameResolution::Unresolved
    }

    /// Resolve the owner of an explicit member import. A declaration made
    /// available by the compilation unit's own package binds the import's
    /// relative owner before a wildcard import does (#2222). Ordinary Scala
    /// references keep their existing wildcard-before-package precedence;
    /// only the import selector and references bound by it use this tier.
    fn resolve_import_owner_segments(
        &self,
        segments: &[String],
        kind: ScalaOwnerKind,
    ) -> ScalaNameResolution {
        if segments.is_empty() || segments.first().is_some_and(|segment| segment == "_root_") {
            return self.resolve_owner_segments(segments, kind);
        }
        match self.resolve_explicit_owner_segments(segments, kind) {
            ScalaNameResolution::Unresolved => {}
            outcome => return outcome,
        }
        if let Some(reference_byte) = self.reference_byte {
            let owners = scala_enclosing_template_owner_fq_names(
                self.scala,
                self.scala,
                &self.file,
                reference_byte,
            );
            for tier in scala_owner_qualified_import_candidate_tiers(&owners, segments) {
                let outcome = self.resolve_candidate_tier(tier, kind);
                if outcome != ScalaNameResolution::Unresolved {
                    return outcome;
                }
            }
        }
        if let Some(package) = self
            .package_prefixes
            .last()
            .filter(|prefix| !prefix.is_empty())
        {
            let outcome = self.resolve_candidate_tier(
                scala_nested_type_candidates(package.clone(), segments, false),
                kind,
            );
            if outcome != ScalaNameResolution::Unresolved {
                return outcome;
            }
        }
        self.resolve_owner_segments(segments, kind)
    }

    fn resolve_wildcard_owner_segments(
        &self,
        segments: &[String],
        kind: ScalaOwnerKind,
    ) -> ScalaNameResolution {
        let imports = self.visible_import_list();
        let environment = self.wildcard_import_environment(&imports);
        if environment.ambiguous {
            return ScalaNameResolution::Ambiguous(Vec::new());
        }
        let mut candidates = scala_wildcard_owner_segment_candidates(environment.owners, segments);
        candidates.extend(
            self.enclosing_owner_qualified_wildcard_candidates(segments, self.visible_imports()),
        );
        self.resolve_candidate_tier(candidates, kind)
    }

    /// Search each nested import scope in turn, innermost first. Within one
    /// scope explicit imports precede wildcards, and each tier answers in both
    /// term-owner namespaces before the lookup widens (#2224). Compilation-unit
    /// imports belong after the same-file package tier, not in this probe.
    fn resolve_nested_scope_term_owner(
        &self,
        segments: &[String],
        root: Node<'_>,
    ) -> ScalaNameResolution {
        let imports = self.visible_import_list();
        let mut scopes = imports
            .iter()
            .filter_map(|import| {
                let scope = import.path.as_ref()?.lexical_scopes.last().copied()?;
                let node = root
                    .descendant_for_byte_range(scope.start_byte, scope.end_byte)
                    .expect("an import scope belongs to the source tree");
                // A package clause and its body share the package tier. The
                // grammar also uses template_body for that body, so its parent
                // determines whether it introduces a nested template scope.
                let package_scope = node.kind() == "package_clause"
                    || node.parent().is_some_and(|parent| {
                        parent.kind() == "package_clause"
                            && parent.child_by_field_name("body") == Some(node)
                    });
                (!package_scope).then_some(scope)
            })
            .collect::<Vec<_>>();
        scopes.sort_unstable_by_key(|scope| (scope.end_byte - scope.start_byte, scope.start_byte));
        scopes.dedup();
        let mut environment = None;
        for scope in scopes {
            let in_scope = |import: &ImportInfo| {
                import
                    .path
                    .as_ref()
                    .is_some_and(|path| path.lexical_scopes.last() == Some(&scope))
            };
            let explicit = imports
                .iter()
                .filter(|import| in_scope(import))
                .collect::<Vec<_>>();
            match self.resolve_explicit_term_owner_segments(segments, &explicit) {
                ScalaNameResolution::Unresolved => {}
                outcome => return outcome,
            }
            let environment =
                environment.get_or_insert_with(|| self.wildcard_import_environment(&imports));
            if environment.ambiguous {
                return ScalaNameResolution::Ambiguous(Vec::new());
            }
            let owners = environment
                .owners
                .iter()
                .filter(|owner| in_scope(&imports[owner.import_index]))
                .cloned();
            let mut candidates = scala_wildcard_owner_segment_candidates(owners, segments);
            candidates.extend(self.enclosing_owner_qualified_wildcard_candidates(
                segments,
                imports.iter().filter(|import| in_scope(import)),
            ));
            for kind in [ScalaOwnerKind::SingletonObject, ScalaOwnerKind::Class] {
                match self.resolve_candidate_tier(candidates.clone(), kind) {
                    ScalaNameResolution::Unresolved => {}
                    outcome => return outcome,
                }
            }
        }
        ScalaNameResolution::Unresolved
    }

    /// An explicit import binds both namespaces. Only an import absent from
    /// both can claim an unindexed boundary.
    fn resolve_explicit_term_owner_segments(
        &self,
        segments: &[String],
        imports: &[&ImportInfo],
    ) -> ScalaNameResolution {
        let mut missing = false;
        for kind in [ScalaOwnerKind::SingletonObject, ScalaOwnerKind::Class] {
            match self.resolve_explicit_owner_segments_in_imports(
                segments,
                kind,
                imports.iter().copied(),
            ) {
                ScalaNameResolution::Unresolved => {}
                ScalaNameResolution::MissingExplicitImport => missing = true,
                outcome => return outcome,
            }
        }
        if missing {
            ScalaNameResolution::MissingExplicitImport
        } else {
            ScalaNameResolution::Unresolved
        }
    }

    fn resolve_absolute_owner_segments(
        &self,
        segments: &[String],
        kind: ScalaOwnerKind,
    ) -> ScalaNameResolution {
        for package_len in (1..segments.len()).rev() {
            let package = segments[..package_len].join(".");
            if !self.support.package_exists(&package) {
                continue;
            }
            let outcome = self.resolve_candidate_tier(
                scala_nested_type_candidates(package, &segments[package_len..], false),
                kind,
            );
            if outcome != ScalaNameResolution::Unresolved {
                return outcome;
            }
        }
        self.resolve_candidate_tier(
            scala_nested_type_candidates(String::new(), segments, false),
            kind,
        )
    }

    fn resolve_explicit_owner_segments(
        &self,
        segments: &[String],
        kind: ScalaOwnerKind,
    ) -> ScalaNameResolution {
        self.resolve_explicit_owner_segments_in_range(segments, kind, None)
    }

    fn resolve_explicit_owner_segments_in_range(
        &self,
        segments: &[String],
        kind: ScalaOwnerKind,
        declaration_range: Option<(usize, usize)>,
    ) -> ScalaNameResolution {
        self.resolve_explicit_owner_segments_in_imports(
            segments,
            kind,
            self.visible_imports().filter(|import| {
                declaration_range.is_none_or(|(start, end)| {
                    import.path.as_ref().is_some_and(|path| {
                        path.declaration_start_byte >= start && path.declaration_start_byte < end
                    })
                })
            }),
        )
    }

    fn resolve_explicit_owner_segments_in_imports<'imports>(
        &self,
        segments: &[String],
        kind: ScalaOwnerKind,
        imports: impl Iterator<Item = &'imports ImportInfo>,
    ) -> ScalaNameResolution {
        let Some(simple) = segments.last().map(String::as_str) else {
            return ScalaNameResolution::Unresolved;
        };
        let binding = if segments.len() > 1 {
            segments[0].as_str()
        } else {
            simple
        };
        let mut matching_explicit_import = false;
        // A type-only import can share its spelling with a package-level
        // object. If the import target exists under another Scala/JVM
        // namespace, a miss in this owner namespace is not an external
        // boundary; let the remaining name-resolution tiers answer it.
        let mut indexed_import_target = false;
        let mut resolved = Vec::new();
        for import in imports {
            let Some(path) = scala_import_path(import) else {
                continue;
            };
            if import.is_wildcard || import.local_name() != Some(binding) {
                continue;
            }
            matching_explicit_import = true;
            let tail = &segments[1..];
            let candidate_tiers = if let Some(structured_path) = import.path.as_ref() {
                self.structured_import_type_candidate_tiers(structured_path, tail)
            } else {
                vec![
                    import_candidate_fq_names(&path, &self.package)
                        .into_iter()
                        .flat_map(|candidate| scala_nested_type_candidates(candidate, tail, true))
                        .collect(),
                ]
            };
            for candidates in candidate_tiers {
                match self.resolve_candidate_tier(candidates.clone(), kind) {
                    ScalaNameResolution::Resolved(owner) => {
                        resolved.push(owner);
                        break;
                    }
                    ScalaNameResolution::Ambiguous(owners) => {
                        return ScalaNameResolution::Ambiguous(owners);
                    }
                    ScalaNameResolution::MissingExplicitImport => {
                        unreachable!("candidate-tier lookup does not classify explicit imports")
                    }
                    ScalaNameResolution::Unresolved => {
                        if !indexed_import_target {
                            indexed_import_target = candidates.iter().any(|candidate| {
                                self.support
                                    .fqn(candidate)
                                    .into_iter()
                                    .chain(self.support.fqn_in_language(candidate, Language::Java))
                                    .any(|unit| unit.fq_name() == *candidate)
                            });
                        }
                    }
                }
            }
        }
        resolved.sort();
        resolved.dedup();
        match resolved.as_slice() {
            [owner] => ScalaNameResolution::Resolved(owner.clone()),
            [_, _, ..] => ScalaNameResolution::Ambiguous(resolved),
            [] if matching_explicit_import && !indexed_import_target => {
                ScalaNameResolution::MissingExplicitImport
            }
            [] => ScalaNameResolution::Unresolved,
        }
    }

    fn structured_import_type_candidate_tiers(
        &self,
        path: &StructuredImportPath,
        tail: &[String],
    ) -> Vec<Vec<String>> {
        let mut segments = path.segments.clone();
        segments.extend_from_slice(tail);
        let lexical_prefixes = if path.lexical_prefixes.is_empty() {
            self.package_prefixes.as_slice()
        } else {
            path.lexical_prefixes.as_slice()
        };
        let owners = scala_enclosing_template_owner_fq_names(
            self.scala,
            self.scala,
            &self.file,
            path.declaration_start_byte,
        );
        let mut tiers = scala_owner_qualified_import_candidate_tiers(&owners, &segments);
        for lexical_package in lexical_prefixes
            .iter()
            .rev()
            .map(String::as_str)
            .chain(std::iter::once(""))
        {
            for package_len in (1..segments.len()).rev() {
                let relative_package = segments[..package_len].join(".");
                let package = if lexical_package.is_empty() {
                    relative_package
                } else {
                    format!("{lexical_package}.{relative_package}")
                };
                if !self.support.package_exists(&package) {
                    continue;
                }
                tiers.push(scala_nested_type_candidates(
                    package,
                    &segments[package_len..],
                    false,
                ));
                break;
            }
            // The import's leading segments may name an object/class in this
            // lexical package rather than a sub-package: `import
            // LocalScheduler.Activation` inside `package com.twitter.concurrent`
            // targets the nested `com.twitter.concurrent.LocalScheduler.Activation`,
            // where `LocalScheduler` is a singleton object, not a package. The
            // `package_exists` split above skips such a path; qualify the whole
            // segment chain under the lexical package as an owner nesting so the
            // same-file nested declaration resolves instead of drawing a false
            // "declaration is not indexed" boundary (issue #1126 twitter
            // `Activation`).
            if !lexical_package.is_empty() {
                tiers.push(scala_nested_type_candidates(
                    lexical_package.to_string(),
                    &segments,
                    false,
                ));
            }
        }
        tiers.push(scala_nested_type_candidates(
            String::new(),
            &segments,
            false,
        ));
        tiers
    }

    fn resolve_wildcard_singleton(&self, name: &str) -> ScalaNameResolution {
        let segments = [name.to_string()];
        let mut owners = Vec::new();
        let environment = self.wildcard_import_environment(&self.visible_import_list());
        if environment.ambiguous {
            return ScalaNameResolution::Ambiguous(Vec::new());
        }
        for import_owner in environment.owners {
            let singleton = import_owner.is_singleton();
            let candidates = scala_nested_type_candidates(import_owner.fqn, &segments, singleton);
            let outcome = self.resolve_candidate_tier(candidates, ScalaOwnerKind::SingletonObject);
            match outcome {
                ScalaNameResolution::Resolved(owner) => owners.push(owner),
                ScalaNameResolution::Ambiguous(owners) => {
                    return ScalaNameResolution::Ambiguous(owners);
                }
                ScalaNameResolution::MissingExplicitImport | ScalaNameResolution::Unresolved => {}
            }
        }
        owners.sort();
        owners.dedup();
        match owners.as_slice() {
            [] => self.resolve_direct_wildcard_singleton(name),
            [owner] => ScalaNameResolution::Resolved(owner.clone()),
            _ => ScalaNameResolution::Ambiguous(owners),
        }
    }

    fn resolve_direct_wildcard_singleton(&self, name: &str) -> ScalaNameResolution {
        let mut owners = Vec::new();
        for import in self.visible_imports().filter(|import| import.is_wildcard) {
            let Some(path) = scala_import_path(import) else {
                continue;
            };
            let import_prefixes = import
                .path
                .as_ref()
                .map(|path| path.lexical_prefixes.as_slice())
                .filter(|prefixes| !prefixes.is_empty())
                .unwrap_or(&self.package_prefixes);
            let mut selected = Vec::new();
            for candidate in scala_import_path_candidates(&path, import_prefixes) {
                for owner in [candidate.clone(), format!("{candidate}$")] {
                    let nested = format!("{owner}.{name}$");
                    selected.extend(
                        self.support
                            .fqn(&nested)
                            .into_iter()
                            .filter(|unit| unit.is_class() && unit.fq_name() == nested)
                            .map(|unit| ScalaOwnerIdentity {
                                fqn: unit.fq_name(),
                                kind: ScalaOwnerKind::SingletonObject,
                                _declaration: unit,
                            }),
                    );
                }
                if !selected.is_empty() {
                    break;
                }
            }
            selected.sort();
            selected.dedup();
            if selected.len() > 1 {
                return ScalaNameResolution::Ambiguous(selected);
            }
            owners.extend(selected);
        }
        owners.sort();
        owners.dedup();
        match owners.as_slice() {
            [] => ScalaNameResolution::Unresolved,
            [owner] => ScalaNameResolution::Resolved(owner.clone()),
            _ => ScalaNameResolution::Ambiguous(owners),
        }
    }

    /// The imports visible at the reference, in source order. The owners
    /// `wildcard_import_environment` returns index into this list, so a tier
    /// that needs the import behind an owner resolves the environment over
    /// the same slice it built.
    fn visible_import_list(&self) -> Vec<ImportInfo> {
        self.visible_imports().cloned().collect::<Vec<_>>()
    }

    fn wildcard_import_environment(
        &self,
        imports: &[ImportInfo],
    ) -> ScalaWildcardImportEnvironment {
        resolve_scala_wildcard_import_environment(
            imports,
            &self.package_prefixes,
            |declaration_start_byte| {
                scala_enclosing_template_owner_fq_names(
                    self.scala,
                    self.scala,
                    &self.file,
                    declaration_start_byte,
                )
            },
            |candidate| {
                let singleton_fqn = format!("{}$", candidate.trim_end_matches('$'));
                ScalaWildcardOwnerFacts {
                    package: self.support.package_exists(candidate),
                    stable_singleton: self
                        .support
                        .fqn(&singleton_fqn)
                        .into_iter()
                        .any(|unit| unit.is_class() && unit.fq_name() == singleton_fqn),
                }
            },
        )
    }

    fn resolve_candidate_tier(
        &self,
        mut candidates: Vec<String>,
        kind: ScalaOwnerKind,
    ) -> ScalaNameResolution {
        candidates.sort();
        candidates.dedup();
        let mut owners = Vec::new();
        for candidate in candidates {
            let exact = kind.exact_name(candidate);
            owners.extend(
                self.support
                    .fqn(&exact)
                    .into_iter()
                    .chain(
                        (matches!(kind, ScalaOwnerKind::Class | ScalaOwnerKind::TypeNamespace))
                            .then(|| self.support.fqn_in_language(&exact, Language::Java))
                            .into_iter()
                            .flatten(),
                    )
                    .filter(|unit| {
                        unit.fq_name() == exact
                            && scala_unit_matches_owner_kind(self.scala, unit, kind)
                    })
                    .map(|unit| ScalaOwnerIdentity {
                        fqn: unit.fq_name(),
                        kind,
                        _declaration: unit,
                    }),
            );
        }
        owners.sort();
        owners.dedup();
        match owners.as_slice() {
            [] => ScalaNameResolution::Unresolved,
            [owner] => ScalaNameResolution::Resolved(owner.clone()),
            _ => ScalaNameResolution::Ambiguous(owners),
        }
    }

    fn resolve_member(&self, raw: &str) -> Option<String> {
        let simple = raw.trim();
        if simple.is_empty() {
            return None;
        }
        let mut members = Vec::new();
        for import in self.visible_imports().filter(|import| !import.is_wildcard) {
            let Some(path) = import.path.as_ref() else {
                continue;
            };
            let Some((member, owner_segments)) = path.segments.split_last() else {
                continue;
            };
            let visible = import.identifier.as_deref().unwrap_or(member);
            if visible != simple {
                continue;
            }

            let prior_imports = self
                .imports
                .iter()
                .filter(|candidate| {
                    candidate.path.as_ref().is_some_and(|candidate_path| {
                        candidate_path.declaration_start_byte < path.declaration_start_byte
                    })
                })
                .cloned()
                .collect::<Vec<_>>();
            let qualifier_resolver = Self {
                scala: self.scala,
                support: self.support,
                file: self.file.clone(),
                package: path
                    .lexical_prefixes
                    .last()
                    .cloned()
                    .map(Arc::from)
                    .unwrap_or_else(|| Arc::clone(&self.package)),
                package_prefixes: if path.lexical_prefixes.is_empty() {
                    Arc::clone(&self.package_prefixes)
                } else {
                    Arc::new(path.lexical_prefixes.clone())
                },
                lexical_scopes: Arc::new(path.lexical_scopes.clone()),
                reference_byte: Some(path.declaration_start_byte),
                imports: Arc::new(prior_imports),
            };
            if !owner_segments.is_empty()
                && let ScalaNameResolution::Resolved(owner) = qualifier_resolver
                    .resolve_import_owner_segments(owner_segments, ScalaOwnerKind::SingletonObject)
            {
                members.extend(
                    self.support
                        .fqn_direct_children(&owner.fqn)
                        .into_iter()
                        .filter(|unit| unit.identifier() == member)
                        .filter(|unit| unit.is_function() || unit.is_field())
                        .filter(|unit| !self.scala.is_type_alias(unit))
                        .filter(|unit| {
                            self.scala.structural_parent_of(unit).as_ref()
                                == Some(&owner._declaration)
                        }),
                );
            }

            let flattened = path.render_segments(".");
            let import_prefixes = if path.lexical_prefixes.is_empty() {
                self.package_prefixes.as_slice()
            } else {
                path.lexical_prefixes.as_slice()
            };
            for candidate in scala_import_path_candidates(&flattened, import_prefixes) {
                members.extend(
                    self.support
                        .fqn(&candidate)
                        .into_iter()
                        .filter(|unit| unit.is_function() || unit.is_field())
                        .filter(|unit| !self.scala.is_type_alias(unit)),
                );
            }
        }
        sort_units(&mut members);
        members.dedup();
        let fqn = members.first()?.fq_name();
        members
            .iter()
            .all(|member| member.fq_name() == fqn)
            .then_some(fqn)
    }

    fn visible_extension_methods(
        &self,
        token: QueryToken<'_>,
        member: &str,
    ) -> Vec<ForwardScalaExtensionMethod> {
        let mut units = Vec::new();
        for import in self.visible_imports() {
            let Some(path) = scala_import_path(import) else {
                continue;
            };
            if import.is_wildcard {
                for owner in import_candidate_owner_fq_names(&path, &self.package) {
                    units.extend(
                        self.support
                            .fqn_direct_children(&owner)
                            .into_iter()
                            .filter(|unit| unit.identifier() == member),
                    );
                }
            } else if import.local_name() == Some(member) {
                for candidate in import_candidate_fq_names(&path, &self.package) {
                    units.extend(self.support.fqn(&candidate));
                }
            }
        }
        units.sort();
        units.dedup();
        units
            .into_iter()
            .filter(|unit| unit.is_function() || unit.is_field())
            .filter_map(|unit| {
                let metadata = self
                    .scala
                    .signature_metadata(&unit)
                    .into_iter()
                    .find(scala_signature_is_extension)?;
                Some(ForwardScalaExtensionMethod {
                    fqn: unit.fq_name(),
                    receiver_type: resolved_extension_receiver_type(
                        self.scala, token, &unit, &metadata,
                    ),
                    declaration: unit,
                })
            })
            .collect()
    }
}

#[derive(Debug)]
pub(crate) enum ScalaTypeLookupResolution {
    Type {
        fqn: String,
        target_kind: TypeLookupTargetKind,
    },
    InappropriateSymbolContext,
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn scala_type_lookup_resolution_in_session(
    analyzer: &dyn IAnalyzer,
    token: QueryToken<'_>,
    support: &ScalaDefinitionProvider<'_>,
    file: &ProjectFile,
    source: &str,
    root: Node<'_>,
    site: &ResolvedReferenceSite,
    session: &ResolutionSession,
) -> Option<ScalaTypeLookupResolution> {
    let scala = resolve_analyzer::<ScalaAnalyzer>(analyzer)?;
    let batch = bounded_scala_definition_context(scala, token, file, session);
    let walk = ScalaBoundedWalk::new(session);
    bounded_scala_type_lookup_resolution(
        scala, token, support, &batch, file, source, root, site, &walk,
    )
}

fn bounded_scala_definition_context(
    scala: &ScalaAnalyzer,
    token: QueryToken<'_>,
    file: &ProjectFile,
    session: &ResolutionSession,
) -> ScalaDefinitionContext {
    let package = session
        .query_limited_rows(|limit| scala.namespace_of_file_limited(file, limit))
        .into_iter()
        .next()
        .unwrap_or_default();
    let imports =
        session.query_limited_rows(|limit| scala.import_info_of_limited(token, file, limit));
    ScalaDefinitionContext {
        file: file.clone(),
        package: Arc::from(package),
        imports: Arc::new(imports),
    }
}

pub(crate) fn resolve_scala(
    analyzer: &dyn IAnalyzer,
    token: QueryToken<'_>,
    context: &mut DefinitionBatchContext<'_, '_>,
    file: &ProjectFile,
    source: &str,
    tree: Option<&Tree>,
    site: &ResolvedReferenceSite,
) -> DefinitionLookupOutcome {
    let Some(scala) = resolve_analyzer::<ScalaAnalyzer>(analyzer) else {
        return no_definition(
            "scala_analyzer_unavailable",
            "Scala analyzer is unavailable",
        );
    };
    let package_prefixes = tree.map(|tree| {
        context
            .language_state::<ScalaDefinitionState>()
            .scala_package_prefixes(file, tree.root_node(), source, site.focus_start_byte)
    });
    let batch = context
        .language_state::<ScalaDefinitionState>()
        .scala_context(token, scala, file);
    let support = context.bounded_support();
    resolve_scala_with_context(
        analyzer,
        token,
        scala,
        support,
        &batch,
        file,
        source,
        tree,
        site,
        package_prefixes.as_deref(),
        &context
            .language_state_ref::<ScalaDefinitionState>()
            .scala_lookup_cache,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn resolve_scala_bounded(
    analyzer: &dyn IAnalyzer,
    token: QueryToken<'_>,
    file: &ProjectFile,
    source: &str,
    tree: Option<&Tree>,
    site: &ResolvedReferenceSite,
    budget: ReceiverAnalysisBudget,
    cancellation: Option<&CancellationToken>,
) -> BoundedResolution<DefinitionLookupOutcome> {
    ResolutionSession::run_bounded(budget, cancellation, |session| {
        let Some(scala) = resolve_analyzer::<ScalaAnalyzer>(analyzer) else {
            return no_definition(
                "scala_analyzer_unavailable",
                "Scala analyzer is unavailable",
            );
        };
        let java = resolve_analyzer::<JavaAnalyzer>(analyzer);
        let support = ScalaDefinitionProvider::new(scala, java, session);
        let batch = bounded_scala_definition_context(scala, token, file, session);
        let walk = ScalaBoundedWalk::new(session);
        bounded_scala_definition_resolution(
            scala, token, &support, &batch, file, source, tree, site, &walk,
        )
    })
}

struct ScalaBoundedWalk<'a> {
    session: &'a ResolutionSession,
    steps: Cell<usize>,
    #[cfg(test)]
    cancellation: Option<(CancellationToken, usize)>,
}

impl<'a> ScalaBoundedWalk<'a> {
    fn new(session: &'a ResolutionSession) -> Self {
        Self {
            session,
            steps: Cell::new(0),
            #[cfg(test)]
            cancellation: None,
        }
    }

    #[cfg(test)]
    fn cancelling_after(
        session: &'a ResolutionSession,
        cancellation: CancellationToken,
        steps: usize,
    ) -> Self {
        Self {
            session,
            steps: Cell::new(0),
            cancellation: Some((cancellation, steps)),
        }
    }

    fn step(&self) -> bool {
        let next = self.steps.get().saturating_add(1);
        self.steps.set(next);
        #[cfg(test)]
        if let Some((cancellation, cancel_after)) = &self.cancellation
            && next == *cancel_after
        {
            cancellation.cancel();
        }
        self.session.scope_step()
    }
}

struct BoundedScalaCtx<'a, 'tree> {
    provider: &'a ScalaDefinitionProvider<'a>,
    batch: &'a ScalaDefinitionContext,
    file: &'a ProjectFile,
    source: &'a str,
    root: Node<'tree>,
    package_prefixes: Vec<String>,
    lexical_scopes: Vec<StructuredImportScope>,
    reference_byte: usize,
    walk: &'a ScalaBoundedWalk<'a>,
}

#[allow(clippy::too_many_arguments)]
fn bounded_scala_type_lookup_resolution(
    _scala: &ScalaAnalyzer,
    token: QueryToken<'_>,
    provider: &ScalaDefinitionProvider<'_>,
    batch: &ScalaDefinitionContext,
    file: &ProjectFile,
    source: &str,
    root: Node<'_>,
    site: &ResolvedReferenceSite,
    walk: &ScalaBoundedWalk<'_>,
) -> Option<ScalaTypeLookupResolution> {
    let node = bounded_scala_smallest_named_node_covering(
        walk,
        root,
        site.focus_start_byte,
        site.focus_end_byte,
    )?;
    if node
        .parent()
        .is_some_and(|parent| scala_is_callable_declaration_name(parent, node))
    {
        return Some(ScalaTypeLookupResolution::InappropriateSymbolContext);
    }
    let (package_prefixes, lexical_scopes) =
        bounded_scala_lexical_context(walk, root, source, node, site.focus_start_byte)?;
    let ctx = BoundedScalaCtx {
        provider,
        batch,
        file,
        source,
        root,
        package_prefixes,
        lexical_scopes,
        reference_byte: site.focus_start_byte,
        walk,
    };
    // A name in type position denotes the type itself, not a typed value; the
    // distinction is the target kind LSP type-hierarchy eligibility keys on.
    if matches!(
        node.kind(),
        "type_identifier" | "stable_type_identifier" | "generic_type"
    ) && scala_is_type_position(node)
    {
        let declaration = bounded_scala_resolve_type_node(&ctx, node)?;
        return Some(ScalaTypeLookupResolution::Type {
            fqn: declaration.fq_name(),
            target_kind: TypeLookupTargetKind::TypeReference,
        });
    }
    let declaration = bounded_scala_expression_type(&ctx, token, node, site.focus_start_byte)?;
    Some(ScalaTypeLookupResolution::Type {
        fqn: declaration.fq_name(),
        target_kind: TypeLookupTargetKind::ValueExpression,
    })
}

/// A declaration's own callable name (`def create` at `create`), which names a
/// callable rather than a type-bearing expression.
fn scala_is_callable_declaration_name(parent: Node<'_>, name: Node<'_>) -> bool {
    parent.child_by_field_name("name") == Some(name)
        && matches!(parent.kind(), "function_definition")
}

#[allow(clippy::too_many_arguments)]
fn bounded_scala_definition_resolution(
    scala: &ScalaAnalyzer,
    token: QueryToken<'_>,
    provider: &ScalaDefinitionProvider<'_>,
    batch: &ScalaDefinitionContext,
    file: &ProjectFile,
    source: &str,
    tree: Option<&Tree>,
    site: &ResolvedReferenceSite,
    walk: &ScalaBoundedWalk<'_>,
) -> DefinitionLookupOutcome {
    let Some(tree) = tree else {
        return no_definition("scala_parse_failed", "Scala source could not be parsed");
    };
    let root = tree.root_node();
    let Some(node) = bounded_scala_smallest_named_node_covering(
        walk,
        root,
        site.focus_start_byte,
        site.focus_end_byte,
    ) else {
        return no_definition(
            "scala_receiver_budget_exhausted",
            "Scala syntax traversal exceeded the receiver-resolution budget",
        );
    };
    let Some((package_prefixes, lexical_scopes)) =
        bounded_scala_lexical_context(walk, root, source, node, site.focus_start_byte)
    else {
        return no_definition(
            "scala_receiver_budget_exhausted",
            "Scala lexical-context traversal exceeded the receiver-resolution budget",
        );
    };
    let ctx = BoundedScalaCtx {
        provider,
        batch,
        file,
        source,
        root,
        package_prefixes,
        lexical_scopes,
        reference_byte: site.focus_start_byte,
        walk,
    };

    if let Some(reference) = bounded_scala_member_reference(&ctx, node) {
        let Some(owner) = bounded_scala_expression_type(
            &ctx,
            token,
            reference.receiver,
            reference.receiver.start_byte(),
        ) else {
            return no_definition(
                SCALA_UNSUPPORTED_RECEIVER,
                format!(
                    "receiver for Scala member `{}` has no bounded structured type",
                    scala_node_text(reference.member, source).trim()
                ),
            );
        };
        let member_name = scala_node_text(reference.member, source).trim();
        if member_name == "copy" && scala.is_case_class_declaration(&owner) {
            return candidates_outcome(vec![owner]);
        }
        let direct = if reference.receiver_scope == ScalaBoundedReceiverScope::Super {
            ScalaBoundedMemberCandidates::NoMatch
        } else {
            bounded_scala_applicable_direct_members(&ctx, &owner, member_name, reference.call_shape)
        };
        match direct {
            ScalaBoundedMemberCandidates::Found {
                candidates,
                overload_ambiguous: true,
            } => {
                return bounded_scala_ambiguous_candidates(
                    candidates,
                    format!(
                        "Scala member `{member_name}` has multiple applicable overloads on `{}`",
                        owner.fq_name()
                    ),
                );
            }
            ScalaBoundedMemberCandidates::Found {
                candidates,
                overload_ambiguous: false,
            } => return candidates_outcome(candidates),
            ScalaBoundedMemberCandidates::Unknown => {
                return no_definition(
                    SCALA_UNSUPPORTED_RECEIVER,
                    format!(
                        "Scala member `{member_name}` on `{}` has incomplete callable applicability metadata",
                        owner.fq_name()
                    ),
                );
            }
            ScalaBoundedMemberCandidates::NoMatch => {}
        }
        match bounded_scala_inherited_members(
            &ctx,
            token,
            &owner,
            member_name,
            reference.call_shape,
        ) {
            ScalaBoundedMemberCandidates::Found {
                candidates,
                overload_ambiguous: true,
            } => {
                return bounded_scala_ambiguous_candidates(
                    candidates,
                    format!(
                        "Scala inherited member `{member_name}` has multiple applicable overloads for `{}`",
                        owner.fq_name()
                    ),
                );
            }
            ScalaBoundedMemberCandidates::Found {
                candidates,
                overload_ambiguous: false,
            } => return candidates_outcome(candidates),
            ScalaBoundedMemberCandidates::Unknown => {
                return no_definition(
                    SCALA_UNSUPPORTED_RECEIVER,
                    format!(
                        "Scala hierarchy for `{}` is incomplete while resolving inherited member `{member_name}`",
                        owner.fq_name()
                    ),
                );
            }
            ScalaBoundedMemberCandidates::NoMatch => {}
        }
        if reference.receiver_scope == ScalaBoundedReceiverScope::Super {
            return no_definition(
                SCALA_UNSUPPORTED_RECEIVER,
                format!(
                    "explicit Scala `super` scope for `{}` has no applicable inherited member `{member_name}`",
                    owner.fq_name()
                ),
            );
        }
        match bounded_scala_extension_members(
            &ctx,
            token,
            reference.member,
            &owner,
            member_name,
            reference.call_shape,
        ) {
            ScalaBoundedMemberCandidates::Found {
                candidates,
                overload_ambiguous: true,
            } => {
                return bounded_scala_ambiguous_candidates(
                    candidates,
                    format!(
                        "Scala extension member `{member_name}` has multiple applicable overloads for `{}`",
                        owner.fq_name()
                    ),
                );
            }
            ScalaBoundedMemberCandidates::Found {
                candidates,
                overload_ambiguous: false,
            } => return candidates_outcome(candidates),
            ScalaBoundedMemberCandidates::Unknown => {
                return no_definition(
                    SCALA_UNSUPPORTED_RECEIVER,
                    format!(
                        "Scala extension member `{member_name}` has unresolved visibility or applicability for `{}`",
                        owner.fq_name()
                    ),
                );
            }
            ScalaBoundedMemberCandidates::NoMatch => {}
        }
        return no_definition(
            SCALA_UNSUPPORTED_RECEIVER,
            format!(
                "receiver for Scala member `{member_name}` resolved to `{}`, but no applicable direct, inherited, or exact extension member was found",
                owner.fq_name()
            ),
        );
    }

    if bounded_scala_is_type_node(node)
        && let Some(declaration) = bounded_scala_resolve_type_node(&ctx, node)
    {
        return candidates_outcome(vec![declaration]);
    }

    if matches!(node.kind(), "identifier" | "operator_identifier")
        && let Some(owner) = bounded_scala_nearest_enclosing_owner(&ctx, node)
    {
        let name = scala_node_text(node, source).trim();
        let candidates = bounded_scala_direct_members(&ctx, &owner, name);
        if !candidates.is_empty() {
            return candidates_outcome(candidates);
        }
    }

    no_definition(
        "no_indexed_definition",
        format!(
            "`{}` did not resolve through bounded structured Scala lookup",
            site.text
        ),
    )
}

fn bounded_scala_smallest_named_node_covering<'tree>(
    walk: &ScalaBoundedWalk<'_>,
    node: Node<'tree>,
    start: usize,
    end: usize,
) -> Option<Node<'tree>> {
    brokk_bifrost_core::analyzer::usages::reference_site::smallest_named_node_covering_with_scope(
        node,
        start,
        end,
        || walk.step(),
    )
}

fn bounded_scala_lexical_context(
    walk: &ScalaBoundedWalk<'_>,
    root: Node<'_>,
    source: &str,
    reference_node: Node<'_>,
    reference_byte: usize,
) -> Option<(Vec<String>, Vec<StructuredImportScope>)> {
    scala_lexical_context_checked(
        root,
        source,
        reference_node,
        reference_byte,
        |_: Node<'_>| walk.step(),
    )
}

#[derive(Clone, Copy)]
enum ScalaBoundedCallShape {
    Access,
    Ordinary(usize),
    Unsupported,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ScalaBoundedReceiverScope {
    Ordinary,
    Super,
}

#[derive(Clone, Copy)]
struct ScalaBoundedMemberReference<'tree> {
    receiver: Node<'tree>,
    member: Node<'tree>,
    call_shape: ScalaBoundedCallShape,
    receiver_scope: ScalaBoundedReceiverScope,
}

fn bounded_scala_member_reference<'tree>(
    ctx: &BoundedScalaCtx<'_, 'tree>,
    mut node: Node<'tree>,
) -> Option<ScalaBoundedMemberReference<'tree>> {
    loop {
        match node.kind() {
            "field_expression" => {
                let receiver = node.child_by_field_name("value")?;
                if !ctx.walk.step() {
                    return None;
                }
                let member = node.child_by_field_name("field")?;
                if !ctx.walk.step() {
                    return None;
                }
                let call_shape = bounded_scala_member_call_shape(ctx, node)?;
                let receiver_scope = if scala_node_text(receiver, ctx.source).trim() == "super" {
                    ScalaBoundedReceiverScope::Super
                } else {
                    ScalaBoundedReceiverScope::Ordinary
                };
                return Some(ScalaBoundedMemberReference {
                    receiver,
                    member,
                    call_shape,
                    receiver_scope,
                });
            }
            "infix_expression" => {
                let member = node.child_by_field_name("operator")?;
                if !ctx.walk.step() {
                    return None;
                }
                let right_associative = scala_node_text(member, ctx.source).trim().ends_with(':');
                let receiver =
                    node.child_by_field_name(if right_associative { "right" } else { "left" })?;
                if !ctx.walk.step() {
                    return None;
                }
                return Some(ScalaBoundedMemberReference {
                    receiver,
                    member,
                    call_shape: ScalaBoundedCallShape::Ordinary(1),
                    receiver_scope: ScalaBoundedReceiverScope::Ordinary,
                });
            }
            "postfix_expression" => {
                let mut member = None;
                let mut children = Vec::new();
                let mut cursor = node.walk();
                for child in node.named_children(&mut cursor) {
                    if !ctx.walk.step() {
                        return None;
                    }
                    if matches!(child.kind(), "identifier" | "operator_identifier") {
                        member = Some(child);
                    }
                    children.push(child);
                }
                let member = member?;
                let receiver = children
                    .into_iter()
                    .find(|child| child.end_byte() <= member.start_byte())?;
                return Some(ScalaBoundedMemberReference {
                    receiver,
                    member,
                    call_shape: ScalaBoundedCallShape::Ordinary(0),
                    receiver_scope: ScalaBoundedReceiverScope::Ordinary,
                });
            }
            _ => {}
        }
        let parent = node.parent()?;
        if !ctx.walk.step() {
            return None;
        }
        if !matches!(
            parent.kind(),
            "call_expression"
                | "generic_function"
                | "field_expression"
                | "infix_expression"
                | "postfix_expression"
        ) {
            return None;
        }
        node = parent;
    }
}

fn bounded_scala_member_call_shape(
    ctx: &BoundedScalaCtx<'_, '_>,
    field: Node<'_>,
) -> Option<ScalaBoundedCallShape> {
    let mut function = field;
    let Some(mut parent) = function.parent() else {
        return Some(ScalaBoundedCallShape::Access);
    };
    if !ctx.walk.step() {
        return None;
    }
    if parent.kind() == "generic_function" {
        let generic_function = parent.child_by_field_name("function")?;
        if !ctx.walk.step() {
            return None;
        }
        if generic_function != function {
            return Some(ScalaBoundedCallShape::Access);
        }
        function = parent;
        let Some(call_parent) = function.parent() else {
            return Some(ScalaBoundedCallShape::Access);
        };
        if !ctx.walk.step() {
            return None;
        }
        parent = call_parent;
    }
    if parent.kind() != "call_expression" {
        return Some(ScalaBoundedCallShape::Access);
    }
    let applied = parent.child_by_field_name("function")?;
    if !ctx.walk.step() {
        return None;
    }
    if applied != function {
        return Some(ScalaBoundedCallShape::Access);
    }
    let arguments = parent.child_by_field_name("arguments")?;
    if !ctx.walk.step() {
        return None;
    }
    if arguments.kind() != "arguments" {
        return Some(
            if matches!(arguments.kind(), "block" | "case_block" | "colon_argument") {
                ScalaBoundedCallShape::Ordinary(1)
            } else {
                ScalaBoundedCallShape::Unsupported
            },
        );
    }
    let mut arity = 0usize;
    let mut unsupported = false;
    let mut cursor = arguments.walk();
    for argument in arguments.named_children(&mut cursor) {
        if !ctx.walk.step() {
            return None;
        }
        unsupported |= is_scala_named_argument_assignment(argument);
        arity = arity.checked_add(1)?;
    }
    Some(if unsupported {
        ScalaBoundedCallShape::Unsupported
    } else {
        ScalaBoundedCallShape::Ordinary(arity)
    })
}

#[derive(Clone, Copy)]
enum BoundedScalaBinding<'tree> {
    DeclaredType(Node<'tree>),
    Initializer(Node<'tree>),
}

#[derive(Clone, Copy)]
struct BoundedScalaBindingFact<'tree> {
    declaration_start: usize,
    binding: BoundedScalaBinding<'tree>,
}

fn bounded_scala_expression_type<'tree>(
    ctx: &BoundedScalaCtx<'_, 'tree>,
    token: QueryToken<'_>,
    mut expression: Node<'tree>,
    mut cutoff_start: usize,
) -> Option<CodeUnit> {
    // Members are collected outside-in. Redirecting an identifier to its
    // initializer keeps walking the same explicit state machine, so even a
    // very long chain of local aliases never consumes the Rust call stack.
    let mut members = Vec::new();
    let mut bindings = None;
    let mut first_member_scope = ScalaBoundedReceiverScope::Ordinary;
    let mut owner = loop {
        if !ctx.walk.step() {
            return None;
        }
        match expression.kind() {
            "call_expression" => {
                let function = expression
                    .child_by_field_name("function")
                    .or_else(|| expression.named_child(0))?;
                if !ctx.walk.step() {
                    return None;
                }
                match function.kind() {
                    "field_expression" => {
                        let member = function.child_by_field_name("field")?;
                        if !ctx.walk.step() {
                            return None;
                        }
                        let name = scala_node_text(member, ctx.source).trim();
                        if name.is_empty() {
                            return None;
                        }
                        members.push(name.to_string());
                        expression = function.child_by_field_name("value")?;
                        if !ctx.walk.step() {
                            return None;
                        }
                    }
                    "identifier" | "operator_identifier" => {
                        let name = scala_node_text(function, ctx.source).trim();
                        if name.is_empty() {
                            return None;
                        }
                        // `Widget(...)` constructs a `Widget` when the bare
                        // callee name resolves to a class in scope (a
                        // case-class companion `apply` or a universal
                        // constructor). Only a class answers here --
                        // `bounded_scala_resolve_segments` admits nothing
                        // else -- so an ordinary function call falls through
                        // to the member interpretation below.
                        if let Some(constructed) = bounded_scala_resolve_segments(
                            ctx,
                            std::slice::from_ref(&name.to_string()),
                            false,
                        ) {
                            break constructed;
                        }
                        members.push(name.to_string());
                        break bounded_scala_nearest_enclosing_owner(ctx, function)?;
                    }
                    "instance_expression" => {
                        break bounded_scala_constructed_type(ctx, function)?;
                    }
                    _ => return None,
                }
            }
            "identifier" | "operator_identifier" | "type_identifier" => {
                let name = scala_node_text(expression, ctx.source).trim();
                if matches!(name, "this" | "super") {
                    if name == "super" {
                        first_member_scope = ScalaBoundedReceiverScope::Super;
                    }
                    break bounded_scala_nearest_enclosing_owner(ctx, expression)?;
                }
                if bindings.is_none() {
                    bindings = Some(bounded_scala_bindings_before(ctx, cutoff_start)?);
                }
                if let Some(binding) = bindings.as_ref().and_then(|bindings| {
                    bounded_scala_visible_binding(bindings, name, cutoff_start)
                }) {
                    match binding {
                        BoundedScalaBinding::DeclaredType(type_node) => {
                            break bounded_scala_resolve_type_node(ctx, type_node)?;
                        }
                        BoundedScalaBinding::Initializer(initializer) => {
                            if initializer.start_byte() >= cutoff_start {
                                return None;
                            }
                            cutoff_start = initializer.start_byte();
                            expression = initializer;
                            continue;
                        }
                    }
                }
                break bounded_scala_resolve_segments(ctx, &[name.to_string()], true)
                    .or_else(|| bounded_scala_resolve_segments(ctx, &[name.to_string()], false))?;
            }
            "instance_expression" => {
                break bounded_scala_constructed_type(ctx, expression)?;
            }
            kind if bounded_scala_is_type_kind(kind) => {
                break bounded_scala_resolve_type_node(ctx, expression)?;
            }
            "parenthesized_expression" => {
                let mut cursor = expression.walk();
                let mut children = expression.named_children(&mut cursor);
                let child = children.next()?;
                if children.next().is_some() || !ctx.walk.step() {
                    return None;
                }
                expression = child;
            }
            _ => return None,
        }
    };
    for (index, member) in members.iter().rev().enumerate() {
        let receiver_scope = if index == 0 {
            first_member_scope
        } else {
            ScalaBoundedReceiverScope::Ordinary
        };
        owner = bounded_scala_member_return_type(ctx, token, &owner, member, receiver_scope)?;
    }
    Some(owner)
}

fn bounded_scala_member_return_type(
    ctx: &BoundedScalaCtx<'_, '_>,
    token: QueryToken<'_>,
    owner: &CodeUnit,
    member: &str,
    receiver_scope: ScalaBoundedReceiverScope,
) -> Option<CodeUnit> {
    if member == "copy" && ctx.provider.scala.is_case_class_declaration(owner) {
        return Some(owner.clone());
    }
    let selected = if receiver_scope == ScalaBoundedReceiverScope::Super {
        bounded_scala_inherited_members(ctx, token, owner, member, ScalaBoundedCallShape::Access)
    } else {
        match bounded_scala_applicable_direct_members(
            ctx,
            owner,
            member,
            ScalaBoundedCallShape::Access,
        ) {
            ScalaBoundedMemberCandidates::NoMatch => bounded_scala_inherited_members(
                ctx,
                token,
                owner,
                member,
                ScalaBoundedCallShape::Access,
            ),
            direct => direct,
        }
    };
    let candidates = match selected {
        ScalaBoundedMemberCandidates::Found {
            candidates,
            overload_ambiguous: false,
        } => candidates
            .into_iter()
            .filter(CodeUnit::is_function)
            .collect::<Vec<_>>(),
        ScalaBoundedMemberCandidates::NoMatch
        | ScalaBoundedMemberCandidates::Found {
            overload_ambiguous: true,
            ..
        }
        | ScalaBoundedMemberCandidates::Unknown => return None,
    };
    let mut resolved = Vec::new();
    for candidate in candidates {
        if !ctx.walk.step() {
            return None;
        }
        let metadata = ctx.provider.signature_metadata(&candidate);
        if metadata.is_empty() {
            return None;
        }
        for signature in metadata {
            if !ctx.walk.step() || signature.bare_return_type_parameter().is_some() {
                return None;
            }
            let identity = signature.return_type_identity()?;
            let name = identity.nominal_name_with(|| ctx.walk.step())?;
            resolved.push(bounded_scala_resolve_metadata_type(
                ctx, token, &candidate, name,
            )?);
        }
    }
    sort_units(&mut resolved);
    resolved.dedup();
    match resolved.as_slice() {
        [declaration] => Some(declaration.clone()),
        _ => None,
    }
}

fn bounded_scala_resolve_metadata_type(
    ctx: &BoundedScalaCtx<'_, '_>,
    token: QueryToken<'_>,
    owner: &CodeUnit,
    name: &brokk_bifrost_core::analyzer::model::StructuredTypeName,
) -> Option<CodeUnit> {
    if name.path().is_empty() {
        return None;
    }

    if name.is_absolute() {
        return bounded_scala_metadata_type_tier(
            ctx,
            scala_nested_type_candidates(String::new(), name.path(), false),
        )
        .unique();
    }

    // Lexically enclosing types are the first exact tier. The callable's
    // parser-derived scope is persisted with its signature, so an unrelated
    // same-file declaration can never enter this lookup by identifier alone.
    for depth in (1..=name.lexical_scope().len()).rev() {
        if !ctx.walk.step() {
            return None;
        }
        let mut prefix = Vec::with_capacity(depth.saturating_add(1));
        if !owner.package_name().is_empty() {
            prefix.push(owner.package_name().to_string());
        };
        prefix.extend_from_slice(&name.lexical_scope()[..depth]);
        match bounded_scala_metadata_type_tier(
            ctx,
            scala_nested_type_candidates(prefix.join("."), name.path(), false),
        ) {
            ScalaMetadataTypeTier::Empty => {}
            ScalaMetadataTypeTier::Unique(declaration) => return Some(declaration),
            ScalaMetadataTypeTier::Ambiguous => return None,
        };
    }

    let owner_start = ctx
        .provider
        .ranges(owner)
        .into_iter()
        .map(|range| range.start_byte)
        .min()?;
    let mut explicit_claim = false;
    let mut imported = Vec::new();
    let mut visible_wildcard = false;
    for import in ctx.provider.imports(token, owner.source()) {
        if !ctx.walk.step() {
            return None;
        }
        if !bounded_scala_metadata_import_visible(&import, owner, owner_start) {
            continue;
        }
        let Some(path) = import.path.as_ref() else {
            continue;
        };
        if import.is_wildcard {
            visible_wildcard = true;
            continue;
        }
        let Some(imported_name) = path.segments.last() else {
            continue;
        };
        if import.identifier.as_deref().unwrap_or(imported_name) != name.path()[0] {
            continue;
        }
        explicit_claim = true;
        let mut imported_path = path.segments.clone();
        imported_path.extend_from_slice(&name.path()[1..]);

        let mut selected = ScalaMetadataTypeTier::Empty;
        for prefix in path
            .lexical_prefixes
            .iter()
            .rev()
            .map(String::as_str)
            .chain(std::iter::once(""))
        {
            if !ctx.walk.step() {
                return None;
            }
            selected = bounded_scala_metadata_type_tier(
                ctx,
                scala_nested_type_candidates(prefix.to_string(), &imported_path, false),
            );
            if !matches!(selected, ScalaMetadataTypeTier::Empty) {
                break;
            }
        }
        match selected {
            ScalaMetadataTypeTier::Empty => {}
            ScalaMetadataTypeTier::Unique(declaration) => imported.push(declaration),
            ScalaMetadataTypeTier::Ambiguous => return None,
        }
    }
    if explicit_claim {
        sort_units(&mut imported);
        imported.dedup();
        return match imported.as_slice() {
            [declaration] => Some(declaration.clone()),
            _ => None,
        };
    }

    // A wildcard can introduce an identity that is absent from persisted
    // evidence. Do not silently prefer a package/global spelling across it.
    if visible_wildcard {
        return None;
    }

    if !owner.package_name().is_empty() {
        match bounded_scala_metadata_type_tier(
            ctx,
            scala_nested_type_candidates(owner.package_name().to_string(), name.path(), false),
        ) {
            ScalaMetadataTypeTier::Empty => {}
            ScalaMetadataTypeTier::Unique(declaration) => return Some(declaration),
            ScalaMetadataTypeTier::Ambiguous => return None,
        }
    }

    // Qualified paths and declarations in the empty package may name a global
    // declaration directly. A simple name in a non-empty package needs
    // `_root_` to cross that boundary.
    if name.path().len() > 1 || owner.package_name().is_empty() {
        return bounded_scala_metadata_type_tier(
            ctx,
            scala_nested_type_candidates(String::new(), name.path(), false),
        )
        .unique();
    }
    None
}

fn bounded_scala_metadata_import_visible(
    import: &ImportInfo,
    owner: &CodeUnit,
    owner_start: usize,
) -> bool {
    let Some(path) = import.path.as_ref() else {
        return true;
    };
    path.declaration_start_byte <= owner_start
        && (path.lexical_prefixes.is_empty()
            || path
                .lexical_prefixes
                .last()
                .is_some_and(|prefix| prefix == owner.package_name()))
        && path
            .lexical_scopes
            .iter()
            .all(|scope| scope.start_byte <= owner_start && owner_start <= scope.end_byte)
}

enum ScalaMetadataTypeTier {
    Empty,
    Unique(CodeUnit),
    Ambiguous,
}

impl ScalaMetadataTypeTier {
    fn unique(self) -> Option<CodeUnit> {
        match self {
            Self::Unique(declaration) => Some(declaration),
            Self::Empty | Self::Ambiguous => None,
        }
    }
}

fn bounded_scala_metadata_type_tier(
    ctx: &BoundedScalaCtx<'_, '_>,
    mut fqns: Vec<String>,
) -> ScalaMetadataTypeTier {
    fqns.sort();
    fqns.dedup();
    let mut declarations = Vec::new();
    for fqn in fqns {
        if !ctx.walk.step() {
            return ScalaMetadataTypeTier::Ambiguous;
        }
        declarations.extend(
            ctx.provider
                .fqn(&fqn)
                .into_iter()
                .filter(|unit| unit.is_class() && unit.fq_name() == fqn),
        );
    }
    sort_units(&mut declarations);
    declarations.dedup();
    match declarations.as_slice() {
        [] => ScalaMetadataTypeTier::Empty,
        [declaration] => ScalaMetadataTypeTier::Unique(declaration.clone()),
        _ => ScalaMetadataTypeTier::Ambiguous,
    }
}

fn bounded_scala_constructed_type(
    ctx: &BoundedScalaCtx<'_, '_>,
    mut node: Node<'_>,
) -> Option<CodeUnit> {
    while node.kind() == "call_expression" {
        if !ctx.walk.step() {
            return None;
        }
        node = node.child_by_field_name("function")?;
    }
    if node.kind() != "instance_expression" {
        return None;
    }
    let mut type_node = None;
    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) {
        if !ctx.walk.step() {
            return None;
        }
        if matches!(
            child.kind(),
            "arguments" | "template_body" | "block" | "indented_block"
        ) {
            continue;
        }
        if type_node.replace(child).is_some() {
            return None;
        }
    }
    let type_node = type_node?;
    if matches!(
        type_node.kind(),
        "compound_type" | "infix_type" | "intersection_type" | "with_type"
    ) {
        return None;
    }
    bounded_scala_resolve_type_node(ctx, type_node)
}

fn bounded_scala_bindings_before<'tree>(
    ctx: &BoundedScalaCtx<'_, 'tree>,
    cutoff_start: usize,
) -> Option<HashMap<String, Vec<BoundedScalaBindingFact<'tree>>>> {
    let mut stack = vec![ctx.root];
    let mut bindings = HashMap::<String, Vec<BoundedScalaBindingFact<'tree>>>::new();
    while let Some(node) = stack.pop() {
        if !ctx.walk.step() {
            return None;
        }
        if node.start_byte() >= cutoff_start {
            continue;
        }
        let enters_scope = SCALA_SCOPE_NODES.contains(&node.kind());
        let contains_cutoff = node.start_byte() <= cutoff_start && cutoff_start < node.end_byte();
        if enters_scope && !contains_cutoff {
            continue;
        }
        match node.kind() {
            "parameter" | "class_parameter" => {
                let name_node = node.child_by_field_name("name");
                if let Some(name_node) = name_node {
                    if !ctx.walk.step() {
                        return None;
                    }
                    let name = scala_node_text(name_node, ctx.source).trim();
                    if !name.is_empty()
                        && let Some(type_node) = node.child_by_field_name("type")
                    {
                        if !ctx.walk.step() {
                            return None;
                        }
                        bindings.entry(name.to_string()).or_default().push(
                            BoundedScalaBindingFact {
                                declaration_start: node.start_byte(),
                                binding: BoundedScalaBinding::DeclaredType(type_node),
                            },
                        );
                    }
                }
            }
            "val_definition" | "var_definition" => {
                if let Some(pattern) = node.child_by_field_name("pattern") {
                    if !ctx.walk.step() {
                        return None;
                    }
                    let binding = if let Some(type_node) = node.child_by_field_name("type") {
                        if !ctx.walk.step() {
                            return None;
                        }
                        Some(BoundedScalaBinding::DeclaredType(type_node))
                    } else if let Some(value) = node.child_by_field_name("value") {
                        if !ctx.walk.step() {
                            return None;
                        }
                        Some(BoundedScalaBinding::Initializer(value))
                    } else {
                        None
                    };
                    if let Some(binding) = binding {
                        for name in bounded_scala_pattern_names(ctx, pattern)? {
                            bindings
                                .entry(name)
                                .or_default()
                                .push(BoundedScalaBindingFact {
                                    declaration_start: node.start_byte(),
                                    binding,
                                });
                        }
                    }
                }
            }
            _ => {}
        }
        let mut children = Vec::new();
        let mut cursor = node.walk();
        for child in node.named_children(&mut cursor) {
            if !ctx.walk.step() {
                return None;
            }
            if child.start_byte() >= cutoff_start {
                break;
            }
            children.push(child);
        }
        children.reverse();
        stack.extend(children);
    }
    Some(bindings)
}

fn bounded_scala_visible_binding<'tree>(
    bindings: &HashMap<String, Vec<BoundedScalaBindingFact<'tree>>>,
    name: &str,
    cutoff_start: usize,
) -> Option<BoundedScalaBinding<'tree>> {
    bindings
        .get(name)?
        .iter()
        .rev()
        .find_map(|fact| (fact.declaration_start < cutoff_start).then_some(fact.binding))
}

fn bounded_scala_pattern_names(
    ctx: &BoundedScalaCtx<'_, '_>,
    pattern: Node<'_>,
) -> Option<Vec<String>> {
    let mut stack = vec![pattern];
    let mut names = Vec::new();
    while let Some(node) = stack.pop() {
        if !ctx.walk.step() {
            return None;
        }
        if matches!(node.kind(), "identifier" | "operator_identifier") {
            let name = scala_node_text(node, ctx.source).trim();
            if !name.is_empty() {
                names.push(name.to_string());
            }
            continue;
        }
        if matches!(
            node.kind(),
            "stable_identifier"
                | "stable_type_identifier"
                | "type_identifier"
                | "given_pattern"
                | "literal"
                | "wildcard"
        ) {
            continue;
        }
        let mut cursor = node.walk();
        let mut children = Vec::new();
        for child in node.named_children(&mut cursor) {
            if !ctx.walk.step() {
                return None;
            }
            children.push(child);
        }
        children.reverse();
        stack.extend(children);
    }
    Some(names)
}

fn bounded_scala_resolve_type_node(
    ctx: &BoundedScalaCtx<'_, '_>,
    node: Node<'_>,
) -> Option<CodeUnit> {
    let segments = bounded_scala_type_segments(ctx, node)?;
    // `X.type` denotes the singleton object's type, not the class named `X`.
    bounded_scala_resolve_segments(ctx, &segments, node.kind() == "singleton_type")
}

fn bounded_scala_type_segments(
    ctx: &BoundedScalaCtx<'_, '_>,
    root: Node<'_>,
) -> Option<Vec<String>> {
    scala_type_lookup_segments_with(
        root,
        ctx.source,
        |node, source| scala_node_text(node, source).to_string(),
        || ctx.walk.step(),
    )
}

fn bounded_scala_resolve_segments(
    ctx: &BoundedScalaCtx<'_, '_>,
    segments: &[String],
    singleton: bool,
) -> Option<CodeUnit> {
    if segments.is_empty() {
        return None;
    }
    let mut candidate_fqns = Vec::new();
    let mut java_candidate_fqns = HashSet::default();
    let root_name = &segments[0];
    for import in ctx.batch.imports.iter().filter(|import| {
        scala_import_visible_at(
            import,
            &ctx.package_prefixes,
            &ctx.lexical_scopes,
            ctx.reference_byte,
        )
    }) {
        let Some(path) = import.path.as_ref() else {
            continue;
        };
        if import.is_wildcard {
            for prefix in path
                .lexical_prefixes
                .iter()
                .rev()
                .map(String::as_str)
                .chain(std::iter::once(""))
            {
                let base = if prefix.is_empty() {
                    path.render_segments(".")
                } else {
                    format!("{prefix}.{}", path.render_segments("."))
                };
                let imported = scala_nested_type_candidates(base, segments, true);
                java_candidate_fqns.extend(imported.iter().cloned());
                candidate_fqns.extend(imported);
            }
            continue;
        }
        let Some(imported) = path.segments.last() else {
            continue;
        };
        if import.identifier.as_deref().unwrap_or(imported) != root_name {
            continue;
        }
        let mut imported_segments = path.segments.clone();
        imported_segments.extend_from_slice(&segments[1..]);
        let imported = imported_segments.join(".");
        java_candidate_fqns.insert(imported.clone());
        candidate_fqns.push(imported);
    }
    for prefix in ctx
        .package_prefixes
        .iter()
        .rev()
        .map(String::as_str)
        .chain(std::iter::once(""))
    {
        let package_candidates = scala_nested_type_candidates(prefix.to_string(), segments, false);
        if segments.len() > 1 {
            java_candidate_fqns.extend(package_candidates.iter().cloned());
        }
        candidate_fqns.extend(package_candidates);
    }
    if segments.len() == 1 {
        candidate_fqns.extend(scala_nested_type_candidates(
            "scala".to_string(),
            segments,
            false,
        ));
    }
    if singleton {
        for candidate in &mut candidate_fqns {
            if !candidate.ends_with('$') {
                candidate.push('$');
            }
        }
    }
    candidate_fqns.sort();
    candidate_fqns.dedup();

    let mut declarations = Vec::new();
    for fqn in candidate_fqns {
        declarations.extend(
            ctx.provider
                .fqn(&fqn)
                .into_iter()
                .filter(|unit| unit.is_class() && unit.fq_name() == fqn),
        );
        if java_candidate_fqns.contains(&fqn) {
            declarations.extend(
                ctx.provider
                    .fqn_in_language(&fqn, Language::Java)
                    .into_iter()
                    .filter(|unit| unit.is_class() && unit.fq_name() == fqn),
            );
        }
        if !ctx.walk.session.observe_cancellation() {
            return None;
        }
    }
    sort_units(&mut declarations);
    declarations.dedup();
    match declarations.as_slice() {
        [declaration] => Some(declaration.clone()),
        _ => None,
    }
}

fn bounded_scala_nearest_enclosing_owner(
    ctx: &BoundedScalaCtx<'_, '_>,
    node: Node<'_>,
) -> Option<CodeUnit> {
    bounded_scala_enclosing_owners(ctx, node).and_then(|owners| owners.into_iter().next())
}

fn bounded_scala_enclosing_owners(
    ctx: &BoundedScalaCtx<'_, '_>,
    mut node: Node<'_>,
) -> Option<Vec<CodeUnit>> {
    let mut declarations = Vec::new();
    while let Some(parent) = node.parent() {
        if !ctx.walk.step() {
            return None;
        }
        if matches!(
            parent.kind(),
            "class_definition" | "object_definition" | "trait_definition" | "enum_definition"
        ) {
            let name = parent.child_by_field_name("name")?;
            if !ctx.walk.step() {
                return None;
            }
            let name_text = scala_node_text(name, ctx.source).trim();
            if name_text.is_empty() {
                return None;
            }
            declarations.push((
                parent,
                if parent.kind() == "object_definition" {
                    format!("{name_text}$")
                } else {
                    name_text.to_string()
                },
            ));
        }
        node = parent;
    }

    declarations.reverse();
    let package = ctx
        .package_prefixes
        .last()
        .map(String::as_str)
        .unwrap_or(ctx.batch.package.as_ref());
    let mut path = Vec::new();
    let mut owners = Vec::new();
    for (declaration_node, segment) in declarations {
        if !ctx.walk.step() {
            return None;
        }
        path.push(segment);
        let relative = path.join(".");
        let fqn = if package.is_empty() {
            relative
        } else {
            format!("{package}.{relative}")
        };
        let mut candidates = Vec::new();
        for candidate in ctx.provider.fqn(&fqn) {
            if !ctx.walk.step() {
                return None;
            }
            if !candidate.is_class() || candidate.fq_name() != fqn || candidate.source() != ctx.file
            {
                continue;
            }
            let mut exact_range = false;
            for range in ctx.provider.ranges(&candidate) {
                if !ctx.walk.step() {
                    return None;
                }
                exact_range |= range.start_byte == declaration_node.start_byte()
                    && range.end_byte == declaration_node.end_byte();
            }
            if exact_range {
                candidates.push(candidate);
            }
        }
        sort_units(&mut candidates);
        candidates.dedup();
        match candidates.as_slice() {
            [owner] => owners.push(owner.clone()),
            [] => return None,
            _ => return None,
        }
    }
    owners.reverse();
    Some(owners)
}

fn bounded_scala_direct_members(
    ctx: &BoundedScalaCtx<'_, '_>,
    owner: &CodeUnit,
    name: &str,
) -> Vec<CodeUnit> {
    let mut candidates = ctx
        .provider
        .direct_children(owner)
        .into_iter()
        .filter(|candidate| candidate.identifier() == name)
        .filter(|candidate| candidate.is_function() || candidate.is_field())
        .collect::<Vec<_>>();
    sort_units(&mut candidates);
    candidates.dedup();
    candidates
}

enum ScalaBoundedAncestorResolution {
    Resolved(Vec<CodeUnit>),
    Unknown,
}

enum ScalaBoundedTypeResolution {
    Missing,
    Unique(CodeUnit),
    Unknown,
}

fn bounded_scala_direct_ancestors(
    ctx: &BoundedScalaCtx<'_, '_>,
    token: QueryToken<'_>,
    owner: &CodeUnit,
) -> ScalaBoundedAncestorResolution {
    let raw_supertypes = ctx.provider.raw_supertypes(owner);
    if !ctx.walk.step() {
        return ScalaBoundedAncestorResolution::Unknown;
    }
    let encoded_paths = ctx.provider.supertype_lookup_paths(owner);
    if !ctx.walk.step() || raw_supertypes.len() != encoded_paths.len() {
        return ScalaBoundedAncestorResolution::Unknown;
    }
    if encoded_paths.is_empty() {
        return ScalaBoundedAncestorResolution::Resolved(Vec::new());
    }

    let Some(owner_start) = ctx
        .provider
        .ranges(owner)
        .into_iter()
        .map(|range| range.start_byte)
        .min()
    else {
        return ScalaBoundedAncestorResolution::Unknown;
    };
    if !ctx.walk.step() {
        return ScalaBoundedAncestorResolution::Unknown;
    }
    let imports = ctx.provider.imports(token, owner.source());
    if !ctx.walk.step() {
        return ScalaBoundedAncestorResolution::Unknown;
    }

    let mut ancestors = Vec::new();
    for encoded in encoded_paths {
        if !ctx.walk.step() {
            return ScalaBoundedAncestorResolution::Unknown;
        }
        let Some(path) = ScalaSupertypeLookupPath::decode(&encoded) else {
            return ScalaBoundedAncestorResolution::Unknown;
        };
        match bounded_scala_resolve_supertype_path(ctx, owner, &path, owner_start, &imports) {
            ScalaBoundedTypeResolution::Unique(ancestor) => ancestors.push(ancestor),
            ScalaBoundedTypeResolution::Missing | ScalaBoundedTypeResolution::Unknown => {
                return ScalaBoundedAncestorResolution::Unknown;
            }
        }
    }
    sort_units(&mut ancestors);
    ancestors.dedup();
    ScalaBoundedAncestorResolution::Resolved(ancestors)
}

fn bounded_scala_resolve_supertype_path(
    ctx: &BoundedScalaCtx<'_, '_>,
    owner: &CodeUnit,
    path: &ScalaSupertypeLookupPath,
    owner_start: usize,
    imports: &[ImportInfo],
) -> ScalaBoundedTypeResolution {
    let segments = path.segments();
    if segments.is_empty() {
        return ScalaBoundedTypeResolution::Unknown;
    }
    if segments.first().is_some_and(|segment| segment == "_root_") {
        if segments.len() == 1 {
            return ScalaBoundedTypeResolution::Unknown;
        }
        return bounded_scala_type_tier(
            ctx,
            scala_nested_type_candidates(String::new(), &segments[1..], false),
        );
    }

    let binding = &segments[0];
    let mut explicit_claim = false;
    let mut explicit = Vec::new();
    for import in imports {
        if !ctx.walk.step() {
            return ScalaBoundedTypeResolution::Unknown;
        }
        if !scala_import_visible_at(
            import,
            path.package_prefixes(),
            path.lexical_scopes(),
            owner_start,
        ) || import.is_wildcard
        {
            continue;
        }
        let Some(import_path) = import.path.as_ref() else {
            continue;
        };
        let Some(imported_name) = import_path.segments.last() else {
            return ScalaBoundedTypeResolution::Unknown;
        };
        if import.identifier.as_deref().unwrap_or(imported_name) != binding {
            continue;
        }
        explicit_claim = true;
        let mut imported_path = import_path.segments.clone();
        imported_path.extend_from_slice(&segments[1..]);
        match bounded_scala_prefixed_type_tiers(ctx, &import_path.lexical_prefixes, &imported_path)
        {
            ScalaBoundedTypeResolution::Missing => {}
            ScalaBoundedTypeResolution::Unique(declaration) => explicit.push(declaration),
            ScalaBoundedTypeResolution::Unknown => return ScalaBoundedTypeResolution::Unknown,
        }
    }
    if explicit_claim {
        sort_units(&mut explicit);
        explicit.dedup();
        return match explicit.as_slice() {
            [declaration] => ScalaBoundedTypeResolution::Unique(declaration.clone()),
            [] | [_, _, ..] => ScalaBoundedTypeResolution::Unknown,
        };
    }

    let mut saw_wildcard = false;
    let mut wildcard = Vec::new();
    for import in imports {
        if !ctx.walk.step() {
            return ScalaBoundedTypeResolution::Unknown;
        }
        if !import.is_wildcard
            || !scala_import_visible_at(
                import,
                path.package_prefixes(),
                path.lexical_scopes(),
                owner_start,
            )
        {
            continue;
        }
        saw_wildcard = true;
        let Some(import_path) = import.path.as_ref() else {
            return ScalaBoundedTypeResolution::Unknown;
        };
        let mut imported_path = import_path.segments.clone();
        imported_path.extend_from_slice(segments);
        match bounded_scala_prefixed_type_tiers(ctx, &import_path.lexical_prefixes, &imported_path)
        {
            ScalaBoundedTypeResolution::Missing => {}
            ScalaBoundedTypeResolution::Unique(declaration) => wildcard.push(declaration),
            ScalaBoundedTypeResolution::Unknown => return ScalaBoundedTypeResolution::Unknown,
        }
    }
    if saw_wildcard {
        sort_units(&mut wildcard);
        wildcard.dedup();
        return match wildcard.as_slice() {
            [declaration] => ScalaBoundedTypeResolution::Unique(declaration.clone()),
            [] | [_, _, ..] => ScalaBoundedTypeResolution::Unknown,
        };
    }

    for package_prefix in path
        .package_prefixes()
        .iter()
        .rev()
        .filter(|prefix| !prefix.is_empty())
    {
        if !ctx.walk.step() {
            return ScalaBoundedTypeResolution::Unknown;
        }
        match bounded_scala_type_tier(
            ctx,
            scala_nested_type_candidates(package_prefix.clone(), segments, false),
        ) {
            ScalaBoundedTypeResolution::Missing => {}
            resolved => return resolved,
        }
    }
    if !owner.package_name().is_empty()
        && !path
            .package_prefixes()
            .iter()
            .any(|prefix| prefix == owner.package_name())
    {
        match bounded_scala_type_tier(
            ctx,
            scala_nested_type_candidates(owner.package_name().to_string(), segments, false),
        ) {
            ScalaBoundedTypeResolution::Missing => {}
            resolved => return resolved,
        }
    }
    if segments.len() > 1 || owner.package_name().is_empty() {
        return bounded_scala_type_tier(
            ctx,
            scala_nested_type_candidates(String::new(), segments, false),
        );
    }
    ScalaBoundedTypeResolution::Missing
}

fn bounded_scala_prefixed_type_tiers(
    ctx: &BoundedScalaCtx<'_, '_>,
    prefixes: &[String],
    segments: &[String],
) -> ScalaBoundedTypeResolution {
    for prefix in prefixes
        .iter()
        .rev()
        .map(String::as_str)
        .chain(std::iter::once(""))
    {
        if !ctx.walk.step() {
            return ScalaBoundedTypeResolution::Unknown;
        }
        match bounded_scala_type_tier(
            ctx,
            scala_nested_type_candidates(prefix.to_string(), segments, false),
        ) {
            ScalaBoundedTypeResolution::Missing => {}
            resolved => return resolved,
        }
    }
    ScalaBoundedTypeResolution::Missing
}

fn bounded_scala_type_tier(
    ctx: &BoundedScalaCtx<'_, '_>,
    fqns: Vec<String>,
) -> ScalaBoundedTypeResolution {
    match bounded_scala_metadata_type_tier(ctx, fqns) {
        ScalaMetadataTypeTier::Empty => ScalaBoundedTypeResolution::Missing,
        ScalaMetadataTypeTier::Unique(declaration) => {
            ScalaBoundedTypeResolution::Unique(declaration)
        }
        ScalaMetadataTypeTier::Ambiguous => ScalaBoundedTypeResolution::Unknown,
    }
}

fn bounded_scala_next_ancestor_frontier(
    ctx: &BoundedScalaCtx<'_, '_>,
    token: QueryToken<'_>,
    frontier: &[CodeUnit],
    discovered: &mut HashSet<CodeUnit>,
) -> ScalaBoundedAncestorResolution {
    let mut next = Vec::new();
    for current in frontier {
        if !ctx.walk.step() {
            return ScalaBoundedAncestorResolution::Unknown;
        }
        let direct = match bounded_scala_direct_ancestors(ctx, token, current) {
            ScalaBoundedAncestorResolution::Resolved(direct) => direct,
            ScalaBoundedAncestorResolution::Unknown => {
                return ScalaBoundedAncestorResolution::Unknown;
            }
        };
        for ancestor in direct {
            if !ctx.walk.step() {
                return ScalaBoundedAncestorResolution::Unknown;
            }
            if discovered.insert(ancestor.clone()) {
                next.push(ancestor);
            }
        }
    }
    sort_units(&mut next);
    next.dedup();
    ScalaBoundedAncestorResolution::Resolved(next)
}

fn bounded_scala_inherited_members(
    ctx: &BoundedScalaCtx<'_, '_>,
    token: QueryToken<'_>,
    owner: &CodeUnit,
    name: &str,
    call_shape: ScalaBoundedCallShape,
) -> ScalaBoundedMemberCandidates {
    let mut frontier = vec![owner.clone()];
    let mut discovered = HashSet::default();
    discovered.insert(owner.clone());
    loop {
        let next =
            match bounded_scala_next_ancestor_frontier(ctx, token, &frontier, &mut discovered) {
                ScalaBoundedAncestorResolution::Resolved(next) => next,
                ScalaBoundedAncestorResolution::Unknown => {
                    return ScalaBoundedMemberCandidates::Unknown;
                }
            };
        if next.is_empty() {
            return ScalaBoundedMemberCandidates::NoMatch;
        }

        let mut candidates = Vec::new();
        let mut overload_ambiguous = false;
        for ancestor in &next {
            if !ctx.walk.step() {
                return ScalaBoundedMemberCandidates::Unknown;
            }
            match bounded_scala_applicable_direct_members(ctx, ancestor, name, call_shape) {
                ScalaBoundedMemberCandidates::NoMatch => {}
                ScalaBoundedMemberCandidates::Found {
                    candidates: mut found,
                    overload_ambiguous: ambiguous,
                } => {
                    candidates.append(&mut found);
                    overload_ambiguous |= ambiguous;
                }
                ScalaBoundedMemberCandidates::Unknown => {
                    return ScalaBoundedMemberCandidates::Unknown;
                }
            }
        }
        sort_units(&mut candidates);
        candidates.dedup();
        if !candidates.is_empty() {
            return ScalaBoundedMemberCandidates::Found {
                candidates,
                overload_ambiguous,
            };
        }
        frontier = next;
    }
}

enum ScalaBoundedConformance {
    Yes,
    No,
    Unknown,
}

fn bounded_scala_receiver_conforms_to(
    ctx: &BoundedScalaCtx<'_, '_>,
    token: QueryToken<'_>,
    receiver: &CodeUnit,
    expected: &CodeUnit,
) -> ScalaBoundedConformance {
    if receiver == expected {
        return ScalaBoundedConformance::Yes;
    }
    let mut frontier = vec![receiver.clone()];
    let mut discovered = HashSet::default();
    discovered.insert(receiver.clone());
    loop {
        let next =
            match bounded_scala_next_ancestor_frontier(ctx, token, &frontier, &mut discovered) {
                ScalaBoundedAncestorResolution::Resolved(next) => next,
                ScalaBoundedAncestorResolution::Unknown => {
                    return ScalaBoundedConformance::Unknown;
                }
            };
        if next.is_empty() {
            return ScalaBoundedConformance::No;
        }
        for ancestor in &next {
            if !ctx.walk.step() {
                return ScalaBoundedConformance::Unknown;
            }
            if ancestor == expected {
                return ScalaBoundedConformance::Yes;
            }
        }
        frontier = next;
    }
}

enum ScalaBoundedMemberCandidates {
    NoMatch,
    Found {
        candidates: Vec<CodeUnit>,
        overload_ambiguous: bool,
    },
    Unknown,
}

fn bounded_scala_ambiguous_candidates(
    candidates: Vec<CodeUnit>,
    message: String,
) -> DefinitionLookupOutcome {
    let mut outcome = candidates_outcome(candidates);
    outcome.status = DefinitionLookupStatus::Ambiguous;
    outcome.diagnostics.push(DefinitionLookupDiagnostic {
        claim: None,
        kind: "ambiguous_definition".to_string(),
        message,
    });
    outcome
}

enum ScalaBoundedCandidateApplicability {
    NotCandidate,
    Inapplicable,
    Applicable { overload_ambiguous: bool },
    Unknown,
}

fn bounded_scala_collect_member_candidates(
    ctx: &BoundedScalaCtx<'_, '_>,
    declarations: impl IntoIterator<Item = CodeUnit>,
    mut applicability: impl FnMut(&CodeUnit) -> ScalaBoundedCandidateApplicability,
) -> ScalaBoundedMemberCandidates {
    let mut candidates = Vec::new();
    let mut overload_ambiguous = false;
    for candidate in declarations {
        if !ctx.walk.step() {
            return ScalaBoundedMemberCandidates::Unknown;
        }
        match applicability(&candidate) {
            ScalaBoundedCandidateApplicability::NotCandidate
            | ScalaBoundedCandidateApplicability::Inapplicable => {}
            ScalaBoundedCandidateApplicability::Applicable {
                overload_ambiguous: candidate_ambiguous,
            } => {
                overload_ambiguous |= candidate_ambiguous;
                candidates.push(candidate);
            }
            ScalaBoundedCandidateApplicability::Unknown => {
                return ScalaBoundedMemberCandidates::Unknown;
            }
        }
    }
    sort_units(&mut candidates);
    candidates.dedup();
    if candidates.is_empty() {
        ScalaBoundedMemberCandidates::NoMatch
    } else {
        ScalaBoundedMemberCandidates::Found {
            candidates,
            overload_ambiguous,
        }
    }
}

#[derive(Clone, Copy)]
enum ScalaBoundedCallShapeApplicability {
    Applicable,
    Inapplicable,
    Unknown,
}

fn bounded_scala_call_shape_applicability(
    signature: &SignatureMetadata,
    call_shape: ScalaBoundedCallShape,
) -> ScalaBoundedCallShapeApplicability {
    match call_shape {
        ScalaBoundedCallShape::Access => ScalaBoundedCallShapeApplicability::Applicable,
        ScalaBoundedCallShape::Ordinary(arity) => match signature.callable_arity() {
            Some(callable_arity) if callable_arity.accepts(arity) => {
                ScalaBoundedCallShapeApplicability::Applicable
            }
            Some(_) => ScalaBoundedCallShapeApplicability::Inapplicable,
            None => ScalaBoundedCallShapeApplicability::Unknown,
        },
        ScalaBoundedCallShape::Unsupported => ScalaBoundedCallShapeApplicability::Unknown,
    }
}

fn bounded_scala_applicable_direct_members(
    ctx: &BoundedScalaCtx<'_, '_>,
    owner: &CodeUnit,
    name: &str,
    call_shape: ScalaBoundedCallShape,
) -> ScalaBoundedMemberCandidates {
    let direct = bounded_scala_direct_members(ctx, owner, name);
    bounded_scala_collect_member_candidates(ctx, direct, |candidate| {
        bounded_scala_direct_candidate_applicability(ctx, candidate, call_shape)
    })
}

fn bounded_scala_direct_candidate_applicability(
    ctx: &BoundedScalaCtx<'_, '_>,
    candidate: &CodeUnit,
    call_shape: ScalaBoundedCallShape,
) -> ScalaBoundedCandidateApplicability {
    if candidate.is_field() {
        return match call_shape {
            ScalaBoundedCallShape::Access => ScalaBoundedCandidateApplicability::Applicable {
                overload_ambiguous: false,
            },
            ScalaBoundedCallShape::Ordinary(_) | ScalaBoundedCallShape::Unsupported => {
                ScalaBoundedCandidateApplicability::Unknown
            }
        };
    }
    if !candidate.is_function() {
        return ScalaBoundedCandidateApplicability::NotCandidate;
    }
    let metadata = ctx.provider.signature_metadata(candidate);
    if metadata.is_empty() {
        return ScalaBoundedCandidateApplicability::Unknown;
    }
    let mut applicable = 0usize;
    let mut saw_ordinary = false;
    let mut saw_unknown = false;
    for signature in metadata {
        if !ctx.walk.step() {
            return ScalaBoundedCandidateApplicability::Unknown;
        }
        if scala_signature_is_extension(&signature) {
            continue;
        }
        saw_ordinary = true;
        match bounded_scala_call_shape_applicability(&signature, call_shape) {
            ScalaBoundedCallShapeApplicability::Applicable => {
                applicable = applicable.saturating_add(1);
            }
            ScalaBoundedCallShapeApplicability::Inapplicable => {}
            ScalaBoundedCallShapeApplicability::Unknown => saw_unknown = true,
        }
    }
    if !saw_ordinary {
        return ScalaBoundedCandidateApplicability::NotCandidate;
    }
    if saw_unknown {
        return ScalaBoundedCandidateApplicability::Unknown;
    }
    if applicable == 0 {
        ScalaBoundedCandidateApplicability::Inapplicable
    } else {
        ScalaBoundedCandidateApplicability::Applicable {
            overload_ambiguous: applicable > 1,
        }
    }
}

fn scala_signature_is_extension(metadata: &SignatureMetadata) -> bool {
    metadata.extension_receiver_type_identity().is_some()
        || metadata.extension_receiver_type().is_some()
}

fn bounded_scala_extension_members(
    ctx: &BoundedScalaCtx<'_, '_>,
    token: QueryToken<'_>,
    site: Node<'_>,
    receiver: &CodeUnit,
    name: &str,
    call_shape: ScalaBoundedCallShape,
) -> ScalaBoundedMemberCandidates {
    let Some(enclosing_owners) = bounded_scala_enclosing_owners(ctx, site) else {
        return ScalaBoundedMemberCandidates::Unknown;
    };

    // A lexically enclosing extension scope wins over imported extensions.
    // Each owner is its own tier, nearest first.
    for owner in &enclosing_owners {
        if !ctx.walk.step() {
            return ScalaBoundedMemberCandidates::Unknown;
        }
        let direct = ctx
            .provider
            .direct_children(owner)
            .into_iter()
            .filter(|candidate| candidate.identifier() == name)
            .collect::<Vec<_>>();
        match bounded_scala_select_extension_candidates(ctx, token, direct, receiver, call_shape) {
            ScalaBoundedMemberCandidates::NoMatch => {}
            selected => return selected,
        }
    }

    // A top-level extension from this compilation unit has lexical-definition
    // precedence. Same-package extensions from other files are the lowest
    // binding tier and are retained for consideration after imports.
    let package = ctx
        .package_prefixes
        .last()
        .map(String::as_str)
        .unwrap_or(ctx.batch.package.as_ref());
    let package_candidate = if package.is_empty() {
        name.to_string()
    } else {
        format!("{package}.{name}")
    };
    let (same_file_package_candidates, other_file_package_candidates): (Vec<_>, Vec<_>) = ctx
        .provider
        .fqn(&package_candidate)
        .into_iter()
        .partition(|candidate| candidate.source() == ctx.file);
    match bounded_scala_select_extension_candidates(
        ctx,
        token,
        same_file_package_candidates,
        receiver,
        call_shape,
    ) {
        ScalaBoundedMemberCandidates::NoMatch => {}
        selected => return selected,
    }

    let mut explicit_candidates = Vec::new();
    let mut explicit_overload_ambiguous = false;
    let mut unresolved_explicit_claim = false;
    for import in ctx.batch.imports.iter() {
        if !ctx.walk.step() {
            return ScalaBoundedMemberCandidates::Unknown;
        }
        let Some(visible) = bounded_scala_import_visible_at(ctx, import) else {
            return ScalaBoundedMemberCandidates::Unknown;
        };
        if !visible || import.is_wildcard {
            continue;
        }
        let Some(path) = import.path.as_ref() else {
            unresolved_explicit_claim = true;
            continue;
        };
        let Some((imported_name, owner_segments)) = path.segments.split_last() else {
            unresolved_explicit_claim = true;
            continue;
        };
        if import.identifier.as_deref().unwrap_or(imported_name) != name {
            continue;
        }
        let Some(declarations) = bounded_scala_imported_member_candidates(
            ctx,
            &enclosing_owners,
            path,
            owner_segments,
            imported_name,
        ) else {
            return ScalaBoundedMemberCandidates::Unknown;
        };
        if declarations.is_empty() {
            unresolved_explicit_claim = true;
            continue;
        }
        match bounded_scala_select_extension_candidates(
            ctx,
            token,
            declarations,
            receiver,
            call_shape,
        ) {
            ScalaBoundedMemberCandidates::NoMatch => {}
            ScalaBoundedMemberCandidates::Found {
                mut candidates,
                overload_ambiguous,
            } => {
                explicit_candidates.append(&mut candidates);
                explicit_overload_ambiguous |= overload_ambiguous;
            }
            ScalaBoundedMemberCandidates::Unknown => {
                return ScalaBoundedMemberCandidates::Unknown;
            }
        }
    }
    if unresolved_explicit_claim {
        return ScalaBoundedMemberCandidates::Unknown;
    }
    sort_units(&mut explicit_candidates);
    explicit_candidates.dedup();
    if !explicit_candidates.is_empty() {
        return ScalaBoundedMemberCandidates::Found {
            candidates: explicit_candidates,
            overload_ambiguous: explicit_overload_ambiguous,
        };
    }

    let mut wildcard_candidates = Vec::new();
    let mut wildcard_overload_ambiguous = false;
    let mut unresolved_wildcard_claim = false;
    for import in ctx.batch.imports.iter() {
        if !ctx.walk.step() {
            return ScalaBoundedMemberCandidates::Unknown;
        }
        let Some(visible) = bounded_scala_import_visible_at(ctx, import) else {
            return ScalaBoundedMemberCandidates::Unknown;
        };
        if !visible || !import.is_wildcard {
            continue;
        }
        let Some(path) = import.path.as_ref() else {
            unresolved_wildcard_claim = true;
            continue;
        };
        let Some(declarations) = bounded_scala_imported_member_candidates(
            ctx,
            &enclosing_owners,
            path,
            &path.segments,
            name,
        ) else {
            return ScalaBoundedMemberCandidates::Unknown;
        };
        if declarations.is_empty() {
            unresolved_wildcard_claim = true;
            continue;
        }
        match bounded_scala_select_extension_candidates(
            ctx,
            token,
            declarations,
            receiver,
            call_shape,
        ) {
            ScalaBoundedMemberCandidates::NoMatch => {}
            ScalaBoundedMemberCandidates::Found {
                mut candidates,
                overload_ambiguous,
            } => {
                wildcard_candidates.append(&mut candidates);
                wildcard_overload_ambiguous |= overload_ambiguous;
            }
            ScalaBoundedMemberCandidates::Unknown => {
                return ScalaBoundedMemberCandidates::Unknown;
            }
        }
    }
    if unresolved_wildcard_claim {
        return ScalaBoundedMemberCandidates::Unknown;
    }
    sort_units(&mut wildcard_candidates);
    wildcard_candidates.dedup();
    if !wildcard_candidates.is_empty() {
        return ScalaBoundedMemberCandidates::Found {
            candidates: wildcard_candidates,
            overload_ambiguous: wildcard_overload_ambiguous,
        };
    }
    bounded_scala_select_extension_candidates(
        ctx,
        token,
        other_file_package_candidates,
        receiver,
        call_shape,
    )
}

fn bounded_scala_select_extension_candidates(
    ctx: &BoundedScalaCtx<'_, '_>,
    token: QueryToken<'_>,
    declarations: Vec<CodeUnit>,
    receiver: &CodeUnit,
    call_shape: ScalaBoundedCallShape,
) -> ScalaBoundedMemberCandidates {
    bounded_scala_collect_member_candidates(ctx, declarations, |candidate| {
        bounded_scala_extension_candidate_applicability(ctx, token, candidate, receiver, call_shape)
    })
}

fn bounded_scala_extension_candidate_applicability(
    ctx: &BoundedScalaCtx<'_, '_>,
    token: QueryToken<'_>,
    candidate: &CodeUnit,
    receiver: &CodeUnit,
    call_shape: ScalaBoundedCallShape,
) -> ScalaBoundedCandidateApplicability {
    if !candidate.is_function() {
        return ScalaBoundedCandidateApplicability::NotCandidate;
    }
    let metadata = ctx.provider.signature_metadata(candidate);
    if metadata.is_empty() {
        return ScalaBoundedCandidateApplicability::Unknown;
    }
    let mut saw_extension = false;
    let mut saw_unknown = false;
    let mut applicable = 0usize;
    for signature in metadata {
        if !ctx.walk.step() {
            return ScalaBoundedCandidateApplicability::Unknown;
        }
        if !scala_signature_is_extension(&signature) {
            continue;
        }
        saw_extension = true;
        let Some(identity) = signature.extension_receiver_type_identity() else {
            saw_unknown = true;
            continue;
        };
        if identity.generic_argument_count().is_some() {
            saw_unknown = true;
            continue;
        }
        let Some(name) = identity.nominal_name_with(|| ctx.walk.step()) else {
            saw_unknown = true;
            continue;
        };
        let mut receiver_is_type_parameter = false;
        if name.path().len() == 1 {
            for parameter in signature.type_parameters() {
                if !ctx.walk.step() {
                    return ScalaBoundedCandidateApplicability::Unknown;
                }
                receiver_is_type_parameter |= parameter == &name.path()[0];
            }
        }
        if receiver_is_type_parameter {
            saw_unknown = true;
            continue;
        }
        let Some(extension_receiver) =
            bounded_scala_resolve_metadata_type(ctx, token, candidate, name)
        else {
            saw_unknown = true;
            continue;
        };
        match bounded_scala_receiver_conforms_to(ctx, token, receiver, &extension_receiver) {
            ScalaBoundedConformance::Yes => {}
            ScalaBoundedConformance::No => continue,
            ScalaBoundedConformance::Unknown => {
                saw_unknown = true;
                continue;
            }
        }
        match bounded_scala_call_shape_applicability(&signature, call_shape) {
            ScalaBoundedCallShapeApplicability::Applicable => {
                applicable = applicable.saturating_add(1);
            }
            ScalaBoundedCallShapeApplicability::Inapplicable => {}
            ScalaBoundedCallShapeApplicability::Unknown => saw_unknown = true,
        }
    }
    if !saw_extension {
        return ScalaBoundedCandidateApplicability::NotCandidate;
    }
    if saw_unknown {
        return ScalaBoundedCandidateApplicability::Unknown;
    }
    if applicable == 0 {
        ScalaBoundedCandidateApplicability::Inapplicable
    } else {
        ScalaBoundedCandidateApplicability::Applicable {
            overload_ambiguous: applicable > 1,
        }
    }
}

fn bounded_scala_imported_member_candidates(
    ctx: &BoundedScalaCtx<'_, '_>,
    enclosing_owners: &[CodeUnit],
    path: &StructuredImportPath,
    owner_segments: &[String],
    member: &str,
) -> Option<Vec<CodeUnit>> {
    let mut prefixes = Vec::new();
    for owner in enclosing_owners {
        if !ctx.walk.step() {
            return None;
        }
        prefixes.push(owner.fq_name());
    }
    let lexical_prefixes = if path.lexical_prefixes.is_empty() {
        &ctx.package_prefixes
    } else {
        &path.lexical_prefixes
    };
    for prefix in lexical_prefixes.iter().rev() {
        if !ctx.walk.step() {
            return None;
        }
        prefixes.push(prefix.clone());
    }
    prefixes.push(String::new());

    for prefix in prefixes {
        if !ctx.walk.step() {
            return None;
        }
        let fqns = bounded_scala_import_member_fqns(ctx, &prefix, owner_segments, member)?;
        let mut declarations = Vec::new();
        for fqn in fqns {
            if !ctx.walk.step() {
                return None;
            }
            declarations.extend(
                ctx.provider
                    .fqn(&fqn)
                    .into_iter()
                    .filter(|unit| unit.fq_name() == fqn),
            );
        }
        sort_units(&mut declarations);
        declarations.dedup();
        if !declarations.is_empty() {
            return Some(declarations);
        }
    }
    Some(Vec::new())
}

fn bounded_scala_import_visible_at(
    ctx: &BoundedScalaCtx<'_, '_>,
    import: &ImportInfo,
) -> Option<bool> {
    let Some(path) = import.path.as_ref() else {
        return Some(true);
    };
    for _ in path.lexical_scopes.iter().zip(&ctx.lexical_scopes) {
        if !ctx.walk.step() {
            return None;
        }
    }
    Some(scala_import_visible_at(
        import,
        &ctx.package_prefixes,
        &ctx.lexical_scopes,
        ctx.reference_byte,
    ))
}

fn bounded_scala_import_member_fqns(
    ctx: &BoundedScalaCtx<'_, '_>,
    prefix: &str,
    owner_segments: &[String],
    member: &str,
) -> Option<Vec<String>> {
    if member.is_empty() {
        return Some(Vec::new());
    }
    let direct_owner = bounded_scala_append_import_segments(ctx, prefix, owner_segments, false)?;
    let mut candidates = vec![if direct_owner.is_empty() {
        member.to_string()
    } else {
        format!("{direct_owner}.{member}")
    }];

    // Every split is a parser-derived interpretation of the import path's
    // package prefix versus nested stable-owner suffix. Exact FQN queries
    // discard spellings that do not exist; no identifier fallback is used.
    for split in 0..owner_segments.len() {
        if !ctx.walk.step() {
            return None;
        }
        let package_suffix = &owner_segments[..split];
        let type_suffix = &owner_segments[split..];
        let package_prefix =
            bounded_scala_append_import_segments(ctx, prefix, package_suffix, false)?;
        let direct =
            bounded_scala_append_import_segments(ctx, &package_prefix, type_suffix, false)?;
        let nested = bounded_scala_append_import_segments(ctx, &package_prefix, type_suffix, true)?;
        for mut owner in [direct, nested] {
            if !owner.ends_with('$') {
                owner.push('$');
            }
            candidates.push(format!("{owner}.{member}"));
        }
    }
    candidates.sort();
    candidates.dedup();
    Some(candidates)
}

fn bounded_scala_append_import_segments(
    ctx: &BoundedScalaCtx<'_, '_>,
    prefix: &str,
    segments: &[String],
    mark_intermediate_owners: bool,
) -> Option<String> {
    let mut path = prefix.to_string();
    for (index, segment) in segments.iter().enumerate() {
        if !ctx.walk.step() {
            return None;
        }
        if segment.is_empty() {
            return None;
        }
        if !path.is_empty() {
            path.push('.');
        }
        path.push_str(segment);
        if mark_intermediate_owners && index + 1 < segments.len() {
            path.push('$');
        }
    }
    Some(path)
}

fn bounded_scala_is_type_node(node: Node<'_>) -> bool {
    bounded_scala_is_type_kind(node.kind())
}

fn bounded_scala_is_type_kind(kind: &str) -> bool {
    matches!(
        kind,
        "type_identifier"
            | "stable_type_identifier"
            | "generic_type"
            | "projected_type"
            | "applied_constructor_type"
            | "singleton_type"
            | "annotated_type"
    )
}

#[allow(clippy::too_many_arguments)]
fn resolve_scala_with_context(
    analyzer: &dyn IAnalyzer,
    token: QueryToken<'_>,
    scala: &ScalaAnalyzer,
    support: &dyn BoundedDefinitionLookup,
    batch: &ScalaDefinitionContext,
    file: &ProjectFile,
    source: &str,
    tree: Option<&Tree>,
    site: &ResolvedReferenceSite,
    package_prefixes: Option<&[String]>,
    cache: &ScalaLookupCache,
    session: Option<&ResolutionSession>,
) -> DefinitionLookupOutcome {
    let Some(tree) = tree else {
        return no_definition("scala_parse_failed", "Scala source could not be parsed");
    };
    let root = tree.root_node();
    let Some(node) = scala_smallest_named_node_covering(
        session,
        root,
        site.focus_start_byte,
        site.focus_end_byte,
    ) else {
        return no_definition(
            "no_indexed_definition",
            format!(
                "`{}` did not resolve to an indexed Scala definition",
                site.text
            ),
        );
    };
    if !scala_charge_ancestor_path(session, node) {
        return no_definition(
            "scala_resolution_budget_exceeded",
            "Scala syntax traversal exceeded the receiver-resolution budget",
        );
    }
    if let Some(outcome) = scala_import_reference_outcome(
        analyzer,
        token,
        scala,
        support,
        cache,
        &batch.imports,
        file,
        source,
        node,
        site.focus_start_byte,
        site.focus_end_byte,
    ) {
        return outcome;
    }
    if scala_is_declaration_name(node) {
        return no_definition(
            "declaration_or_import_site",
            format!("`{}` is not a Scala reference site", site.text),
        );
    }
    if is_scala_case_pattern_binder(node, source) {
        return no_definition(
            "local_variable_reference",
            format!("`{}` is a local Scala pattern binding", site.text),
        );
    }
    if is_enclosing_template_qualifier_reference(node, source) {
        let name = scala_node_text(node, source).trim();
        return scala_enclosing_template_units(scala, analyzer, file, node)
            .into_iter()
            .find(|owner| scala_simple_type_name(owner) == name)
            .map_or_else(
                || {
                    no_definition(
                        "no_enclosing_scala_template",
                        format!("`{name}` names no enclosing Scala template"),
                    )
                },
                |owner| candidates_outcome(vec![owner]),
            );
    }
    let qualified_type_root = scala_qualified_type_root(node);
    let qualified_type_segments = scala_type_lookup_segments(qualified_type_root, source);
    let structured_type_reference = node.kind() == "type_identifier"
        || matches!(
            qualified_type_root.kind(),
            "stable_type_identifier"
                | "projected_type"
                | "singleton_type"
                | "generic_type"
                | "applied_constructor_type"
                | "annotated_type"
        );
    if structured_type_reference
        && !scala_type_reference_is_singleton(qualified_type_root)
        && let Some(root_name) = qualified_type_segments.first()
        && scala_unindexed_type_binding_shadows(source, qualified_type_root, root_name)
    {
        return no_definition(
            "local_type_binding",
            format!(
                "`{}` is a local Scala type binding without a stable indexed identity",
                site.text
            ),
        );
    }

    let Some((package_prefixes, lexical_scopes)) = package_prefixes.map_or_else(
        || scala_lexical_context_at(session, root, source, node, node.start_byte()),
        |package_prefixes| {
            debug_assert!(session.is_none());
            Some((
                package_prefixes.to_vec(),
                scala_lexical_scope_path_at(root, node.start_byte()),
            ))
        },
    ) else {
        return no_definition(
            "scala_resolution_budget_exceeded",
            "Scala lexical-context traversal exceeded the receiver-resolution budget",
        );
    };
    let resolver = ScalaNameResolver::for_batch(scala, support, batch).with_lexical_context(
        package_prefixes,
        lexical_scopes,
        node.start_byte(),
    );
    let ctx = ScalaLookupCtx {
        scala,
        token,
        analyzer,
        support,
        cache,
        file,
        source,
        session,
    };
    // A compiler lattice type remains a type even when tree-sitter exposes a
    // union leaf as a bare identifier recovery shape. Resolve that structured
    // type role before term-role handling can select a source-backed singleton
    // fixture such as an illegal `package scala; object Null` declaration.
    // `resolve_scala_type` still honors legal lexical and imported type
    // shadows before rejecting an unshadowed compiler intrinsic.
    if (structured_type_reference || scala_is_type_position(node))
        && !scala_type_reference_is_singleton(qualified_type_root)
        && scala_compiler_intrinsic_type_reference(&qualified_type_segments).is_some()
    {
        return resolve_scala_type(ctx, token, &resolver, root, qualified_type_root);
    }
    // `#` selects a type member of the type on its left, so a caret on that
    // selector is answered by projection semantics (#2221) rather than by the
    // qualified-path reading below, which flattens `A#B` to the two-segment
    // path `A.B` and used to answer the companion object of the projected
    // owner. A caret on the owner segment asks for the owner and falls
    // through to that per-segment reading.
    if let Some(projection) =
        scala_focused_projected_type(node, site.focus_start_byte, site.focus_end_byte)
    {
        return scala_projected_type_outcome(ctx, token, &resolver, projection);
    }
    if let Some(outcome) = resolve_scala_focused_qualified_path(
        ctx,
        token,
        &resolver,
        root,
        node,
        site.focus_start_byte,
        site.focus_end_byte,
    ) {
        return outcome;
    }
    if let Some(outcome) = resolve_scala_parser_proven_term_role(ctx, token, &resolver, root, node)
    {
        return outcome;
    }
    if scala_type_reference_is_singleton(qualified_type_root) {
        return resolve_scala_type(ctx, token, &resolver, root, qualified_type_root);
    }
    // Tree-sitter exposes infix type operators (and recovery-shaped `extends`
    // operands) as ordinary identifiers. Preserve that parser-proven type
    // role before the generic identifier branch can consult the term
    // namespace and select a same-named companion object.
    if is_infix_type_operator_reference(node) {
        return resolve_scala_type(ctx, token, &resolver, root, node);
    }
    // Tree-sitter exposes some parser-proven type roles, including anonymous
    // mixin operands like `new Base with Trait`, as bare identifiers rather
    // than `type_identifier` nodes. Resolve those through the type namespace
    // before the generic identifier branch can select a same-named companion.
    if node.kind() == "identifier" && is_scala_class_reference(node, source) {
        return resolve_scala_type(ctx, token, &resolver, root, qualified_type_root);
    }
    if let Some(outcome) = resolve_scala_bare_apply_fast_path(
        scala, analyzer, token, support, batch, file, source, root, node, &resolver, cache, session,
    ) {
        return outcome;
    }

    match scala_reference_node(node) {
        Some(ScalaReferenceNode::Type(type_node)) => {
            resolve_scala_type(ctx, token, &resolver, root, type_node)
        }
        Some(ScalaReferenceNode::Constructor(constructor)) => {
            resolve_scala_constructor(ctx, token, &resolver, constructor)
        }
        Some(ScalaReferenceNode::Call(call)) => {
            resolve_scala_call(ctx, token, &resolver, root, call)
        }
        Some(ScalaReferenceNode::NamedArgument { owner, name }) => {
            resolve_scala_named_argument(ctx, token, &resolver, root, owner, name)
        }
        Some(ScalaReferenceNode::InfixCall(call)) => {
            resolve_scala_infix_call(ctx, token, &resolver, root, call)
        }
        Some(ScalaReferenceNode::PostfixCall(call)) => {
            resolve_scala_postfix_call(ctx, token, &resolver, root, call)
        }
        Some(ScalaReferenceNode::Field(field)) => {
            resolve_scala_field(ctx, token, &resolver, root, field)
        }
        Some(ScalaReferenceNode::StableIdentifier(identifier)) => {
            resolve_scala_stable_identifier(ctx, token, &resolver, root, identifier)
        }
        Some(ScalaReferenceNode::Identifier(identifier)) => {
            let text = scala_node_text(identifier, source).trim();
            if text.is_empty() {
                return no_definition("no_reference_text", "Scala identifier is blank");
            }
            if scala_lexical_binding_declares_name_before(
                root,
                source,
                text,
                identifier.start_byte(),
            ) {
                let bindings =
                    scala_bindings_before(ctx, token, &resolver, root, identifier.start_byte());
                let binding = precise_scala_binding(&bindings, text);
                if binding
                    .as_ref()
                    .is_some_and(|binding| binding.declaration_owner.is_some())
                {
                    if let Some(outcome) = scala_explicit_local_member_import_outcome(
                        ctx, token, &resolver, root, text,
                    ) {
                        return outcome;
                    }
                    if let Some(fqn) = resolver.resolve_member(text) {
                        return scala_identifier_member_outcome(
                            ctx, token, root, identifier, &fqn, text,
                        );
                    }
                }
                if let Some(owner) = binding.and_then(|binding| binding.declaration_owner) {
                    match scala_exact_owner_member_candidate_units(ctx, token, &owner, text, false)
                    {
                        ScalaExactMemberResolution::Found(mut candidates) => {
                            candidates.retain(|unit| {
                                !ctx.scala.is_type_alias(unit)
                                    && !scala_constructor_only_callable(ctx.scala, unit)
                            });
                            let call_shape =
                                scala_identifier_invocation_shape(ctx, token, root, identifier);
                            candidates = scala_filter_callable_units(
                                ctx.scala,
                                candidates,
                                call_shape.as_ref(),
                                ScalaCallableSiteRole::Ordinary,
                            );
                            if !candidates.is_empty() {
                                return candidates_outcome(candidates);
                            }
                        }
                        ScalaExactMemberResolution::Ambiguous(_) => {
                            return no_definition(
                                "ambiguous_scala_local_member",
                                format!(
                                    "`{text}` has multiple physical definitions on its bound enclosing owner"
                                ),
                            );
                        }
                        ScalaExactMemberResolution::NoMatch => {}
                    }
                }
                return no_definition(
                    "local_variable_reference",
                    format!("`{text}` is a local Scala value"),
                );
            }
            if let Some(outcome) =
                scala_explicit_local_member_import_outcome(ctx, token, &resolver, root, text)
            {
                return outcome;
            }
            if let Some(fqn) = resolver.resolve_member(text) {
                return scala_identifier_member_outcome(ctx, token, root, identifier, &fqn, text);
            }
            if let Some(owner) =
                scala_enclosing_class(ctx.analyzer, ctx.support, ctx.file, identifier.start_byte())
            {
                match scala_exact_owner_member_candidate_units(ctx, token, &owner, text, false) {
                    ScalaExactMemberResolution::Found(mut candidates) => {
                        candidates.retain(|unit| {
                            !ctx.scala.is_type_alias(unit)
                                && !scala_constructor_only_callable(ctx.scala, unit)
                        });
                        let call_shape =
                            scala_identifier_invocation_shape(ctx, token, root, identifier);
                        candidates = scala_filter_callable_units(
                            ctx.scala,
                            candidates,
                            call_shape.as_ref(),
                            ScalaCallableSiteRole::Ordinary,
                        );
                        if !candidates.is_empty() {
                            return candidates_outcome(candidates);
                        }
                    }
                    ScalaExactMemberResolution::Ambiguous(contenders) => {
                        return scala_ambiguous_outcome(
                            "ambiguous_scala_enclosing_member",
                            contenders,
                            format!("`{text}` has multiple physical enclosing-owner definitions"),
                        );
                    }
                    ScalaExactMemberResolution::NoMatch => {}
                }
            }
            match scala_self_type_member_candidate_units(ctx, token, &resolver, identifier, text) {
                ScalaExactMemberResolution::Found(candidates) => {
                    return candidates_outcome(candidates);
                }
                ScalaExactMemberResolution::Ambiguous(_) => {
                    return no_definition(
                        "ambiguous_scala_self_type_member",
                        format!("`{text}` has multiple physical self-type member definitions"),
                    );
                }
                ScalaExactMemberResolution::NoMatch => {}
            }
            // Package objects expose their fields as package members, not as
            // children of an indexed template. Use the same structured scope
            // walk as package-level calls before considering an import boundary.
            if let Some(unit) = resolve_in_enclosing_scopes(
                ctx.analyzer,
                ctx.file,
                text,
                identifier.start_byte(),
                |unit| {
                    unit.is_field()
                        && !ctx
                            .scala
                            .structural_parent_of(unit)
                            .is_some_and(|owner| owner.is_class())
                },
            ) {
                return candidates_outcome(vec![unit]);
            }
            if let Some(fqn) = scala_resolve_visible_term(ctx, token, &resolver, identifier, text) {
                return scala_fqn_outcome(support, &fqn, text);
            }
            match resolver.resolve_explicit_singleton(text) {
                ScalaNameResolution::Resolved(owner) => {
                    return scala_fqn_outcome(support, &owner.fqn, text);
                }
                ScalaNameResolution::MissingExplicitImport => {
                    // gated upstream: resolver verdict — the explicit-import
                    // target is bound but not indexed (the workspace check is the
                    // resolver's).
                    return boundary_unchecked(
                        format!(
                            "`{text}` is bound by an explicit Scala import whose declaration is not indexed in this workspace"
                        ),
                        UnindexedClaim::external_boundary(text, ClaimSubjectRole::Any),
                    );
                }
                ScalaNameResolution::Ambiguous(_) => {
                    return no_definition(
                        "ambiguous_scala_explicit_import",
                        format!("Scala explicit imports expose multiple `{text}` objects"),
                    );
                }
                ScalaNameResolution::Unresolved => {}
            }
            if let Some(imported_member) =
                scala_wildcard_imported_member_outcome(ctx, token, &resolver, text, None)
            {
                return imported_member;
            }
            // `scala_import_boundary_for_name` checks the workspace-package /
            // import-target existence internally, so its negation is the gate.
            //
            // A receiver-position caret does not reach here: a written
            // `Owner.member` path is answered by
            // `resolve_scala_focused_qualified_path` above, which routes its
            // own owner miss to the member gate (#2287).
            gated_boundary(
                || !scala_import_boundary_for_name(scala, token, support, file, text),
                format!(
                    "`{text}` appears to cross a Scala import boundary not indexed in this workspace"
                ),
                UnindexedClaim::external_boundary(text, ClaimSubjectRole::Any),
                "no_indexed_definition",
                format!("`{text}` did not resolve to an indexed Scala definition"),
            )
        }
        None => no_definition(
            "unsupported_scala_reference_shape",
            format!(
                "`{}` is a Scala `{}` reference shape that get_definition does not resolve yet",
                site.text,
                node.kind()
            ),
        ),
    }
}

#[allow(clippy::too_many_arguments)]
fn scala_import_reference_outcome(
    analyzer: &dyn IAnalyzer,
    token: QueryToken<'_>,
    scala: &ScalaAnalyzer,
    support: &dyn BoundedDefinitionLookup,
    cache: &ScalaLookupCache,
    import_infos: &[ImportInfo],
    file: &ProjectFile,
    source: &str,
    node: Node<'_>,
    focus_start_byte: usize,
    focus_end_byte: usize,
) -> Option<DefinitionLookupOutcome> {
    let mut root = node;
    while let Some(parent) = root.parent() {
        root = parent;
    }
    let mut current = node;
    let import = loop {
        if current.kind() == "import_declaration" {
            break current;
        }
        current = current.parent()?;
    };
    if node.parent().is_some_and(|parent| {
        matches!(
            parent.kind(),
            "as_renamed_identifier" | "arrow_renamed_identifier"
        ) && parent.child_by_field_name("alias") == Some(node)
    }) {
        return Some(no_definition(
            "declaration_or_import_site",
            format!(
                "`{}` declares a local Scala import alias",
                scala_node_text(node, source)
            ),
        ));
    }

    let name = scala_node_text(node, source).trim();
    if name.is_empty() {
        return None;
    }
    let mut infos = import_infos
        .iter()
        .filter(|info| {
            info.path
                .as_ref()
                .is_some_and(|path| path.declaration_start_byte == import.start_byte())
        })
        .cloned()
        .collect::<Vec<_>>();
    if infos.is_empty() {
        infos = scala_import_infos_from_node(import, source);
    }
    let resolver = ScalaNameResolver::for_file(scala, token, support, file);
    let session = ResolutionSession::unbounded();
    let (package_prefixes, lexical_scopes) =
        scala_lexical_context_at(Some(&session), root, source, node, node.start_byte())?;
    let lexical_resolver = ScalaNameResolver::for_file(scala, token, support, file)
        .with_lexical_context(package_prefixes, lexical_scopes, node.start_byte());
    let ctx = ScalaLookupCtx {
        scala,
        token,
        analyzer,
        support,
        cache,
        file,
        source,
        session: Some(&session),
    };
    // A relative Scala import resolves against its enclosing object/class/trait
    // scopes before the package (Scala §4.7's "qualified idents"), innermost
    // scope first. Existing candidate generation here only ever qualified a
    // relative path against package-level lexical prefixes, so an import like
    // `object Status { import Registry._ }` never tried the enclosing-template
    // spelling `Status$.Registry$` even when `Registry` is indexed as a nested
    // sibling declaration.
    let enclosing_owners =
        scala_enclosing_template_owner_fq_names(analyzer, scala, file, import.start_byte());
    let selected_name = node.parent().is_some_and(|parent| {
        matches!(
            parent.kind(),
            "as_renamed_identifier" | "arrow_renamed_identifier"
        ) && parent.child_by_field_name("name") == Some(node)
    }) || node
        .parent()
        .is_some_and(|parent| parent.kind() == "namespace_selectors");
    let relevant = infos.into_iter().filter(|info| {
        if !selected_name {
            return true;
        }
        info.path
            .as_ref()
            .and_then(|path| path.segments.last())
            .is_some_and(|segment| segment == name)
    });
    let mut saw_relevant = false;
    for info in relevant {
        saw_relevant = true;
        if let Some(structured_path) = info.path.as_ref() {
            let focus_index =
                scala_direct_import_segment_index(import, focus_start_byte, focus_end_byte);
            let focused_terminal_segment = focus_index.is_some_and(|focus_index| {
                focus_index + 1 == structured_path.segments.len()
                    && structured_path.segments[focus_index] == name
            });
            if info.is_wildcard
                && let Some(focus_index) = focus_index
                && let Some(outcome) = scala_wildcard_import_owner_outcome(
                    ctx,
                    token,
                    &lexical_resolver,
                    root,
                    node,
                    &structured_path.segments[..=focus_index],
                )
            {
                return Some(outcome);
            }
            if focused_terminal_segment
                && let Some((member, owner_segments)) = structured_path.segments.split_last()
                && let Some(exact_owner) = scala_exact_bound_stable_owner(
                    ctx,
                    token,
                    &lexical_resolver,
                    root,
                    node,
                    owner_segments,
                )
            {
                match scala_exact_owner_member_candidate_units(
                    ctx,
                    token,
                    &exact_owner,
                    member,
                    false,
                ) {
                    ScalaExactMemberResolution::Found(candidates) => {
                        return Some(candidates_outcome(candidates));
                    }
                    ScalaExactMemberResolution::Ambiguous(_) => {
                        return Some(no_definition(
                            "ambiguous_scala_local_import_member",
                            format!("imported local member `{name}` has multiple definitions"),
                        ));
                    }
                    ScalaExactMemberResolution::NoMatch => {}
                }
                let stable_members =
                    scala_exact_stable_term_member_candidate_units(ctx, &exact_owner, member);
                if !stable_members.is_empty() {
                    return Some(candidates_outcome(stable_members));
                }
            }
            if (selected_name || focused_terminal_segment)
                && let Some(outcome) =
                    scala_import_member_outcome(scala, support, &resolver, structured_path)
            {
                return Some(outcome);
            }
            if let Some(focus_index) =
                scala_direct_import_segment_index(import, focus_start_byte, focus_end_byte)
                && focus_index + 1 < structured_path.segments.len()
                && structured_path.segments[focus_index] == scala_node_text(node, source).trim()
            {
                let prefix_segments = &structured_path.segments[..=focus_index];
                let prefix = prefix_segments.join(".");
                if prefix_segments.len() == 1
                    && !scala_lexical_binding_declares_name_before(
                        root,
                        source,
                        &prefix,
                        node.start_byte(),
                    )
                    && let Some(owner) =
                        scala_enclosing_class(analyzer, support, file, import.start_byte())
                {
                    match scala_exact_owner_member_candidate_units(
                        ctx, token, &owner, &prefix, false,
                    ) {
                        ScalaExactMemberResolution::Found(candidates) => {
                            return Some(candidates_outcome(candidates));
                        }
                        ScalaExactMemberResolution::Ambiguous(contenders) => {
                            return Some(scala_ambiguous_outcome(
                                "ambiguous_scala_enclosing_member",
                                contenders,
                                format!("`{prefix}` has multiple enclosing-owner definitions"),
                            ));
                        }
                        ScalaExactMemberResolution::NoMatch => {}
                    }
                }
                if let Some(outcome) = scala_wildcard_import_owner_outcome(
                    ctx,
                    token,
                    &lexical_resolver,
                    root,
                    node,
                    prefix_segments,
                ) {
                    return Some(outcome);
                }
                let lexical_prefixes = if structured_path.lexical_prefixes.is_empty() {
                    resolver.package_prefixes.as_slice()
                } else {
                    structured_path.lexical_prefixes.as_slice()
                };
                for candidate in scala_import_path_candidates(&prefix, lexical_prefixes) {
                    if let Some(indexed) = scala_fqn_probe(support, vec![candidate.clone()]) {
                        return Some(candidates_outcome(indexed));
                    }
                    if support.package_exists(&candidate) {
                        // gated upstream: `scala_fqn_probe` just above returns
                        // early for any workspace-indexed declaration; this arm is
                        // the package-segment-without-target residual.
                        return Some(boundary_unchecked(
                            format!(
                                "`{prefix}` is a Scala import package segment without a declaration target"
                            ),
                            UnindexedClaim::external_boundary(
                                prefix.clone(),
                                ClaimSubjectRole::Module,
                            ),
                        ));
                    }
                }
            }
            // Enclosing-owner-qualified candidates take precedence over
            // package-lexical-prefix ones: they mirror the nearer scope Scala
            // actually binds against first. Unlike the package-based tier
            // loop below, this check is not gated by `selected_name` — it must
            // also resolve a plain base-path click such as `Registry` in
            // `import Registry._`, which is neither a selector nor an alias.
            for owner_tier in scala_owner_qualified_import_candidate_tiers(
                &enclosing_owners,
                &structured_path.segments,
            ) {
                if let Some(indexed) = scala_fqn_probe(support, owner_tier) {
                    return Some(candidates_outcome(indexed));
                }
            }
            // A caret on the import path's own terminal segment names the
            // imported declaration just as directly as a selector or an alias
            // does, so it takes the indexed candidate too. Only a caret on an
            // earlier segment declines it: that segment names a package or an
            // owner prefix, and the loops above own those answers.
            for tier in resolver.structured_import_type_candidate_tiers(structured_path, &[]) {
                if let Some(indexed) = scala_fqn_probe(support, tier) {
                    return (selected_name || focused_terminal_segment)
                        .then(|| candidates_outcome(indexed));
                }
            }
        }
        let Some(path) = scala_import_path(&info) else {
            continue;
        };
        for candidate in import_candidate_fq_names(
            &path,
            &scala_package_name_of(scala, file).unwrap_or_default(),
        ) {
            if support.fqn_exists(&candidate)
                || support.fqn_exists(&format!("{candidate}$"))
                || support.fqn_exists(&scala_normalized_fq_name(&candidate))
            {
                return None;
            }
        }
    }
    // gated upstream: the `fqn_exists` checks in the loop above return `None`
    // for any workspace-indexed import target, so this is reached only when a
    // relevant import's declaration is genuinely absent from the index.
    saw_relevant.then(|| {
        boundary_unchecked(
            format!(
                "`{name}` is part of a Scala import whose declaration is not indexed in this workspace"
            ),
            UnindexedClaim::external_boundary(name, ClaimSubjectRole::Any),
        )
    })
}

fn scala_wildcard_import_owner_outcome(
    ctx: ScalaLookupCtx<'_>,
    token: QueryToken<'_>,
    resolver: &ScalaNameResolver<'_>,
    root: Node<'_>,
    node: Node<'_>,
    segments: &[String],
) -> Option<DefinitionLookupOutcome> {
    if segments.is_empty() {
        return None;
    }
    if let Some(exact_owner) =
        scala_exact_bound_stable_owner(ctx, token, resolver, root, node, segments)
    {
        return Some(candidates_outcome(vec![exact_owner]));
    }
    let display = segments.join(".");
    match scala_exact_enclosing_singleton_path(ctx, node.start_byte(), segments) {
        ScalaExactMemberResolution::Found(candidates) => {
            return Some(candidates_outcome(candidates));
        }
        ScalaExactMemberResolution::Ambiguous(contenders) => {
            return Some(scala_ambiguous_outcome(
                "ambiguous_scala_type",
                contenders,
                format!("`{display}` resolves to multiple physical Scala owners"),
            ));
        }
        ScalaExactMemberResolution::NoMatch => {}
    }

    let singleton = match resolver.resolve_owner_segments(segments, ScalaOwnerKind::SingletonObject)
    {
        ScalaNameResolution::Resolved(owner) => Some(owner._declaration),
        ScalaNameResolution::Ambiguous(owners) => {
            return Some(scala_ambiguous_outcome(
                "ambiguous_scala_type",
                scala_owner_declarations(owners),
                format!("`{display}` resolves to multiple physical Scala owners"),
            ));
        }
        ScalaNameResolution::MissingExplicitImport | ScalaNameResolution::Unresolved => None,
    };
    if let Some(singleton) = singleton {
        return Some(candidates_outcome(vec![singleton]));
    }

    let mut owners = Vec::new();
    for kind in [ScalaOwnerKind::Class, ScalaOwnerKind::TypeNamespace] {
        match resolver.resolve_owner_segments(segments, kind) {
            ScalaNameResolution::Resolved(owner) => owners.push(owner._declaration),
            ScalaNameResolution::Ambiguous(tied) => {
                return Some(scala_ambiguous_outcome(
                    "ambiguous_scala_type",
                    scala_owner_declarations(tied),
                    format!("`{display}` resolves to multiple physical Scala owners"),
                ));
            }
            ScalaNameResolution::MissingExplicitImport | ScalaNameResolution::Unresolved => {}
        }
    }
    sort_units(&mut owners);
    owners.dedup();
    match owners.as_slice() {
        [owner] => Some(candidates_outcome(vec![owner.clone()])),
        [_, _, ..] => Some(scala_ambiguous_outcome(
            "ambiguous_scala_type",
            owners,
            format!("`{display}` resolves to multiple physical Scala owners"),
        )),
        [] => None,
    }
}

fn scala_import_member_outcome(
    scala: &ScalaAnalyzer,
    support: &dyn BoundedDefinitionLookup,
    resolver: &ScalaNameResolver<'_>,
    structured_path: &StructuredImportPath,
) -> Option<DefinitionLookupOutcome> {
    let (member, owner_segments) = structured_path.segments.split_last()?;
    if owner_segments.is_empty() {
        return None;
    }

    let mut candidates = Vec::new();
    for kind in [
        ScalaOwnerKind::SingletonObject,
        ScalaOwnerKind::Class,
        ScalaOwnerKind::TypeNamespace,
    ] {
        let ScalaNameResolution::Resolved(owner) =
            resolver.resolve_import_owner_segments(owner_segments, kind)
        else {
            continue;
        };
        candidates.extend(scala_exact_terminal_member_candidates(
            scala,
            support,
            &owner._declaration,
            member,
            ScalaQualifiedTerminalRole::Any,
        ));
    }
    sort_units(&mut candidates);
    candidates.dedup();
    scala_terminal_candidates_outcome(candidates)
}

fn scala_exact_bound_stable_owner(
    ctx: ScalaLookupCtx<'_>,
    token: QueryToken<'_>,
    resolver: &ScalaNameResolver<'_>,
    root: Node<'_>,
    node: Node<'_>,
    owner_segments: &[String],
) -> Option<CodeUnit> {
    let root_name = owner_segments.first()?;
    let bindings = scala_bindings_before(ctx, token, resolver, root, node.start_byte());
    let owner = if let Some(binding) = precise_scala_binding(&bindings, root_name) {
        binding.receiver_declaration?
    } else {
        let ScalaExactMemberResolution::Found(mut imported) =
            scala_value_import_namespace_candidates(ctx, token, resolver, root, root_name)
        else {
            return None;
        };
        imported.retain(|unit| {
            scala_unit_matches_owner_kind(ctx.scala, unit, ScalaOwnerKind::SingletonObject)
        });
        let [owner] = imported.as_slice() else {
            return None;
        };
        owner.clone()
    };
    if owner_segments.len() == 1 {
        return Some(owner);
    }
    scala_exact_nested_singleton_owner(ctx, &owner, &owner_segments[1..])
}

/// Resolve explicit imports through the value bound at the import site, not
/// through a package with the same spelling. In `import distr.DistF`, `distr`
/// can be a constructor parameter whose indexed type declares DistF.
fn scala_value_import_namespace_candidates(
    ctx: ScalaLookupCtx<'_>,
    token: QueryToken<'_>,
    resolver: &ScalaNameResolver<'_>,
    root: Node<'_>,
    name: &str,
) -> ScalaExactMemberResolution {
    let mut candidates = Vec::new();
    for import in resolver
        .visible_imports()
        .filter(|import| !import.is_wildcard && import.local_name() == Some(name))
    {
        let Some(path) = import.path.as_ref() else {
            continue;
        };
        let Some((member, _)) = path.segments.split_last() else {
            continue;
        };
        let owner = match scala_import_value_owner(ctx, token, resolver, root, path) {
            ScalaTypeNamespaceResolution::Resolved(owner) => owner,
            ScalaTypeNamespaceResolution::Ambiguous(owners) => {
                return ScalaExactMemberResolution::Ambiguous(owners);
            }
            ScalaTypeNamespaceResolution::AuthoritativeMiss
            | ScalaTypeNamespaceResolution::NoMatch => continue,
        };
        match scala_exact_owner_namespace_children(ctx, token, &owner, member) {
            ScalaExactMemberResolution::Found(found) => candidates.extend(found),
            ScalaExactMemberResolution::Ambiguous(found) => {
                return ScalaExactMemberResolution::Ambiguous(found);
            }
            ScalaExactMemberResolution::NoMatch => {}
        }
    }
    sort_units(&mut candidates);
    candidates.dedup();
    if candidates.is_empty() {
        ScalaExactMemberResolution::NoMatch
    } else {
        ScalaExactMemberResolution::Found(candidates)
    }
}

/// Interpret the value at the import's lexical site. A value inherited from a
/// trait has no local binding node here; its indexed declaration and AST type
/// path supply the receiver instead. Later bindings cannot retarget an import.
fn scala_import_value_owner(
    ctx: ScalaLookupCtx<'_>,
    token: QueryToken<'_>,
    resolver: &ScalaNameResolver<'_>,
    root: Node<'_>,
    path: &StructuredImportPath,
) -> ScalaTypeNamespaceResolution {
    let Some((_, owner_segments)) = path.segments.split_last() else {
        return ScalaTypeNamespaceResolution::NoMatch;
    };
    let Some(root_name) = owner_segments.first() else {
        return ScalaTypeNamespaceResolution::NoMatch;
    };
    let mut import_resolver = ScalaNameResolver::for_file(ctx.scala, token, ctx.support, ctx.file)
        .with_lexical_context(
            path.lexical_prefixes.clone(),
            path.lexical_scopes.clone(),
            path.declaration_start_byte,
        );
    import_resolver.imports = Arc::new(
        resolver
            .imports
            .iter()
            .filter(|prior| {
                prior.path.as_ref().is_some_and(|prior_path| {
                    prior_path.declaration_start_byte < path.declaration_start_byte
                })
            })
            .cloned()
            .collect(),
    );
    let bindings = scala_bindings_before(
        ctx,
        token,
        &import_resolver,
        root,
        path.declaration_start_byte,
    );
    let mut owners = Vec::new();
    if bindings.is_shadowed(root_name) {
        if let Some(binding) = precise_scala_binding(&bindings, root_name) {
            if let Some(owner) = binding.receiver_declaration {
                owners.push(owner);
            } else if let Some(fqn) = binding.receiver_type {
                owners.extend(
                    ctx.support
                        .fqn(&fqn)
                        .into_iter()
                        .filter(|unit| unit.is_class() && unit.fq_name() == fqn),
                );
            }
        }
    } else {
        let Some(import_node) = root.named_descendant_for_byte_range(
            path.declaration_start_byte,
            path.declaration_start_byte,
        ) else {
            return ScalaTypeNamespaceResolution::NoMatch;
        };
        let fields = match scala_enclosing_member_value_units(ctx, token, import_node, root_name) {
            ScalaExactMemberResolution::Found(fields) => fields,
            ScalaExactMemberResolution::Ambiguous(fields) => {
                return ScalaTypeNamespaceResolution::Ambiguous(fields);
            }
            ScalaExactMemberResolution::NoMatch => return ScalaTypeNamespaceResolution::NoMatch,
        };
        let [field] = fields.as_slice() else {
            return ScalaTypeNamespaceResolution::Ambiguous(fields);
        };
        let Some(facts) = ctx.scala.canonical_source_facts(field.source()) else {
            return ScalaTypeNamespaceResolution::AuthoritativeMiss;
        };
        let field_resolver = scala_name_resolver_for_unit(ctx.scala, token, ctx.support, field);
        for type_path in facts
            .for_unit(field)
            .filter_map(|fact| fact.field_type_path.as_ref())
        {
            match field_resolver.resolve_owner_segments(type_path, ScalaOwnerKind::Class) {
                ScalaNameResolution::Resolved(owner) => owners.push(owner._declaration),
                ScalaNameResolution::Ambiguous(tied) => {
                    return ScalaTypeNamespaceResolution::Ambiguous(scala_owner_declarations(tied));
                }
                ScalaNameResolution::MissingExplicitImport | ScalaNameResolution::Unresolved => {}
            }
        }
    }
    sort_units(&mut owners);
    owners.dedup();
    match owners.as_slice() {
        [owner] => scala_exact_nested_singleton_owner(ctx, owner, &owner_segments[1..])
            .map(ScalaTypeNamespaceResolution::Resolved)
            .unwrap_or(ScalaTypeNamespaceResolution::AuthoritativeMiss),
        [] => ScalaTypeNamespaceResolution::AuthoritativeMiss,
        _ => ScalaTypeNamespaceResolution::Ambiguous(owners),
    }
}

/// Candidate spellings of `segments` qualified by each enclosing owner in
/// turn (innermost first), reusing `scala_nested_type_candidates` so `$`
/// companion-object spelling stays in one place rather than being
/// hand-built here. Each returned tier corresponds to one enclosing owner;
/// callers probe tiers in order so the nearest enclosing scope wins.
fn scala_owner_qualified_import_candidate_tiers(
    owners: &[String],
    segments: &[String],
) -> Vec<Vec<String>> {
    owners
        .iter()
        .map(|owner| {
            scala_nested_type_candidates(owner.trim_end_matches('$').to_string(), segments, true)
        })
        .collect()
}

/// Probe `candidates` (and their trailing-`$` companion-object spellings)
/// against the workspace's indexed fqns, returning the sorted, deduped hits.
fn scala_fqn_probe(
    support: &dyn BoundedDefinitionLookup,
    candidates: Vec<String>,
) -> Option<Vec<CodeUnit>> {
    let mut indexed = candidates
        .into_iter()
        .flat_map(|candidate| {
            support
                .fqn(&candidate)
                .into_iter()
                .chain(support.fqn(&format!("{candidate}$")))
        })
        .collect::<Vec<_>>();
    sort_units(&mut indexed);
    indexed.dedup();
    (!indexed.is_empty()).then_some(indexed)
}

/// Return the parser-defined position of a simple import-path segment. Scala's
/// grammar exposes `import a.b.C` as ordered direct identifier children of the
/// declaration; selector names and aliases are nested below their selector
/// node and deliberately do not participate in this package-prefix check.
fn scala_direct_import_segment_index(
    import: Node<'_>,
    focus_start_byte: usize,
    focus_end_byte: usize,
) -> Option<usize> {
    let mut cursor = import.walk();
    import
        .named_children(&mut cursor)
        .filter(|child| {
            matches!(
                child.kind(),
                "identifier" | "type_identifier" | "operator_identifier"
            )
        })
        .position(|child| {
            child.start_byte() <= focus_start_byte && focus_end_byte <= child.end_byte()
        })
}

struct ScalaFocusedQualifiedPath<'tree> {
    segments: Vec<(Node<'tree>, String)>,
    focus_index: usize,
}

impl ScalaFocusedQualifiedPath<'_> {
    /// True when the focused segment is the owner immediately left of a `#`.
    ///
    /// `Owner#Member` selects a type member of a *type*, so the owner resolves
    /// in the type namespace alone. An object is not a legal projection owner,
    /// and reading the owner as one is how a caret on `A` in `A#B` used to
    /// answer `A`'s companion object rather than the class the projection
    /// names.
    fn focus_owns_a_projection_selector(&self) -> bool {
        let Some((next, _)) = self.segments.get(self.focus_index + 1) else {
            return false;
        };
        next.parent().is_some_and(|parent| {
            parent.kind() == "projected_type"
                && parent
                    .child_by_field_name("selector")
                    .is_some_and(|selector| selector.id() == next.id())
        })
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ScalaQualifiedTerminalRole {
    Any,
    Type,
    Term,
}

/// Preserve the parser's segment boundaries for a qualified path. The generic
/// string lookup helper intentionally flattens a complete type, which is right
/// when resolving its terminal declaration but loses which prefix the caller
/// selected in `Outer.Middle.Terminal`.
fn scala_focused_qualified_path<'tree>(
    node: Node<'tree>,
    source: &str,
    focus_start_byte: usize,
    focus_end_byte: usize,
) -> Option<ScalaFocusedQualifiedPath<'tree>> {
    let mut path = node;
    while let Some(parent) = path.parent().filter(|parent| {
        matches!(
            parent.kind(),
            "field_expression"
                | "stable_identifier"
                | "stable_type_identifier"
                | "projected_type"
                | "singleton_type"
                | "generic_type"
                | "applied_constructor_type"
                | "annotated_type"
        )
    }) {
        path = parent;
    }

    let mut nodes = Vec::new();
    let mut stack = vec![path];
    while let Some(current) = stack.pop() {
        match current.kind() {
            "identifier" | "operator_identifier" | "type_identifier" | "this" => {
                let segment = scala_node_text(current, source).trim();
                if !segment.is_empty() {
                    nodes.push((current, segment.to_string()));
                }
            }
            "type_arguments" | "arguments" | "annotation" | "structural_type" => {}
            // A call or infix application below the path root means the chain
            // continues through a computed value, not a stable selection:
            // `a.b(c).d` or `a.b + c` offers no qualified owner for its
            // terminal. The climb never crosses these nodes, so one reachable
            // here is always mid-chain. Treating its identifiers as segments
            // once minted an unbounded vocabulary of fake owner paths
            // (`a.map.filter` from `a.map(f).filter(g)`), each queried and
            // permanently interned (#3268).
            "call_expression" | "infix_expression" => return None,
            _ => {
                let mut cursor = current.walk();
                let mut children = current.named_children(&mut cursor).collect::<Vec<_>>();
                children.reverse();
                stack.extend(children);
            }
        }
    }
    if nodes.len() <= 1 {
        return None;
    }
    let focus_index = nodes.iter().position(|(segment, _)| {
        segment.start_byte() <= focus_start_byte && focus_end_byte <= segment.end_byte()
    })?;
    Some(ScalaFocusedQualifiedPath {
        segments: nodes,
        focus_index,
    })
}

fn resolve_scala_focused_qualified_path(
    ctx: ScalaLookupCtx<'_>,
    token: QueryToken<'_>,
    resolver: &ScalaNameResolver<'_>,
    root: Node<'_>,
    node: Node<'_>,
    focus_start_byte: usize,
    focus_end_byte: usize,
) -> Option<DefinitionLookupOutcome> {
    let path = scala_focused_qualified_path(node, ctx.source, focus_start_byte, focus_end_byte)?;
    let names = path
        .segments
        .iter()
        .map(|(_, name)| name.as_str())
        .collect::<Vec<_>>();

    // An owner-qualified self type denotes a child of the exact physical
    // enclosing declaration. A global FQN lookup is insufficient when JVM/JS
    // source sets contain identical rendered owner names.
    if path.focus_index + 1 == names.len() && names.len() >= 3 && names[names.len() - 2] == "this" {
        let owner_name = names[names.len() - 3];
        let member = names[names.len() - 1];
        let owner = scala_enclosing_class(
            ctx.analyzer,
            ctx.support,
            ctx.file,
            path.segments[path.focus_index].0.start_byte(),
        )?;
        if owner.identifier().trim_end_matches('$') != owner_name {
            return Some(no_definition(
                "no_indexed_definition",
                format!(
                    "`{}` is not a child of the enclosing Scala owner",
                    names.join(".")
                ),
            ));
        }
        let mut candidates = ctx
            .support
            .fqn_direct_children(&owner.fq_name())
            .into_iter()
            .filter(|unit| unit.identifier().trim_end_matches('$') == member)
            .filter(|unit| unit.source() == owner.source())
            .filter(|unit| ctx.scala.structural_parent_of(unit).as_ref() == Some(&owner))
            .filter(|unit| unit.is_class() || ctx.scala.is_type_alias(unit))
            .collect::<Vec<_>>();
        sort_units(&mut candidates);
        candidates.dedup();
        return Some(match candidates.as_slice() {
            [_] => candidates_outcome(candidates),
            [] => no_definition(
                "no_indexed_definition",
                format!("`{member}` is not an indexed child of `{owner_name}.this`"),
            ),
            _ => scala_ambiguous_outcome(
                "ambiguous_scala_type",
                candidates,
                format!("`{owner_name}.this.{member}` has multiple physical child declarations"),
            ),
        });
    }

    if path.focus_index + 1 == names.len() {
        // Extractors need constructor-shape validation. The generic qualified
        // terminal path only validates owner/member identity, so leave this
        // parser-proven role to `resolve_scala_parser_proven_term_role`.
        if qualified_stable_type_reference(node, ctx.source)
            .is_some_and(|reference| reference.role == ScalaQualifiedStableTypeRole::Extractor)
        {
            return None;
        }
        let role = if scala_is_type_position(node) || is_scala_class_reference(node, ctx.source) {
            ScalaQualifiedTerminalRole::Type
        } else {
            ScalaQualifiedTerminalRole::Term
        };
        let owner_segments = names[..names.len() - 1]
            .iter()
            .map(|name| (*name).to_string())
            .collect::<Vec<_>>();
        let member = names[names.len() - 1];
        if matches!(
            scala_reference_node(node),
            Some(ScalaReferenceNode::Call(_))
        ) {
            if member == "apply"
                && let Some(outcome) = scala_exact_qualified_apply_outcome(
                    ctx,
                    token,
                    resolver,
                    root,
                    node,
                    &owner_segments,
                )
            {
                return Some(outcome);
            }
            if let Some(outcome) =
                scala_exact_java_static_terminal_outcome(ctx, resolver, &owner_segments, member)
            {
                return Some(outcome);
            }
            return None;
        }
        if let Some(outcome) = scala_exact_qualified_terminal_outcome(
            ctx,
            token,
            resolver,
            root,
            node,
            &owner_segments,
            member,
            role,
        ) {
            return Some(outcome);
        }
        return None;
    }
    let root_name = names[0];
    let bindings = scala_bindings_before(ctx, token, resolver, root, focus_start_byte);
    if bindings.is_shadowed(root_name)
        || scala_lexical_binding_declares_name_before(root, ctx.source, root_name, focus_start_byte)
    {
        return Some(no_definition(
            "local_variable_reference",
            format!("`{root_name}` is a local Scala value"),
        ));
    }
    let prefix = names[..=path.focus_index]
        .iter()
        .map(|name| (*name).to_string())
        .collect::<Vec<_>>();
    let display = prefix.join(".");
    if !path.focus_owns_a_projection_selector() {
        let mut imported =
            match scala_value_import_namespace_candidates(ctx, token, resolver, root, root_name) {
                ScalaExactMemberResolution::Found(imported) => imported,
                ScalaExactMemberResolution::Ambiguous(owners) => {
                    return Some(scala_ambiguous_outcome(
                        "ambiguous_scala_explicit_import",
                        owners,
                        format!("`{root_name}` has multiple imported Scala owners"),
                    ));
                }
                ScalaExactMemberResolution::NoMatch => Vec::new(),
            };
        imported.retain(|unit| {
            scala_unit_matches_owner_kind(ctx.scala, unit, ScalaOwnerKind::SingletonObject)
        });
        if imported.len() > 1 {
            return Some(scala_ambiguous_outcome(
                "ambiguous_scala_explicit_import",
                imported,
                format!("`{root_name}` has multiple imported Scala objects"),
            ));
        }
    }
    if let Some(exact_owner) =
        scala_exact_bound_stable_owner(ctx, token, resolver, root, node, &prefix)
    {
        return Some(candidates_outcome(vec![exact_owner]));
    }
    if prefix.len() == 1
        && let Some(imported_member) = resolver.resolve_member(root_name)
    {
        return Some(scala_fqn_outcome(ctx.support, &imported_member, &display));
    }
    match scala_exact_enclosing_singleton_path(ctx, focus_start_byte, &prefix) {
        ScalaExactMemberResolution::Found(candidates) => {
            return Some(candidates_outcome(candidates));
        }
        ScalaExactMemberResolution::Ambiguous(contenders) => {
            return Some(scala_ambiguous_outcome(
                "ambiguous_scala_type",
                contenders,
                format!("`{display}` resolves to multiple physical Scala owners"),
            ));
        }
        ScalaExactMemberResolution::NoMatch => {}
    }
    // A dotted qualifier is a stable path, so its owner segments are singleton
    // objects; a projection owner is a type and never one, so that arm is not
    // consulted for it.
    let mut missing_singleton_import = false;
    if !path.focus_owns_a_projection_selector() {
        let singleton = resolver.resolve_owner_segments(&prefix, ScalaOwnerKind::SingletonObject);
        missing_singleton_import = singleton == ScalaNameResolution::MissingExplicitImport;
        match singleton {
            ScalaNameResolution::Resolved(owner) => {
                return Some(scala_fqn_outcome(ctx.support, &owner.fqn, &display));
            }
            ScalaNameResolution::Ambiguous(owners) => {
                return Some(scala_ambiguous_outcome(
                    "ambiguous_scala_type",
                    scala_owner_declarations(owners),
                    format!("`{display}` resolves to multiple physical Scala owners"),
                ));
            }
            ScalaNameResolution::MissingExplicitImport | ScalaNameResolution::Unresolved => {}
        }
    }
    Some(
        match resolver.resolve_owner_segments(&prefix, ScalaOwnerKind::Class) {
            ScalaNameResolution::Resolved(owner) => {
                scala_fqn_outcome(ctx.support, &owner.fqn, &display)
            }
            ScalaNameResolution::Ambiguous(owners) => scala_ambiguous_outcome(
                "ambiguous_scala_type",
                scala_owner_declarations(owners),
                format!("`{display}` resolves to multiple physical Scala owners"),
            ),
            // gated upstream: `MissingExplicitImport` is the resolver's own
            // verdict that the name is bound by an explicit import whose target
            // the workspace does not index — the workspace check lives in the
            // resolver, so this arm cannot fabricate a claim the resolver did not.
            ScalaNameResolution::MissingExplicitImport => boundary_unchecked(
                format!(
                    "`{root_name}` is bound by an explicit Scala import whose declaration is not indexed in this workspace"
                ),
                UnindexedClaim::external_boundary(root_name, ClaimSubjectRole::Any),
            ),
            ScalaNameResolution::Unresolved if missing_singleton_import => boundary_unchecked(
                format!(
                    "`{root_name}` is bound by an explicit Scala import whose declaration is not indexed in this workspace"
                ),
                UnindexedClaim::external_boundary(root_name, ClaimSubjectRole::Any),
            ),
            // The receiver-position caret of a written `Owner.member` path:
            // `Collections` in `Collections.sort`. The owner is what did not
            // resolve, and the member it qualifies is what decides whether the
            // pair left the workspace (#2287).
            //
            // A one-segment prefix is a term, not an owner: `unescMap` in
            // `unescMap.get` is the field a wildcard import of a nested object
            // binds (#3518). Explicit selectors are answered above by
            // `resolve_member`. Enclosing and package-clause terms outrank
            // that import.
            ScalaNameResolution::Unresolved if path.focus_index + 2 == names.len() => {
                if prefix.len() == 1
                    && !path.focus_owns_a_projection_selector()
                    && let Some(outcome) =
                        scala_receiver_prefix_term_outcome(ctx, token, resolver, node, root_name)
                {
                    return Some(outcome);
                }
                scala_focused_owner_boundary(ctx, token, &names, &display)
            }
            // The same one-segment prefix heads a call-free chain of three or
            // more segments: `unescMap` in `unescMap.keys.size` still has no
            // owner segment written to its left, and the path stops at the
            // selection chain, so the head consults the same tier (#3518).
            // When nothing binds it, the caret keeps the plain miss a longer
            // path always gave; the owner-boundary answer above stays reserved
            // for the two-segment `Owner.member` pair whose member decides
            // whether that pair left the workspace.
            ScalaNameResolution::Unresolved
                if path.focus_index == 0 && !path.focus_owns_a_projection_selector() =>
            {
                match scala_receiver_prefix_term_outcome(ctx, token, resolver, node, root_name) {
                    Some(outcome) => outcome,
                    None => no_definition(
                        "no_indexed_definition",
                        format!("`{display}` did not resolve to an indexed Scala owner"),
                    ),
                }
            }
            ScalaNameResolution::Unresolved => no_definition(
                "no_indexed_definition",
                format!("`{display}` did not resolve to an indexed Scala owner"),
            ),
        },
    )
}

/// Term named by the single prefix of a selection once owner lookup has missed.
///
/// `import Escapes._` binds `unescMap` as a field of the nested object. The
/// caret on that field in `unescMap.get` is this prefix. A definition already
/// in the enclosing template, including one inherited there, outranks the
/// import. A wildcard that does not export the name leaves the caller to
/// report the owner boundary.
fn scala_receiver_prefix_term_outcome(
    ctx: ScalaLookupCtx<'_>,
    token: QueryToken<'_>,
    resolver: &ScalaNameResolver<'_>,
    node: Node<'_>,
    name: &str,
) -> Option<DefinitionLookupOutcome> {
    if let Some(owner) =
        scala_enclosing_class(ctx.analyzer, ctx.support, ctx.file, node.start_byte())
    {
        match scala_exact_owner_member_candidate_units(ctx, token, &owner, name, false) {
            ScalaExactMemberResolution::Found(mut candidates) => {
                candidates.retain(|unit| {
                    !ctx.scala.is_type_alias(unit)
                        && !scala_constructor_only_callable(ctx.scala, unit)
                });
                if !candidates.is_empty() {
                    return Some(candidates_outcome(candidates));
                }
            }
            ScalaExactMemberResolution::Ambiguous(contenders) => {
                return Some(scala_ambiguous_outcome(
                    "ambiguous_scala_enclosing_member",
                    contenders,
                    format!("`{name}` has multiple physical enclosing-owner definitions"),
                ));
            }
            ScalaExactMemberResolution::NoMatch => {}
        }
    }
    match scala_self_type_member_candidate_units(ctx, token, resolver, node, name) {
        ScalaExactMemberResolution::Found(candidates) if !candidates.is_empty() => {
            return Some(candidates_outcome(candidates));
        }
        ScalaExactMemberResolution::Ambiguous(contenders) => {
            return Some(scala_ambiguous_outcome(
                "ambiguous_scala_self_type_member",
                contenders,
                format!("`{name}` has multiple physical self-type member definitions"),
            ));
        }
        ScalaExactMemberResolution::Found(_) | ScalaExactMemberResolution::NoMatch => {}
    }
    if let Some(unit) =
        resolve_in_enclosing_scopes(ctx.analyzer, ctx.file, name, node.start_byte(), |unit| {
            unit.is_field()
                && !ctx
                    .scala
                    .structural_parent_of(unit)
                    .is_some_and(|owner| owner.is_class())
        })
    {
        return Some(candidates_outcome(vec![unit]));
    }
    scala_wildcard_imported_member_outcome(ctx, token, resolver, name, None)
}

/// What a caret on the owner of a written `Owner.member` path reports when the
/// owner is not a type this workspace indexes (#2287).
///
/// The same seam `scala_unresolved_receiver_outcome` uses for a caret on the
/// member: one written spelling, the shared JVM external declaration surface,
/// and the shared [`gated_boundary`]. A local binding for the head segment has
/// already returned above, so a name reaching here is not a value.
fn scala_focused_owner_boundary(
    ctx: ScalaLookupCtx<'_>,
    token: QueryToken<'_>,
    names: &[&str],
    display: &str,
) -> DefinitionLookupOutcome {
    let spelling = names.join(".");
    let declared = ctx.scope_step().then(|| {
        ctx.scala.resolve_member_name_with_external(
            token,
            crate::analyzer::jvm::external::ConsumedJvmModels::read(ctx.analyzer),
            ctx.file,
            &spelling,
        )
    });
    gated_boundary(
        || !matches!(declared, Some(Some(_))),
        format!(
            "`{spelling}` appears to cross a Scala import boundary not indexed in this workspace"
        ),
        UnindexedClaim::external_boundary(spelling, ClaimSubjectRole::Member),
        "no_indexed_definition",
        format!("`{display}` did not resolve to an indexed Scala owner"),
    )
}

fn scala_exact_qualified_apply_outcome(
    ctx: ScalaLookupCtx<'_>,
    token: QueryToken<'_>,
    resolver: &ScalaNameResolver<'_>,
    root: Node<'_>,
    node: Node<'_>,
    owner_segments: &[String],
) -> Option<DefinitionLookupOutcome> {
    let root_name = owner_segments.first()?;
    let bindings = scala_bindings_before(ctx, token, resolver, root, node.start_byte());
    if bindings.is_shadowed(root_name)
        || scala_lexical_binding_declares_name_before(
            root,
            ctx.source,
            root_name,
            node.start_byte(),
        )
    {
        return None;
    }
    let display = owner_segments.join(".");
    match resolver.resolve_owner_segments(owner_segments, ScalaOwnerKind::SingletonObject) {
        ScalaNameResolution::Resolved(owner) => Some(scala_exact_singleton_apply_outcome(
            ctx,
            token,
            &owner._declaration,
            &display,
            call_site_shape_for_reference(node, ctx.source).as_ref(),
        )),
        ScalaNameResolution::Ambiguous(_) => Some(no_definition(
            "ambiguous_scala_callable",
            format!("`{display}` resolves to multiple physical Scala companion owners"),
        )),
        ScalaNameResolution::MissingExplicitImport | ScalaNameResolution::Unresolved => {
            match resolver.resolve_owner_segments(owner_segments, ScalaOwnerKind::Class) {
                ScalaNameResolution::Resolved(owner) => {
                    Some(scala_exact_type_apply_or_constructor_outcome(
                        ctx,
                        token,
                        &owner._declaration,
                        &format!("{display}.apply"),
                        call_site_shape_for_reference(node, ctx.source).as_ref(),
                    ))
                }
                ScalaNameResolution::Ambiguous(_) => Some(no_definition(
                    "ambiguous_scala_callable",
                    format!("`{display}` resolves to multiple physical Scala class owners"),
                )),
                ScalaNameResolution::MissingExplicitImport | ScalaNameResolution::Unresolved => {
                    scala_exact_qualified_terminal_outcome(
                        ctx,
                        token,
                        resolver,
                        root,
                        node,
                        owner_segments,
                        "apply",
                        ScalaQualifiedTerminalRole::Term,
                    )
                }
            }
        }
    }
}

fn scala_exact_java_static_terminal_outcome(
    ctx: ScalaLookupCtx<'_>,
    resolver: &ScalaNameResolver<'_>,
    owner_segments: &[String],
    member: &str,
) -> Option<DefinitionLookupOutcome> {
    let ScalaNameResolution::Resolved(owner) =
        resolver.resolve_owner_segments(owner_segments, ScalaOwnerKind::Class)
    else {
        return None;
    };
    if language_for_file(owner._declaration.source()) != Language::Java {
        return None;
    }
    let exact_fqn = format!("{}.{}", owner._declaration.fq_name(), member);
    let mut candidates = ctx
        .support
        .fqn_in_language(&exact_fqn, Language::Java)
        .into_iter()
        .filter(|unit| unit.fq_name() == exact_fqn)
        .collect::<Vec<_>>();
    sort_units(&mut candidates);
    candidates.dedup();
    scala_terminal_candidates_outcome(candidates)
}

#[allow(clippy::too_many_arguments)]
fn scala_exact_qualified_terminal_outcome(
    ctx: ScalaLookupCtx<'_>,
    token: QueryToken<'_>,
    resolver: &ScalaNameResolver<'_>,
    root: Node<'_>,
    node: Node<'_>,
    owner_segments: &[String],
    member: &str,
    role: ScalaQualifiedTerminalRole,
) -> Option<DefinitionLookupOutcome> {
    let owner_display = owner_segments.join(".");
    match role {
        ScalaQualifiedTerminalRole::Term => {
            if let Some(exact_owner) =
                scala_exact_bound_stable_owner(ctx, token, resolver, root, node, owner_segments)
            {
                let candidates = scala_exact_terminal_member_candidates(
                    ctx.scala,
                    ctx.support,
                    &exact_owner,
                    member,
                    role,
                );
                // A caret on the terminal of `value.member` names the same
                // site the applied member route resolves, so a method value
                // whose written function type states the arity selects its
                // overload here too (#3512). The guard keeps every applied
                // call and every site without a written function type on its
                // previous path, where the declaration family is the
                // denotation. A filtered set that admits no candidate is
                // empty, so such a site falls through to the routes below
                // instead of answering a family its written arity refuted.
                let call_shape = scala_call_site_shape(ctx, token, root, node);
                if call_shape.as_ref().is_some_and(|call_shape| {
                    call_shape.lists.is_empty() && call_shape.method_value_arity.is_some()
                }) {
                    let applicable = scala_filter_callable_units(
                        ctx.scala,
                        candidates,
                        call_shape.as_ref(),
                        ScalaCallableSiteRole::Ordinary,
                    );
                    return scala_terminal_candidates_outcome(applicable);
                }
                return scala_terminal_candidates_outcome(candidates);
            }
            let root_name = owner_segments.first()?;
            let bindings = scala_bindings_before(ctx, token, resolver, root, node.start_byte());
            if bindings.is_shadowed(root_name)
                || scala_lexical_binding_declares_name_before(
                    root,
                    ctx.source,
                    root_name,
                    node.start_byte(),
                )
            {
                return None;
            }
            let owner = match resolver
                .resolve_owner_segments(owner_segments, ScalaOwnerKind::SingletonObject)
            {
                ScalaNameResolution::Resolved(owner) => owner._declaration,
                ScalaNameResolution::Ambiguous(owners) => {
                    return Some(scala_ambiguous_outcome(
                        "ambiguous_scala_type",
                        scala_tied_owner_terminal_candidates(
                            ctx,
                            scala_owner_declarations(owners),
                            member,
                            role,
                        ),
                        format!(
                            "`{owner_display}.{member}` resolves to multiple physical Scala owners"
                        ),
                    ));
                }
                ScalaNameResolution::MissingExplicitImport | ScalaNameResolution::Unresolved => {
                    return None;
                }
            };
            scala_terminal_candidates_outcome(scala_exact_terminal_member_candidates(
                ctx.scala,
                ctx.support,
                &owner,
                member,
                role,
            ))
        }
        ScalaQualifiedTerminalRole::Type => {
            let owner = match resolver
                .resolve_owner_segments(owner_segments, ScalaOwnerKind::TypeNamespace)
            {
                ScalaNameResolution::Resolved(owner) => owner._declaration,
                ScalaNameResolution::Ambiguous(owners) => {
                    return Some(scala_ambiguous_outcome(
                        "ambiguous_scala_type",
                        scala_tied_owner_terminal_candidates(
                            ctx,
                            scala_owner_declarations(owners),
                            member,
                            role,
                        ),
                        format!(
                            "`{owner_display}.{member}` resolves to multiple physical Scala owners"
                        ),
                    ));
                }
                ScalaNameResolution::MissingExplicitImport | ScalaNameResolution::Unresolved => {
                    return None;
                }
            };
            scala_terminal_candidates_outcome(scala_exact_terminal_member_candidates(
                ctx.scala,
                ctx.support,
                &owner,
                member,
                role,
            ))
        }
        ScalaQualifiedTerminalRole::Any => {
            let mut owners = Vec::new();
            for kind in [
                ScalaOwnerKind::SingletonObject,
                ScalaOwnerKind::Class,
                ScalaOwnerKind::TypeNamespace,
            ] {
                match resolver.resolve_owner_segments(owner_segments, kind) {
                    ScalaNameResolution::Resolved(owner) => owners.push(owner._declaration),
                    ScalaNameResolution::Ambiguous(tied) => {
                        return Some(scala_ambiguous_outcome(
                            "ambiguous_scala_type",
                            scala_tied_owner_terminal_candidates(
                                ctx,
                                scala_owner_declarations(tied),
                                member,
                                role,
                            ),
                            format!(
                                "`{owner_display}.{member}` resolves to multiple physical Scala owners"
                            ),
                        ));
                    }
                    ScalaNameResolution::MissingExplicitImport
                    | ScalaNameResolution::Unresolved => {}
                }
            }
            sort_units(&mut owners);
            owners.dedup();
            let [owner] = owners.as_slice() else {
                return if owners.len() > 1 {
                    Some(scala_ambiguous_outcome(
                        "ambiguous_scala_type",
                        scala_tied_owner_terminal_candidates(ctx, owners, member, role),
                        format!(
                            "`{owner_display}.{member}` resolves to multiple physical Scala owners"
                        ),
                    ))
                } else {
                    None
                };
            };
            scala_terminal_candidates_outcome(scala_exact_terminal_member_candidates(
                ctx.scala,
                ctx.support,
                owner,
                member,
                role,
            ))
        }
    }
}

fn scala_exact_terminal_member_candidates(
    scala: &ScalaAnalyzer,
    support: &dyn BoundedDefinitionLookup,
    owner: &CodeUnit,
    member: &str,
    role: ScalaQualifiedTerminalRole,
) -> Vec<CodeUnit> {
    let mut candidates = Vec::new();
    if matches!(
        role,
        ScalaQualifiedTerminalRole::Any | ScalaQualifiedTerminalRole::Term
    ) {
        let exact_fqn = format!("{}.{member}", owner.fq_name());
        candidates.extend(scala_exact_structural_candidates_for_owner(
            scala,
            support,
            owner,
            &exact_fqn,
            |unit| !unit.is_class() && !scala.is_type_alias(unit),
        ));
        let singleton_fqn = format!("{}.{}$", owner.fq_name(), member);
        candidates.extend(scala_exact_structural_candidates_for_owner(
            scala,
            support,
            owner,
            &singleton_fqn,
            |unit| unit.is_class(),
        ));
    }
    if matches!(
        role,
        ScalaQualifiedTerminalRole::Any | ScalaQualifiedTerminalRole::Type
    ) {
        candidates.extend(
            support
                .fqn_direct_children(&owner.fq_name())
                .into_iter()
                .filter(|unit| unit.identifier().trim_end_matches('$') == member)
                .filter(|unit| unit.source() == owner.source())
                .filter(|unit| scala.structural_parent_of(unit).as_ref() == Some(owner))
                .filter(|unit| {
                    unit.is_class() && !unit.short_name().ends_with('$')
                        || scala.is_type_alias(unit)
                }),
        );
    }
    sort_units(&mut candidates);
    candidates.dedup();
    candidates
}

fn scala_exact_structural_candidates_for_owner(
    scala: &ScalaAnalyzer,
    support: &dyn BoundedDefinitionLookup,
    owner: &CodeUnit,
    candidate_fqn: &str,
    matches: impl Fn(&CodeUnit) -> bool,
) -> Vec<CodeUnit> {
    support
        .fqn(candidate_fqn)
        .into_iter()
        .filter(|unit| unit.fq_name() == candidate_fqn)
        .filter(|unit| matches(unit))
        .filter(|unit| scala.structural_parent_of(unit).as_ref() == Some(owner))
        .collect()
}

/// The terminal `member` declarations reachable through a tie between owners.
///
/// A qualified reference names `member`, not the owner path in front of it, so
/// an owner tie is only reportable through what each tied owner declares for
/// the member: those declarations are the site's contenders, and the owners
/// themselves are not (#2167).
fn scala_tied_owner_terminal_candidates(
    ctx: ScalaLookupCtx<'_>,
    owners: Vec<CodeUnit>,
    member: &str,
    role: ScalaQualifiedTerminalRole,
) -> Vec<CodeUnit> {
    owners
        .iter()
        .flat_map(|owner| {
            scala_exact_terminal_member_candidates(ctx.scala, ctx.support, owner, member, role)
        })
        .collect::<Vec<_>>()
}

fn scala_terminal_candidates_outcome(
    mut candidates: Vec<CodeUnit>,
) -> Option<DefinitionLookupOutcome> {
    if candidates.is_empty() {
        return None;
    }
    sort_units(&mut candidates);
    candidates.dedup();
    scala_drop_generated_companion_duplicates(&mut candidates);
    let distinct_fqns = candidates
        .iter()
        .map(CodeUnit::fq_name)
        .collect::<HashSet<_>>();
    if distinct_fqns.len() > 1 {
        return Some(scala_ambiguous_outcome(
            "ambiguous_scala_type",
            candidates,
            "the selected Scala terminal has multiple physical declarations across namespaces"
                .to_string(),
        ));
    }
    Some(candidates_outcome(candidates))
}

/// Drop a generated companion that a candidate the source wrote already
/// answers.
///
/// Scala declaration extraction publishes a companion code unit beside every
/// case class that has no authored companion (#5101). It carries its class's
/// declared name under the same owner and differs only by the `$` the display
/// rule appends to a [`SegmentKind::Companion`] segment, so a lookup that
/// reaches both holds one authored declaration and a compiler-derived
/// duplicate, not the cross-namespace tie the caller reports as
/// `ambiguous_scala_type`. An authored companion is a real second declaration
/// and still reports that ambiguity (#2167).
///
/// [`SegmentKind::Companion`]: brokk_bifrost_core::analyzer::fq_name::SegmentKind::Companion
fn scala_drop_generated_companion_duplicates(candidates: &mut Vec<CodeUnit>) {
    if !candidates.iter().any(CodeUnit::is_synthetic) {
        return;
    }
    let authored = candidates
        .iter()
        .filter(|unit| !unit.is_synthetic())
        .map(|unit| scala_normalize_fq_name(unit.fq()))
        .collect::<HashSet<_>>();
    candidates.retain(|unit| {
        !scala_generated_companion_owner(unit)
            || !authored.contains(&scala_normalize_fq_name(unit.fq()))
    });
}

fn scala_exact_enclosing_singleton_path(
    ctx: ScalaLookupCtx<'_>,
    focus_start_byte: usize,
    segments: &[String],
) -> ScalaExactMemberResolution {
    let Some(mut lexical_owner) =
        scala_enclosing_class(ctx.analyzer, ctx.support, ctx.file, focus_start_byte)
    else {
        return ScalaExactMemberResolution::NoMatch;
    };
    loop {
        let mut owner = lexical_owner.clone();
        let mut index = 0;
        if owner.identifier().trim_end_matches('$') == segments[0] && owner.fq_name().ends_with('$')
        {
            index = 1;
        }
        let mut matched = index > 0;
        while index < segments.len() {
            let segment = &segments[index];
            let children = scala_exact_singleton_children(ctx, &owner, segment);
            match children.as_slice() {
                [child] => {
                    owner = child.clone();
                    matched = true;
                }
                [] => {
                    matched = false;
                    break;
                }
                // Only the terminal segment's declarations are contenders for
                // the reference itself; an intermediate tie names an owner on
                // the way there, not a target (#2167).
                [_, _, ..] => {
                    return ScalaExactMemberResolution::Ambiguous(if index + 1 == segments.len() {
                        children
                    } else {
                        Vec::new()
                    });
                }
            }
            index += 1;
        }
        if matched && index == segments.len() {
            return ScalaExactMemberResolution::Found(vec![owner]);
        }
        let Some(parent) = ctx.scala.structural_parent_of(&lexical_owner) else {
            return ScalaExactMemberResolution::NoMatch;
        };
        lexical_owner = parent;
    }
}

/// Resolve a qualified type member supplied by a parser-recorded Scala 3
/// `export`. Export aliases have no declaration of their own, so return the
/// original exact declaration behind the export while retaining physical
/// owner/source identity throughout the nested-owner walk.
fn scala_exact_exported_qualified_type(
    ctx: ScalaLookupCtx<'_>,
    resolver: &ScalaNameResolver<'_>,
    node: Node<'_>,
) -> ScalaTypeNamespaceResolution {
    let segments = scala_type_lookup_segments(node, ctx.source);
    let Some((member, owner_segments)) = segments.split_last() else {
        return ScalaTypeNamespaceResolution::NoMatch;
    };
    if owner_segments.is_empty() {
        return ScalaTypeNamespaceResolution::NoMatch;
    }

    let exporter =
        match scala_exact_enclosing_singleton_path(ctx, node.start_byte(), owner_segments) {
            ScalaExactMemberResolution::Found(mut candidates) if candidates.len() == 1 => {
                candidates.remove(0)
            }
            ScalaExactMemberResolution::Found(_) | ScalaExactMemberResolution::Ambiguous(_) => {
                return ScalaTypeNamespaceResolution::NoMatch;
            }
            ScalaExactMemberResolution::NoMatch => {
                match resolver
                    .resolve_owner_segments(owner_segments, ScalaOwnerKind::SingletonObject)
                {
                    ScalaNameResolution::Resolved(owner) => owner._declaration,
                    ScalaNameResolution::Ambiguous(_) => {
                        return ScalaTypeNamespaceResolution::NoMatch;
                    }
                    ScalaNameResolution::MissingExplicitImport
                    | ScalaNameResolution::Unresolved => {
                        return ScalaTypeNamespaceResolution::NoMatch;
                    }
                }
            }
        };

    if ctx.scala.export_infos_for_owner(&exporter).is_empty() {
        return ScalaTypeNamespaceResolution::NoMatch;
    }
    let direct_fqn = format!("{}.{member}", exporter.fq_name());
    let mut direct = ctx
        .support
        .fqn(&direct_fqn)
        .into_iter()
        .filter(|unit| unit.fq_name() == direct_fqn)
        .filter(|unit| unit.source() == exporter.source())
        .filter(|unit| ctx.scala.structural_parent_of(unit).as_ref() == Some(&exporter))
        .filter(|unit| unit.is_class() || ctx.scala.is_type_alias(unit))
        .collect::<Vec<_>>();
    sort_units(&mut direct);
    direct.dedup();
    match direct.as_slice() {
        [declaration] => {
            return ScalaTypeNamespaceResolution::Resolved(declaration.clone());
        }
        [_, _, ..] => return ScalaTypeNamespaceResolution::Ambiguous(direct),
        [] => {}
    }

    let mut declarations = Vec::new();
    let mut matched_export = false;
    for export in ctx.scala.export_infos_for_owner(&exporter) {
        let named_sources = export
            .selectors
            .iter()
            .filter_map(|selector| match selector {
                ScalaExportSelector::Named { source_name, .. } => Some(source_name.clone()),
                ScalaExportSelector::Wildcard | ScalaExportSelector::GivenWildcard => None,
            })
            .collect::<HashSet<_>>();
        let Some(source_owner) =
            scala_exact_nested_singleton_owner(ctx, &exporter, &export.owner_path)
        else {
            // A parser-proven export may target an external owner which is
            // absent from this workspace. That is not evidence that a
            // declaration behind the export is missing or ambiguous.
            continue;
        };
        matched_export |= named_sources.contains(member);
        for selector in export.selectors {
            let source_name = match selector {
                ScalaExportSelector::Wildcard if !named_sources.contains(member) => member.clone(),
                ScalaExportSelector::Named {
                    source_name,
                    visible_name: Some(visible_name),
                } if visible_name == *member => source_name,
                ScalaExportSelector::GivenWildcard
                | ScalaExportSelector::Wildcard
                | ScalaExportSelector::Named {
                    visible_name: None, ..
                }
                | ScalaExportSelector::Named { .. } => continue,
            };
            matched_export = true;
            let target_fqn = format!("{}.{source_name}", source_owner.fq_name());
            declarations.extend(
                ctx.support
                    .fqn(&target_fqn)
                    .into_iter()
                    .filter(|unit| unit.fq_name() == target_fqn)
                    .filter(|unit| unit.source() == source_owner.source())
                    .filter(|unit| {
                        ctx.scala.structural_parent_of(unit).as_ref() == Some(&source_owner)
                    })
                    .filter(|unit| unit.is_class() || ctx.scala.is_type_alias(unit)),
            );
        }
    }
    sort_units(&mut declarations);
    declarations.dedup();
    match declarations.as_slice() {
        [declaration] => ScalaTypeNamespaceResolution::Resolved(declaration.clone()),
        [_, _, ..] => ScalaTypeNamespaceResolution::Ambiguous(declarations),
        [] if matched_export => ScalaTypeNamespaceResolution::AuthoritativeMiss,
        [] => ScalaTypeNamespaceResolution::NoMatch,
    }
}

fn scala_exact_nested_singleton_owner(
    ctx: ScalaLookupCtx<'_>,
    exporter: &CodeUnit,
    path: &[String],
) -> Option<CodeUnit> {
    let mut owner = exporter.clone();
    for segment in path {
        let nested_fqn = format!("{}.{segment}$", owner.fq_name());
        let mut candidates = ctx
            .support
            .fqn(&nested_fqn)
            .into_iter()
            .filter(|unit| unit.is_class() && unit.fq_name() == nested_fqn)
            .filter(|unit| unit.source() == owner.source())
            .filter(|unit| ctx.scala.structural_parent_of(unit).as_ref() == Some(&owner))
            .collect::<Vec<_>>();
        sort_units(&mut candidates);
        candidates.dedup();
        let [candidate] = candidates.as_slice() else {
            return None;
        };
        owner = candidate.clone();
    }
    Some(owner)
}

fn resolve_scala_parser_proven_term_role(
    ctx: ScalaLookupCtx<'_>,
    token: QueryToken<'_>,
    resolver: &ScalaNameResolver<'_>,
    root: Node<'_>,
    node: Node<'_>,
) -> Option<DefinitionLookupOutcome> {
    if let Some(reference) = qualified_stable_type_reference(node, ctx.source)
        && matches!(
            reference.role,
            ScalaQualifiedStableTypeRole::Apply | ScalaQualifiedStableTypeRole::Extractor
        )
    {
        let root_name = reference
            .segments
            .first()
            .expect("qualified Scala term has a root segment");
        if reference.role == ScalaQualifiedStableTypeRole::Apply
            && resolver.resolve_member(root_name).is_some()
        {
            return None;
        }
        if scala_lexical_binding_declares_name_before(
            root,
            ctx.source,
            root_name,
            node.start_byte(),
        ) {
            return None;
        }
        let display_name = reference.segments.join(".");
        let call_shape = call_site_shape_for_reference(reference.expression, ctx.source);
        // Scope-major: a scope nested inside the compilation unit answers from
        // both namespaces before the compilation-unit-and-outward walk runs
        // (#2224).
        let resolution = match resolver.resolve_nested_scope_term_owner(&reference.segments, root) {
            ScalaNameResolution::Unresolved => {
                // Compilation-unit imports also bind both term-owner
                // namespaces. A class-only imported owner must retain its
                // callable miss instead of falling through to extensions.
                let imports = resolver.visible_imports().collect::<Vec<_>>();
                match resolver.resolve_explicit_term_owner_segments(&reference.segments, &imports) {
                    ScalaNameResolution::Unresolved => resolver.resolve_owner_segments(
                        &reference.segments,
                        ScalaOwnerKind::SingletonObject,
                    ),
                    outcome => outcome,
                }
            }
            outcome => outcome,
        };
        // Scala applies `Owner.Name(args)` in the term namespace: the target
        // is a `val`, `def`, or `object` member `Name` of `Owner`, and the
        // type namespace answers only when `Owner` declares no such member,
        // through the companion callable (explicit or synthetic) of a type
        // named `Name`. A path that resolves to a singleton object already is
        // that term member. A class-namespace owner and an explicit-import
        // boundary are not, so neither may answer for a site the owner's own
        // `val`/`def` owns: `object Tags { sealed trait MaxVal; val MaxVal }`
        // reported the trait's missing constructor for `Tags.MaxVal(3)`
        // (#2220). Scala forbids a `val`/`def` beside an `object` of one name
        // in one template, so the two readings never compete. The general
        // member path below owns the selection -- overloads, named arguments,
        // call shape -- so declining hands the site to it.
        if reference.role == ScalaQualifiedStableTypeRole::Apply
            && matches!(
                resolution,
                ScalaNameResolution::MissingExplicitImport
                    | ScalaNameResolution::Resolved(ScalaOwnerIdentity {
                        kind: ScalaOwnerKind::Class,
                        ..
                    })
            )
            && scala_qualified_owner_declares_term_member(ctx, token, resolver, &reference.segments)
        {
            return None;
        }
        return Some(match resolution {
            // A nested scope can bind the name in the class namespace
            // alone: a case class whose companion is synthetic has no
            // indexed object, and its primary constructor is the callable
            // the reference denotes in either term role.
            ScalaNameResolution::Resolved(owner) if owner.kind == ScalaOwnerKind::Class => {
                scala_parser_proven_class_outcome(ctx, &owner, &display_name, call_shape.as_ref())
            }
            ScalaNameResolution::Resolved(owner) => match reference.role {
                ScalaQualifiedStableTypeRole::Apply => scala_exact_singleton_apply_outcome(
                    ctx,
                    token,
                    &owner._declaration,
                    &display_name,
                    call_shape.as_ref(),
                ),
                ScalaQualifiedStableTypeRole::Extractor => {
                    scala_extractor_outcome(ctx, &owner, &display_name, call_shape.as_ref())
                }
                ScalaQualifiedStableTypeRole::Type | ScalaQualifiedStableTypeRole::Constructor => {
                    unreachable!()
                }
            },
            // gated upstream: resolver-verdict arm (workspace check is the
            // resolver's -- see the sibling arm's note above).
            ScalaNameResolution::MissingExplicitImport => boundary_unchecked(
                format!(
                    "`{root_name}` is bound by an explicit Scala import whose declaration is not indexed in this workspace"
                ),
                UnindexedClaim::external_boundary(root_name, ClaimSubjectRole::Any),
            ),
            ScalaNameResolution::Ambiguous(_) => no_definition(
                "ambiguous_scala_term_namespace",
                format!("`{display_name}` resolves to multiple physical Scala objects"),
            ),
            ScalaNameResolution::Unresolved
                if reference.role == ScalaQualifiedStableTypeRole::Extractor =>
            {
                let resolution = scala_exact_extractor_class_owner(ctx, token, resolver, node)
                    .map(ScalaNameResolution::Resolved)
                    .unwrap_or_else(|| {
                        resolver.resolve_owner_segments(&reference.segments, ScalaOwnerKind::Class)
                    });
                match resolution {
                    ScalaNameResolution::Resolved(owner) => scala_parser_proven_class_outcome(
                        ctx,
                        &owner,
                        &display_name,
                        call_shape.as_ref(),
                    ),
                    // gated upstream: resolver-verdict arm (workspace check is
                    // the resolver's).
                    ScalaNameResolution::MissingExplicitImport => boundary_unchecked(
                        format!(
                            "`{root_name}` is bound by an explicit Scala import whose declaration is not indexed in this workspace"
                        ),
                        UnindexedClaim::external_boundary(root_name, ClaimSubjectRole::Any),
                    ),
                    ScalaNameResolution::Ambiguous(_) => no_definition(
                        "ambiguous_scala_term_namespace",
                        format!(
                            "`{display_name}` resolves to multiple physical Scala extractor classes"
                        ),
                    ),
                    ScalaNameResolution::Unresolved => no_definition(
                        "no_applicable_scala_callable",
                        format!("`{display_name}` has no indexed Scala extractor owner"),
                    ),
                }
            }
            ScalaNameResolution::Unresolved => return None,
        });
    }

    if !is_extractor_reference(node) {
        return None;
    }
    let name = scala_node_text(node, ctx.source).trim();
    if name.is_empty() {
        return Some(no_definition(
            "no_reference_text",
            "Scala extractor reference is blank",
        ));
    }
    if scala_lexical_binding_declares_name_before(root, ctx.source, name, node.start_byte()) {
        return Some(no_definition(
            "local_variable_reference",
            format!("`{name}` is a local Scala value"),
        ));
    }
    // Scope-major: a scope nested inside the compilation unit answers from
    // both namespaces before the compilation-unit-and-outward walk runs
    // (#2224).
    let resolution = scala_extractor_owner(ctx, resolver, root, name);
    Some(match resolution {
        // A nested scope can bind the name in the class namespace alone: a
        // case class whose companion is synthetic has no indexed object, and
        // its primary constructor is the extractor the pattern denotes.
        ScalaNameResolution::Resolved(owner) if owner.kind == ScalaOwnerKind::Class => {
            scala_parser_proven_class_outcome(
                ctx,
                &owner,
                name,
                call_site_shape_for_reference(node, ctx.source).as_ref(),
            )
        }
        ScalaNameResolution::Resolved(owner) => scala_extractor_outcome(
            ctx,
            &owner,
            name,
            call_site_shape_for_reference(node, ctx.source).as_ref(),
        ),
        // gated upstream: resolver-verdict arm (workspace check is the resolver's).
        ScalaNameResolution::MissingExplicitImport => boundary_unchecked(
            format!(
                "`{name}` is bound by an explicit Scala import whose declaration is not indexed in this workspace"
            ),
            UnindexedClaim::external_boundary(name, ClaimSubjectRole::Any),
        ),
        ScalaNameResolution::Ambiguous(_) => no_definition(
            "ambiguous_scala_term_namespace",
            format!("`{name}` resolves to multiple physical Scala objects"),
        ),
        ScalaNameResolution::Unresolved => {
            let resolution = scala_exact_extractor_class_owner(ctx, token, resolver, node)
                .map(ScalaNameResolution::Resolved)
                .unwrap_or_else(|| resolver.resolve_owner(name, ScalaOwnerKind::Class));
            match resolution {
                ScalaNameResolution::Resolved(owner) => scala_parser_proven_class_outcome(
                    ctx,
                    &owner,
                    name,
                    call_site_shape_for_reference(node, ctx.source).as_ref(),
                ),
                // gated upstream: resolver-verdict arm (workspace check is the resolver's).
                ScalaNameResolution::MissingExplicitImport => boundary_unchecked(
                    format!(
                        "`{name}` is bound by an explicit Scala import whose declaration is not indexed in this workspace"
                    ),
                    UnindexedClaim::external_boundary(name, ClaimSubjectRole::Any),
                ),
                ScalaNameResolution::Ambiguous(_) => no_definition(
                    "ambiguous_scala_term_namespace",
                    format!("`{name}` resolves to multiple physical Scala extractor classes"),
                ),
                ScalaNameResolution::Unresolved => {
                    match scala_enclosing_member_value_units(ctx, token, node, name) {
                        ScalaExactMemberResolution::Found(candidates) => {
                            candidates_outcome(candidates)
                        }
                        ScalaExactMemberResolution::Ambiguous(contenders) => {
                            scala_ambiguous_outcome(
                                "ambiguous_scala_enclosing_member",
                                contenders,
                                format!(
                                    "`{name}` has multiple physical enclosing-owner definitions"
                                ),
                            )
                        }
                        ScalaExactMemberResolution::NoMatch => no_definition(
                            "no_applicable_scala_callable",
                            format!("`{name}` has no indexed Scala extractor owner"),
                        ),
                    }
                }
            }
        }
    })
}

/// SLS 2 orders scopes before binding tiers. Once nested imports miss, a
/// package member in this compilation unit precedes explicit imports, then
/// wildcards, then package members from other compilation units. Each tier
/// answers for an object or class before the next tier runs.
fn scala_extractor_owner(
    ctx: ScalaLookupCtx<'_>,
    resolver: &ScalaNameResolver<'_>,
    root: Node<'_>,
    name: &str,
) -> ScalaNameResolution {
    let segments = [name.to_string()];
    match resolver.resolve_nested_scope_term_owner(&segments, root) {
        ScalaNameResolution::Unresolved => {}
        outcome => return outcome,
    }
    for kind in [ScalaOwnerKind::SingletonObject, ScalaOwnerKind::Class] {
        match scala_same_file_type_owner(ctx, &segments, kind) {
            ScalaNameResolution::Unresolved => {}
            outcome => return outcome,
        }
    }
    let imports = resolver.visible_imports().collect::<Vec<_>>();
    match resolver.resolve_explicit_term_owner_segments(&segments, &imports) {
        ScalaNameResolution::Unresolved => {}
        outcome => return outcome,
    }
    match resolver.resolve_wildcard_singleton(name) {
        ScalaNameResolution::Unresolved => {}
        outcome => return outcome,
    }
    match resolver.resolve_wildcard_owner_segments(&segments, ScalaOwnerKind::Class) {
        ScalaNameResolution::Unresolved => {}
        outcome => return outcome,
    }
    resolver.resolve_owner(name, ScalaOwnerKind::SingletonObject)
}

/// Whether a declaration can be the target of a term-position reference: a
/// `val` or a `def`, not a type alias and not a constructor-only callable.
fn scala_declares_term_member(scala: &ScalaAnalyzer, unit: &CodeUnit) -> bool {
    (unit.is_field() || unit.is_function())
        && !scala.is_type_alias(unit)
        && !scala_constructor_only_callable(scala, unit)
}

/// Whether the owner of a qualified term application declares a `val` or `def`
/// under the reference's terminal name.
///
/// `Owner.Name(args)` applies a term member of `Owner`, so such a member owns
/// the site and the type-namespace tiers must decline it (#2220). The owner is
/// read in the singleton-object namespace because only a stable owner can
/// qualify a term selection.
fn scala_qualified_owner_declares_term_member(
    ctx: ScalaLookupCtx<'_>,
    token: QueryToken<'_>,
    resolver: &ScalaNameResolver<'_>,
    segments: &[String],
) -> bool {
    let Some((name, owner_segments)) = segments.split_last() else {
        return false;
    };
    if owner_segments.is_empty() {
        return false;
    }
    let ScalaNameResolution::Resolved(owner) =
        resolver.resolve_owner_segments(owner_segments, ScalaOwnerKind::SingletonObject)
    else {
        return false;
    };
    match scala_exact_owner_member_candidate_units(ctx, token, &owner._declaration, name, false) {
        ScalaExactMemberResolution::Found(candidates) => candidates
            .iter()
            .any(|unit| scala_declares_term_member(ctx.scala, unit)),
        ScalaExactMemberResolution::Ambiguous(_) | ScalaExactMemberResolution::NoMatch => false,
    }
}

/// The value an extractor pattern names when no object and no class of that
/// name is visible: a value member of an enclosing template, innermost first.
///
/// `private val RcVersion = "...".r` is the census's dominant shape.
/// `scala.util.matching.Regex` declares `unapplySeq`, so `case RcVersion(v)`
/// is a legal extractor pattern whose target is the value binding itself, not
/// a type. No eligibility check gates this: Bifrost does not model the type of
/// an arbitrary initializer, so demanding proof of `unapply`/`unapplySeq`
/// would reject every witness. Scala's own parser has already proven the
/// pattern role, and the visible value is the structural answer.
///
/// This runs after the object and class tiers, so it can only answer where
/// both of those fail. An enclosing value and a visible extractor owner of the
/// same name would, under SLS 2, resolve to the value; no witness writes that
/// shape, and keeping the tier last leaves every site that resolves today
/// unchanged.
fn scala_enclosing_member_value_units(
    ctx: ScalaLookupCtx<'_>,
    token: QueryToken<'_>,
    node: Node<'_>,
    name: &str,
) -> ScalaExactMemberResolution {
    for owner_fqn in scala_enclosing_template_owner_fq_names(
        ctx.analyzer,
        ctx.scala,
        ctx.file,
        node.start_byte(),
    ) {
        for owner in ctx.support.fqn(&owner_fqn) {
            match scala_exact_owner_member_candidate_units(ctx, token, &owner, name, false) {
                ScalaExactMemberResolution::Found(mut candidates) => {
                    // A nested class or type member of the same name is the
                    // class tier's business, and it already declined above.
                    candidates.retain(|unit| scala_declares_term_member(ctx.scala, unit));
                    if !candidates.is_empty() {
                        return ScalaExactMemberResolution::Found(candidates);
                    }
                }
                ScalaExactMemberResolution::Ambiguous(contenders) => {
                    return ScalaExactMemberResolution::Ambiguous(contenders);
                }
                ScalaExactMemberResolution::NoMatch => {}
            }
        }
    }
    ScalaExactMemberResolution::NoMatch
}

fn scala_extractor_outcome(
    ctx: ScalaLookupCtx<'_>,
    owner: &ScalaOwnerIdentity,
    reference: &str,
    call_shape: Option<&ScalaCallSiteShape>,
) -> DefinitionLookupOutcome {
    let mut candidates = ["unapply", "unapplySeq"]
        .into_iter()
        .flat_map(|member| ctx.support.fqn(&format!("{}.{member}", owner.fqn)))
        .filter(|unit| unit.is_function())
        .filter(|unit| ctx.scala.structural_parent_of(unit).as_ref() == Some(&owner._declaration))
        .collect::<Vec<_>>();
    sort_units(&mut candidates);
    candidates.dedup();
    match scala_physical_callable_candidates(ctx.scala, candidates) {
        ScalaPhysicalCallableCandidates::Unique(candidates) => {
            return candidates_outcome(candidates);
        }
        ScalaPhysicalCallableCandidates::Ambiguous => {
            return no_definition(
                "ambiguous_scala_callable",
                format!("`{reference}` has multiple physical extractor owners"),
            );
        }
        ScalaPhysicalCallableCandidates::NoCandidates => {}
    }

    let class_fqn = owner.fqn.trim_end_matches('$');
    let class_units = ctx
        .support
        .fqn(class_fqn)
        .into_iter()
        .filter(|unit| {
            unit.is_class()
                && unit.fq_name() == class_fqn
                && unit.source() == owner._declaration.source()
        })
        .collect::<Vec<_>>();
    if let [class] = class_units.as_slice() {
        match scala_physical_callable_candidates(
            ctx.scala,
            scala_primary_constructor_candidates(ctx, class, call_shape),
        ) {
            ScalaPhysicalCallableCandidates::Unique(candidates) => {
                return candidates_outcome(candidates);
            }
            ScalaPhysicalCallableCandidates::Ambiguous => {
                return no_definition(
                    "ambiguous_scala_callable",
                    format!("`{reference}` has multiple physical extractor constructors"),
                );
            }
            ScalaPhysicalCallableCandidates::NoCandidates => {}
        }
    }
    no_definition(
        "no_applicable_scala_callable",
        format!(
            "`{reference}` has no indexed companion `unapply`, `unapplySeq`, or primary extractor constructor"
        ),
    )
}

/// Case-class companions may be parser-synthetic and therefore have no
/// physical object CodeUnit. In a parser-proven term role -- an extractor
/// pattern or an `apply` -- retain the exact visible class and validate its
/// synthetic primary constructor instead of falling back into the type
/// namespace. Parameterized enum cases project a uniquely validated
/// constructor back to the physical case-class declaration; ordinary case
/// classes retain the constructor as their callable identity.
fn scala_parser_proven_class_outcome(
    ctx: ScalaLookupCtx<'_>,
    class: &ScalaOwnerIdentity,
    reference: &str,
    call_shape: Option<&ScalaCallSiteShape>,
) -> DefinitionLookupOutcome {
    match scala_physical_callable_candidates(
        ctx.scala,
        scala_primary_constructor_candidates(ctx, &class._declaration, call_shape),
    ) {
        ScalaPhysicalCallableCandidates::Unique(candidates) => {
            if ctx.scala.is_full_enum_case_declaration(&class._declaration) {
                candidates_outcome(vec![class._declaration.clone()])
            } else {
                candidates_outcome(candidates)
            }
        }
        ScalaPhysicalCallableCandidates::Ambiguous => no_definition(
            "ambiguous_scala_callable",
            format!("`{reference}` has multiple physical extractor constructor owners"),
        ),
        ScalaPhysicalCallableCandidates::NoCandidates => no_definition(
            "no_applicable_scala_callable",
            format!("`{reference}` has no indexed synthetic extractor constructor"),
        ),
    }
}

fn scala_primary_constructor_candidates(
    ctx: ScalaLookupCtx<'_>,
    class: &CodeUnit,
    call_shape: Option<&ScalaCallSiteShape>,
) -> Vec<CodeUnit> {
    let class_name = class.fq_name();
    let class_fqn = class_name.trim_end_matches('$');
    let constructor_fqn = format!("{class_fqn}.{}", scala_constructor_member_name(class_fqn));
    scala_primary_constructor_candidates_for_fqn(ctx, class, &constructor_fqn, call_shape)
}

fn scala_primary_constructor_candidates_for_fqn(
    ctx: ScalaLookupCtx<'_>,
    owner: &CodeUnit,
    constructor_fqn: &str,
    call_shape: Option<&ScalaCallSiteShape>,
) -> Vec<CodeUnit> {
    let constructors = ctx
        .support
        .fqn(constructor_fqn)
        .into_iter()
        .filter(|unit| unit.is_function() && unit.fq_name() == constructor_fqn)
        .filter(|unit| ctx.scala.structural_parent_of(unit).as_ref() == Some(owner))
        .collect();
    scala_filter_callable_units(
        ctx.scala,
        constructors,
        call_shape,
        ScalaCallableSiteRole::PrimaryConstruction,
    )
}

fn scala_exact_extractor_class_owner(
    ctx: ScalaLookupCtx<'_>,
    token: QueryToken<'_>,
    resolver: &ScalaNameResolver<'_>,
    node: Node<'_>,
) -> Option<ScalaOwnerIdentity> {
    let declaration = scala_resolve_visible_type_declaration(ctx, token, resolver, node)
        .filter(|unit| unit.is_class() && !ctx.scala.is_type_alias(unit))?;
    Some(ScalaOwnerIdentity {
        fqn: declaration.fq_name(),
        kind: ScalaOwnerKind::Class,
        _declaration: declaration,
    })
}

#[allow(clippy::too_many_arguments)]
fn resolve_scala_bare_apply_fast_path(
    scala: &ScalaAnalyzer,
    analyzer: &dyn IAnalyzer,
    token: QueryToken<'_>,
    support: &dyn BoundedDefinitionLookup,
    batch: &ScalaDefinitionContext,
    file: &ProjectFile,
    source: &str,
    root: Node<'_>,
    node: Node<'_>,
    resolver: &ScalaNameResolver<'_>,
    cache: &ScalaLookupCache,
    session: Option<&ResolutionSession>,
) -> Option<DefinitionLookupOutcome> {
    let Some(ScalaReferenceNode::Call(call)) = scala_reference_node(node) else {
        return None;
    };
    let function = call.child_by_field_name("function")?;
    if !matches!(function.kind(), "identifier" | "type_identifier") {
        return None;
    }
    let name = scala_node_text(function, source).trim();
    if name.is_empty() {
        return None;
    }
    let ctx = ScalaLookupCtx {
        scala,
        token,
        analyzer,
        support,
        cache,
        file,
        source,
        session,
    };
    let call_shape = scala_call_site_shape(ctx, token, root, function);
    let active_path_declares_name = match scala_active_path_declares_name_before_in_session(
        session,
        root,
        source,
        name,
        function.start_byte(),
    ) {
        Some(declares_name) => declares_name,
        None => {
            return Some(no_definition(
                "scala_resolution_budget_exceeded",
                "Scala bare-call shadow traversal exceeded the receiver-resolution budget",
            ));
        }
    };
    if active_path_declares_name
        || scala_enclosing_member_shadows_bare_call(
            scala,
            analyzer,
            token,
            support,
            cache,
            file,
            function.start_byte(),
            name,
        )
        || scala_imported_member_shadows_bare_call(
            scala,
            token,
            support,
            batch,
            file,
            name,
            call_shape.as_ref(),
        )
    {
        return None;
    }

    let local_segments = [name.to_string()];
    if resolver.resolve_explicit_singleton(name) == ScalaNameResolution::Unresolved {
        match scala_exact_lexical_singleton_for_call(ctx, function, name) {
            ScalaExactMemberResolution::Found(mut owners) => {
                let owner = owners.pop().expect("found lexical singleton owner");
                return Some(scala_exact_singleton_apply_outcome(
                    ctx,
                    token,
                    &owner,
                    name,
                    call_shape.as_ref(),
                ));
            }
            ScalaExactMemberResolution::Ambiguous(_) => {
                return Some(no_definition(
                    "ambiguous_scala_lexical_singleton",
                    format!("`{name}` has multiple physical lexical singleton definitions"),
                ));
            }
            ScalaExactMemberResolution::NoMatch => {}
        }
        match scala_exact_lexical_type_namespace(ctx, token, resolver, function) {
            ScalaTypeNamespaceResolution::Resolved(owner)
                if owner.is_class() && !scala.is_type_alias(&owner) =>
            {
                return Some(scala_exact_type_apply_or_constructor_outcome(
                    ctx,
                    token,
                    &owner,
                    name,
                    call_shape.as_ref(),
                ));
            }
            ScalaTypeNamespaceResolution::AuthoritativeMiss => {
                return Some(no_definition(
                    "local_type_binding",
                    format!("`{name}` is a local Scala type binding without a callable identity"),
                ));
            }
            ScalaTypeNamespaceResolution::Ambiguous(_) => {
                return Some(no_definition(
                    "ambiguous_scala_type",
                    format!("`{name}` resolves to multiple exact Scala type declarations"),
                ));
            }
            ScalaTypeNamespaceResolution::Resolved(_) | ScalaTypeNamespaceResolution::NoMatch => {}
        }
        if let Some(owner_fqn) =
            scala_same_file_type_fqn(ctx, &local_segments, ScalaOwnerKind::Class)
        {
            return Some(scala_apply_or_constructor_outcome(
                scala,
                token,
                support,
                file,
                &owner_fqn,
                name,
                call_shape.as_ref(),
            ));
        }
    }
    // Same-file and enclosing declarations bind before wildcard imports. The
    // imported singleton may be a generated case-class companion, so indexing
    // that companion must not skip the lexical lookup above.
    if resolver.resolve_wildcard_singleton(name) != ScalaNameResolution::Unresolved {
        return None;
    }
    let owner_fqn = resolver
        .resolve_singleton(name)
        .or_else(|| resolver.resolve(name))?;
    Some(scala_apply_or_constructor_outcome(
        scala,
        token,
        support,
        file,
        &owner_fqn,
        name,
        call_shape.as_ref(),
    ))
}

fn scala_exact_lexical_singleton_for_call(
    ctx: ScalaLookupCtx<'_>,
    reference: Node<'_>,
    name: &str,
) -> ScalaExactMemberResolution {
    let range = Range {
        start_byte: reference.start_byte(),
        end_byte: reference.end_byte(),
        start_line: reference.start_position().row,
        end_line: reference.end_position().row,
    };
    let mut current = ctx.analyzer.enclosing_code_unit(ctx.file, &range);
    while let Some(owner) = current {
        current = ctx.scala.structural_parent_of(&owner);
        if !owner.is_class() {
            continue;
        }
        let candidates = scala_exact_singleton_children(ctx, &owner, name);
        match candidates.len() {
            0 => {}
            1 => {
                // Only a declared class or trait companion makes the bare name
                // ambiguous. A type alias of the same name is a type-namespace
                // declaration that introduces no term, so the application still
                // denotes the singleton (#2878).
                let has_class_companion = ctx
                    .support
                    .fqn_direct_children(&owner.fq_name())
                    .into_iter()
                    .any(|candidate| {
                        candidate.is_class()
                            && !ctx.scala.is_type_alias(&candidate)
                            && candidate.identifier().trim_end_matches('$') == name
                            && !candidate.fq_name().ends_with('$')
                            && candidate.source() == owner.source()
                            && ctx.scala.structural_parent_of(&candidate).as_ref() == Some(&owner)
                    });
                if !has_class_companion {
                    return ScalaExactMemberResolution::Found(candidates);
                }
            }
            _ => return ScalaExactMemberResolution::Ambiguous(candidates),
        }
    }
    ScalaExactMemberResolution::NoMatch
}

fn scala_exact_singleton_children(
    ctx: ScalaLookupCtx<'_>,
    owner: &CodeUnit,
    name: &str,
) -> Vec<CodeUnit> {
    let mut candidates = ctx
        .support
        .fqn_direct_children(&owner.fq_name())
        .into_iter()
        .filter(|candidate| {
            candidate.is_class()
                && candidate.identifier().trim_end_matches('$') == name
                && candidate.fq_name().ends_with('$')
                && candidate.source() == owner.source()
                && ctx.scala.structural_parent_of(candidate).as_ref() == Some(owner)
        })
        .collect::<Vec<_>>();
    sort_units(&mut candidates);
    candidates.dedup();
    candidates
}

fn scala_exact_singleton_apply_outcome(
    ctx: ScalaLookupCtx<'_>,
    token: QueryToken<'_>,
    owner: &CodeUnit,
    reference: &str,
    call_shape: Option<&ScalaCallSiteShape>,
) -> DefinitionLookupOutcome {
    let candidates = scala_exact_owner_apply_candidates(ctx, token, owner, call_shape);
    match scala_physical_callable_candidates(ctx.scala, candidates) {
        ScalaPhysicalCallableCandidates::Unique(candidates) => candidates_outcome(candidates),
        ScalaPhysicalCallableCandidates::Ambiguous => no_definition(
            "ambiguous_scala_callable",
            format!("`{reference}` has multiple physical lexical singleton `apply` definitions"),
        ),
        ScalaPhysicalCallableCandidates::NoCandidates => no_definition(
            "no_applicable_scala_callable",
            format!("`{reference}` has no applicable lexical singleton `apply`"),
        ),
    }
}

fn scala_exact_owner_apply_candidates(
    ctx: ScalaLookupCtx<'_>,
    token: QueryToken<'_>,
    owner: &CodeUnit,
    call_shape: Option<&ScalaCallSiteShape>,
) -> Vec<CodeUnit> {
    if owner.is_synthetic() {
        // Generated companions publish apply at the case-class constructor's
        // identity, not at an authored Owner$.apply declaration. Select that
        // source class before applying the existing constructor shape rules.
        let companion_fqn = owner.fq_name();
        let class =
            scala_unique_exact_class_owner(ctx, companion_fqn.trim_end_matches('$'), |candidate| {
                candidate.source() == owner.source()
                    && candidate.fq().parent() == owner.fq().parent()
                    && ctx.scala.is_case_class_declaration(candidate)
            });
        return class.map_or_else(Vec::new, |class| {
            scala_exact_primary_constructor_candidates(ctx, &class, call_shape)
        });
    }
    let apply_fqn = format!("{}.apply", owner.fq_name());
    let mut units = ctx
        .support
        .fqn(&apply_fqn)
        .into_iter()
        .filter(|unit| unit.is_function() && unit.fq_name() == apply_fqn)
        .filter(|unit| ctx.scala.structural_parent_of(unit).as_ref() == Some(owner))
        .collect::<Vec<_>>();
    sort_units(&mut units);
    scala_filter_apply_candidates(ctx.scala, token, ctx.support, units, call_shape)
}

fn scala_filter_apply_candidates(
    scala: &ScalaAnalyzer,
    token: QueryToken<'_>,
    support: &dyn BoundedDefinitionLookup,
    candidates: Vec<CodeUnit>,
    call_shape: Option<&ScalaCallSiteShape>,
) -> Vec<CodeUnit> {
    let candidates = scala_filter_callable_units(
        scala,
        candidates,
        call_shape,
        ScalaCallableSiteRole::Ordinary,
    );
    scala_prefer_fixed_callable_candidates(scala, token, support, candidates, call_shape)
}

/// Apply Scala's fixed-arity precedence after ordinary shape applicability.
///
/// A repeated parameter can accept the same argument count as a fixed
/// overload. Scala considers the fixed alternative first when both remain
/// applicable. Literal types can first prove that one alternative cannot
/// apply. Unknown argument types stay eligible, so this step does not invent a
/// type mismatch.
fn scala_prefer_fixed_callable_candidates(
    scala: &ScalaAnalyzer,
    token: QueryToken<'_>,
    support: &dyn BoundedDefinitionLookup,
    mut candidates: Vec<CodeUnit>,
    call_shape: Option<&ScalaCallSiteShape>,
) -> Vec<CodeUnit> {
    let Some(call_shape) = call_shape else {
        return candidates;
    };
    let [arguments] = call_shape.lists.as_slice() else {
        return candidates;
    };
    if arguments.kind != ScalaCallArgumentListKind::Ordinary || candidates.len() < 2 {
        return candidates;
    }

    if let Some(actual_types) = call_shape.leading_literal_argument_types.as_deref() {
        let exact_arguments = actual_types
            .iter()
            .copied()
            .map(|actual| actual.map(ScalaExactArgument::Builtin))
            .collect::<Option<Vec<_>>>();
        if let Some(exact_arguments) = exact_arguments {
            let verdicts = candidates
                .iter()
                .map(|candidate| {
                    scala_callable_matches_exact_arguments(
                        scala,
                        token,
                        support,
                        None,
                        candidate,
                        call_shape,
                        &exact_arguments,
                    )
                })
                .collect::<Vec<_>>();
            if verdicts
                .iter()
                .any(|verdict| *verdict != ScalaTypedCandidateMatch::Mismatch)
            {
                candidates = candidates
                    .into_iter()
                    .zip(verdicts)
                    .filter_map(|(candidate, verdict)| {
                        (verdict != ScalaTypedCandidateMatch::Mismatch).then_some(candidate)
                    })
                    .collect();
            }
        }
    }

    let fixed = candidates
        .iter()
        .filter(|candidate| scala_callable_has_applicable_fixed_shape(scala, candidate, call_shape))
        .cloned()
        .collect::<Vec<_>>();
    if fixed.is_empty() { candidates } else { fixed }
}

fn scala_callable_has_applicable_fixed_shape(
    scala: &ScalaAnalyzer,
    candidate: &CodeUnit,
    call_shape: &ScalaCallSiteShape,
) -> bool {
    let alternatives = scala_forward_callable_source_alternatives(scala, candidate);
    if alternatives.is_empty() {
        return true;
    }
    alternatives.iter().any(|alternative| {
        scala_callable_alternative_is_candidate(
            alternative.role,
            &alternative.shape,
            alternative.result,
            call_shape,
            ScalaCallableSiteRole::Ordinary,
        ) && alternative
            .shape
            .iter()
            .all(|list| !list.arity.is_repeated())
    })
}

fn scala_exact_primary_constructor_candidates(
    ctx: ScalaLookupCtx<'_>,
    owner: &CodeUnit,
    call_shape: Option<&ScalaCallSiteShape>,
) -> Vec<CodeUnit> {
    let class_fqn = owner.fq_name();
    let constructor_name = scala_constructor_member_name(&class_fqn);
    let constructor_fqn = format!("{class_fqn}.{constructor_name}");
    scala_primary_constructor_candidates_for_fqn(ctx, owner, &constructor_fqn, call_shape)
}

fn scala_exact_type_apply_or_constructor_outcome(
    ctx: ScalaLookupCtx<'_>,
    token: QueryToken<'_>,
    owner: &CodeUnit,
    reference: &str,
    call_shape: Option<&ScalaCallSiteShape>,
) -> DefinitionLookupOutcome {
    let class_fqn = owner.fq_name().trim_end_matches('$').to_string();
    let owner_parent = ctx.scala.structural_parent_of(owner);
    let companion_fqn = format!("{class_fqn}$");
    let mut companions = ctx
        .support
        .fqn(&companion_fqn)
        .into_iter()
        .filter(|candidate| {
            candidate.is_class()
                && candidate.fq_name() == companion_fqn
                && candidate.source() == owner.source()
                && ctx.scala.structural_parent_of(candidate) == owner_parent
        })
        .collect::<Vec<_>>();
    sort_units(&mut companions);
    companions.dedup();
    if companions.len() > 1 {
        return no_definition(
            "ambiguous_scala_callable",
            format!("`{reference}` has multiple exact companion owners"),
        );
    }
    if let Some(companion) = companions.first() {
        let apply_candidates =
            scala_exact_owner_apply_candidates(ctx, token, companion, call_shape);
        if !apply_candidates.is_empty() {
            return candidates_outcome(apply_candidates);
        }
    }

    let constructors = scala_exact_primary_constructor_candidates(ctx, owner, call_shape);
    if !constructors.is_empty() {
        return candidates_outcome(constructors);
    }
    no_definition(
        "no_applicable_scala_callable",
        format!(
            "`{reference}` has no indexed exact companion `apply` or primary constructor matching this call"
        ),
    )
}

fn scala_apply_or_constructor_outcome(
    scala: &ScalaAnalyzer,
    token: QueryToken<'_>,
    support: &dyn BoundedDefinitionLookup,
    reference_file: &ProjectFile,
    owner_fqn: &str,
    reference: &str,
    call_shape: Option<&ScalaCallSiteShape>,
) -> DefinitionLookupOutcome {
    let class_fqn = owner_fqn.trim_end_matches('$');
    let apply_fqn = format!("{class_fqn}$.apply");
    let apply_units = support
        .fqn(&apply_fqn)
        .into_iter()
        .filter(|unit| unit.is_function() && unit.fq_name() == apply_fqn)
        .collect::<Vec<_>>();
    let same_file_apply_units = apply_units
        .iter()
        .filter(|unit| unit.source() == reference_file)
        .cloned()
        .collect::<Vec<_>>();
    let apply_candidates = scala_filter_apply_candidates(
        scala,
        token,
        support,
        if same_file_apply_units.is_empty() {
            apply_units
        } else {
            same_file_apply_units
        },
        call_shape,
    );
    let apply_candidates = scala_physical_callable_candidates(scala, apply_candidates);
    match apply_candidates {
        ScalaPhysicalCallableCandidates::Unique(candidates) => {
            return candidates_outcome(candidates);
        }
        ScalaPhysicalCallableCandidates::Ambiguous => {
            return no_definition(
                "ambiguous_scala_callable",
                format!("`{reference}` has multiple physical companion `apply` owners"),
            );
        }
        ScalaPhysicalCallableCandidates::NoCandidates => {}
    }

    let constructor_name = scala_constructor_member_name(class_fqn);
    let constructor_fqn = format!("{class_fqn}.{constructor_name}");
    let constructor_units = support
        .fqn(&constructor_fqn)
        .into_iter()
        .filter(|unit| unit.is_function() && unit.fq_name() == constructor_fqn)
        .collect::<Vec<_>>();
    let same_file_constructor_units = constructor_units
        .iter()
        .filter(|unit| unit.source() == reference_file)
        .cloned()
        .collect::<Vec<_>>();
    let constructor_candidates = scala_physical_callable_candidates(
        scala,
        scala_filter_callable_units(
            scala,
            if same_file_constructor_units.is_empty() {
                constructor_units
            } else {
                same_file_constructor_units
            },
            call_shape,
            ScalaCallableSiteRole::PrimaryConstruction,
        ),
    );
    match constructor_candidates {
        ScalaPhysicalCallableCandidates::Unique(candidates) => {
            return candidates_outcome(candidates);
        }
        ScalaPhysicalCallableCandidates::Ambiguous => {
            return no_definition(
                "ambiguous_scala_callable",
                format!("`{reference}` has multiple physical constructor owners"),
            );
        }
        ScalaPhysicalCallableCandidates::NoCandidates => {}
    }

    no_definition(
        "no_applicable_scala_callable",
        format!(
            "`{reference}` has no indexed companion `apply` or universal constructor matching this call"
        ),
    )
}

enum ScalaReferenceNode<'tree> {
    Type(Node<'tree>),
    Constructor(Node<'tree>),
    Call(Node<'tree>),
    InfixCall(Node<'tree>),
    PostfixCall(Node<'tree>),
    Field(Node<'tree>),
    StableIdentifier(Node<'tree>),
    Identifier(Node<'tree>),
    /// A named argument `name = value` in a call `Callee(name = ..)`: `name`
    /// resolves to the callee type's member/parameter, not a name in scope.
    NamedArgument {
        owner: Node<'tree>,
        name: Node<'tree>,
    },
}

/// A named-argument identifier (`a` in `Foo(a = 3)` or `new Foo(a = 3)`).
fn scala_named_argument(node: Node<'_>) -> Option<ScalaReferenceNode<'_>> {
    let owner = named_argument_label_owner(node)?;
    Some(ScalaReferenceNode::NamedArgument { owner, name: node })
}

fn scala_reference_node(node: Node<'_>) -> Option<ScalaReferenceNode<'_>> {
    if let Some(named) = scala_named_argument(node) {
        return Some(named);
    }
    let mut current = node;
    while let Some(parent) = current.parent() {
        if parent.kind() == "field_expression"
            && parent.child_by_field_name("field") == Some(current)
        {
            current = parent;
            continue;
        }
        if parent.kind() == "call_expression"
            && parent.child_by_field_name("function") == Some(current)
        {
            current = parent;
            continue;
        }
        if parent.kind() == "generic_function"
            && parent.child_by_field_name("function") == Some(current)
        {
            current = parent;
            continue;
        }
        if parent.kind() == "infix_expression"
            && parent.child_by_field_name("operator") == Some(current)
        {
            current = parent;
            continue;
        }
        if parent.kind() == "postfix_expression"
            && scala_postfix_method_node(parent) == Some(current)
        {
            current = parent;
            continue;
        }
        if parent.kind() == "instance_expression"
            && parent.start_byte() <= current.start_byte()
            && parent.end_byte() >= current.end_byte()
        {
            current = parent;
            continue;
        }
        if matches!(
            parent.kind(),
            "stable_identifier"
                | "stable_type_identifier"
                | "generic_type"
                | "annotated_type"
                | "applied_constructor_type"
                | "projected_type"
        ) {
            current = parent;
            continue;
        }
        if parent.kind() == "stable_type_identifier"
            && parent.named_child(parent.named_child_count().saturating_sub(1)) == Some(current)
        {
            current = parent;
            continue;
        }
        if parent.kind() == "generic_type" && parent.child_by_field_name("type") == Some(current) {
            current = parent;
            continue;
        }
        break;
    }

    match current.kind() {
        "instance_expression" => Some(ScalaReferenceNode::Constructor(current)),
        "type_identifier"
        | "stable_type_identifier"
        | "generic_type"
        | "annotated_type"
        | "applied_constructor_type"
        | "projected_type" => Some(ScalaReferenceNode::Type(current)),
        _ => scala_unapplied_generic_reference(current),
    }
}

fn scala_unapplied_generic_reference(mut node: Node<'_>) -> Option<ScalaReferenceNode<'_>> {
    while node.kind() == "generic_function" {
        node = node.child_by_field_name("function")?;
    }
    match node.kind() {
        "call_expression" => Some(ScalaReferenceNode::Call(node)),
        "infix_expression" => Some(ScalaReferenceNode::InfixCall(node)),
        "postfix_expression" => Some(ScalaReferenceNode::PostfixCall(node)),
        "field_expression" => Some(ScalaReferenceNode::Field(node)),
        "stable_identifier" => Some(ScalaReferenceNode::StableIdentifier(node)),
        "identifier" | "operator_identifier" => Some(ScalaReferenceNode::Identifier(node)),
        _ => None,
    }
}

fn scala_is_declaration_name(node: Node<'_>) -> bool {
    let Some(parent) = node.parent() else {
        return false;
    };
    if !matches!(
        parent.kind(),
        "class_definition"
            | "object_definition"
            | "trait_definition"
            | "enum_definition"
            | "type_definition"
            | "function_definition"
            | "function_declaration"
            | "full_enum_case"
            | "simple_enum_case"
            | "parameter"
            | "type_parameters"
            | "covariant_type_parameter"
            | "contravariant_type_parameter"
            | "val_definition"
            | "val_declaration"
            | "var_declaration"
            | "var_definition"
    ) {
        return false;
    }
    let mut cursor = parent.walk();
    parent
        .children_by_field_name("name", &mut cursor)
        .any(|name| name.id() == node.id())
}

fn scala_is_type_position(node: Node<'_>) -> bool {
    if scala_is_recovered_union_type_position(node) {
        return true;
    }
    let mut current = node;
    while let Some(parent) = current.parent() {
        if parent.child_by_field_name("type") == Some(current)
            || parent.child_by_field_name("return_type") == Some(current)
        {
            return true;
        }
        if matches!(
            parent.kind(),
            "generic_type" | "stable_type_identifier" | "infix_type"
        ) {
            current = parent;
            continue;
        }
        return false;
    }
    false
}

/// Recognize tree-sitter's recovery shape for an unparenthesized Scala 3
/// union in a `val`/`var` type annotation.
///
/// For `val value: Left | Right`, the grammar can expose the declaration's
/// pattern as `alternative_pattern(typed_pattern(value, Left), Right)` rather
/// than an `infix_type`. The trailing node is still parser-structured: it is a
/// direct alternative after a typed declaration pattern, not an arbitrary
/// source-text guess. Treat that node as the continuation of the declared
/// type so term namespace lookup cannot capture it.
fn scala_is_recovered_union_type_position(node: Node<'_>) -> bool {
    let Some(alternative) = node
        .parent()
        .filter(|parent| parent.kind() == "alternative_pattern")
    else {
        return false;
    };
    if alternative.named_child(0) == Some(node) {
        return false;
    }
    let Some(declaration) = alternative
        .parent()
        .filter(|parent| matches!(parent.kind(), "val_definition" | "var_definition"))
    else {
        return false;
    };
    declaration.child_by_field_name("pattern") == Some(alternative)
        && alternative.named_child(0).is_some_and(|typed| {
            typed.kind() == "typed_pattern" && typed.child_by_field_name("type").is_some()
        })
}

#[derive(Clone, Copy)]
struct ScalaLookupCtx<'a> {
    scala: &'a ScalaAnalyzer,
    /// Proof that a request scope is open: this lookup reaches import-tier
    /// storage through `scala` (issue #2423).
    token: QueryToken<'a>,
    analyzer: &'a dyn IAnalyzer,
    support: &'a dyn BoundedDefinitionLookup,
    cache: &'a ScalaLookupCache,
    file: &'a ProjectFile,
    source: &'a str,
    session: Option<&'a ResolutionSession>,
}

impl ScalaLookupCtx<'_> {
    fn scope_step(self) -> bool {
        brokk_bifrost_analysis::analyzer::usages::get_definition::session_scope_step(self.session)
    }

    fn direct_children_for_owner(&self, owner: &CodeUnit) -> Vec<CodeUnit> {
        self.cache.direct_children(self.scala, self.support, owner)
    }

    fn direct_ancestors_for_owner(
        &self,
        token: QueryToken<'_>,
        owner: &CodeUnit,
    ) -> ScalaDirectAncestorResolution {
        self.cache
            .direct_ancestors(token, self.scala, self.support, owner)
    }
}

fn scala_smallest_named_node_covering<'tree>(
    session: Option<&ResolutionSession>,
    node: Node<'tree>,
    start: usize,
    end: usize,
) -> Option<Node<'tree>> {
    brokk_bifrost_core::analyzer::usages::reference_site::smallest_named_node_covering_with_scope(
        node,
        start,
        end,
        || session.is_none_or(ResolutionSession::scope_step),
    )
}

fn scala_charge_ancestor_path(session: Option<&ResolutionSession>, mut node: Node<'_>) -> bool {
    while let Some(parent) = node.parent() {
        if !session.is_none_or(ResolutionSession::scope_step) {
            return false;
        }
        node = parent;
    }
    true
}

fn scala_lexical_context_at(
    session: Option<&ResolutionSession>,
    root: Node<'_>,
    source: &str,
    reference_node: Node<'_>,
    reference_byte: usize,
) -> Option<(Vec<String>, Vec<StructuredImportScope>)> {
    let Some(session) = session else {
        return Some((
            scala_package_prefixes_at(root, source, reference_byte),
            scala_lexical_scope_path_at(root, reference_byte),
        ));
    };
    scala_lexical_context_checked(
        root,
        source,
        reference_node,
        reference_byte,
        |_: Node<'_>| session.scope_step(),
    )
}

fn scala_lexical_context_checked(
    root: Node<'_>,
    source: &str,
    reference_node: Node<'_>,
    reference_byte: usize,
    mut inspect: impl FnMut(Node<'_>) -> bool,
) -> Option<(Vec<String>, Vec<StructuredImportScope>)> {
    let package_prefixes =
        scala_package_prefixes_at_checked(root, source, reference_byte, &mut inspect)?;
    let lexical_scopes = scala_lexical_scope_path_checked(reference_node, inspect)?;
    Some((package_prefixes, lexical_scopes))
}

fn scala_call_site_shape(
    ctx: ScalaLookupCtx<'_>,
    token: QueryToken<'_>,
    root: Node<'_>,
    reference: Node<'_>,
) -> Option<ScalaCallSiteShape> {
    let Some(shape) = call_site_shape_for_reference(reference, ctx.source) else {
        // No argument list is written. Where a value is expected the site is a
        // method value: Scala eta-expands the callable the reference names,
        // and the expected function type -- not a written list -- states the
        // arity (#3512). Anywhere else there is no callable site to measure.
        let site = scala_method_value_site(reference)?;
        let arity = site
            .written_arity
            .or_else(|| scala_forward_method_value_arity(ctx, token, root, site.expression));
        return Some(ScalaCallSiteShape::method_value(
            arity.map(ScalaFunctionParameterShape::arity_only),
        ));
    };
    let method_value_arity = applied_expression_for_reference(reference)
        .and_then(|expression| scala_forward_method_value_arity(ctx, token, root, expression));
    Some(shape.with_method_value_arity(method_value_arity))
}

fn scala_forward_method_value_arity(
    ctx: ScalaLookupCtx<'_>,
    token: QueryToken<'_>,
    root: Node<'_>,
    expression: Node<'_>,
) -> Option<usize> {
    let arguments = expression
        .parent()
        .filter(|parent| parent.kind() == "arguments")?;
    let mut arguments_cursor = arguments.walk();
    let parameter_index = arguments
        .named_children(&mut arguments_cursor)
        .filter(|argument| is_semantic_call_argument(*argument))
        .position(|argument| argument == expression)?;
    let call = arguments.parent().filter(|parent| {
        parent.kind() == "call_expression"
            && parent.child_by_field_name("arguments") == Some(arguments)
    })?;
    let mut parameter_list = 0usize;
    let mut function = call.child_by_field_name("function")?;
    while function.kind() == "call_expression" {
        parameter_list += 1;
        function = function.child_by_field_name("function")?;
    }
    if function.kind() == "generic_function" {
        function = function.child_by_field_name("function")?;
    }
    let call_arities = call_arities_for_reference(function, ctx.source)?;
    let methods = scala_forward_method_value_callee_units(ctx, token, root, function);
    let mut resolved = None;
    let actual = ScalaCallSiteShape::ordinary(&call_arities);
    for method in methods {
        let alternatives =
            scala_forward_callable_alternatives(ctx.scala, token, ctx.support, &method);
        let mut method_arity = None;
        for alternative in alternatives.iter().filter(|alternative| {
            scala_callable_alternative_matches(
                alternative.role,
                &alternative.shape,
                alternative.result,
                Some(&actual),
                ScalaCallableSiteRole::Ordinary,
                true,
            )
        }) {
            let arity = alternative
                .parameter_function_shapes
                .get(parameter_list)
                .and_then(|parameters| parameters.get(parameter_index))
                .and_then(Option::as_ref)
                .map(|shape| shape.arity)?;
            if method_arity.is_some_and(|resolved| resolved != arity) {
                return None;
            }
            method_arity = Some(arity);
        }
        let arity = method_arity?;
        if resolved.is_some_and(|resolved| resolved != arity) {
            return None;
        }
        resolved = Some(arity);
    }
    resolved
}

/// The declarations the callee of one method-value site names.
///
/// A written argument's expected type belongs to the callee's parameter
/// (#3512), so the arity this site has to measure sits on a declaration of the
/// callee, not on the reference. The callee spells either a plain name in
/// lexical scope or a member selection whose receiver the ordinary receiver
/// rules already type, so both tiers reuse the helpers the applied member
/// lookup uses rather than reading the callee's spelling as text.
fn scala_forward_method_value_callee_units(
    ctx: ScalaLookupCtx<'_>,
    token: QueryToken<'_>,
    root: Node<'_>,
    function: Node<'_>,
) -> Vec<CodeUnit> {
    match function.kind() {
        "identifier" | "operator_identifier" => {
            let function_name = scala_node_text(function, ctx.source).trim();
            if function_name.is_empty() {
                return Vec::new();
            }
            let mut methods = Vec::new();
            if let Some(method) = resolve_in_enclosing_scopes(
                ctx.analyzer,
                ctx.file,
                function_name,
                function.start_byte(),
                CodeUnit::is_function,
            ) {
                methods.push(method);
            }
            let enclosing_owner =
                scala_enclosing_class(ctx.analyzer, ctx.support, ctx.file, function.start_byte());
            if methods.is_empty()
                && let Some(owner) = enclosing_owner.as_ref()
                && let ScalaExactMemberResolution::Found(candidates) =
                    scala_exact_owner_member_candidate_units(
                        ctx,
                        token,
                        owner,
                        function_name,
                        false,
                    )
            {
                methods.extend(candidates);
            }
            if methods.is_empty() && enclosing_owner.is_none() {
                methods.extend(scala_same_file_root_function_units(ctx, function_name));
            }
            methods.sort();
            methods.dedup();
            methods
        }
        "field_expression" => scala_forward_member_callee_units(ctx, token, root, function),
        _ => Vec::new(),
    }
}

/// The member declarations a `receiver.member` callee names, resolved through
/// the same receiver tiers as an applied member access: exact owners by
/// declaration, name-typed owners by member lookup.
fn scala_forward_member_callee_units(
    ctx: ScalaLookupCtx<'_>,
    token: QueryToken<'_>,
    root: Node<'_>,
    expression: Node<'_>,
) -> Vec<CodeUnit> {
    let (Some(receiver), Some(field)) = (
        expression.child_by_field_name("value"),
        expression.child_by_field_name("field"),
    ) else {
        return Vec::new();
    };
    let member = scala_node_text(field, ctx.source).trim();
    if member.is_empty() {
        return Vec::new();
    }
    let Some((package_prefixes, lexical_scopes)) = scala_lexical_context_at(
        ctx.session,
        root,
        ctx.source,
        expression,
        expression.start_byte(),
    ) else {
        return Vec::new();
    };
    let resolver = ScalaNameResolver::for_file(ctx.scala, token, ctx.support, ctx.file)
        .with_lexical_context(package_prefixes, lexical_scopes, expression.start_byte());
    let (_, owner) = scala_member_receiver_owner(
        ctx,
        token,
        &resolver,
        root,
        receiver,
        expression.start_byte(),
    );
    match owner {
        Some(ScalaReceiverOwner::Exact(owner)) => {
            match scala_exact_owner_member_candidate_units(ctx, token, &owner, member, false) {
                ScalaExactMemberResolution::Found(candidates) => candidates,
                ScalaExactMemberResolution::NoMatch | ScalaExactMemberResolution::Ambiguous(_) => {
                    Vec::new()
                }
            }
        }
        Some(ScalaReceiverOwner::Logical(owner_fqn)) => {
            scala_member_candidate_units(ctx, token, &owner_fqn, member, false)
        }
        None => Vec::new(),
    }
}

fn resolve_scala_type(
    ctx: ScalaLookupCtx<'_>,
    token: QueryToken<'_>,
    resolver: &ScalaNameResolver,
    root: Node<'_>,
    node: Node<'_>,
) -> DefinitionLookupOutcome {
    let text = scala_node_text(node, ctx.source).trim();
    if text.is_empty() {
        return no_definition("no_reference_text", "Scala type reference is blank");
    }
    if !scala_is_type_position(node)
        && scala_lexical_binding_declares_name_before(root, ctx.source, text, node.start_byte())
    {
        return no_definition(
            "local_variable_reference",
            format!("`{text}` is a local Scala value"),
        );
    }
    let type_segments = scala_type_lookup_segments(node, ctx.source);
    if let Some(root_name) = type_segments.first()
        && root_name != text
    {
        let bindings = scala_bindings_before(ctx, token, resolver, root, node.start_byte());
        if bindings.is_shadowed(root_name) {
            return no_definition(
                "local_variable_reference",
                format!("`{root_name}` is a local Scala value"),
            );
        }
    }
    if node.kind() == "projected_type" {
        return scala_projected_type_outcome(ctx, token, resolver, node);
    }
    // Local and inherited definitions precede explicit imports (SLS 2).
    // This ladder only admits type declarations, so an inherited alias cannot
    // capture the imported companion used by a term such as DistF.Single.
    match scala_exact_lexical_type_namespace(ctx, token, resolver, node) {
        ScalaTypeNamespaceResolution::Resolved(declaration) => {
            return candidates_outcome(vec![declaration]);
        }
        ScalaTypeNamespaceResolution::AuthoritativeMiss => {
            return no_definition(
                "local_type_binding",
                format!("`{text}` is a local Scala type binding without a stable indexed identity"),
            );
        }
        ScalaTypeNamespaceResolution::Ambiguous(contenders) => {
            return scala_ambiguous_outcome(
                "ambiguous_scala_type",
                contenders,
                format!("`{text}` resolves to multiple exact Scala type declarations"),
            );
        }
        ScalaTypeNamespaceResolution::NoMatch => {}
    }
    // SCALA_PRECEDENCE_RULES (SLS 2): this compilation unit's package
    // declarations precede imports, just as in the shared owner/type ladders.
    match scala_same_file_type_owner(ctx, &type_segments, scala_type_node_owner_kind(node)) {
        ScalaNameResolution::Resolved(owner) => {
            return candidates_outcome(vec![owner._declaration]);
        }
        ScalaNameResolution::Ambiguous(owners) => {
            return scala_ambiguous_outcome(
                "ambiguous_scala_type",
                scala_owner_declarations(owners),
                format!("`{text}` has multiple same-file Scala type declarations"),
            );
        }
        ScalaNameResolution::MissingExplicitImport | ScalaNameResolution::Unresolved => {}
    }
    if let Some((name, tail)) = type_segments.split_first() {
        let mut imported =
            match scala_value_import_namespace_candidates(ctx, token, resolver, root, name) {
                ScalaExactMemberResolution::Found(imported) => imported,
                ScalaExactMemberResolution::Ambiguous(owners) => {
                    return scala_ambiguous_outcome(
                        "ambiguous_scala_explicit_import",
                        owners,
                        format!("`{name}` has multiple imported Scala owners"),
                    );
                }
                ScalaExactMemberResolution::NoMatch => Vec::new(),
            };
        imported.retain(|unit| {
            scala_unit_matches_owner_kind(ctx.scala, unit, scala_type_node_owner_kind(node))
        });
        if !imported.is_empty() {
            if tail.is_empty() {
                return candidates_outcome(imported);
            }
            match scala_exact_namespace_descendant(
                ctx,
                imported,
                tail,
                scala_type_node_owner_kind(node),
            ) {
                ScalaTypeNamespaceResolution::Resolved(unit) => {
                    return candidates_outcome(vec![unit]);
                }
                ScalaTypeNamespaceResolution::Ambiguous(units) => {
                    return scala_ambiguous_outcome(
                        "ambiguous_scala_type",
                        units,
                        format!("`{text}` has multiple imported type definitions"),
                    );
                }
                ScalaTypeNamespaceResolution::AuthoritativeMiss
                | ScalaTypeNamespaceResolution::NoMatch => {
                    return no_definition(
                        "no_indexed_definition",
                        format!("`{text}` has no indexed member on its imported type"),
                    );
                }
            }
        }
    }
    let local_import = scala_enclosing_type_definition_range(node).and_then(|declaration_range| {
        (!type_segments.is_empty()).then(|| {
            resolver.resolve_explicit_owner_segments_in_range(
                &type_segments,
                scala_type_node_owner_kind(node),
                Some(declaration_range),
            )
        })
    });
    let mut missing_local_import = false;
    match local_import {
        Some(ScalaNameResolution::Resolved(owner)) => {
            return candidates_outcome(vec![owner._declaration]);
        }
        Some(ScalaNameResolution::MissingExplicitImport) => {
            // The higher-precedence lexical type ladder already missed.
            // Defer the boundary until the remaining local-import outcomes
            // have been handled below.
            missing_local_import = true;
        }
        Some(ScalaNameResolution::Ambiguous(_)) => {
            return no_definition(
                "ambiguous_scala_explicit_import",
                format!("Local Scala explicit imports expose multiple `{text}` types"),
            );
        }
        Some(ScalaNameResolution::Unresolved) | None => {}
    }
    if missing_local_import {
        // The lexical namespace and value-import probes above both missed;
        // only now can the explicit import establish an external boundary.
        return boundary_unchecked(
            format!(
                "`{text}` is bound by a local explicit Scala import whose declaration is not indexed in this workspace"
            ),
            UnindexedClaim::external_boundary(text, ClaimSubjectRole::Type),
        );
    }
    if !type_segments.is_empty() {
        match resolver
            .resolve_explicit_owner_segments(&type_segments, scala_type_node_owner_kind(node))
        {
            ScalaNameResolution::Resolved(owner) => {
                return candidates_outcome(vec![owner._declaration]);
            }
            // gated upstream: resolver-verdict arm (workspace check is the resolver's).
            ScalaNameResolution::MissingExplicitImport => {
                return boundary_unchecked(
                    format!(
                        "`{text}` is bound by an explicit Scala import whose declaration is not indexed in this workspace"
                    ),
                    UnindexedClaim::external_boundary(text, ClaimSubjectRole::Type),
                );
            }
            ScalaNameResolution::Ambiguous(_) => {
                return no_definition(
                    "ambiguous_scala_explicit_import",
                    format!("Scala explicit imports expose multiple `{text}` types"),
                );
            }
            ScalaNameResolution::Unresolved => {}
        }
    }
    match scala_exact_exported_qualified_type(ctx, resolver, node) {
        ScalaTypeNamespaceResolution::Resolved(declaration) => {
            return candidates_outcome(vec![declaration]);
        }
        ScalaTypeNamespaceResolution::AuthoritativeMiss => {
            return no_definition(
                "unresolved_scala_export",
                format!(
                    "`{text}` is exported by an indexed Scala owner, but its source type is unavailable"
                ),
            );
        }
        ScalaTypeNamespaceResolution::Ambiguous(contenders) => {
            return scala_ambiguous_outcome(
                "ambiguous_scala_type",
                contenders,
                format!("`{text}` resolves through multiple Scala export targets"),
            );
        }
        ScalaTypeNamespaceResolution::NoMatch => {}
    }
    if let Some(intrinsic) = scala_compiler_intrinsic_type_reference(&type_segments) {
        if type_segments.len() == 1 {
            match resolver.resolve_intrinsic_shadow(intrinsic, ScalaOwnerKind::TypeNamespace) {
                ScalaNameResolution::Resolved(owner) => {
                    return scala_fqn_outcome(ctx.support, &owner.fqn, text);
                }
                // gated upstream: resolver-verdict arm (workspace check is the resolver's).
                ScalaNameResolution::MissingExplicitImport => {
                    return boundary_unchecked(
                        format!(
                            "`{intrinsic}` is bound by an explicit Scala import whose declaration is not indexed in this workspace"
                        ),
                        UnindexedClaim::external_boundary(intrinsic, ClaimSubjectRole::Type),
                    );
                }
                ScalaNameResolution::Ambiguous(owners) => {
                    return scala_ambiguous_outcome(
                        "ambiguous_scala_type",
                        scala_owner_declarations(owners),
                        format!("`{intrinsic}` resolves to multiple higher-precedence Scala types"),
                    );
                }
                ScalaNameResolution::Unresolved => {}
            }
        }
        return no_definition(
            "scala_compiler_intrinsic_type",
            format!(
                "`{intrinsic}` is a compiler-provided Scala lattice type without a physical source declaration"
            ),
        );
    }
    if let Some(fqn) =
        scala_resolve_visible_type_node_after_lexical_miss(ctx, token, resolver, node)
    {
        return scala_type_fqn_outcome(ctx, &fqn, text, scala_type_node_owner_kind(node));
    }
    gated_boundary(
        || {
            !scala_import_boundary_for_name(
                ctx.scala,
                token,
                ctx.support,
                ctx.file,
                scala_simple_name(text),
            )
        },
        format!("`{text}` appears to cross a Scala import boundary not indexed in this workspace"),
        UnindexedClaim::external_boundary(text, ClaimSubjectRole::Type),
        "no_indexed_definition",
        format!("`{text}` did not resolve to an indexed Scala type"),
    )
}

/// The innermost `projected_type` at or above `node` whose selector covers the
/// focus.
///
/// `#` selects a type member of the type on its left, so only a caret on that
/// selector asks for the member; a caret on the owner asks for the owner, the
/// same per-segment reading `scala_focused_qualified_path` gives every other
/// qualified path. `A#B#C` parses as `projected_type(projected_type(A, B), C)`,
/// so a caret on `C` selects the whole projection, a caret on `B` selects the
/// inner `A#B`, and a caret on `A` selects no projection at all.
fn scala_focused_projected_type(
    node: Node<'_>,
    focus_start_byte: usize,
    focus_end_byte: usize,
) -> Option<Node<'_>> {
    let mut current = Some(node);
    while let Some(candidate) = current {
        if candidate.kind() == "projected_type"
            && let Some(selector) = candidate.child_by_field_name("selector")
            && selector.start_byte() <= focus_start_byte
            && focus_end_byte <= selector.end_byte()
        {
            return Some(candidate);
        }
        current = candidate.parent();
    }
    None
}

/// The outcome for a `projected_type` reference `Owner#Member`.
///
/// `#` selects a type member of the type on its left, so the member lookup is
/// #2176's linearized `ProjectTypes::projected_type_member` walk, shared with
/// the inverse scan rather than re-derived here: the first template in the
/// owner's linearization that declares the name binds it, and two
/// declarations at that tier are ambiguous and bind nothing. The owner needs
/// one deliberate step off the ordinary route, because
/// `scala_qualified_type_root` climbs through `projected_type` and so reads
/// `CustomURLZipArchive#Entry` as the two-segment path
/// `CustomURLZipArchive.Entry` -- which is how the forward side used to
/// answer the companion object of the projected owner (#2221). The arm
/// consumes its node either way: a fall-through would look the member up as a
/// bare type name and hand it to an unrelated top-level declaration of the
/// same spelling.
fn scala_projected_type_outcome(
    ctx: ScalaLookupCtx<'_>,
    token: QueryToken<'_>,
    resolver: &ScalaNameResolver,
    node: Node<'_>,
) -> DefinitionLookupOutcome {
    // `A#B#C` parses as `projected_type(projected_type(A, B), C)`, so peel
    // the selectors iteratively: the innermost `type` field is the path owner
    // and the members select outward from it.
    let mut members = Vec::new();
    let mut owner_node = node;
    while owner_node.kind() == "projected_type" {
        let (Some(type_child), Some(selector)) = (
            owner_node.child_by_field_name("type"),
            owner_node.child_by_field_name("selector"),
        ) else {
            break;
        };
        let member = scala_node_text(selector, ctx.source).trim();
        if member.is_empty() {
            break;
        }
        members.push(member.to_string());
        owner_node = type_child;
    }
    members.reverse();
    let text = scala_node_text(node, ctx.source);
    let unresolved_projection = || {
        no_definition(
            "unresolved_scala_type_projection",
            format!("`{text}` did not resolve to an indexed Scala type member"),
        )
    };
    if owner_node.kind() == "projected_type" {
        return unresolved_projection();
    }
    let owner_segments = scala_type_lookup_segments(owner_node, ctx.source);
    if owner_segments.is_empty() || members.is_empty() {
        return unresolved_projection();
    }
    // A lexically nested owner has no package-level binding (scalaz's `trait
    // IterateeTF` inside `trait IterateeTHoist`), so probe the enclosing
    // templates before the ordinary namespace route, exactly like the
    // inverse side's lexical tier.
    let exact_owner = scala_resolve_enclosing_qualified_type(
        ctx,
        resolver,
        owner_node,
        &owner_segments,
        ScalaOwnerKind::TypeNamespace,
    )
    .and_then(|fqn| scala_owner_declaration(ctx, &fqn));
    let project_types = ctx.scala.project_types();
    let projected_member = |mut owner: CodeUnit| {
        for member in &members {
            owner = project_types.projected_type_member(ctx.scala, &owner, member)?;
        }
        Some(owner)
    };
    if let Some(owner) = exact_owner {
        return projected_member(owner).map_or_else(unresolved_projection, |member| {
            candidates_outcome(vec![member])
        });
    }
    match resolver.resolve_owner_segments(&owner_segments, ScalaOwnerKind::TypeNamespace) {
        ScalaNameResolution::Resolved(owner) => projected_member(owner._declaration)
            .map_or_else(unresolved_projection, |member| {
                candidates_outcome(vec![member])
            }),
        ScalaNameResolution::Ambiguous(owners) => {
            let mut contenders = scala_owner_declarations(owners);
            for member in &members {
                let mut selected = Vec::new();
                for owner in contenders {
                    match scala_exact_owner_member_candidate_units(
                        ctx, token, &owner, member, false,
                    ) {
                        ScalaExactMemberResolution::Found(candidates)
                        | ScalaExactMemberResolution::Ambiguous(candidates) => {
                            selected.extend(candidates);
                        }
                        ScalaExactMemberResolution::NoMatch => {}
                    }
                }
                sort_units(&mut selected);
                selected.dedup();
                contenders = selected;
            }
            if contenders.len() < 2 {
                unresolved_projection()
            } else {
                scala_ambiguous_outcome(
                    "ambiguous_scala_type",
                    contenders,
                    format!("`{text}` resolves through multiple physical Scala owners"),
                )
            }
        }
        ScalaNameResolution::MissingExplicitImport | ScalaNameResolution::Unresolved => {
            unresolved_projection()
        }
    }
}

fn scala_enclosing_type_definition_range(node: Node<'_>) -> Option<(usize, usize)> {
    let definition = if template_kind(node.kind()).is_some() {
        node
    } else {
        enclosing_template(node)?
    };
    Some((definition.start_byte(), definition.end_byte()))
}

fn scala_compiler_intrinsic_type_reference(segments: &[String]) -> Option<&str> {
    let name = match segments {
        [name] => name.as_str(),
        [scala, name] if scala == "scala" => name.as_str(),
        [root, scala, name] if root == "_root_" && scala == "scala" => name.as_str(),
        _ => return None,
    };
    matches!(
        name,
        "Any" | "AnyRef" | "Nothing" | "Null" | "Singleton" | "Matchable"
    )
    .then_some(name)
}

/// Resolve a named argument (`Foo(a = 3)`, caret on `a`) to the callee type's
/// member `a` — case-class parameters are members (`Foo.a`).
fn resolve_scala_named_argument(
    ctx: ScalaLookupCtx<'_>,
    token: QueryToken<'_>,
    resolver: &ScalaNameResolver,
    root: Node<'_>,
    owner: Node<'_>,
    name_node: Node<'_>,
) -> DefinitionLookupOutcome {
    let arg_name = scala_node_text(name_node, ctx.source).trim();
    if arg_name.is_empty() {
        return no_definition("no_reference_text", "Scala named argument is blank");
    }
    let declaring_callables = scala_named_argument_call(owner)
        .map(|invocation| match invocation.kind() {
            "call_expression" => resolve_scala_call(ctx, token, resolver, root, invocation),
            "instance_expression" => resolve_scala_constructor(ctx, token, resolver, invocation),
            _ => unreachable!("named arguments have call or constructor owners"),
        })
        .map(|outcome| {
            let mut callables = outcome
                .definitions
                .into_iter()
                .filter(|unit| scala_callable_declares_parameter(ctx, unit, arg_name))
                .collect::<Vec<_>>();
            sort_units(&mut callables);
            callables.dedup();
            callables
        })
        .unwrap_or_default();
    let function = matches!(
        owner.kind(),
        "identifier" | "type_identifier" | "stable_type_identifier" | "generic_type"
    )
    .then_some(owner);
    if let Some(function) = function {
        match scala_exact_lexical_type_namespace(ctx, token, resolver, function) {
            ScalaTypeNamespaceResolution::Resolved(exact_owner) => {
                return match scala_exact_owner_member_candidate_units(
                    ctx,
                    token,
                    &exact_owner,
                    arg_name,
                    false,
                ) {
                    ScalaExactMemberResolution::Found(candidates) => {
                        scala_named_argument_member_or_callable_outcome(
                            ctx,
                            candidates,
                            declaring_callables,
                        )
                    }
                    ScalaExactMemberResolution::Ambiguous(_) => no_definition(
                        "ambiguous_scala_named_argument",
                        format!(
                            "named argument `{arg_name}` has multiple declarations on the exact callee owner"
                        ),
                    ),
                    ScalaExactMemberResolution::NoMatch if !declaring_callables.is_empty() => {
                        candidates_outcome(declaring_callables)
                    }
                    ScalaExactMemberResolution::NoMatch => no_definition(
                        "no_indexed_definition",
                        format!(
                            "named argument `{arg_name}` is not a member of `{}`",
                            exact_owner.fq_name()
                        ),
                    ),
                };
            }
            ScalaTypeNamespaceResolution::Ambiguous(owners) => {
                // The label's target is a member of the callee, so the tied
                // OWNERS are not what the site names. Ask each of them for the
                // label exactly as the resolved arm above asks the one owner it
                // has: the members that answer are the site's real contenders,
                // and a label only one tied owner declares is not ambiguous at
                // all (#2167).
                let contenders = owners
                    .iter()
                    .flat_map(|owner| {
                        match scala_exact_owner_member_candidate_units(
                            ctx, token, owner, arg_name, false,
                        ) {
                            ScalaExactMemberResolution::Found(candidates) => candidates,
                            ScalaExactMemberResolution::Ambiguous(candidates) => candidates,
                            ScalaExactMemberResolution::NoMatch => Vec::new(),
                        }
                    })
                    .collect::<Vec<_>>();
                return scala_ambiguous_outcome(
                    "ambiguous_scala_named_argument_owner",
                    contenders,
                    format!("named argument `{arg_name}` has an ambiguous lexical callee owner"),
                );
            }
            ScalaTypeNamespaceResolution::AuthoritativeMiss => {
                return no_definition(
                    "local_type_binding",
                    format!(
                        "named argument `{arg_name}` has a local callee type without indexed identity"
                    ),
                );
            }
            ScalaTypeNamespaceResolution::NoMatch => {}
        }
    }
    let owner_fqn = function
        .map(|function| scala_node_text(function, ctx.source).trim())
        .filter(|callee| !callee.is_empty())
        .and_then(|callee| resolver.resolve(callee));
    let Some(owner_fqn) = owner_fqn else {
        if !declaring_callables.is_empty() {
            return candidates_outcome(declaring_callables);
        }
        return no_definition(
            "no_indexed_definition",
            format!("named argument `{arg_name}` receiver could not be typed"),
        );
    };
    let candidates = scala_member_candidate_units(ctx, token, &owner_fqn, arg_name, false);
    if candidates.is_empty() {
        if !declaring_callables.is_empty() {
            return candidates_outcome(declaring_callables);
        }
        return no_definition(
            "no_indexed_definition",
            format!("named argument `{arg_name}` is not a member of `{owner_fqn}`"),
        );
    }
    scala_named_argument_member_or_callable_outcome(ctx, candidates, declaring_callables)
}

fn scala_named_argument_member_or_callable_outcome(
    ctx: ScalaLookupCtx<'_>,
    members: Vec<CodeUnit>,
    declaring_callables: Vec<CodeUnit>,
) -> DefinitionLookupOutcome {
    if declaring_callables.is_empty() {
        return candidates_outcome(members);
    }
    let callable_owners = declaring_callables
        .iter()
        .filter_map(|unit| ctx.scala.structural_parent_of(unit))
        .collect::<Vec<_>>();
    let matching = members
        .into_iter()
        .filter(|candidate| {
            ctx.scala
                .structural_parent_of(candidate)
                .is_some_and(|owner| callable_owners.contains(&owner))
        })
        .collect::<Vec<_>>();
    if matching.is_empty() {
        candidates_outcome(declaring_callables)
    } else {
        candidates_outcome(matching)
    }
}

fn scala_named_argument_call(owner: Node<'_>) -> Option<Node<'_>> {
    let mut current = owner;
    while let Some(parent) = current.parent() {
        match parent.kind() {
            "call_expression" | "instance_expression" => return Some(parent),
            "generic_function" | "generic_type" => current = parent,
            _ => return None,
        }
    }
    None
}

fn scala_callable_declares_parameter(
    ctx: ScalaLookupCtx<'_>,
    callable: &CodeUnit,
    label: &str,
) -> bool {
    let metadata = if let Some(session) = ctx.session {
        session.query_limited_rows(|limit| ctx.scala.signature_metadata_limited(callable, limit))
    } else {
        ctx.scala.signature_metadata(callable)
    };
    metadata
        .iter()
        .flat_map(|metadata| metadata.parameters())
        .any(|parameter| parameter.label() == label)
}

fn scala_same_file_root_function_units(ctx: ScalaLookupCtx<'_>, name: &str) -> Vec<CodeUnit> {
    let mut candidates = ctx
        .support
        .fqn(name)
        .into_iter()
        .filter(|unit| unit.is_function() && unit.source() == ctx.file && unit.fq_name() == name)
        .collect::<Vec<_>>();
    sort_units(&mut candidates);
    candidates.dedup();
    candidates
}

fn resolve_scala_call(
    ctx: ScalaLookupCtx<'_>,
    token: QueryToken<'_>,
    resolver: &ScalaNameResolver,
    root: Node<'_>,
    call: Node<'_>,
) -> DefinitionLookupOutcome {
    let Some(function) = call.child_by_field_name("function") else {
        return no_definition("no_function_name", "Scala call expression has no function");
    };
    let Some(function) = scala_direct_application_target(function) else {
        return no_definition(
            SCALA_UNSUPPORTED_CALL_TARGET_SHAPE,
            "Scala direct application chain has no structured terminal callable",
        );
    };
    let call_shape = scala_call_site_shape(ctx, token, root, function);
    match function.kind() {
        "instance_expression" => resolve_scala_constructor(ctx, token, resolver, function),
        "field_expression" => resolve_scala_field(ctx, token, resolver, root, function),
        "identifier" | "type_identifier" => {
            let name = scala_node_text(function, ctx.source).trim();
            if name.is_empty() {
                return no_definition("no_function_name", "Scala call name is blank");
            }
            if scala_lexical_binding_declares_name_before(
                root,
                ctx.source,
                name,
                function.start_byte(),
            ) {
                return no_definition(
                    "local_variable_reference",
                    format!("`{name}` is a local Scala value"),
                );
            }
            if let Some(imported) =
                scala_explicit_local_member_import_outcome(ctx, token, resolver, root, name)
            {
                if imported.definitions.is_empty() {
                    return imported;
                }
                let candidates = scala_filter_callable_units(
                    ctx.scala,
                    imported.definitions,
                    call_shape.as_ref(),
                    ScalaCallableSiteRole::Ordinary,
                );
                return if candidates.is_empty() {
                    no_definition(
                        "no_applicable_scala_callable",
                        format!("`{name}` has no imported member overload matching this call"),
                    )
                } else {
                    candidates_outcome(candidates)
                };
            }
            if let Some(fqn) = resolver.resolve_member(name) {
                let candidates = scala_filter_callable_units(
                    ctx.scala,
                    ctx.support.fqn(&fqn),
                    call_shape.as_ref(),
                    ScalaCallableSiteRole::Ordinary,
                );
                if !candidates.is_empty() {
                    return candidates_outcome(candidates);
                }
            }
            if let Some(unit) = resolve_in_enclosing_scopes(
                ctx.analyzer,
                ctx.file,
                name,
                function.start_byte(),
                |unit| unit.is_function(),
            ) && !ctx
                .scala
                .structural_parent_of(&unit)
                .is_some_and(|owner| owner.is_class())
                && scala_member_unit_applies(
                    ctx.scala,
                    &unit,
                    call_shape.as_ref(),
                    ScalaCallableSiteRole::Ordinary,
                    true,
                )
            {
                return candidates_outcome(vec![unit]);
            }
            let enclosing_owner = if function.kind() == "identifier" {
                scala_enclosing_class(ctx.analyzer, ctx.support, ctx.file, function.start_byte())
            } else {
                None
            };
            if enclosing_owner.is_none() {
                let root_candidates = scala_filter_callable_units(
                    ctx.scala,
                    scala_same_file_root_function_units(ctx, name),
                    call_shape.as_ref(),
                    ScalaCallableSiteRole::Ordinary,
                );
                if !root_candidates.is_empty() {
                    return candidates_outcome(root_candidates);
                }
            }
            // Set when the enclosing owner's supertype closure is not fully
            // indexed here. That is a last-resort answer, never a pre-emption:
            // an unindexed parent cannot hide a target this workspace owns.
            let mut incomplete_hierarchy_owner = None;
            if function.kind() == "identifier"
                && let Some(owner) = enclosing_owner
                && owner.identifier() != name
            {
                match scala_exact_owner_typed_overload_resolution(
                    ctx,
                    token,
                    resolver,
                    call,
                    &owner,
                    name,
                    call_shape.as_ref(),
                ) {
                    ScalaTypedOverloadResolution::Found(candidates) => {
                        return candidates_outcome(candidates);
                    }
                    ScalaTypedOverloadResolution::NoApplicable => {
                        return no_definition(
                            "no_applicable_scala_typed_overload",
                            format!(
                                "`{name}` has no overload applicable to the constructed argument type"
                            ),
                        );
                    }
                    ScalaTypedOverloadResolution::Ambiguous(candidates) => {
                        return candidates_outcome(candidates);
                    }
                    ScalaTypedOverloadResolution::IncompleteHierarchy => {
                        incomplete_hierarchy_owner = Some(owner.clone());
                    }
                    ScalaTypedOverloadResolution::NotNeeded => {}
                }
                match scala_exact_owner_member_candidate_units(ctx, token, &owner, name, false) {
                    ScalaExactMemberResolution::Found(candidates) => {
                        let has_ordinary_member = candidates.iter().any(|unit| {
                            scala_unit_has_callable_role(
                                ctx.scala,
                                unit,
                                ScalaCallableRole::Ordinary,
                            )
                        });
                        let candidates = scala_filter_callable_units(
                            ctx.scala,
                            candidates,
                            call_shape.as_ref(),
                            ScalaCallableSiteRole::Ordinary,
                        );
                        if !candidates.is_empty() {
                            return candidates_outcome(candidates);
                        }
                        if has_ordinary_member {
                            return no_definition(
                                "no_applicable_scala_callable",
                                format!(
                                    "`{name}` has no enclosing member overload matching this call"
                                ),
                            );
                        }
                    }
                    ScalaExactMemberResolution::Ambiguous(contenders) => {
                        return scala_ambiguous_outcome(
                            "ambiguous_scala_enclosing_member",
                            contenders,
                            format!("`{name}` has multiple physical enclosing-owner definitions"),
                        );
                    }
                    ScalaExactMemberResolution::NoMatch => {
                        let mut lexical_owner = ctx.scala.structural_parent_of(&owner);
                        while let Some(candidate_owner) = lexical_owner {
                            lexical_owner = ctx.scala.structural_parent_of(&candidate_owner);
                            if !candidate_owner.is_class() {
                                continue;
                            }
                            match scala_exact_owner_member_candidate_units(
                                ctx,
                                token,
                                &candidate_owner,
                                name,
                                false,
                            ) {
                                ScalaExactMemberResolution::Found(candidates) => {
                                    let has_ordinary_member = candidates.iter().any(|unit| {
                                        scala_unit_has_callable_role(
                                            ctx.scala,
                                            unit,
                                            ScalaCallableRole::Ordinary,
                                        )
                                    });
                                    let candidates = scala_filter_callable_units(
                                        ctx.scala,
                                        candidates,
                                        call_shape.as_ref(),
                                        ScalaCallableSiteRole::Ordinary,
                                    );
                                    if !candidates.is_empty() {
                                        return candidates_outcome(candidates);
                                    }
                                    if has_ordinary_member {
                                        return no_definition(
                                            "no_applicable_scala_callable",
                                            format!(
                                                "`{name}` has no lexically enclosing member overload matching this call"
                                            ),
                                        );
                                    }
                                }
                                ScalaExactMemberResolution::Ambiguous(contenders) => {
                                    return scala_ambiguous_outcome(
                                        "ambiguous_scala_enclosing_member",
                                        contenders,
                                        format!(
                                            "`{name}` has multiple physical lexically enclosing definitions"
                                        ),
                                    );
                                }
                                ScalaExactMemberResolution::NoMatch => {}
                            }
                        }
                        let candidates = scala_filter_callable_units(
                            ctx.scala,
                            scala_source_ancestor_member_units(
                                ctx, token, resolver, function, name,
                            ),
                            call_shape.as_ref(),
                            ScalaCallableSiteRole::Ordinary,
                        );
                        if !candidates.is_empty() {
                            return candidates_outcome(candidates);
                        }
                    }
                }
            }
            match scala_self_type_member_candidate_units(ctx, token, resolver, function, name) {
                ScalaExactMemberResolution::Found(candidates) => {
                    let has_ordinary_member = candidates.iter().any(|unit| {
                        scala_unit_has_callable_role(ctx.scala, unit, ScalaCallableRole::Ordinary)
                    });
                    let candidates = scala_filter_callable_units(
                        ctx.scala,
                        candidates,
                        call_shape.as_ref(),
                        ScalaCallableSiteRole::Ordinary,
                    );
                    if !candidates.is_empty() {
                        return candidates_outcome(candidates);
                    }
                    if has_ordinary_member {
                        return no_definition(
                            "no_applicable_scala_callable",
                            format!("`{name}` has no self-type member overload matching this call"),
                        );
                    }
                }
                ScalaExactMemberResolution::Ambiguous(_) => {
                    return no_definition(
                        "ambiguous_scala_self_type_member",
                        format!("`{name}` has multiple physical self-type member definitions"),
                    );
                }
                ScalaExactMemberResolution::NoMatch => {}
            }
            match resolver.resolve_explicit_singleton(name) {
                ScalaNameResolution::Resolved(owner) => {
                    return scala_apply_or_constructor_outcome(
                        ctx.scala,
                        token,
                        ctx.support,
                        ctx.file,
                        &owner.fqn,
                        name,
                        call_shape.as_ref(),
                    );
                }
                // gated upstream: resolver-verdict arm (workspace check is the resolver's).
                ScalaNameResolution::MissingExplicitImport => {
                    match resolver
                        .resolve_explicit_owner_segments(&[name.to_string()], ScalaOwnerKind::Class)
                    {
                        ScalaNameResolution::Resolved(owner) => {
                            return scala_parser_proven_class_outcome(
                                ctx,
                                &owner,
                                name,
                                call_shape.as_ref(),
                            );
                        }
                        ScalaNameResolution::Ambiguous(owners) => {
                            return scala_ambiguous_outcome(
                                "ambiguous_scala_type",
                                scala_owner_declarations(owners),
                                format!("`{name}` resolves to multiple imported Scala classes"),
                            );
                        }
                        ScalaNameResolution::MissingExplicitImport
                        | ScalaNameResolution::Unresolved => {}
                    }
                    return boundary_unchecked(
                        format!(
                            "`{name}` is bound by an explicit Scala import whose declaration is not indexed in this workspace"
                        ),
                        UnindexedClaim::external_boundary(name, ClaimSubjectRole::Any),
                    );
                }
                ScalaNameResolution::Ambiguous(_) => {
                    return no_definition(
                        "ambiguous_scala_explicit_import",
                        format!("Scala explicit imports expose multiple `{name}` objects"),
                    );
                }
                ScalaNameResolution::Unresolved => {}
            }
            if let Some(imported_member) = scala_wildcard_imported_member_outcome(
                ctx,
                token,
                resolver,
                name,
                call_shape.as_ref(),
            ) {
                return imported_member;
            }
            match resolver.resolve_wildcard_singleton(name) {
                ScalaNameResolution::Resolved(owner) => {
                    return scala_apply_or_constructor_outcome(
                        ctx.scala,
                        token,
                        ctx.support,
                        ctx.file,
                        &owner.fqn,
                        name,
                        call_shape.as_ref(),
                    );
                }
                ScalaNameResolution::Ambiguous(_) => {
                    return no_definition(
                        "ambiguous_scala_wildcard_import",
                        format!("Scala wildcard imports expose multiple `{name}` objects"),
                    );
                }
                ScalaNameResolution::MissingExplicitImport | ScalaNameResolution::Unresolved => {}
            }
            if let Some(owner) =
                scala_resolve_visible_type_declaration(ctx, token, resolver, function)
                && owner.is_class()
                && !ctx.scala.is_type_alias(&owner)
            {
                return scala_exact_type_apply_or_constructor_outcome(
                    ctx,
                    token,
                    &owner,
                    name,
                    call_shape.as_ref(),
                );
            }
            if let Some(owner_fqn) = resolver.resolve_singleton(name).or_else(|| {
                scala_resolve_visible_type_annotation(
                    ctx,
                    token,
                    resolver,
                    name,
                    function.start_byte(),
                )
            }) {
                return scala_apply_or_constructor_outcome(
                    ctx.scala,
                    token,
                    ctx.support,
                    ctx.file,
                    &owner_fqn,
                    name,
                    call_shape.as_ref(),
                );
            }
            if let Some(owner) = incomplete_hierarchy_owner {
                // gated upstream: every workspace tier above has already failed
                // to bind `name`, and the owner's supertype closure is provably
                // not fully indexed, so the declaration can only be outside it.
                return boundary_unchecked(
                    format!(
                        "`{name}` may be declared by a supertype of `{}` that is not indexed in this workspace",
                        owner.fq_name()
                    ),
                    UnindexedClaim::unindexed_owner(name, ClaimSubjectRole::Member),
                );
            }
            gated_boundary(
                || !scala_import_boundary_for_name(ctx.scala, token, ctx.support, ctx.file, name),
                format!(
                    "`{name}` appears to cross a Scala import boundary not indexed in this workspace"
                ),
                UnindexedClaim::external_boundary(name, ClaimSubjectRole::Member),
                "no_indexed_definition",
                format!("`{name}` did not resolve to an indexed Scala callable"),
            )
        }
        _ => no_definition(
            SCALA_UNSUPPORTED_CALL_TARGET_SHAPE,
            format!(
                "Scala `{}` call targets are not resolved by get_definition yet",
                function.kind()
            ),
        ),
    }
}

fn scala_direct_application_target(mut function: Node<'_>) -> Option<Node<'_>> {
    loop {
        function = match function.kind() {
            "call_expression" | "generic_function" => function.child_by_field_name("function")?,
            _ => return Some(function),
        };
    }
}

#[allow(clippy::too_many_arguments)]
fn scala_resolve_member_call_target(
    ctx: ScalaLookupCtx<'_>,
    token: QueryToken<'_>,
    resolver: &ScalaNameResolver,
    root: Node<'_>,
    receiver: Node<'_>,
    member: &str,
    reference_byte: usize,
    call_shape: Option<&ScalaCallSiteShape>,
) -> Option<DefinitionLookupOutcome> {
    if let Some(owner) =
        scala_receiver_type_fqn(ctx, token, resolver, root, receiver, reference_byte)
    {
        let raw_candidates = scala_member_candidate_units(ctx, token, &owner, member, false);
        let candidates = scala_filter_callable_units(
            ctx.scala,
            raw_candidates.clone(),
            call_shape,
            ScalaCallableSiteRole::Ordinary,
        );
        if !candidates.is_empty() {
            return Some(candidates_outcome(candidates));
        }
        if raw_candidates
            .iter()
            .any(|unit| scala_unit_has_callable_role(ctx.scala, unit, ScalaCallableRole::Ordinary))
        {
            return Some(no_definition(
                "no_applicable_scala_callable",
                format!(
                    "`{member}` has an ordinary member tier, but no overload matches this call"
                ),
            ));
        }
        return Some(scala_extension_candidates(
            ctx,
            token,
            resolver,
            member,
            Some(&owner),
            call_shape,
        ));
    }

    let extension_candidates =
        scala_extension_candidate_units(ctx, token, resolver, member, None, call_shape);
    (!extension_candidates.is_empty()).then(|| candidates_outcome(extension_candidates))
}

fn resolve_scala_infix_call(
    ctx: ScalaLookupCtx<'_>,
    token: QueryToken<'_>,
    resolver: &ScalaNameResolver,
    root: Node<'_>,
    call: Node<'_>,
) -> DefinitionLookupOutcome {
    let Some(operator) = call.child_by_field_name("operator") else {
        return no_definition("no_function_name", "Scala infix expression has no operator");
    };
    let name = scala_node_text(operator, ctx.source).trim();
    if name.is_empty() {
        return no_definition("no_function_name", "Scala infix operator is blank");
    }
    if scala_is_compound_infix_call(call) {
        return no_definition(
            SCALA_UNSUPPORTED_RECEIVER,
            format!(
                "compound Scala infix member `{name}` requires precedence-aware receiver reconstruction"
            ),
        );
    }
    let receiver_field = if name.ends_with(':') { "right" } else { "left" };
    let Some(receiver) = call.child_by_field_name(receiver_field) else {
        return no_definition(
            SCALA_UNSUPPORTED_RECEIVER,
            "Scala infix expression has no semantic receiver",
        );
    };
    let call_shape = call_site_shape_for_reference(operator, ctx.source);
    if let Some(outcome) = scala_resolve_member_call_target(
        ctx,
        token,
        resolver,
        root,
        receiver,
        name,
        operator.start_byte(),
        call_shape.as_ref(),
    ) {
        return outcome;
    }
    no_definition(
        SCALA_UNSUPPORTED_RECEIVER,
        format!("receiver for Scala infix member `{name}` is not resolved"),
    )
}

fn scala_is_compound_infix_call(call: Node<'_>) -> bool {
    call.child_by_field_name("left")
        .is_some_and(|left| left.kind() == "infix_expression")
        || call.parent().is_some_and(|parent| {
            parent.kind() == "infix_expression" && parent.child_by_field_name("left") == Some(call)
        })
}

fn resolve_scala_postfix_call(
    ctx: ScalaLookupCtx<'_>,
    token: QueryToken<'_>,
    resolver: &ScalaNameResolver,
    root: Node<'_>,
    call: Node<'_>,
) -> DefinitionLookupOutcome {
    let Some(method) = scala_postfix_method_node(call) else {
        return no_definition("no_function_name", "Scala postfix expression has no method");
    };
    let Some(receiver) = scala_postfix_receiver_node(call, method) else {
        return no_definition(
            SCALA_UNSUPPORTED_RECEIVER,
            "Scala postfix expression has no receiver",
        );
    };
    let name = scala_node_text(method, ctx.source).trim();
    if name.is_empty() {
        return no_definition("no_function_name", "Scala postfix method is blank");
    }
    if let Some(outcome) = scala_resolve_member_call_target(
        ctx,
        token,
        resolver,
        root,
        receiver,
        name,
        method.start_byte(),
        None,
    ) {
        return outcome;
    }
    no_definition(
        SCALA_UNSUPPORTED_RECEIVER,
        format!("receiver for Scala postfix member `{name}` is not resolved"),
    )
}

fn resolve_scala_constructor(
    ctx: ScalaLookupCtx<'_>,
    token: QueryToken<'_>,
    resolver: &ScalaNameResolver,
    constructor: Node<'_>,
) -> DefinitionLookupOutcome {
    let mut cursor = constructor.walk();
    let Some(type_node) = constructor
        .named_children(&mut cursor)
        .find(|child| !matches!(child.kind(), "arguments" | "template_body"))
    else {
        return no_definition(
            "no_indexed_definition",
            "Scala constructor call has no structured type node",
        );
    };
    let Some(exact_owner) = scala_resolve_visible_type_declaration(ctx, token, resolver, type_node)
    else {
        return no_definition(
            "no_indexed_definition",
            "Scala constructor call did not resolve to an indexed type",
        );
    };
    let owner_fqn = exact_owner.fq_name();
    let member = scala_constructor_member_name(&owner_fqn);
    let call_shape = call_site_shape_for_reference(type_node, ctx.source);
    if brokk_bifrost_core::analyzer::common::language_for_target(&exact_owner) == Language::Java {
        return resolve_java_constructor_from_scala(
            ctx,
            exact_owner,
            &owner_fqn,
            &member,
            call_shape.as_ref(),
        );
    }
    let constructor_units = ctx
        .support
        .fqn(&format!("{owner_fqn}.{member}"))
        .into_iter()
        .filter(CodeUnit::is_function)
        .filter(|unit| ctx.scala.structural_parent_of(unit).as_ref() == Some(&exact_owner))
        .filter(|unit| {
            scala_unit_has_callable_role(ctx.scala, unit, ScalaCallableRole::PrimaryConstructor)
                || scala_unit_has_callable_role(
                    ctx.scala,
                    unit,
                    ScalaCallableRole::SecondaryConstructor,
                )
        })
        .collect::<Vec<_>>();
    let candidates = scala_physical_callable_candidates(
        ctx.scala,
        scala_filter_callable_units(
            ctx.scala,
            constructor_units.clone(),
            call_shape.as_ref(),
            ScalaCallableSiteRole::ExplicitConstruction,
        ),
    );
    match candidates {
        ScalaPhysicalCallableCandidates::Unique(candidates) => {
            return candidates_outcome(candidates);
        }
        ScalaPhysicalCallableCandidates::Ambiguous => {
            return no_definition(
                "ambiguous_scala_constructor",
                format!("`{member}` has multiple physical constructor owners"),
            );
        }
        ScalaPhysicalCallableCandidates::NoCandidates => {}
    }
    let owner_alternatives =
        scala_forward_callable_alternatives(ctx.scala, token, ctx.support, &exact_owner);
    let owner_matches = if owner_alternatives.is_empty() {
        scala_callable_alternative_matches(
            ScalaCallableRole::PrimaryConstructor,
            &[ScalaCallableParameterList::explicit(
                brokk_bifrost_core::analyzer::model::CallableArity::exact(0),
            )],
            ScalaDeclaredResult::UNDECLARED,
            call_shape.as_ref(),
            ScalaCallableSiteRole::ExplicitConstruction,
            false,
        )
    } else {
        owner_alternatives.iter().any(|alternative| {
            scala_callable_alternative_matches(
                alternative.role,
                &alternative.shape,
                alternative.result,
                call_shape.as_ref(),
                ScalaCallableSiteRole::ExplicitConstruction,
                false,
            )
        })
    };
    if owner_matches && !constructor_units.iter().any(CodeUnit::is_synthetic) {
        return candidates_outcome(vec![exact_owner]);
    }
    if !constructor_units.is_empty()
        && let Some(call_shape) = call_shape.as_ref()
    {
        let arities = call_shape
            .lists
            .iter()
            .map(|list| list.arity)
            .collect::<Vec<_>>();
        return no_definition(
            "scala_constructor_arity_mismatch",
            format!(
                "Scala constructor `{owner_fqn}` has no indexed overload accepting argument-list arities {arities:?}"
            ),
        );
    }
    no_definition(
        "no_applicable_scala_constructor",
        format!("`{member}` has no indexed primary or secondary constructor matching this call"),
    )
}

fn resolve_java_constructor_from_scala(
    ctx: ScalaLookupCtx<'_>,
    exact_owner: CodeUnit,
    owner_fqn: &str,
    member: &str,
    call_shape: Option<&ScalaCallSiteShape>,
) -> DefinitionLookupOutcome {
    let Some(arity) = call_shape.and_then(|shape| match shape.lists.as_slice() {
        [list] if list.kind == ScalaCallArgumentListKind::Ordinary => Some(list.arity),
        _ => None,
    }) else {
        return no_definition(
            "no_applicable_scala_constructor",
            format!("Java constructor `{owner_fqn}` requires one ordinary argument list"),
        );
    };
    let Some(java) = resolve_analyzer::<JavaAnalyzer>(ctx.analyzer) else {
        return no_definition(
            "no_indexed_definition",
            format!("Java analyzer is unavailable for constructor `{owner_fqn}`"),
        );
    };
    let callable_candidates = ctx
        .support
        .fqn_in_language(&format!("{owner_fqn}.{member}"), Language::Java)
        .into_iter()
        .filter(CodeUnit::is_function)
        .filter(|unit| !unit.is_synthetic())
        .collect::<Vec<_>>();
    let Some(context) = java.constructor_context(&exact_owner, callable_candidates, Some(arity))
    else {
        return diagnostic_outcome(
            DefinitionLookupStatus::Unavailable,
            "unavailable_java_constructor_facts",
            format!("canonical constructor metadata for `{owner_fqn}` is absent or conflicting"),
        );
    };
    let matching = context
        .constructors
        .iter()
        .filter(|unit| {
            // `constructor_context` has already read every direct callable
            // child and returns `None` on any absent or conflicting arity, so
            // this filter cannot turn an unknown arity into a negative proof.
            java_callable_arity(java, unit).is_some_and(|declared| declared.accepts(arity))
        })
        .cloned()
        .collect::<Vec<_>>();
    if !matching.is_empty() {
        return candidates_outcome(matching);
    }
    if context.owner_shape_accepts {
        return candidates_outcome(vec![exact_owner]);
    }
    no_definition(
        "no_applicable_scala_constructor",
        format!("Java constructor `{owner_fqn}` has no indexed overload accepting arity {arity}"),
    )
}

/// The final `.`-joined segment of a Scala-spelled qualified name or import
/// path, trimming a trailing companion-object `$` suffix first (Scala's
/// `Companion` segments carry that suffix as part of their own text, per
/// `SegmentKind::Companion`'s render rule). Scala identifiers never contain a
/// literal `.`, so re-tokenizing with the shared structured splitter and
/// taking the last segment reproduces `rsplit('.').next()`'s terminal-segment
/// split exactly; falls back to the whole (untrimmed) input for a bare name
/// with no dotted tail.
fn scala_terminal_segment(path: &str) -> String {
    let trimmed = path.trim_end_matches('$');
    brokk_bifrost_core::analyzer::symbol_path::parse_symbol_path(Language::Scala, trimmed)
        .pop()
        .unwrap_or_else(|| path.to_string())
}

fn scala_constructor_member_name(owner_fqn: &str) -> String {
    scala_terminal_segment(owner_fqn)
}

fn resolve_scala_field(
    ctx: ScalaLookupCtx<'_>,
    token: QueryToken<'_>,
    resolver: &ScalaNameResolver,
    root: Node<'_>,
    field: Node<'_>,
) -> DefinitionLookupOutcome {
    let Some(field_node) = field.child_by_field_name("field") else {
        return no_definition(
            "no_member_name",
            "Scala field expression has no member name",
        );
    };
    let member = scala_node_text(field_node, ctx.source).trim();
    let call_shape = scala_call_site_shape(ctx, token, root, field_node);
    let Some(receiver) = field.child_by_field_name("value") else {
        return no_definition(
            "no_member_receiver",
            "Scala field expression has no receiver",
        );
    };
    let (bindings, owner) =
        scala_member_receiver_owner(ctx, token, resolver, root, receiver, field.start_byte());
    if let Some(owner) = owner {
        let owner_fqn = owner.fq_name();
        if member == "copy"
            && let Some(case_class) = scala_case_class_owner(ctx, &owner_fqn)
        {
            return candidates_outcome(vec![case_class]);
        }
        if let ScalaReceiverOwner::Exact(exact_owner) = &owner {
            match scala_exact_owner_member_candidate_units(ctx, token, exact_owner, member, false) {
                ScalaExactMemberResolution::Found(candidates) => {
                    let applicable = scala_filter_callable_units(
                        ctx.scala,
                        candidates,
                        call_shape.as_ref(),
                        ScalaCallableSiteRole::Ordinary,
                    );
                    if applicable.is_empty() {
                        let extensions = scala_extension_candidate_units(
                            ctx,
                            token,
                            resolver,
                            member,
                            Some(&owner_fqn),
                            call_shape.as_ref(),
                        );
                        if !extensions.is_empty() {
                            return candidates_outcome(extensions);
                        }
                        return no_definition(
                            "no_applicable_scala_callable",
                            format!(
                                "`{member}` has no member matching this access on `{owner_fqn}`"
                            ),
                        );
                    }
                    return candidates_outcome(applicable);
                }
                ScalaExactMemberResolution::Ambiguous(_) => {
                    return no_definition(
                        "ambiguous_scala_receiver_member",
                        format!(
                            "`{member}` has multiple member definitions in the exact receiver hierarchy of `{owner_fqn}`"
                        ),
                    );
                }
                ScalaExactMemberResolution::NoMatch => {
                    let stable_members =
                        scala_exact_stable_term_member_candidate_units(ctx, exact_owner, member);
                    if !stable_members.is_empty() {
                        return candidates_outcome(stable_members);
                    }
                    let extensions = scala_extension_candidate_units(
                        ctx,
                        token,
                        resolver,
                        member,
                        Some(&owner_fqn),
                        call_shape.as_ref(),
                    );
                    if !extensions.is_empty() {
                        return candidates_outcome(extensions);
                    }
                    return no_definition(
                        SCALA_UNSUPPORTED_RECEIVER,
                        format!(
                            "exact Scala receiver `{owner_fqn}` has no indexed member `{member}`"
                        ),
                    );
                }
            }
        }
        let include_companion = bindings.as_ref().is_some_and(|bindings| {
            scala_receiver_allows_companion_lookup_with_bindings(
                ctx,
                token,
                resolver,
                root,
                receiver,
                field.start_byte(),
                &owner_fqn,
                bindings,
            )
        });
        let candidates = scala_applicable_member_candidate_units(
            ctx,
            token,
            &owner_fqn,
            member,
            include_companion,
            call_shape.as_ref(),
        );
        if !candidates.is_empty() {
            return candidates_outcome(candidates);
        }
        let stable_members = scala_filter_stable_term_member_candidate_units(
            ctx.scala,
            scala_stable_term_member_candidate_units(ctx, token, &owner_fqn, member),
            call_shape.as_ref(),
            ScalaCallableSiteRole::Ordinary,
        );
        if !stable_members.is_empty() {
            return candidates_outcome(stable_members);
        }
        let extensions = scala_extension_candidate_units(
            ctx,
            token,
            resolver,
            member,
            Some(&owner_fqn),
            call_shape.as_ref(),
        );
        if !extensions.is_empty() {
            return candidates_outcome(extensions);
        }
        // A workspace extension method on this owner is a declaration the
        // reference denotes, so it wins above; only when the workspace
        // declares none is the *external* declaration surface the remaining
        // party that can say whether the member exists (#3454).
        if matches!(owner, ScalaReceiverOwner::Logical(_))
            && let Some(outcome) = scala_logical_owner_external_member_outcome(
                ctx, token, field, field_node, &owner_fqn, member,
            )
        {
            return outcome;
        }
        return no_definition(
            SCALA_UNSUPPORTED_RECEIVER,
            format!("receiver for Scala extension member `{member}` is not resolved"),
        );
    }
    let extension_candidates =
        scala_extension_candidate_units(ctx, token, resolver, member, None, call_shape.as_ref());
    if !extension_candidates.is_empty() {
        return candidates_outcome(extension_candidates);
    }
    scala_unresolved_receiver_outcome(
        ctx,
        token,
        root,
        receiver,
        member,
        format!("receiver for Scala member `{member}` is not resolved"),
    )
}

fn scala_case_class_owner(ctx: ScalaLookupCtx<'_>, owner_fqn: &str) -> Option<CodeUnit> {
    scala_unique_exact_class_owner(ctx, owner_fqn, |candidate| {
        ctx.scala.is_case_class_declaration(candidate)
    })
}

/// The canonical external identity a Scala member access publishes when the
/// local inference engine *typed* its receiver but the workspace indexes no
/// member of that type (#3454).
///
/// `resolve_scala_field` reaches this point with a logical owner -- the
/// declared type of a parameter or binding, such as `java.net.URL` for a
/// `URL`-typed parameter -- after its workspace members, stable terms and
/// extensions all answered nothing. The activated external declaration
/// surface is then the only remaining party that can say whether the member
/// exists. It reads only jar-indexed and pack-declared owners, never a
/// workspace declaration, so a member it answers is outside this workspace by
/// construction; a surface that declares nothing keeps the caller's plain
/// unsupported-receiver miss.
///
/// Publishing the surface's own `<owner>.<member>` rather than the receiver
/// *variable* spelling is what both consumers of an unmaterialized external
/// callee read: the call-binding path takes it as the resolved reference text
/// and the trace takes it as the boundary row, so an activated model's
/// `declared_effects` on that exact identity can bind. This is the Scala
/// counterpart of the member half of `java_unresolved_receiver_outcome`; the
/// written-receiver ladder [`scala_external_member_spelling`] keeps its own
/// lexical binding guard, which does not apply here because the type came
/// from the binding's declaration rather than from the receiver's spelling.
fn scala_logical_owner_external_member_outcome(
    ctx: ScalaLookupCtx<'_>,
    token: QueryToken<'_>,
    field: Node<'_>,
    member_node: Node<'_>,
    owner_fqn: &str,
    member: &str,
) -> Option<DefinitionLookupOutcome> {
    let spelling = format!("{owner_fqn}.{member}");
    let declared = ctx.scala.resolve_member_name_with_external(
        token,
        crate::analyzer::jvm::external::ConsumedJvmModels::read(ctx.analyzer),
        ctx.file,
        &spelling,
    );
    let declared = declared?;
    let canonical = declared.fqn().to_string();
    // gated upstream: `resolve_member_name_with_external` answers only
    // jar-indexed and pack-declared owners, and this owner's workspace
    // members, stable terms and extensions already answered nothing above, so
    // the route is external by construction.
    let reference = ResolvedReferenceSite {
        path: ctx.file.to_string(),
        text: canonical.clone(),
        range: node_range(field),
        focus_start_byte: member_node.start_byte(),
        focus_end_byte: member_node.end_byte(),
    };
    Some(
        brokk_bifrost_analysis::analyzer::usages::get_definition::external_member_boundary_outcome(
            canonical.clone(),
            format!(
                "`{canonical}` names a member of a Scala type declared outside the indexed workspace"
            ),
            Some(reference),
        ),
    )
}

/// What a Scala member access reports when its receiver is not a type this
/// workspace indexes (#2287).
///
/// A receiver whose written spelling resolves to an *external* type, on which
/// the shared JVM external declaration surface declares `member`, is a
/// reference the workspace cannot index rather than one nothing declares. That
/// is the import boundary the resolver actually crossed, and reporting it is
/// what lets the trace name the external declaration the reference landed on.
/// This is the same seam `java_unresolved_receiver_outcome` uses, through the
/// same [`gated_boundary`] and the same member surface; only the owner ladder
/// is Scala's.
///
/// Anything else keeps the plain unresolved-receiver miss, so a receiver of
/// unknown type and a member no surface declares are both unchanged.
fn scala_unresolved_receiver_outcome(
    ctx: ScalaLookupCtx<'_>,
    token: QueryToken<'_>,
    root: Node<'_>,
    receiver: Node<'_>,
    member: &str,
    unresolved_message: String,
) -> DefinitionLookupOutcome {
    let declared = scala_external_member_spelling(ctx, token, root, receiver, member);
    let (boundary_message, claim) = match &declared {
        Some(spelling) => (
            format!(
                "`{spelling}` appears to cross a Scala import boundary not indexed in this workspace"
            ),
            UnindexedClaim::external_boundary(spelling.clone(), ClaimSubjectRole::Member),
        ),
        None => (
            format!(
                "`{member}` appears to cross a Scala import boundary not indexed in this workspace"
            ),
            UnindexedClaim::external_boundary(member, ClaimSubjectRole::Member),
        ),
    };
    gated_boundary(
        || declared.is_none(),
        boundary_message,
        claim,
        SCALA_UNSUPPORTED_RECEIVER,
        unresolved_message,
    )
}

/// The written `Owner.member` name a Scala member access spells, but only when
/// the shared JVM external declaration surface declares that member on the
/// owner that name reaches.
///
/// Only a *name path* may be re-read as a type spelling. A receiver that is a
/// call, a literal, `this`, or any other value expression names no type, and a
/// bare name a `val`, `var`, or pattern binds is a value even when it happens
/// to share a short name with a dependency type -- so both answer nothing here
/// and leave the reference exactly as unresolved as it was.
fn scala_external_member_spelling(
    ctx: ScalaLookupCtx<'_>,
    token: QueryToken<'_>,
    root: Node<'_>,
    receiver: Node<'_>,
    member: &str,
) -> Option<String> {
    if member.is_empty() {
        return None;
    }
    let segments = scala_receiver_name_segments(receiver, ctx.source)?;
    let head = *segments.first()?;
    if scala_lexical_binding_declares_name_before(root, ctx.source, head, receiver.start_byte()) {
        return None;
    }
    if !ctx.scope_step() {
        return None;
    }
    let spelling = format!("{}.{member}", segments.join("."));
    ctx.scala
        .resolve_member_name_with_external(
            token,
            crate::analyzer::jvm::external::ConsumedJvmModels::read(ctx.analyzer),
            ctx.file,
            &spelling,
        )
        .map(|_| spelling)
}

/// How many segments of a written receiver name path are read.
///
/// A receiver spelled as a dotted name is short in practice; a cap keeps a
/// pathological or recovery-shaped tree from turning one request into an
/// unbounded walk, exactly as the receiver-typing walks are capped.
const MAX_SCALA_RECEIVER_PATH_SEGMENTS: usize = 8;

/// The dotted name a Scala receiver expression spells, segment by segment:
/// `["Collections"]`, or `["java", "util", "Collections"]` for a written
/// qualified name. Anything that is not a plain name path answers nothing.
fn scala_receiver_name_segments<'a>(receiver: Node<'_>, source: &'a str) -> Option<Vec<&'a str>> {
    let mut trailing: Vec<&'a str> = Vec::new();
    let mut current = receiver;
    for _ in 0..=MAX_SCALA_RECEIVER_PATH_SEGMENTS {
        match current.kind() {
            "identifier" | "type_identifier" => {
                trailing.push(scala_node_text(current, source).trim());
                trailing.reverse();
                return Some(trailing);
            }
            "field_expression" => {
                let field = current.child_by_field_name("field")?;
                trailing.push(scala_node_text(field, source).trim());
                current = current.child_by_field_name("value")?;
            }
            // A `stable_identifier` is already a whole name path and nests no
            // further, so its own segments are the head of the answer.
            "stable_identifier" | "stable_type_identifier" => {
                let mut cursor = current.walk();
                let mut leading = Vec::new();
                for child in current.named_children(&mut cursor) {
                    if !matches!(child.kind(), "identifier" | "type_identifier") {
                        return None;
                    }
                    leading.push(scala_node_text(child, source).trim());
                }
                if leading.is_empty() {
                    return None;
                }
                trailing.reverse();
                leading.extend(trailing);
                return Some(leading);
            }
            _ => return None,
        }
    }
    None
}

#[allow(clippy::too_many_arguments)]
fn scala_receiver_allows_companion_lookup_with_bindings(
    ctx: ScalaLookupCtx<'_>,
    token: QueryToken<'_>,
    resolver: &ScalaNameResolver,
    root: Node<'_>,
    receiver: Node<'_>,
    cutoff_start: usize,
    owner_fqn: &str,
    bindings: &LocalInferenceEngine<ScalaLocalBinding>,
) -> bool {
    if !matches!(receiver.kind(), "identifier" | "type_identifier") {
        return false;
    }
    let name = scala_node_text(receiver, ctx.source).trim();
    if name == "this" {
        return false;
    }
    if precise_scala_binding(bindings, name).is_some()
        || bindings.is_shadowed(name)
        || scala_lexical_binding_declares_name_before(root, ctx.source, name, cutoff_start)
        || scala_enclosing_class_parameter_type(ctx, token, receiver, name, resolver).is_some()
    {
        return false;
    }
    resolver
        .resolve(name)
        .is_some_and(|resolved| resolved == owner_fqn)
}

fn resolve_scala_stable_identifier(
    ctx: ScalaLookupCtx<'_>,
    token: QueryToken<'_>,
    resolver: &ScalaNameResolver,
    root: Node<'_>,
    identifier: Node<'_>,
) -> DefinitionLookupOutcome {
    let segments = scala_type_lookup_segments(identifier, ctx.source);
    let Some((member, owner_segments)) = segments.split_last() else {
        return resolve_scala_type(ctx, token, resolver, root, identifier);
    };
    if owner_segments.is_empty() {
        return resolve_scala_type(ctx, token, resolver, root, identifier);
    }
    if member.is_empty() || owner_segments.iter().any(String::is_empty) {
        return no_definition("no_reference_text", "Scala stable identifier is blank");
    }
    let text = scala_node_text(identifier, ctx.source).trim();
    let root_name = owner_segments.first().expect("non-empty stable owner path");
    let bindings = scala_bindings_before(ctx, token, resolver, root, identifier.start_byte());
    let bound_owner = precise_scala_binding(&bindings, root_name).and_then(|binding| {
        binding
            .receiver_declaration
            .and_then(|owner| {
                scala_exact_nested_singleton_owner(ctx, &owner, &owner_segments[1..])
                    .map(ScalaReceiverOwner::Exact)
            })
            .or_else(|| {
                binding.receiver_type.and_then(|owner| {
                    scala_resolve_stable_owner_tail(ctx.support, owner, &owner_segments[1..])
                        .map(ScalaReceiverOwner::Logical)
                })
            })
    });
    let owner = bound_owner
        .or_else(|| {
            scala_enclosing_class_parameter_type(ctx, token, identifier, root_name, resolver)
                .and_then(|owner| {
                    scala_resolve_stable_owner_tail(ctx.support, owner, &owner_segments[1..])
                        .map(ScalaReceiverOwner::Logical)
                })
        })
        .or_else(|| {
            if bindings.is_shadowed(root_name) {
                return None;
            }
            if owner_segments.len() == 1 {
                return scala_resolve_visible_term_owner(
                    ctx, token, resolver, root, identifier, root_name,
                )
                .map(ScalaReceiverOwner::Logical);
            }
            scala_resolve_enclosing_qualified_type(
                ctx,
                resolver,
                identifier,
                owner_segments,
                ScalaOwnerKind::SingletonObject,
            )
            .map(ScalaReceiverOwner::Logical)
            .or_else(|| {
                match resolver
                    .resolve_owner_segments(owner_segments, ScalaOwnerKind::SingletonObject)
                {
                    ScalaNameResolution::Resolved(owner) => {
                        Some(ScalaReceiverOwner::Exact(owner._declaration))
                    }
                    ScalaNameResolution::MissingExplicitImport
                    | ScalaNameResolution::Ambiguous(_)
                    | ScalaNameResolution::Unresolved => None,
                }
            })
        });
    if let Some(owner) = owner {
        let owner_fqn = owner.fq_name();
        if let ScalaReceiverOwner::Exact(exact_owner) = &owner {
            if !scala_is_type_position(identifier) {
                let stable_members =
                    scala_exact_stable_term_member_candidate_units(ctx, exact_owner, member);
                if !stable_members.is_empty() {
                    return candidates_outcome(stable_members);
                }
            }
            return match scala_exact_owner_member_candidate_units(
                ctx,
                token,
                exact_owner,
                member,
                false,
            ) {
                ScalaExactMemberResolution::Found(candidates) => candidates_outcome(candidates),
                ScalaExactMemberResolution::Ambiguous(_) => no_definition(
                    "ambiguous_scala_receiver_member",
                    format!(
                        "`{member}` has multiple member definitions in the exact receiver hierarchy of `{owner_fqn}`"
                    ),
                ),
                ScalaExactMemberResolution::NoMatch => {
                    scala_member_not_found(ctx, &owner_fqn, member)
                }
            };
        }
        let candidates = scala_stable_term_member_candidate_units(ctx, token, &owner_fqn, member);
        if !candidates.is_empty() {
            return candidates_outcome(candidates);
        }
        return scala_member_not_found(ctx, &owner_fqn, member);
    }
    gated_boundary(
        || !scala_import_boundary_for_name(ctx.scala, token, ctx.support, ctx.file, root_name),
        format!(
            "`{root_name}` appears to cross a Scala import boundary not indexed in this workspace"
        ),
        UnindexedClaim::external_boundary(root_name, ClaimSubjectRole::Any),
        "no_indexed_definition",
        format!("`{text}` did not resolve to an indexed Scala definition"),
    )
}

fn scala_resolve_stable_owner_tail(
    support: &dyn BoundedDefinitionLookup,
    mut owner: String,
    tail: &[String],
) -> Option<String> {
    for segment in tail {
        let nested = format!("{owner}.{segment}$");
        if !support
            .fqn(&nested)
            .into_iter()
            .any(|unit| unit.is_class() && unit.fq_name() == nested)
        {
            return None;
        }
        owner = nested;
    }
    Some(owner)
}

fn scala_stable_term_member_candidate_units(
    ctx: ScalaLookupCtx<'_>,
    token: QueryToken<'_>,
    owner_fqn: &str,
    member: &str,
) -> Vec<CodeUnit> {
    let candidates =
        scala_stable_term_member_candidate_units_without_ancestors(ctx.support, owner_fqn, member);
    if !candidates.is_empty() {
        return candidates;
    }
    scala_nearest_ancestor_member_candidates(
        ctx.scala,
        ctx.support,
        token,
        owner_fqn,
        member,
        None,
        |owner_fqn, member| {
            scala_stable_term_member_candidate_units_without_ancestors(
                ctx.support,
                owner_fqn,
                member,
            )
        },
    )
}

/// Stable singleton terminals for an exact receiver must remain in the
/// receiver's physical declaration tree. A logical FQN lookup here can match
/// an identically named sibling source after exact member resolution has
/// already established that this receiver has no such member.
fn scala_exact_stable_term_member_candidate_units(
    ctx: ScalaLookupCtx<'_>,
    owner: &CodeUnit,
    member: &str,
) -> Vec<CodeUnit> {
    let singleton_fqn = format!("{}.{}$", owner.fq_name(), member);
    let mut candidates = scala_exact_structural_candidates_for_owner(
        ctx.scala,
        ctx.support,
        owner,
        &singleton_fqn,
        |candidate| candidate.is_class() && candidate.source() == owner.source(),
    );
    sort_units(&mut candidates);
    candidates.dedup();
    candidates
}

/// Stable-term fallback is also used for ordinary members when the receiver
/// is only known by logical FQN. Keep singleton terminals and fields available
/// as stable values, but do not let a function bypass the call-shape filtering
/// that rejected it in ordinary member lookup.
fn scala_filter_stable_term_member_candidate_units(
    scala: &ScalaAnalyzer,
    candidates: Vec<CodeUnit>,
    call_shape: Option<&ScalaCallSiteShape>,
    site_role: ScalaCallableSiteRole,
) -> Vec<CodeUnit> {
    let mut stable = candidates
        .iter()
        .filter(|candidate| !candidate.is_function())
        .cloned()
        .collect::<Vec<_>>();
    stable.extend(scala_filter_callable_units(
        scala,
        candidates
            .into_iter()
            .filter(CodeUnit::is_function)
            .collect(),
        call_shape,
        site_role,
    ));
    sort_units(&mut stable);
    stable.dedup();
    stable
}

fn scala_stable_term_member_candidate_units_without_ancestors(
    support: &dyn BoundedDefinitionLookup,
    owner_fqn: &str,
    member: &str,
) -> Vec<CodeUnit> {
    let singleton_fqn = format!("{owner_fqn}.{member}$");
    let mut candidates = support
        .fqn(&singleton_fqn)
        .into_iter()
        .filter(|unit| unit.is_class() && unit.fq_name() == singleton_fqn)
        .collect::<Vec<_>>();
    if candidates.is_empty() {
        candidates = scala_direct_member_candidate_units(support, owner_fqn, member)
            .into_iter()
            .filter(|unit| unit.is_field() || unit.is_function())
            .collect();
    }
    sort_units(&mut candidates);
    candidates.dedup();
    candidates
}

fn scala_member_candidate_units(
    ctx: ScalaLookupCtx<'_>,
    token: QueryToken<'_>,
    owner_fqn: &str,
    member: &str,
    include_companion: bool,
) -> Vec<CodeUnit> {
    // A logical owner is a name, so the walk's routes can only start where that
    // name resolves to exactly one declaration. Where it does not, the walk
    // still answers and the candidates stay unattributed.
    let mut member_trace = trace::recording()
        .then(|| scala_owner_declaration(ctx, owner_fqn))
        .flatten()
        .map(ScalaMemberTrace::rooted_at);

    let candidates = scala_direct_member_candidate_units(ctx.support, owner_fqn, member);
    if !candidates.is_empty() {
        if let Some(state) = member_trace.as_mut() {
            let base = state.base.clone();
            state.record_found(ctx.scala, &candidates, &base, 0);
            state.stage_selection(&candidates);
        }
        return candidates;
    }

    let inherited =
        scala_ancestor_member_candidate_units(ctx, token, owner_fqn, member, member_trace.as_mut());
    if !inherited.is_empty() {
        if let Some(state) = member_trace.as_ref() {
            state.stage_selection(&inherited);
        }
        return inherited;
    }

    if include_companion && !owner_fqn.ends_with('$') {
        let companion_fqn = format!("{owner_fqn}$");
        let companion_members =
            scala_direct_member_candidate_units(ctx.support, &companion_fqn, member);
        if let Some(state) = member_trace.as_mut()
            && !companion_members.is_empty()
            && let Some(companion) = scala_owner_declaration(ctx, &companion_fqn)
        {
            let base = state.base.clone();
            state.record_companion(&base, &companion);
            state.record_found(ctx.scala, &companion_members, &companion, 0);
            state.stage_selection(&companion_members);
        }
        return companion_members;
    }

    Vec::new()
}

/// Outcome of an exact Scala member lookup against one owner tier.
///
/// `Ambiguous` carries the declarations the tier could not choose between
/// (#2167), on the same rule as [`ScalaTypeNamespaceResolution::Ambiguous`]:
/// the list holds declarations of the NAME the caller asked for, so a caller
/// can answer with them. It is empty when the tie belongs to an intermediate
/// level -- an owner, a companion or a supertype whose own name is ambiguous --
/// because no declaration of the asked-for name was ever in hand there.
enum ScalaExactMemberResolution {
    Found(Vec<CodeUnit>),
    NoMatch,
    Ambiguous(Vec<CodeUnit>),
}

enum ScalaTypedOverloadResolution {
    NotNeeded,
    Found(Vec<CodeUnit>),
    NoApplicable,
    /// Overload selection ran over two or more visible declarations and could
    /// not choose. The contenders travel with the verdict: the caller answers
    /// with them, never with an empty ambiguity.
    Ambiguous(Vec<CodeUnit>),
    /// The enclosing owner has a supertype this workspace cannot resolve to a
    /// single indexed declaration, and no visible level declared the member.
    /// The declaration may live in the part of the hierarchy that is missing,
    /// so the answer is a boundary - but only once every other tier has failed,
    /// because an unindexed parent never hides a target the workspace does own.
    IncompleteHierarchy,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ScalaTypedCandidateMatch {
    Match,
    Mismatch,
    Unknown,
}

fn scala_explicit_local_member_import_outcome(
    ctx: ScalaLookupCtx<'_>,
    token: QueryToken<'_>,
    resolver: &ScalaNameResolver<'_>,
    root: Node<'_>,
    visible_name: &str,
) -> Option<DefinitionLookupOutcome> {
    let imports = resolver
        .visible_imports()
        .filter(|import| !import.is_wildcard)
        .filter(|import| import.local_name() == Some(visible_name))
        .collect::<Vec<_>>();
    if imports.is_empty() {
        return None;
    }
    let mut matched_local_import = false;
    let mut candidates = Vec::new();
    for import in imports {
        let Some(path) = import.path.as_ref() else {
            continue;
        };
        let Some((member, _)) = path.segments.split_last() else {
            continue;
        };
        let owner = match scala_import_value_owner(ctx, token, resolver, root, path) {
            ScalaTypeNamespaceResolution::Resolved(owner) => owner,
            ScalaTypeNamespaceResolution::Ambiguous(owners) => {
                return Some(scala_ambiguous_outcome(
                    "ambiguous_scala_local_import_owner",
                    owners,
                    format!("imported `{visible_name}` has multiple bound owner definitions"),
                ));
            }
            ScalaTypeNamespaceResolution::AuthoritativeMiss => {
                matched_local_import = true;
                continue;
            }
            ScalaTypeNamespaceResolution::NoMatch => continue,
        };
        matched_local_import = true;
        match scala_exact_owner_member_candidate_units(ctx, token, &owner, member, false) {
            ScalaExactMemberResolution::Found(found) => candidates.extend(found),
            ScalaExactMemberResolution::Ambiguous(_) => {
                return Some(no_definition(
                    "ambiguous_scala_local_import_member",
                    format!("imported local member `{visible_name}` has multiple definitions"),
                ));
            }
            ScalaExactMemberResolution::NoMatch => {}
        }
    }
    sort_units(&mut candidates);
    candidates.dedup();
    if !candidates.is_empty() {
        Some(candidates_outcome(candidates))
    } else if matched_local_import {
        // gated upstream: reached only after exact-member resolution against the
        // matched local import found no indexed candidate.
        Some(boundary_unchecked(
            format!(
                "`{visible_name}` is imported from a local Scala value whose exact member is unavailable"
            ),
            UnindexedClaim::external_boundary(visible_name, ClaimSubjectRole::Member),
        ))
    } else {
        None
    }
}

fn scala_exact_owner_typed_overload_resolution(
    ctx: ScalaLookupCtx<'_>,
    token: QueryToken<'_>,
    resolver: &ScalaNameResolver<'_>,
    call: Node<'_>,
    owner: &CodeUnit,
    member: &str,
    call_shape: Option<&ScalaCallSiteShape>,
) -> ScalaTypedOverloadResolution {
    let Some(call_shape) = call_shape else {
        return ScalaTypedOverloadResolution::NotNeeded;
    };
    if call_shape.lists.len() != 1
        || call_shape.lists[0].kind != ScalaCallArgumentListKind::Ordinary
    {
        return ScalaTypedOverloadResolution::NotNeeded;
    }

    // An ancestor the workspace cannot walk carries no information about the
    // overloads it CAN see, so neither an unindexed nor a multiply declared
    // supertype ends this walk. Collect the levels that do resolve, so the
    // `callable_count < 2` guard below sees the real candidates and the
    // ordinary fallback chain still gets its turn.
    let mut levels = Vec::new();
    let mut level = vec![owner.clone()];
    let mut seen = HashSet::default();
    let mut unindexed_supertype = false;
    let mut carried_candidates = Vec::new();
    while !level.is_empty() || !carried_candidates.is_empty() {
        let mut candidates = std::mem::take(&mut carried_candidates);
        let mut next = Vec::new();
        for current in level {
            if !seen.insert(current.clone()) {
                continue;
            }
            candidates.extend(scala_filter_callable_units(
                ctx.scala,
                scala_direct_member_candidate_units_for_owner(ctx, &current, member),
                Some(call_shape),
                ScalaCallableSiteRole::Ordinary,
            ));
            match ctx.direct_ancestors_for_owner(token, &current) {
                ScalaDirectAncestorResolution::Resolved(ancestors) => {
                    next.extend(ancestors);
                }
                ScalaDirectAncestorResolution::Incomplete(ancestors) => {
                    next.extend(ancestors);
                    unindexed_supertype = true;
                }
                // A multiply declared supertype is not a boundary: the
                // workspace holds those declarations, and the chain below
                // reports the conflict where it can name it. The tier's other
                // supertypes are unaffected by the tie and keep their place in
                // the walk (#2229); an unnamed tie contributes nothing, exactly
                // as an empty contender list did before.
                ScalaDirectAncestorResolution::Ambiguous { resolved, tied } => {
                    next.extend(resolved);
                    let tied = match tied {
                        ScalaTiedSupertypes::Named(tied) => tied,
                        ScalaTiedSupertypes::Unnamed => Vec::new(),
                    };
                    carried_candidates.extend(scala_filter_callable_units(
                        ctx.scala,
                        scala_tied_owner_member_candidates(ctx, &tied, member),
                        Some(call_shape),
                        ScalaCallableSiteRole::Ordinary,
                    ));
                }
            }
        }
        sort_units(&mut candidates);
        candidates.dedup();
        levels.push(candidates);
        level = next;
    }

    let callable_count = levels.iter().map(Vec::len).sum::<usize>();
    if callable_count < 2 {
        // Fewer than two visible overloads is not an overload problem. A walk
        // that saw nothing at all and could not see the whole hierarchy is a
        // separate, honest answer the caller only uses as a last resort.
        return if callable_count == 0 && unindexed_supertype {
            ScalaTypedOverloadResolution::IncompleteHierarchy
        } else {
            ScalaTypedOverloadResolution::NotNeeded
        };
    }
    // Every remaining verdict carries the overloads it could not choose between.
    // An answer that lists nothing gives a caller nothing to act on (#1811),
    // and these candidates are proven declarations of the called name.
    let Some(arguments) = scala_exact_constructed_call_arguments(ctx, token, resolver, call) else {
        return ScalaTypedOverloadResolution::Ambiguous(levels.concat());
    };

    for candidates in levels {
        let mut matching = Vec::new();
        let mut unknown = false;
        for candidate in &candidates {
            match scala_callable_matches_constructed_arguments(
                ctx, token, candidate, call_shape, &arguments,
            ) {
                ScalaTypedCandidateMatch::Match => matching.push(candidate.clone()),
                ScalaTypedCandidateMatch::Mismatch => {}
                ScalaTypedCandidateMatch::Unknown => unknown = true,
            }
        }
        if unknown {
            return ScalaTypedOverloadResolution::Ambiguous(candidates);
        }
        sort_units(&mut matching);
        matching.dedup();
        if !matching.is_empty() {
            let physical_owners = matching
                .iter()
                .filter_map(|unit| ctx.scala.structural_parent_of(unit))
                .collect::<HashSet<_>>();
            return if physical_owners.len() == 1 {
                ScalaTypedOverloadResolution::Found(matching)
            } else {
                ScalaTypedOverloadResolution::Ambiguous(matching)
            };
        }
    }
    ScalaTypedOverloadResolution::NoApplicable
}

enum ScalaExactArgument {
    Constructed(CodeUnit),
    Builtin(&'static str),
}

fn scala_exact_constructed_call_arguments(
    ctx: ScalaLookupCtx<'_>,
    token: QueryToken<'_>,
    resolver: &ScalaNameResolver<'_>,
    call: Node<'_>,
) -> Option<Vec<ScalaExactArgument>> {
    let arguments = call.child_by_field_name("arguments")?;
    let mut cursor = arguments.walk();
    arguments
        .named_children(&mut cursor)
        .map(|argument| scala_exact_constructed_argument(ctx, token, resolver, argument))
        .collect()
}

fn scala_exact_constructed_argument(
    ctx: ScalaLookupCtx<'_>,
    token: QueryToken<'_>,
    resolver: &ScalaNameResolver<'_>,
    node: Node<'_>,
) -> Option<ScalaExactArgument> {
    if let Some(builtin) = scala_exact_literal_argument_type(node, ctx.source) {
        return Some(ScalaExactArgument::Builtin(builtin));
    }
    let instance = if node.kind() == "instance_expression" {
        node
    } else if node.kind() == "call_expression" {
        node.child_by_field_name("function")
            .filter(|function| function.kind() == "instance_expression")?
    } else {
        return None;
    };
    let type_node = scala_constructed_type_child(instance)?;
    scala_resolve_visible_type_declaration(ctx, token, resolver, type_node)
        .filter(|declaration| declaration.is_class() && !ctx.scala.is_type_alias(declaration))
        .map(ScalaExactArgument::Constructed)
}

fn scala_constructed_type_child(node: Node<'_>) -> Option<Node<'_>> {
    let mut cursor = node.walk();
    node.named_children(&mut cursor).find(|child| {
        matches!(
            child.kind(),
            "type_identifier"
                | "stable_type_identifier"
                | "generic_type"
                | "applied_constructor_type"
                | "projected_type"
                | "singleton_type"
                | "annotated_type"
        )
    })
}

fn scala_callable_matches_constructed_arguments(
    ctx: ScalaLookupCtx<'_>,
    token: QueryToken<'_>,
    candidate: &CodeUnit,
    call_shape: &ScalaCallSiteShape,
    arguments: &[ScalaExactArgument],
) -> ScalaTypedCandidateMatch {
    scala_callable_matches_exact_arguments(
        ctx.scala,
        token,
        ctx.support,
        Some(ctx),
        candidate,
        call_shape,
        arguments,
    )
}

fn scala_callable_matches_exact_arguments(
    scala: &ScalaAnalyzer,
    token: QueryToken<'_>,
    support: &dyn BoundedDefinitionLookup,
    ctx: Option<ScalaLookupCtx<'_>>,
    candidate: &CodeUnit,
    call_shape: &ScalaCallSiteShape,
    arguments: &[ScalaExactArgument],
) -> ScalaTypedCandidateMatch {
    let alternatives = scala_forward_callable_alternatives(scala, token, support, candidate);
    if alternatives.is_empty() {
        return ScalaTypedCandidateMatch::Unknown;
    }
    let mut saw_unknown = false;
    for alternative in alternatives.iter().filter(|alternative| {
        scala_callable_alternative_is_candidate(
            alternative.role,
            &alternative.shape,
            alternative.result,
            call_shape,
            ScalaCallableSiteRole::Ordinary,
        )
    }) {
        let Some(parameter_list_index) = alternative
            .shape
            .iter()
            .position(|list| list.kind == ScalaParameterListKind::Explicit)
        else {
            saw_unknown = true;
            continue;
        };
        let Some(parameter_types) = alternative.parameter_types.get(parameter_list_index) else {
            saw_unknown = true;
            continue;
        };
        let arity = alternative.shape[parameter_list_index].arity;
        if !arity.accepts(arguments.len()) {
            continue;
        }
        let mut alternative_matches = true;
        for (index, actual) in arguments.iter().enumerate() {
            let parameter_index = if index < parameter_types.len() {
                index
            } else if arity.is_repeated() {
                parameter_types.len().saturating_sub(1)
            } else {
                alternative_matches = false;
                break;
            };
            let Some(expected) = parameter_types
                .get(parameter_index)
                .and_then(Option::as_ref)
            else {
                saw_unknown = true;
                alternative_matches = false;
                break;
            };
            let relation = match (expected, actual) {
                (
                    ScalaParameterTypeIdentity::Builtin(expected),
                    ScalaExactArgument::Builtin(actual),
                ) => scala_builtin_argument_relation(actual, expected),
                (ScalaParameterTypeIdentity::Builtin(_), ScalaExactArgument::Constructed(_))
                | (ScalaParameterTypeIdentity::Declaration(_), ScalaExactArgument::Builtin(_)) => {
                    ScalaTypedCandidateMatch::Mismatch
                }
                (
                    ScalaParameterTypeIdentity::Declaration(expected),
                    ScalaExactArgument::Constructed(actual),
                ) => ctx.map_or(ScalaTypedCandidateMatch::Unknown, |ctx| {
                    scala_exact_subtype_relation(ctx, token, actual, expected)
                }),
                (
                    ScalaParameterTypeIdentity::Logical(_)
                    | ScalaParameterTypeIdentity::LogicalCandidates(_)
                    | ScalaParameterTypeIdentity::TypeParameter(_)
                    | ScalaParameterTypeIdentity::Unresolved(_),
                    _,
                ) => ScalaTypedCandidateMatch::Unknown,
            };
            match relation {
                ScalaTypedCandidateMatch::Match => {}
                ScalaTypedCandidateMatch::Mismatch => alternative_matches = false,
                ScalaTypedCandidateMatch::Unknown => {
                    saw_unknown = true;
                    alternative_matches = false;
                }
            }
            if !alternative_matches {
                break;
            }
        }
        if alternative_matches {
            return ScalaTypedCandidateMatch::Match;
        }
    }
    if saw_unknown {
        ScalaTypedCandidateMatch::Unknown
    } else {
        ScalaTypedCandidateMatch::Mismatch
    }
}

/// The static type of a literal argument node.
fn scala_exact_literal_argument_type(node: Node<'_>, source: &str) -> Option<&'static str> {
    scala_literal_type_name(source, node)
}

/// Exact-identity relation between a literal argument's builtin type and a
/// declared builtin parameter type. Scala applies numeric widening (and
/// literal narrowing) during overload resolution, so any numeric/numeric pair
/// that is not an exact name match stays `Unknown` rather than `Mismatch`: a
/// wrong absence is worse than an ambiguous answer.
fn scala_builtin_argument_relation(actual: &str, expected: &str) -> ScalaTypedCandidateMatch {
    const NUMERIC: [&str; 7] = ["Byte", "Short", "Char", "Int", "Long", "Float", "Double"];
    if actual == expected {
        ScalaTypedCandidateMatch::Match
    } else if NUMERIC.contains(&actual) && NUMERIC.contains(&expected) {
        ScalaTypedCandidateMatch::Unknown
    } else {
        ScalaTypedCandidateMatch::Mismatch
    }
}

fn scala_exact_subtype_relation(
    ctx: ScalaLookupCtx<'_>,
    token: QueryToken<'_>,
    actual: &CodeUnit,
    expected: &CodeUnit,
) -> ScalaTypedCandidateMatch {
    let mut stack = vec![actual.clone()];
    let mut seen = HashSet::default();
    let mut incomplete = false;
    while let Some(current) = stack.pop() {
        if !seen.insert(current.clone()) {
            continue;
        }
        if current == *expected {
            return ScalaTypedCandidateMatch::Match;
        }
        match ctx.direct_ancestors_for_owner(token, &current) {
            ScalaDirectAncestorResolution::Resolved(ancestors) => stack.extend(ancestors),
            // The resolved part of the hierarchy can still PROVE the relation,
            // so keep walking; only an exhausted walk has to admit it did not
            // see everything.
            ScalaDirectAncestorResolution::Incomplete(ancestors) => {
                stack.extend(ancestors);
                incomplete = true;
            }
            // A conformance question is about the whole hierarchy, not about
            // one name in it, so the per-name reading of a tie (#2229) has
            // nothing to offer here: an unknown supertype leaves the relation
            // unproven either way.
            ScalaDirectAncestorResolution::Ambiguous { .. } => {
                return ScalaTypedCandidateMatch::Unknown;
            }
        }
    }
    if incomplete {
        return ScalaTypedCandidateMatch::Unknown;
    }
    ScalaTypedCandidateMatch::Mismatch
}

/// Where one Scala member walk found one candidate.
///
/// `level` is the breadth-first hierarchy level of the declaration the walk was
/// inspecting, which is what Scala's own precedence ladder orders by; `depth`
/// is the length of the route back to the receiver's declared owner. The two
/// differ only for a companion, which is reached by one promotion edge out of
/// the class that declares it rather than by inheritance.
struct ScalaMemberFind {
    owner: CodeUnit,
    depth: usize,
    level: usize,
    dispatch_tier: MemberDispatchTier,
}

/// The per-candidate attribution a Scala member walk records while it runs
/// (#1477), built only when a trace is being recorded.
///
/// The walk decides nothing from it. Every entry is a fact the walk already
/// held: which declaration each candidate was read out of, at which
/// breadth-first level, and through which first-discovery edges that
/// declaration was reached.
///
/// Two Scala-specific facts make this richer than the Java shape it follows.
/// The analyzer indexes trait-ness per declaration
/// (`ScalaAnalyzer::is_scala_trait_declaration`), so a member found on a trait
/// ancestor is the `trait_or_interface` bucket and the hop that reached it is
/// `trait_impl` -- applying the same rule Scala's own hierarchy layer applies,
/// which calls a supertype edge a trait implementation only when the subtype is
/// not itself a trait. And a companion is reached by promotion out of the class
/// that declares it, which is the edge [`HierarchyRelation::Embedded`] names.
struct ScalaMemberTrace {
    /// The receiver's declared owner: every route starts here.
    base: CodeUnit,
    /// First-discovery supertype parent of each ancestor the walk expanded,
    /// with the edge the walk crossed to reach it.
    parents: HashMap<CodeUnit, (CodeUnit, HierarchyRelation)>,
    /// Companion object -> the class whose companion the walk expanded.
    companion_of: HashMap<CodeUnit, CodeUnit>,
    found: HashMap<CodeUnit, ScalaMemberFind>,
}

impl ScalaMemberTrace {
    fn rooted_at(base: CodeUnit) -> Self {
        Self {
            base,
            parents: HashMap::default(),
            companion_of: HashMap::default(),
            found: HashMap::default(),
        }
    }

    /// Whether this walk's routes start at `owner`. A seam that iterates more
    /// than one physical declaration for one logical owner name records only
    /// the one its routes can terminate at.
    fn is_rooted_at(&self, owner: &CodeUnit) -> bool {
        self.base == *owner
    }

    fn record_supertypes(
        &mut self,
        scala: &ScalaAnalyzer,
        owner: &CodeUnit,
        ancestors: &[CodeUnit],
    ) {
        for ancestor in ancestors {
            let relation = scala_hierarchy_relation(scala, owner, ancestor);
            self.parents
                .entry(ancestor.clone())
                .or_insert_with(|| (owner.clone(), relation));
        }
    }

    fn record_companion(&mut self, owner: &CodeUnit, companion: &CodeUnit) {
        brokk_bifrost_analysis::analyzer::usages::get_definition::record_companion_owner(
            &mut self.companion_of,
            owner,
            companion,
        );
    }

    /// Attribute every candidate the walk just read out of `scope`, which sits
    /// at breadth-first hierarchy `level`.
    fn record_found(
        &mut self,
        scala: &ScalaAnalyzer,
        candidates: &[CodeUnit],
        scope: &CodeUnit,
        level: usize,
    ) {
        if candidates.is_empty() {
            return;
        }
        let companion = self.companion_of.contains_key(scope);
        // A Scala singleton object is the language's static side, whether the
        // walk reached it as the receiver's own declared owner (`Service.create`
        // names the object) or by promotion out of the class it accompanies.
        // The bucket says so; the depth stays whatever the walk measured.
        let dispatch_tier =
            if scala_unit_matches_owner_kind(scala, scope, ScalaOwnerKind::SingletonObject) {
                MemberDispatchTier::StaticOrCompanion
            } else if level == 0 {
                MemberDispatchTier::InherentOrDirect
            } else if scala.is_scala_trait_declaration(scope) {
                MemberDispatchTier::TraitOrInterface
            } else {
                MemberDispatchTier::InheritedOrPromoted
            };
        let depth = level + usize::from(companion);
        for candidate in candidates {
            self.found
                .entry(candidate.clone())
                .or_insert_with(|| ScalaMemberFind {
                    owner: scope.clone(),
                    depth,
                    level,
                    dispatch_tier,
                });
        }
    }

    /// The exact route from the receiver's declared owner to the declaration
    /// `candidate` was found on, as the first-discovery edges the walk took.
    fn route(&self, candidate: &CodeUnit) -> Vec<trace::HierarchyHopRecord> {
        let Some(find) = self.found.get(candidate) else {
            return Vec::new();
        };
        let (route, _) = trace::hierarchy_route_from_predecessors(
            &find.owner,
            find.depth,
            |current, _| current == &self.base,
            |current| {
                self.companion_of
                    .get(current)
                    .cloned()
                    .map(|class| (class, HierarchyRelation::Embedded))
                    .or_else(|| self.parents.get(current).cloned())
            },
            |unit| Some(unit.clone()),
        )
        .expect("Scala hierarchy route nodes always have declaration identities");
        debug_assert_eq!(
            route.len(),
            find.depth,
            "the first-discovery route must be exactly the recorded depth"
        );
        route
    }

    /// The attribution for `candidate`, with the applicability the seam that
    /// asks has checked. The walk itself checks no call shape, so it stages
    /// `Unknown` and the applicability filter upgrades what it admits.
    fn enrichment(
        &self,
        candidate: &CodeUnit,
        applicability: ApplicabilityVerdict,
    ) -> Option<trace::MemberEnrichment> {
        let find = self.found.get(candidate)?;
        Some(trace::member_enrichment_with_tier(
            find.owner.clone(),
            find.depth,
            find.dispatch_tier,
            applicability,
            self.route(candidate),
        ))
    }

    /// Scala's precedence ladder for a member find, which follows the hierarchy
    /// level: a companion of the receiver's own type is that type's own member,
    /// not an inherited one.
    fn precedence_tier(&self, candidate: &CodeUnit) -> Option<PrecedenceTier> {
        self.found.get(candidate).map(|find| {
            brokk_bifrost_analysis::analyzer::usages::get_definition::member_precedence_tier(
                find.level,
            )
        })
    }

    /// Stage attribution for the candidates the walk is about to return, for
    /// the outcome constructor the caller reaches next. Every returned
    /// candidate is staged, not only the ones that survive the caller's
    /// applicability filter: the filter reports its own losers from this same
    /// record (see [`scala_filter_callable_units`]).
    fn stage_selection(&self, candidates: &[CodeUnit]) {
        trace::stage_winner_tier(
            candidates,
            candidates
                .iter()
                .filter_map(|unit| self.precedence_tier(unit)),
        );
        scala_stage_member_context(
            candidates,
            candidates
                .iter()
                .filter_map(|unit| {
                    self.enrichment(unit, ApplicabilityVerdict::Unknown)
                        .map(|enrichment| (unit.fq_name(), enrichment))
                })
                .collect(),
        );
    }
}

/// Stage member attribution for `candidates`, dropping any fq name this channel
/// cannot address unambiguously.
///
/// Scala indexes one declaration per overload (#1327), and overloads share a
/// fq name, while the staging channel is keyed by fq name. A name is therefore
/// staged only when every candidate carrying it was attributed identically.
/// Where one overload was attributed and a same-named one was not -- an
/// extension fq name that also names an overload declared on another receiver,
/// for instance -- the name is dropped rather than letting one overload's facts
/// speak for the other's.
fn scala_stage_member_context(
    candidates: &[CodeUnit],
    entries: Vec<(String, trace::MemberEnrichment)>,
) {
    let staged = entries
        .iter()
        .filter(|(name, enrichment)| {
            let carriers = candidates
                .iter()
                .filter(|unit| unit.fq_name() == *name)
                .count();
            let attributed = entries
                .iter()
                .filter(|(other, other_enrichment)| other == name && other_enrichment == enrichment)
                .count();
            carriers == attributed
        })
        .cloned()
        .collect();
    trace::stage_member_context(staged);
}

/// The edge a Scala supertype declaration states, as far as the analyzer's own
/// indexed facts distinguish it.
///
/// This applies the rule Scala's hierarchy layer already applies
/// (`ScalaAnalyzer::relation_kind`): a supertype is a trait implementation when
/// the trait is mixed into something that is not itself a trait; a trait
/// extending a trait, or a class extending a class, is ordinary inheritance.
pub(crate) fn scala_hierarchy_relation(
    scala: &ScalaAnalyzer,
    owner: &CodeUnit,
    ancestor: &CodeUnit,
) -> HierarchyRelation {
    if !scala.is_scala_trait_declaration(owner) && scala.is_scala_trait_declaration(ancestor) {
        HierarchyRelation::TraitImpl
    } else {
        HierarchyRelation::Extends
    }
}

/// The single class declaration `owner_fqn` names, or `None` when it does not
/// name exactly one.
///
/// A logical receiver owner is only a name, and attribution needs the
/// declaration. This read runs only while a trace is being recorded, and a name
/// that does not name exactly one declaration leaves the candidates
/// unattributed rather than attributed to a guess.
fn scala_owner_declaration(ctx: ScalaLookupCtx<'_>, owner_fqn: &str) -> Option<CodeUnit> {
    scala_unique_exact_class_owner(ctx, owner_fqn, |_| true)
}

fn scala_unique_exact_class_owner(
    ctx: ScalaLookupCtx<'_>,
    owner_fqn: &str,
    mut accepts: impl FnMut(&CodeUnit) -> bool,
) -> Option<CodeUnit> {
    let mut owners = ctx
        .support
        .fqn(owner_fqn)
        .into_iter()
        .filter(|unit| unit.is_class() && unit.fq_name() == owner_fqn && accepts(unit))
        .collect::<Vec<_>>();
    sort_units(&mut owners);
    owners.dedup();
    let [owner] = owners.as_slice() else {
        return None;
    };
    Some(owner.clone())
}

/// [`scala_tied_tier_declarations`] for the TERM namespace: what a tied
/// supertype tier declares for one member name.
fn scala_tied_owner_member_candidates(
    ctx: ScalaLookupCtx<'_>,
    tied: &[CodeUnit],
    member: &str,
) -> Vec<CodeUnit> {
    let mut candidates = scala_tied_tier_declarations(tied, member, |owner, member| {
        scala_direct_member_candidate_units_for_owner(ctx, owner, member)
    });
    sort_units(&mut candidates);
    candidates.dedup();
    candidates
}

// One lookup's inheritance tiers. Named ties contribute declarations only at
// their current tier; only resolved ancestors advance to further supertypes.
struct ScalaAncestorFrontier {
    resolved: Vec<CodeUnit>,
    tied: Vec<CodeUnit>,
    seen: HashSet<CodeUnit>,
}

impl ScalaAncestorFrontier {
    fn new(owner: &CodeUnit, ancestors: ScalaDirectAncestorResolution) -> ControlFlow<(), Self> {
        let (resolved, tied) = Self::tier_parts(ancestors)?;
        ControlFlow::Continue(Self {
            resolved,
            tied,
            seen: HashSet::from_iter([owner.clone()]),
        })
    }

    fn mark_seen(&mut self, owner: &CodeUnit) -> bool {
        self.seen.insert(owner.clone())
    }

    fn enqueue(
        &mut self,
        ancestors: ScalaDirectAncestorResolution,
    ) -> ControlFlow<(), &[CodeUnit]> {
        let (resolved, tied) = Self::tier_parts(ancestors)?;
        let start = self.resolved.len();
        self.resolved.extend(resolved);
        self.tied.extend(tied);
        ControlFlow::Continue(&self.resolved[start..])
    }

    fn tier_parts(
        ancestors: ScalaDirectAncestorResolution,
    ) -> ControlFlow<(), (Vec<CodeUnit>, Vec<CodeUnit>)> {
        match ancestors {
            ScalaDirectAncestorResolution::Resolved(ancestors)
            | ScalaDirectAncestorResolution::Incomplete(ancestors) => {
                ControlFlow::Continue((ancestors, Vec::new()))
            }
            ScalaDirectAncestorResolution::Ambiguous {
                resolved,
                tied: ScalaTiedSupertypes::Named(tied),
            } => ControlFlow::Continue((resolved, tied)),
            // No contenders: the tie is the supertype name's and its
            // declarations are unnamed, so what they declare is unknowable
            // (#2167). Stop even if the current tier already found candidates.
            ScalaDirectAncestorResolution::Ambiguous {
                tied: ScalaTiedSupertypes::Unnamed,
                ..
            } => ControlFlow::Break(()),
        }
    }

    fn advance(&mut self) -> Option<(Vec<CodeUnit>, Vec<CodeUnit>)> {
        if self.resolved.is_empty() && self.tied.is_empty() {
            return None;
        }
        Some((
            std::mem::take(&mut self.resolved),
            std::mem::take(&mut self.tied),
        ))
    }
}

fn scala_exact_owner_member_candidate_units(
    ctx: ScalaLookupCtx<'_>,
    token: QueryToken<'_>,
    owner: &CodeUnit,
    member: &str,
    include_companion: bool,
) -> ScalaExactMemberResolution {
    let mut member_trace = trace::recording().then(|| ScalaMemberTrace::rooted_at(owner.clone()));
    let direct = scala_direct_member_candidate_units_for_owner(ctx, owner, member);
    if !direct.is_empty() {
        if let Some(state) = member_trace.as_mut() {
            state.record_found(ctx.scala, &direct, owner, 0);
            state.stage_selection(&direct);
        }
        return ScalaExactMemberResolution::Found(direct);
    }

    let ControlFlow::Continue(mut frontier) =
        ScalaAncestorFrontier::new(owner, ctx.direct_ancestors_for_owner(token, owner))
    else {
        return ScalaExactMemberResolution::Ambiguous(Vec::new());
    };
    if let Some(state) = member_trace.as_mut() {
        state.record_supertypes(ctx.scala, owner, &frontier.resolved);
    }
    let mut depth = 0_usize;
    while let Some((level, tied)) = frontier.advance() {
        depth += 1;
        // The tied declarations answer for THIS tier alongside its resolved
        // supertypes, so a member one of them declares competes with -- and a
        // member none of them declares does not stop -- the ordinary walk
        // (#2229).
        let mut matches = scala_tied_owner_member_candidates(ctx, &tied, member);
        for ancestor in level {
            if !frontier.mark_seen(&ancestor) {
                continue;
            }
            let found = scala_direct_member_candidate_units_for_owner(ctx, &ancestor, member);
            if let Some(state) = member_trace.as_mut() {
                state.record_found(ctx.scala, &found, &ancestor, depth);
            }
            matches.extend(found);
            let ControlFlow::Continue(ancestors) =
                frontier.enqueue(ctx.direct_ancestors_for_owner(token, &ancestor))
            else {
                return ScalaExactMemberResolution::Ambiguous(Vec::new());
            };
            if let Some(state) = member_trace.as_mut() {
                state.record_supertypes(ctx.scala, &ancestor, ancestors);
            }
        }
        sort_units(&mut matches);
        matches.dedup();
        if !matches.is_empty() {
            if let Some(state) = member_trace.as_ref() {
                state.stage_selection(&matches);
            }
            // Distinct traits at the same inheritance depth are a legitimate
            // Scala conflict, so definition lookup returns every declaration
            // and lets the client present the alternatives. That is also the
            // right answer for a tier whose tied declarations both declare the
            // member: the site's contenders are those declarations (#2229).
            return ScalaExactMemberResolution::Found(matches);
        }
    }

    if include_companion && !owner.fq_name().ends_with('$') {
        let companion_fqn = format!("{}$", owner.fq_name());
        let companions = ctx
            .support
            .fqn(&companion_fqn)
            .into_iter()
            .filter(|candidate| {
                candidate.is_class()
                    && candidate.fq_name() == companion_fqn
                    && candidate.source() == owner.source()
            })
            .collect::<Vec<_>>();
        match companions.as_slice() {
            [companion] => {
                let candidates =
                    scala_direct_member_candidate_units_for_owner(ctx, companion, member);
                if !candidates.is_empty() {
                    if let Some(state) = member_trace.as_mut() {
                        state.record_companion(owner, companion);
                        state.record_found(ctx.scala, &candidates, companion, 0);
                        state.stage_selection(&candidates);
                    }
                    return ScalaExactMemberResolution::Found(candidates);
                }
            }
            // no contenders: the tie is the COMPANION owner's, so no
            // declaration of `member` was ever in hand (#2167).
            [_, _, ..] => return ScalaExactMemberResolution::Ambiguous(Vec::new()),
            [] => {}
        }
    }

    ScalaExactMemberResolution::NoMatch
}

fn scala_self_type_member_candidate_units(
    ctx: ScalaLookupCtx<'_>,
    token: QueryToken<'_>,
    resolver: &ScalaNameResolver<'_>,
    node: Node<'_>,
    member: &str,
) -> ScalaExactMemberResolution {
    let mut candidates = Vec::new();
    for template in enclosing_template_declarations(node) {
        for self_type in template_self_types(template) {
            let Some(owner) =
                scala_resolve_visible_type_declaration(ctx, token, resolver, self_type)
            else {
                continue;
            };
            match scala_exact_owner_member_candidate_units(ctx, token, &owner, member, false) {
                ScalaExactMemberResolution::Found(found) => candidates.extend(found),
                ScalaExactMemberResolution::Ambiguous(contenders) => {
                    return ScalaExactMemberResolution::Ambiguous(contenders);
                }
                ScalaExactMemberResolution::NoMatch => {}
            }
        }
        if !candidates.is_empty() {
            sort_units(&mut candidates);
            candidates.dedup();
            return ScalaExactMemberResolution::Found(candidates);
        }
    }
    ScalaExactMemberResolution::NoMatch
}

fn scala_identifier_member_outcome(
    ctx: ScalaLookupCtx<'_>,
    token: QueryToken<'_>,
    root: Node<'_>,
    identifier: Node<'_>,
    fqn: &str,
    reference: &str,
) -> DefinitionLookupOutcome {
    if let Some(call_shape) = scala_identifier_invocation_shape(ctx, token, root, identifier) {
        let candidates = scala_filter_callable_units(
            ctx.scala,
            ctx.support.fqn(fqn),
            Some(&call_shape),
            ScalaCallableSiteRole::Ordinary,
        );
        if !candidates.is_empty() {
            return candidates_outcome(candidates);
        }
    }
    scala_fqn_outcome(ctx.support, fqn, reference)
}

fn scala_identifier_invocation_shape(
    ctx: ScalaLookupCtx<'_>,
    token: QueryToken<'_>,
    root: Node<'_>,
    identifier: Node<'_>,
) -> Option<ScalaCallSiteShape> {
    scala_call_site_shape(ctx, token, root, identifier).filter(|shape| !shape.type_arguments_only)
}

fn scala_direct_member_candidate_units_for_owner(
    ctx: ScalaLookupCtx<'_>,
    owner: &CodeUnit,
    member: &str,
) -> Vec<CodeUnit> {
    let exact_fqn = format!("{}.{member}", owner.fq_name());
    let mut candidates = scala_exact_structural_candidates_for_owner(
        ctx.scala,
        ctx.support,
        owner,
        &exact_fqn,
        |_| true,
    );
    sort_units(&mut candidates);
    candidates.dedup();
    candidates
}

fn scala_applicable_member_candidate_units(
    ctx: ScalaLookupCtx<'_>,
    token: QueryToken<'_>,
    owner_fqn: &str,
    member: &str,
    include_companion: bool,
    call_shape: Option<&ScalaCallSiteShape>,
) -> Vec<CodeUnit> {
    let candidates = scala_member_candidate_units(ctx, token, owner_fqn, member, include_companion);
    scala_applicable_callable_candidate_units(ctx, candidates, call_shape)
}

fn scala_applicable_callable_candidate_units(
    ctx: ScalaLookupCtx<'_>,
    candidates: Vec<CodeUnit>,
    call_shape: Option<&ScalaCallSiteShape>,
) -> Vec<CodeUnit> {
    scala_filter_callable_units(
        ctx.scala,
        candidates,
        call_shape,
        ScalaCallableSiteRole::Ordinary,
    )
}

fn scala_forward_callable_type_identity(
    resolver: &ScalaNameResolver<'_>,
    path: &[String],
) -> Option<ScalaParameterTypeIdentity> {
    match resolver.resolve_owner_segments(path, ScalaOwnerKind::Class) {
        ScalaNameResolution::Resolved(owner) => {
            Some(ScalaParameterTypeIdentity::Declaration(owner._declaration))
        }
        ScalaNameResolution::Unresolved => {
            let [simple] = path else {
                return None;
            };
            scala_builtin_type_name(simple).map(ScalaParameterTypeIdentity::Builtin)
        }
        ScalaNameResolution::MissingExplicitImport | ScalaNameResolution::Ambiguous(_) => None,
    }
}

/// Decode only the declaration source and exact ranges needed by this forward
/// request.  The inverse `ScalaProjectTypes` projection intentionally remains
/// a whole-workspace facility and must not be constructed from this path.
fn scala_forward_callable_alternatives(
    scala: &ScalaAnalyzer,
    token: QueryToken<'_>,
    support: &dyn BoundedDefinitionLookup,
    target: &CodeUnit,
) -> Vec<ForwardScalaCallableAlternative> {
    let resolver = scala_name_resolver_for_unit(scala, token, support, target);
    scala_forward_callable_source_alternatives(scala, target)
        .iter()
        .map(|facts| ForwardScalaCallableAlternative {
            role: facts.role,
            shape: facts.shape.clone(),
            result: facts.result,
            parameter_types: facts
                .parameter_type_paths
                .iter()
                .map(|parameters| {
                    parameters
                        .iter()
                        .map(|path| {
                            path.as_deref().and_then(|path| {
                                scala_forward_callable_type_identity(&resolver, path)
                            })
                        })
                        .collect()
                })
                .collect(),
            parameter_function_shapes: facts
                .parameter_function_arities
                .iter()
                .zip(&facts.parameter_function_type_paths)
                .map(|(arities, parameter_paths)| {
                    arities
                        .iter()
                        .zip(parameter_paths)
                        .map(|(arity, paths)| {
                            let arity = (*arity)?;
                            let parameter_types = paths.as_ref().and_then(|paths| {
                                paths
                                    .iter()
                                    .map(|path| {
                                        path.as_deref().and_then(|path| {
                                            scala_forward_callable_type_identity(&resolver, path)
                                        })
                                    })
                                    .collect::<Option<Vec<_>>>()
                            });
                            Some(ScalaFunctionParameterShape {
                                arity,
                                parameter_types,
                                parameter_types_authoritative: true,
                            })
                        })
                        .collect()
                })
                .collect(),
        })
        .collect()
}

fn scala_forward_callable_source_alternatives(
    scala: &ScalaAnalyzer,
    target: &CodeUnit,
) -> Vec<ScalaCallableSourceAlternative> {
    let Some(bundle) = scala.canonical_source_facts(target.source()) else {
        return Vec::new();
    };
    bundle
        .for_unit(target)
        .filter_map(|fact| fact.callable.clone())
        .collect()
}

/// What the rest of the candidate set says about one candidate's admission.
///
/// Scala applicability is not a per-declaration question alone. A `val` and a
/// `def` may share one name in one template only because the `def` takes
/// parameters, so the two are never both the denotation of one reference: an
/// unapplied reference cannot be that `def`, and an application the `def`
/// completely fills is the method's call rather than an `apply` insertion on
/// the value (#2170). Overload uniqueness is the same kind of fact, which is
/// why it lives here too.
#[derive(Clone, Copy)]
struct ScalaCandidateSetFacts {
    /// This is the only same-named callable the site could denote, so an
    /// unapplied reference to it is a method value and a partial application
    /// of it has no competitor.
    unique_callable: bool,
    /// A same-named term field is a candidate, so an unapplied reference has a
    /// denotation that needs no argument list.
    term_field_candidate: bool,
    /// A same-named ordinary method declares exactly the argument lists the
    /// site writes, so the site is that method's application.
    call_completed_by_callable: bool,
}

impl ScalaCandidateSetFacts {
    /// One declaration checked outside any candidate set: nothing same-named
    /// competes with it, so only the callable-uniqueness premise applies.
    fn lone(unique_callable: bool) -> Self {
        Self {
            unique_callable,
            term_field_candidate: false,
            call_completed_by_callable: false,
        }
    }
}

/// Whether `unit` declares exactly the argument lists `call_shape` writes.
fn scala_unit_completes_call(
    scala: &ScalaAnalyzer,
    unit: &CodeUnit,
    call_shape: &ScalaCallSiteShape,
) -> bool {
    let alternatives = scala_forward_callable_source_alternatives(scala, unit);
    if alternatives.is_empty() {
        let fallback = method_signature_arity(scala, unit)
            .map(brokk_bifrost_core::analyzer::model::CallableArity::exact)
            .map(ScalaCallableParameterList::explicit)
            .into_iter()
            .collect::<Vec<_>>();
        return scala_callable_completes_call(
            scala_fallback_callable_role(scala, unit),
            &fallback,
            ScalaDeclaredResult::UNDECLARED,
            call_shape,
        );
    }
    alternatives.iter().any(|alternative| {
        scala_callable_completes_call(
            alternative.role,
            &alternative.shape,
            alternative.result,
            call_shape,
        )
    })
}

fn scala_filter_callable_units(
    scala: &ScalaAnalyzer,
    candidates: Vec<CodeUnit>,
    call_shape: Option<&ScalaCallSiteShape>,
    site_role: ScalaCallableSiteRole,
) -> Vec<CodeUnit> {
    let callable_count = candidates
        .iter()
        .filter(|unit| unit.is_function())
        .map(|unit| {
            let alternatives = scala_forward_callable_source_alternatives(scala, unit);
            if let Some(call_shape) = call_shape {
                if !alternatives.is_empty() {
                    return alternatives
                        .iter()
                        .filter(|alternative| {
                            scala_callable_alternative_is_candidate(
                                alternative.role,
                                &alternative.shape,
                                alternative.result,
                                call_shape,
                                site_role,
                            )
                        })
                        .count();
                }
                let fallback = method_signature_arity(scala, unit)
                    .map(brokk_bifrost_core::analyzer::model::CallableArity::exact)
                    .map(ScalaCallableParameterList::explicit)
                    .into_iter()
                    .collect::<Vec<_>>();
                return usize::from(scala_callable_alternative_is_candidate(
                    scala_fallback_callable_role(scala, unit),
                    &fallback,
                    ScalaDeclaredResult::UNDECLARED,
                    call_shape,
                    site_role,
                ));
            }
            if alternatives.is_empty() {
                usize::from(site_role.accepts(scala_fallback_callable_role(scala, unit)))
            } else {
                alternatives
                    .iter()
                    .filter(|alternative| site_role.accepts(alternative.role))
                    .count()
            }
        })
        .sum::<usize>();
    let facts = ScalaCandidateSetFacts {
        unique_callable: callable_count == 1,
        term_field_candidate: candidates
            .iter()
            .any(|unit| unit.is_field() && !scala.is_type_alias(unit)),
        call_completed_by_callable: call_shape.is_some_and(|call_shape| {
            candidates
                .iter()
                .filter(|unit| unit.is_function())
                .any(|unit| scala_unit_completes_call(scala, unit, call_shape))
        }),
    };
    // One applicability computation decides what the resolver binds and what
    // the trace reports (#1478 M3). `winners` is the production filter this
    // function has always been; `verdicts` is the same pass's per-candidate
    // answer, so the two cannot disagree.
    let applicability =
        scala_candidate_applicability(scala, &candidates, call_shape, site_role, facts);
    if trace::recording() {
        scala_record_applicability(&applicability, call_shape);
    }
    applicability.winners
}

/// The one Scala applicability check: the candidates the resolver admits and
/// the typed verdict for every candidate it considered.
///
/// A candidate reached without any written argument list is undecidable on the
/// callable axis rather than applicable. The filter still admits or refuses it
/// -- on declaration space, which is the resolution axis -- but nothing about a
/// call's argument list was measured, so claiming a callable verdict there
/// would be a verdict nobody computed.
fn scala_candidate_applicability(
    scala: &ScalaAnalyzer,
    candidates: &[CodeUnit],
    call_shape: Option<&ScalaCallSiteShape>,
    site_role: ScalaCallableSiteRole,
    facts: ScalaCandidateSetFacts,
) -> ApplicabilityOutcome {
    ApplicabilityOutcome::from_verdicts(
        candidates
            .iter()
            .map(
                |unit| match scala_unit_mismatch(scala, unit, call_shape, site_role, facts) {
                    // A method value whose expected function type is not in
                    // this workspace measured nothing on the callable axis
                    // either: it wrote no argument list and read no arity.
                    None if call_shape.is_some_and(|call_shape| {
                        !call_shape.lists.is_empty() || call_shape.method_value_arity.is_some()
                    }) =>
                    {
                        CandidateApplicability::applicable(unit.clone())
                    }
                    None => CandidateApplicability::unknown(unit.clone()),
                    Some(mismatch) => CandidateApplicability::inapplicable(
                        unit.clone(),
                        scala_rejection_reason(mismatch),
                    ),
                },
            )
            .collect(),
    )
}

/// The language-neutral reason for one Scala mismatch.
///
/// The mapping is total and made at one place: each Scala variant names the
/// exact branch of the matcher that refused, so nothing here re-decides
/// anything.
fn scala_rejection_reason(mismatch: ScalaCallableMismatch) -> CallableRejectionReason {
    match mismatch {
        // A construction site reaching an ordinary method, or the reverse, is
        // the site's call kind disagreeing with the declaration's.
        ScalaCallableMismatch::Role => CallableRejectionReason::CallKindMismatch,
        // A single list whose count missed one end of its declared range is an
        // arity miss, and which end is stated exactly -- in a curried sequence
        // this names the list that actually refused, not the whole shape.
        ScalaCallableMismatch::Shape(ScalaCallShapeMismatch::ListArityBelow) => {
            CallableRejectionReason::ArityBelowRequired
        }
        ScalaCallableMismatch::Shape(ScalaCallShapeMismatch::ListArityAbove) => {
            CallableRejectionReason::ArityAboveTotal
        }
        // The *sequence* of lists disagrees: an ordinary list met a declared
        // list only a contextual argument can fill, the site wrote more lists
        // than the declaration and its result can consume, or more than one
        // explicit list is left that no single further application can fill.
        ScalaCallableMismatch::Shape(
            ScalaCallShapeMismatch::ListShape | ScalaCallShapeMismatch::UnfillableRemainder,
        ) => CallableRejectionReason::ListShapeMismatch,
        // Only type arguments were written where a value list is required, so
        // the required arguments are missing.
        ScalaCallableMismatch::Shape(ScalaCallShapeMismatch::TypeArgumentsOnly)
        | ScalaCallableMismatch::NoCallShape => CallableRejectionReason::MissingRequiredArgument,
        // A partial application the site's expected function arity refutes, or
        // one an ambiguous same-named callable makes undecidable, is a
        // disagreement about how many argument lists the site supplies.
        ScalaCallableMismatch::MethodValueArity | ScalaCallableMismatch::PartialApplication => {
            CallableRejectionReason::ListShapeMismatch
        }
    }
}

fn scala_member_precedence_tier(enrichment: &trace::MemberEnrichment) -> PrecedenceTier {
    // A companion is one promotion hop away from the receiver's own type and is
    // still that type's own member, which is why the tier follows the dispatch
    // bucket here rather than the hop count.
    if enrichment.hierarchy_depth == 0
        || enrichment.dispatch_tier == MemberDispatchTier::StaticOrCompanion
    {
        PrecedenceTier::OwnMember
    } else {
        PrecedenceTier::InheritedMember
    }
}

/// Report what the call-shape filter just decided about candidates a member
/// walk staged (#1477 rule 5).
///
/// A candidate the walk computed and this filter discarded is a row, not a
/// silence, and it carries the owner, depth and route the walk recorded for it.
/// The winners' staged attribution is restaged with the applicability this
/// filter established, which the walk itself could not state: the walk checks
/// no call shape.
///
/// Nothing is claimed for a candidate the staged map does not name: this filter
/// also runs over candidate sets that no member walk produced (a bare callable,
/// an imported member), and those have no owner to attribute.
fn scala_record_applicability(
    applicability: &ApplicabilityOutcome,
    call_shape: Option<&ScalaCallSiteShape>,
) {
    let staged = trace::staged_member_context();
    let enrichment_of = |unit: &CodeUnit| {
        let fq_name = unit.fq_name();
        staged
            .iter()
            .find(|(name, _)| *name == fq_name)
            .map(|(_, enrichment)| enrichment.clone())
    };
    // The callable record is published only where an argument list was
    // actually written (#1478 M3). Without one this filter measured the
    // declaration space alone -- a constructor is not an ordinary call target
    // -- and publishing a callable verdict for it would claim a check nobody
    // ran on the callable axis.
    let callable_record = |verdict: &CandidateApplicability| {
        call_shape.map(|_| trace::CallableApplicabilityRecord {
            verdict: verdict.verdict,
            reason: verdict.reason,
        })
    };
    for verdict in &applicability.verdicts {
        if verdict.verdict != ApplicabilityVerdict::Inapplicable {
            continue;
        }
        let loser = &verdict.candidate;
        let enrichment = enrichment_of(loser);
        // Where the call's argument list is known, the filter measured the
        // candidate against it, whose structured story belongs to the callable
        // axis (#1478) and now reaches the row beside this reason. Where it is
        // not, the filter measured the declaration space alone.
        let reason = if call_shape.is_some() {
            RejectionReason::CallableApplicabilityDeferred
        } else {
            RejectionReason::WrongDeclarationSpace
        };
        let mut row = trace::TraceCandidate::rejected(
            trace::TraceCandidateRef::Unit(loser.clone()),
            enrichment.as_ref().map(scala_member_precedence_tier),
            reason,
        );
        if let Some(record) = callable_record(verdict) {
            row = row.with_callable(record);
        }
        if let Some(mut enrichment) = enrichment {
            enrichment.applicability = ApplicabilityVerdict::Inapplicable;
            row = row.with_member(enrichment);
        }
        trace::record(row);
    }
    if call_shape.is_none() {
        return;
    }
    // Scala's filter runs *after* the member walk returned, so the winners'
    // attribution has to be restaged with what this filter established. The
    // callable channel needs the same counterpart, and for the same reason:
    // the walk checks no call shape, so only this pass can state a verdict.
    let winners = applicability
        .verdicts
        .iter()
        .filter(|verdict| verdict.verdict != ApplicabilityVerdict::Inapplicable)
        .collect::<Vec<_>>();
    let upgraded = winners
        .iter()
        .filter_map(|verdict| {
            enrichment_of(&verdict.candidate).map(|mut enrichment| {
                enrichment.applicability = verdict.verdict;
                (verdict.candidate.fq_name(), enrichment)
            })
        })
        .collect::<Vec<_>>();
    if !upgraded.is_empty() {
        scala_stage_member_context(&applicability.winners, upgraded);
    }
    trace::stage_callable_context(
        winners
            .iter()
            .filter_map(|verdict| {
                callable_record(verdict).map(|record| (verdict.candidate.fq_name(), record))
            })
            .collect(),
    );
}

fn scala_member_candidate_applies(
    ctx: ScalaLookupCtx<'_>,
    unit: &CodeUnit,
    call_shape: Option<&ScalaCallSiteShape>,
    unique_callable: bool,
) -> bool {
    scala_member_unit_applies(
        ctx.scala,
        unit,
        call_shape,
        ScalaCallableSiteRole::Ordinary,
        unique_callable,
    )
}

/// Whether one Scala declaration admits the site, and why it does not.
///
/// This is the one Scala admission decision (#1478 M3).
/// [`scala_member_unit_applies`] is exactly this answer read as a boolean, so
/// the resolver's binding and the reason a row publishes are one computation.
///
/// A declaration with several source alternatives -- a class carrying its
/// primary constructor beside each `def this`, an overload set the parser
/// recorded under one unit -- is admitted when *any* alternative admits the
/// site, which is what the boolean check has always done. When none does, the
/// reason reported is the first non-role mismatch, because a role mismatch
/// means the site is in the wrong callable namespace entirely and says nothing
/// about the argument lists; only when every alternative failed on the role is
/// the role the answer.
///
/// A term field is a candidate for anything but an application that a
/// same-named method completely fills: Scala inserts `.apply` on a value only
/// where no method applies (#2170).
fn scala_unit_mismatch(
    scala: &ScalaAnalyzer,
    unit: &CodeUnit,
    call_shape: Option<&ScalaCallSiteShape>,
    site_role: ScalaCallableSiteRole,
    facts: ScalaCandidateSetFacts,
) -> Option<ScalaCallableMismatch> {
    if unit.is_field() {
        return facts
            .call_completed_by_callable
            .then_some(ScalaCallableMismatch::Role);
    }
    if !unit.is_function() {
        return Some(ScalaCallableMismatch::Role);
    }
    // A reference that writes no argument list denotes the callable itself:
    // Scala eta-expands a method value, and a paren-less `def` is read
    // directly. Neither reading needs the written argument list that tells a
    // partial application apart from a complete one, so an overload set is no
    // reason to refuse -- the family is the denotation, and the caller reports
    // it as one (#3512). A `def` that shares a `val`'s name in one template
    // must take parameters, so a competing term field still withdraws the
    // method-value premise: the parameterized `def` is refused, while a
    // paren-less one admits the read on its own and stays a genuine tie
    // (#2170).
    let unapplied = call_shape.is_none_or(|call_shape| call_shape.lists.is_empty());
    let unique_callable = if unapplied {
        !facts.term_field_candidate
    } else {
        facts.unique_callable
    };
    let alternatives = scala_forward_callable_source_alternatives(scala, unit);
    if !alternatives.is_empty() {
        let mut mismatches = Vec::new();
        for alternative in &alternatives {
            let mismatch = scala_callable_alternative_mismatch(
                alternative.role,
                &alternative.shape,
                alternative.result,
                call_shape,
                site_role,
                unique_callable,
            )?;
            mismatches.push(mismatch);
        }
        return Some(
            mismatches
                .iter()
                .copied()
                .find(|mismatch| *mismatch != ScalaCallableMismatch::Role)
                .unwrap_or(ScalaCallableMismatch::Role),
        );
    }
    let fallback = method_signature_arity(scala, unit)
        .map(brokk_bifrost_core::analyzer::model::CallableArity::exact)
        .map(ScalaCallableParameterList::explicit)
        .into_iter()
        .collect::<Vec<_>>();
    scala_callable_alternative_mismatch(
        scala_fallback_callable_role(scala, unit),
        &fallback,
        ScalaDeclaredResult::UNDECLARED,
        call_shape,
        site_role,
        unique_callable,
    )
}

fn scala_member_unit_applies(
    scala: &ScalaAnalyzer,
    unit: &CodeUnit,
    call_shape: Option<&ScalaCallSiteShape>,
    site_role: ScalaCallableSiteRole,
    unique_callable: bool,
) -> bool {
    scala_unit_mismatch(
        scala,
        unit,
        call_shape,
        site_role,
        ScalaCandidateSetFacts::lone(unique_callable),
    )
    .is_none()
}

fn scala_fallback_callable_role(scala: &ScalaAnalyzer, unit: &CodeUnit) -> ScalaCallableRole {
    let parent = scala.structural_parent_of(unit);
    scala_callable_role_for_parent(unit, parent.as_ref())
}

/// Whether a physical callable represents only construction syntax.
///
/// A synthetic primary constructor shares the enclosing class's simple name,
/// and a `def this` can do the same. Neither declaration participates in bare
/// term lookup: an unapplied same-named identifier denotes an ordinary member
/// or companion object. Keep this decision tied to parser-recorded callable
/// roles so an ordinary same-named method remains eligible.
fn scala_constructor_only_callable(scala: &ScalaAnalyzer, unit: &CodeUnit) -> bool {
    if !unit.is_function() {
        return false;
    }
    let alternatives = scala_forward_callable_source_alternatives(scala, unit);
    if alternatives.is_empty() {
        return matches!(
            scala_fallback_callable_role(scala, unit),
            ScalaCallableRole::PrimaryConstructor | ScalaCallableRole::SecondaryConstructor
        );
    }
    alternatives.iter().all(|alternative| {
        matches!(
            alternative.role,
            ScalaCallableRole::PrimaryConstructor | ScalaCallableRole::SecondaryConstructor
        )
    })
}

enum ScalaPhysicalCallableCandidates {
    NoCandidates,
    Unique(Vec<CodeUnit>),
    Ambiguous,
}

fn scala_physical_callable_candidates(
    scala: &ScalaAnalyzer,
    candidates: Vec<CodeUnit>,
) -> ScalaPhysicalCallableCandidates {
    if candidates.is_empty() {
        return ScalaPhysicalCallableCandidates::NoCandidates;
    }
    let owners = candidates
        .iter()
        .filter_map(|candidate| scala.structural_parent_of(candidate))
        .collect::<HashSet<_>>();
    if owners.len() > 1 {
        ScalaPhysicalCallableCandidates::Ambiguous
    } else {
        ScalaPhysicalCallableCandidates::Unique(candidates)
    }
}

fn scala_unit_has_callable_role(
    scala: &ScalaAnalyzer,
    unit: &CodeUnit,
    role: ScalaCallableRole,
) -> bool {
    let alternatives = scala_forward_callable_source_alternatives(scala, unit);
    if alternatives.is_empty() {
        scala_fallback_callable_role(scala, unit) == role
    } else {
        alternatives
            .iter()
            .any(|alternative| alternative.role == role)
    }
}

fn scala_extension_candidates(
    ctx: ScalaLookupCtx<'_>,
    token: QueryToken<'_>,
    resolver: &ScalaNameResolver,
    member: &str,
    receiver_owner: Option<&str>,
    call_shape: Option<&ScalaCallSiteShape>,
) -> DefinitionLookupOutcome {
    let candidates =
        scala_extension_candidate_units(ctx, token, resolver, member, receiver_owner, call_shape);
    if !candidates.is_empty() {
        return candidates_outcome(candidates);
    }
    no_definition(
        SCALA_UNSUPPORTED_RECEIVER,
        format!("receiver for Scala extension member `{member}` is not resolved"),
    )
}

fn scala_extension_candidate_units(
    ctx: ScalaLookupCtx<'_>,
    token: QueryToken<'_>,
    resolver: &ScalaNameResolver,
    member: &str,
    receiver_owner: Option<&str>,
    call_shape: Option<&ScalaCallSiteShape>,
) -> Vec<CodeUnit> {
    let mut candidates = Vec::new();
    let mut admitted = Vec::new();
    for method in resolver.visible_extension_methods(token, member) {
        if !scala_extension_receiver_matches(
            resolver,
            method.receiver_type.as_deref(),
            receiver_owner,
        ) {
            continue;
        }
        candidates.extend(ctx.support.fqn(&method.fqn));
        if trace::recording() {
            admitted.push(method.declaration);
        }
    }
    // An extension is admitted only when its declared receiver type resolves to
    // the receiver's own owner (`scala_extension_receiver_matches_resolved` is
    // an identity check, not a conformance walk), so every admitted extension
    // sits at depth zero on that owner and its empty route is exact. Staged
    // before the call-shape filter so the filter can report its own losers.
    //
    // Only the declarations the receiver check itself admitted are attributed:
    // an extension fq name can name several overloads with different declared
    // receivers, and expanding the name brings in the ones this check never
    // looked at, which stay unattributed.
    if !admitted.is_empty()
        && let Some(owner) = receiver_owner.and_then(|owner| scala_owner_declaration(ctx, owner))
    {
        scala_stage_member_context(
            &candidates,
            candidates
                .iter()
                .filter(|unit| admitted.contains(unit))
                .map(|unit| {
                    (
                        unit.fq_name(),
                        trace::MemberEnrichment {
                            owner: owner.clone(),
                            hierarchy_depth: 0,
                            dispatch_tier: MemberDispatchTier::Extension,
                            applicability: ApplicabilityVerdict::Unknown,
                            route: Vec::new(),
                        },
                    )
                })
                .collect(),
        );
    }
    candidates = scala_filter_callable_units(
        ctx.scala,
        candidates,
        call_shape,
        ScalaCallableSiteRole::Ordinary,
    );
    sort_units(&mut candidates);
    candidates.dedup();
    candidates
}

fn scala_extension_receiver_matches(
    resolver: &ScalaNameResolver,
    extension_receiver_type: Option<&str>,
    receiver_owner: Option<&str>,
) -> bool {
    scala_extension_receiver_matches_resolved(
        extension_receiver_type,
        receiver_owner,
        |type_text| resolver.resolve(type_text),
    )
}

fn scala_wildcard_imported_member_outcome(
    ctx: ScalaLookupCtx<'_>,
    token: QueryToken<'_>,
    resolver: &ScalaNameResolver,
    member: &str,
    call_shape: Option<&ScalaCallSiteShape>,
) -> Option<DefinitionLookupOutcome> {
    let file_package = scala_package_name_of(ctx.scala, ctx.file).unwrap_or_default();
    // One entry per distinct exporter, identified by the member units the
    // import resolves to (#1852). Two spellings of one target
    // (`import UciCharPair.implementation.*` beside `import implementation.*`)
    // and the same statement repeated in sibling templates both land on the
    // same units, and a name exported by one object is not ambiguous however
    // many times the file imports that object.
    let mut exporters: Vec<Vec<CodeUnit>> = Vec::new();
    // Only imports in scope at the reference. A wildcard in a sibling template
    // exports the same simple name without binding this site.
    for import in resolver.visible_imports() {
        if !import.is_wildcard {
            continue;
        }
        let Some(path) = scala_import_path(import) else {
            continue;
        };
        // A relative wildcard base (`import Registry._` nested in a
        // template) resolves against its enclosing object/class/trait scopes
        // before the package, exactly like the import token itself (see
        // `scala_import_reference_outcome`). Without this, a member reached
        // only through such an enclosing-scope-qualified sibling (`Registry`
        // sitting beside the importing template rather than in the file's
        // package) was invisible here and fell through to the dishonest
        // `scala_import_boundary_for_name` diagnostic.
        let enclosing_owners = import
            .path
            .as_ref()
            .map(|structured_path| {
                scala_enclosing_template_owner_fq_names(
                    ctx.analyzer,
                    ctx.scala,
                    ctx.file,
                    structured_path.declaration_start_byte,
                )
            })
            .unwrap_or_default();
        let segments = import
            .path
            .as_ref()
            .map(|structured_path| structured_path.segments.as_slice())
            .unwrap_or(&[]);
        let mut import_candidates = scala_wildcard_imported_member_units(
            ctx.scala,
            token,
            ctx.support,
            resolver,
            &path,
            &file_package,
            &enclosing_owners,
            segments,
            member,
        )
        .into_iter()
        .filter(|unit| !ctx.scala.is_type_alias(unit))
        .filter(|unit| scala_member_candidate_applies(ctx, unit, call_shape, false))
        .collect::<Vec<_>>();
        if import_candidates.is_empty() {
            continue;
        }
        sort_units(&mut import_candidates);
        import_candidates.dedup();
        if !exporters.contains(&import_candidates) {
            exporters.push(import_candidates);
        }
    }
    if exporters.len() > 1 {
        return Some(no_definition(
            "ambiguous_scala_wildcard_import",
            format!("Scala wildcard imports expose multiple `{member}` definitions"),
        ));
    }
    exporters.pop().map(candidates_outcome)
}

/// Whether a wildcard import written over `base` exports the declarations
/// indexed directly under that undecorated name.
///
/// `import X._` names a *term*. When `X` also names a Scala class or trait, the
/// term is that type's companion object, whose members carry the `$` decoration
/// (`X$.member`); the class's own members need an instance and are not exported.
/// Before #1856 the `$`-blind spelling let `import Conf._` hand out the case
/// class's constructor parameters as bare names.
///
/// Everything else that legitimately lives under the undecorated name still
/// exports: a package, a Scala 3 `enum` (whose cases are indexed as `Color.Red`)
/// and a Java class reached from Scala (whose statics are indexed the same way).
fn scala_wildcard_base_exports_undecorated_members(
    scala: &ScalaAnalyzer,
    support: &dyn BoundedDefinitionLookup,
    base: &str,
) -> bool {
    let types: Vec<CodeUnit> = support
        .fqn(base)
        .into_iter()
        .filter(|unit| {
            unit.is_class()
                && unit.fq_name() == base
                && brokk_bifrost_core::analyzer::common::language_for_target(unit)
                    == Language::Scala
        })
        .collect();
    if types.is_empty() {
        return true;
    }
    let project_types = scala.project_types();
    types.iter().all(|unit| project_types.is_enum(scala, unit))
}

#[allow(clippy::too_many_arguments)]
fn scala_wildcard_imported_member_units(
    scala: &ScalaAnalyzer,
    token: QueryToken<'_>,
    support: &dyn BoundedDefinitionLookup,
    resolver: &ScalaNameResolver,
    path: &str,
    file_package: &str,
    enclosing_owners: &[String],
    segments: &[String],
    member: &str,
) -> Vec<CodeUnit> {
    let mut candidates = Vec::new();
    let mut imported_fqns: Vec<String> = import_candidate_fq_names(path, file_package)
        .into_iter()
        .collect();
    // A relative wildcard base may be bound by an earlier import in the same
    // file -- specs2 writes `import example.data.*` before `import
    // EditDistance.*` -- so qualify the base through the name resolver's
    // import tiers in addition to the package spellings above.
    if !segments.is_empty()
        && let ScalaNameResolution::Resolved(owner) =
            resolver.resolve_owner_segments(segments, ScalaOwnerKind::SingletonObject)
    {
        imported_fqns.push(owner.fqn.trim_end_matches('$').to_string());
    }
    imported_fqns.sort();
    imported_fqns.dedup();
    for imported_fqn in imported_fqns {
        let singleton_fqn = format!("{}$", imported_fqn.trim_end_matches('$'));
        candidates.extend(scala_wildcard_singleton_term_members(
            scala,
            token,
            support,
            &singleton_fqn,
            member,
        ));
        if !scala_wildcard_base_exports_undecorated_members(scala, support, &imported_fqn) {
            continue;
        }
        candidates.extend(
            support
                .fqn(&format!("{imported_fqn}.{member}"))
                .into_iter()
                .filter(|unit| unit.identifier() == member),
        );
        candidates.extend(
            support
                .fqn_direct_children(&imported_fqn)
                .into_iter()
                .filter(|unit| unit.identifier() == member),
        );
    }
    if !segments.is_empty() {
        for tier in scala_owner_qualified_import_candidate_tiers(enclosing_owners, segments) {
            for candidate in tier {
                let owner_fqn = format!("{}$", candidate.trim_end_matches('$'));
                candidates.extend(scala_wildcard_singleton_term_members(
                    scala, token, support, &owner_fqn, member,
                ));
                if !scala_wildcard_base_exports_undecorated_members(scala, support, &candidate) {
                    continue;
                }
                candidates.extend(
                    support
                        .fqn(&format!("{candidate}.{member}"))
                        .into_iter()
                        .filter(|unit| unit.identifier() == member),
                );
            }
        }
    }
    sort_units(&mut candidates);
    candidates.dedup();
    candidates
}

/// The term members a wildcard import of the singleton `singleton_fqn` binds
/// under the name `member`.
///
/// A declared `object` inherits its parents' term members and a wildcard
/// import binds them: specs2's `import EditDistance.*` answers
/// `levenhsteinDistance`, which `trait EditDistance` declares and `object
/// EditDistance extends EditDistance` inherits (#2212). The inherited half is
/// #2179's linearized `ProjectTypes::wildcard_member_declarations` walk,
/// shared with the inverse scan rather than re-derived here. Only a declared
/// `object` carries a `$`-suffixed unit in the index, so an implicit
/// companion is never walked and the case class's parents stay out of the
/// binding, exactly as on the inverse side.
fn scala_wildcard_singleton_term_members(
    scala: &ScalaAnalyzer,
    token: QueryToken<'_>,
    support: &dyn BoundedDefinitionLookup,
    singleton_fqn: &str,
    member: &str,
) -> Vec<CodeUnit> {
    let mut candidates: Vec<CodeUnit> = support
        .fqn_direct_children(singleton_fqn)
        .into_iter()
        .filter(|unit| unit.identifier() == member)
        .collect();
    let project_types = scala.project_types();
    for owner in support
        .fqn(singleton_fqn)
        .into_iter()
        .filter(|unit| unit.is_class() && unit.fq_name() == singleton_fqn)
    {
        candidates.extend(
            project_types
                .wildcard_member_declarations(scala, token, &owner)
                .iter()
                .filter(|(name, _)| name == member)
                .map(|(_, unit)| unit.clone()),
        );
    }
    candidates
}

fn scala_ancestor_member_candidate_units(
    ctx: ScalaLookupCtx<'_>,
    token: QueryToken<'_>,
    owner_fqn: &str,
    member: &str,
    member_trace: Option<&mut ScalaMemberTrace>,
) -> Vec<CodeUnit> {
    scala_nearest_ancestor_member_candidates(
        ctx.scala,
        ctx.support,
        token,
        owner_fqn,
        member,
        member_trace,
        |owner_fqn, member| scala_direct_member_candidate_units(ctx.support, owner_fqn, member),
    )
}

fn scala_nearest_ancestor_member_candidates(
    scala: &ScalaAnalyzer,
    support: &dyn BoundedDefinitionLookup,
    token: QueryToken<'_>,
    owner_fqn: &str,
    member: &str,
    mut member_trace: Option<&mut ScalaMemberTrace>,
    mut candidates_for_owner: impl FnMut(&str, &str) -> Vec<CodeUnit>,
) -> Vec<CodeUnit> {
    let mut matching_depth = None;
    let mut matches = Vec::new();
    for owner in support
        .fqn(owner_fqn)
        .into_iter()
        .filter(|unit| unit.is_class() && unit.fq_name() == owner_fqn)
    {
        // Stable-term lookups pass no trace: their candidates carry no owner
        // identity to attribute. Exact member lookups retain their rooted path.
        let mut owner_trace = member_trace
            .as_deref_mut()
            .filter(|state| state.is_rooted_at(&owner));
        for (ancestor, depth) in
            scala_ancestor_owners(scala, token, support, owner, owner_trace.as_deref_mut())
        {
            if matching_depth.is_some_and(|found| depth > found) {
                break;
            }
            let direct = candidates_for_owner(&ancestor.fq_name(), member);
            if !direct.is_empty() {
                if let Some(state) = owner_trace.as_deref_mut() {
                    state.record_found(scala, &direct, &ancestor, depth);
                }
                matching_depth = Some(depth);
                matches.extend(direct);
            }
        }
    }
    sort_units(&mut matches);
    matches.dedup();
    matches
}

fn scala_ancestor_owners(
    scala: &ScalaAnalyzer,
    token: QueryToken<'_>,
    support: &dyn BoundedDefinitionLookup,
    owner: CodeUnit,
    mut member_trace: Option<&mut ScalaMemberTrace>,
) -> Vec<(CodeUnit, usize)> {
    let mut queue = VecDeque::from([(owner.clone(), 0_usize)]);
    let mut discovered = HashSet::from_iter([owner.fq_name()]);
    let mut ancestors = Vec::new();
    while let Some((current, depth)) = queue.pop_front() {
        let (ScalaDirectAncestorResolution::Resolved(direct)
        | ScalaDirectAncestorResolution::Incomplete(direct)) =
            scala_forward_direct_ancestor_resolution(scala, token, support, &current)
        else {
            break;
        };
        for ancestor in direct {
            if discovered.insert(ancestor.fq_name()) {
                if let Some(state) = member_trace.as_deref_mut() {
                    // The first-discovery edge this walk took, retained while
                    // the walk still holds both ends of it.
                    state.record_supertypes(scala, &current, std::slice::from_ref(&ancestor));
                }
                let ancestor_depth = depth + 1;
                ancestors.push((ancestor.clone(), ancestor_depth));
                queue.push_back((ancestor, ancestor_depth));
            }
        }
    }
    ancestors
}

fn scala_forward_direct_ancestor_resolution(
    scala: &ScalaAnalyzer,
    token: QueryToken<'_>,
    support: &dyn BoundedDefinitionLookup,
    owner: &CodeUnit,
) -> ScalaDirectAncestorResolution {
    let Some(facts) = scala.forward_owner_facts(owner) else {
        return ScalaDirectAncestorResolution::Resolved(Vec::new());
    };
    let resolver = scala_name_resolver_for_unit(scala, token, support, owner);
    let mut ancestors = Vec::new();
    // `extends Actor`, `extends Serializable`, `extends AnyVal`: the supertype
    // is real but nothing in this workspace declares it. It contributes no
    // member a caller could ever name here, so it does not make the owner's
    // hierarchy AMBIGUOUS - it makes it INCOMPLETE. The distinction matters:
    // ambiguity must fail closed because the workspace does hold the answer,
    // while incompleteness must not, or one unindexed library type silences
    // every member and type lookup made from inside the class (#1849, #1851).
    let mut unindexed_supertype = false;
    // One tied supertype does not erase the tier's other supertypes. They still
    // declare what they declare, and a name one of them supplies must beat -- or
    // tie with -- whatever the tied declarations supply, so the whole tier
    // travels with the verdict and the tie is decided per name (#2229).
    //
    // One entry per tied path. A resolver verdict of `Ambiguous` with no owners
    // is the wildcard-import environment saying it cannot name what collided,
    // so an empty entry is an UNNAMED tie: no walk can decide it per name, and
    // one of them makes the whole tier unnamed.
    let mut ties: Vec<Vec<CodeUnit>> = Vec::new();
    for path in facts.supertype_lookup_paths {
        let identity = match resolver
            .resolve_explicit_owner_segments(path.segments(), ScalaOwnerKind::Class)
        {
            ScalaNameResolution::Resolved(identity) => identity,
            ScalaNameResolution::Ambiguous(owners) => {
                ties.push(scala_owner_declarations(owners));
                continue;
            }
            ScalaNameResolution::MissingExplicitImport => continue,
            ScalaNameResolution::Unresolved => {
                match resolver.resolve_lookup_path(&path, ScalaOwnerKind::Class) {
                    ScalaNameResolution::Resolved(identity) => identity,
                    ScalaNameResolution::Ambiguous(ambiguous)
                        if !resolver.visible_imports().any(|import| import.is_wildcard) =>
                    {
                        let mut same_source = scala_nested_type_candidates(
                            owner.package_name().to_string(),
                            path.segments(),
                            false,
                        )
                        .into_iter()
                        .flat_map(|fqn| support.fqn(&fqn))
                        .filter(|unit| {
                            unit.is_class()
                                && unit.source() == owner.source()
                                && !unit.short_name().ends_with('$')
                        })
                        .collect::<Vec<_>>();
                        sort_units(&mut same_source);
                        same_source.dedup();
                        let [ancestor] = same_source.as_slice() else {
                            // The resolver proved the name has more than one
                            // indexed declaration and this source does not
                            // single one out. The workspace holds the
                            // supertype; it cannot say which one.
                            ties.push(scala_owner_declarations(ambiguous));
                            continue;
                        };
                        ancestors.push(ancestor.clone());
                        continue;
                    }
                    ScalaNameResolution::Ambiguous(owners) => {
                        ties.push(scala_owner_declarations(owners));
                        continue;
                    }
                    ScalaNameResolution::MissingExplicitImport => continue,
                    ScalaNameResolution::Unresolved => {
                        unindexed_supertype = true;
                        continue;
                    }
                }
            }
        };
        ancestors.push(identity._declaration);
    }
    sort_units(&mut ancestors);
    ancestors.dedup();
    if !ties.is_empty() {
        if ties.iter().any(Vec::is_empty) {
            return ScalaDirectAncestorResolution::Ambiguous {
                resolved: ancestors,
                tied: ScalaTiedSupertypes::Unnamed,
            };
        }
        let mut tied = ties.concat();
        sort_units(&mut tied);
        tied.dedup();
        debug_assert!(
            tied.len() > 1,
            "a named supertype tie is a choice between declarations, got {tied:?}"
        );
        return ScalaDirectAncestorResolution::Ambiguous {
            resolved: ancestors,
            tied: ScalaTiedSupertypes::Named(tied),
        };
    }
    if unindexed_supertype {
        ScalaDirectAncestorResolution::Incomplete(ancestors)
    } else {
        ScalaDirectAncestorResolution::Resolved(ancestors)
    }
}

fn scala_direct_member_candidate_units(
    support: &dyn BoundedDefinitionLookup,
    owner_fqn: &str,
    member: &str,
) -> Vec<CodeUnit> {
    let exact_fqn = format!("{owner_fqn}.{member}");
    let mut candidates = support
        .fqn(&exact_fqn)
        .into_iter()
        .filter(|unit| unit.fq_name() == exact_fqn)
        .collect::<Vec<_>>();
    if candidates.is_empty() {
        let scala_owner_exists = support
            .fqn(owner_fqn)
            .into_iter()
            .any(|unit| unit.is_class() && unit.fq_name() == owner_fqn);
        if !scala_owner_exists {
            candidates.extend(
                support
                    .fqn_in_language(&exact_fqn, Language::Java)
                    .into_iter()
                    .filter(|unit| unit.fq_name() == exact_fqn),
            );
        }
    }
    sort_units(&mut candidates);
    candidates.dedup();
    candidates
}

fn scala_source_ancestor_member_units(
    ctx: ScalaLookupCtx<'_>,
    token: QueryToken<'_>,
    resolver: &ScalaNameResolver,
    node: Node<'_>,
    member: &str,
) -> Vec<CodeUnit> {
    let Some(owner_node) = scala_enclosing_definition_node(node) else {
        return Vec::new();
    };
    let mut ancestor_types = Vec::new();
    scala_collect_extends_type_text(owner_node, ctx.source, &mut ancestor_types);
    for ancestor_type in ancestor_types {
        let Some(owner_fqn) = resolver.resolve(&ancestor_type) else {
            continue;
        };
        let candidates = scala_member_candidate_units(ctx, token, &owner_fqn, member, false);
        if !candidates.is_empty() {
            return candidates;
        }
    }
    Vec::new()
}

fn scala_enclosing_definition_node(node: Node<'_>) -> Option<Node<'_>> {
    enclosing_template(node)
}

fn scala_collect_extends_type_text(node: Node<'_>, source: &str, out: &mut Vec<String>) {
    scala_collect_extends_type_text_inner(node, source, out, true);
}

fn scala_collect_extends_type_text_inner(
    node: Node<'_>,
    source: &str,
    out: &mut Vec<String>,
    is_root: bool,
) {
    if !is_root
        && matches!(
            node.kind(),
            "class_definition" | "object_definition" | "trait_definition" | "enum_definition"
        )
    {
        return;
    }
    let in_extends = node.kind() == "extends_clause";
    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) {
        if in_extends
            && matches!(
                child.kind(),
                "type_identifier" | "stable_type_identifier" | "generic_type"
            )
        {
            let text = scala_node_text(child, source).trim();
            if !text.is_empty() {
                out.push(text.to_string());
            }
            continue;
        }
        scala_collect_extends_type_text_inner(child, source, out, false);
    }
}

fn scala_member_not_found(
    _ctx: ScalaLookupCtx<'_>,
    owner_fqn: &str,
    member: &str,
) -> DefinitionLookupOutcome {
    no_definition(
        SCALA_UNSUPPORTED_RECEIVER,
        format!(
            "receiver for Scala member `{member}` resolved to `{owner_fqn}`, but `{owner_fqn}.{member}` was not indexed"
        ),
    )
}

fn scala_receiver_type_fqn(
    ctx: ScalaLookupCtx<'_>,
    token: QueryToken<'_>,
    resolver: &ScalaNameResolver,
    root: Node<'_>,
    receiver: Node<'_>,
    cutoff_start: usize,
) -> Option<String> {
    if !matches!(receiver.kind(), "identifier" | "type_identifier") {
        return scala_non_identifier_receiver_type_fqn(ctx, token, resolver, receiver);
    }
    let bindings = scala_bindings_before(ctx, token, resolver, root, cutoff_start);
    scala_receiver_type_fqn_with_bindings(ctx, token, resolver, receiver, &bindings)
}

fn scala_receiver_type_fqn_with_bindings(
    ctx: ScalaLookupCtx<'_>,
    token: QueryToken<'_>,
    resolver: &ScalaNameResolver,
    receiver: Node<'_>,
    bindings: &LocalInferenceEngine<ScalaLocalBinding>,
) -> Option<String> {
    scala_receiver_owner_with_bindings(ctx, token, resolver, receiver, bindings)
        .map(|owner| owner.fq_name())
}

fn scala_receiver_owner_with_bindings(
    ctx: ScalaLookupCtx<'_>,
    token: QueryToken<'_>,
    resolver: &ScalaNameResolver,
    receiver: Node<'_>,
    bindings: &LocalInferenceEngine<ScalaLocalBinding>,
) -> Option<ScalaReceiverOwner> {
    if !matches!(receiver.kind(), "identifier" | "type_identifier") {
        return scala_non_identifier_receiver_type_fqn(ctx, token, resolver, receiver)
            .map(ScalaReceiverOwner::Logical);
    }
    let name = scala_node_text(receiver, ctx.source).trim();
    if matches!(name, "this" | "super") {
        return ctx
            .analyzer
            .class_range_index(ctx.file)
            .enclosing_unit(receiver.start_byte())
            .cloned()
            .map(ScalaReceiverOwner::Exact);
    }
    precise_scala_binding(bindings, name)
        .and_then(|binding| {
            binding
                .receiver_declaration
                .map(ScalaReceiverOwner::Exact)
                .or_else(|| binding.receiver_type.map(ScalaReceiverOwner::Logical))
        })
        .or_else(|| {
            scala_enclosing_class_parameter_type(ctx, token, receiver, name, resolver)
                .map(ScalaReceiverOwner::Logical)
                .or_else(|| {
                    if !bindings.is_shadowed(name)
                        && let Some(imported_member) = resolver.resolve_member(name)
                        && let Some(return_type) =
                            scala_imported_member_return_type(ctx, resolver, &imported_member)
                    {
                        return Some(ScalaReceiverOwner::Logical(return_type));
                    }
                    (!bindings.is_shadowed(name))
                        .then(|| {
                            scala_resolve_visible_term(ctx, token, resolver, receiver, name)
                                .or_else(|| resolver.resolve(name))
                                .map(ScalaReceiverOwner::Logical)
                        })
                        .flatten()
                })
        })
}

fn scala_non_identifier_receiver_type_fqn(
    ctx: ScalaLookupCtx<'_>,
    token: QueryToken<'_>,
    resolver: &ScalaNameResolver,
    receiver: Node<'_>,
) -> Option<String> {
    match receiver.kind() {
        // `new Foo().member` — the receiver is typed by the constructed class.
        "instance_expression" => scala_constructed_type(ctx, token, receiver, resolver),
        _ => scala_literal_type_name(ctx.source, receiver).map(str::to_string),
    }
}

fn scala_member_receiver_owner(
    ctx: ScalaLookupCtx<'_>,
    token: QueryToken<'_>,
    resolver: &ScalaNameResolver<'_>,
    root: Node<'_>,
    receiver: Node<'_>,
    reference_byte: usize,
) -> (
    Option<LocalInferenceEngine<ScalaLocalBinding>>,
    Option<ScalaReceiverOwner>,
) {
    let bindings = matches!(receiver.kind(), "identifier" | "type_identifier")
        .then(|| scala_bindings_before(ctx, token, resolver, root, reference_byte));
    let owner = match bindings.as_ref() {
        Some(bindings) => {
            scala_receiver_owner_with_bindings(ctx, token, resolver, receiver, bindings)
        }
        None => scala_non_identifier_receiver_type_fqn(ctx, token, resolver, receiver)
            .map(ScalaReceiverOwner::Logical),
    };
    (bindings, owner)
}

fn scala_imported_member_return_type(
    ctx: ScalaLookupCtx<'_>,
    _resolver: &ScalaNameResolver,
    member_fqn: &str,
) -> Option<String> {
    scala_coherent_function_return_type(ctx, ctx.support.fqn(member_fqn))
}

fn scala_enclosing_class_parameter_type(
    ctx: ScalaLookupCtx<'_>,
    token: QueryToken<'_>,
    node: Node<'_>,
    name: &str,
    resolver: &ScalaNameResolver,
) -> Option<String> {
    let mut current = node.parent();
    while let Some(parent) = current {
        if parent.kind() == "class_definition" {
            let parameters = parent.child_by_field_name("class_parameters")?;
            let mut cursor = parameters.walk();
            for parameter in parameters.named_children(&mut cursor) {
                if !matches!(parameter.kind(), "parameter" | "class_parameter") {
                    continue;
                }
                let Some(param_name) = parameter.child_by_field_name("name") else {
                    continue;
                };
                if scala_node_text(param_name, ctx.source).trim() != name {
                    continue;
                }
                if scala_active_path_declares_name_after(
                    parent,
                    ctx.source,
                    name,
                    parameter.end_byte(),
                    node.start_byte(),
                ) {
                    return None;
                }
                return parameter.child_by_field_name("type").and_then(|type_node| {
                    scala_resolve_visible_type_node(ctx, token, resolver, type_node)
                });
            }
            return None;
        }
        current = parent.parent();
    }
    None
}

fn scala_active_path_declares_name_before(
    root: Node<'_>,
    source: &str,
    name: &str,
    cutoff_start: usize,
) -> bool {
    scala_active_path_declares_name_before_mode(root, source, name, cutoff_start, true)
}

fn scala_active_path_declares_name_before_in_session(
    session: Option<&ResolutionSession>,
    root: Node<'_>,
    source: &str,
    name: &str,
    cutoff_start: usize,
) -> Option<bool> {
    match session {
        Some(session) => scala_active_path_declares_name_before_bounded(
            session,
            root,
            source,
            name,
            cutoff_start,
        ),
        None => Some(scala_active_path_declares_name_before(
            root,
            source,
            name,
            cutoff_start,
        )),
    }
}

fn scala_active_path_declares_name_before_bounded(
    session: &ResolutionSession,
    root: Node<'_>,
    source: &str,
    name: &str,
    cutoff_start: usize,
) -> Option<bool> {
    if !session.scope_step() {
        return None;
    }
    let mut stack = vec![root];
    while let Some(node) = stack.pop() {
        if node.start_byte() >= cutoff_start {
            continue;
        }
        let enters_scope = SCALA_SCOPE_NODES.contains(&node.kind());
        let contains_cutoff = node.start_byte() <= cutoff_start && cutoff_start < node.end_byte();
        if enters_scope && !contains_cutoff {
            if node.kind() == "function_definition"
                && scala_node_declares_name_before_bounded(
                    session,
                    node,
                    source,
                    name,
                    0,
                    cutoff_start,
                )?
            {
                return Some(true);
            }
            continue;
        }

        if matches!(node.kind(), "class_definition" | "function_definition")
            && scala_parameters_declare_name_before_bounded(
                session,
                node,
                source,
                name,
                cutoff_start,
            )?
        {
            return Some(true);
        }
        match node.kind() {
            "function_definition" => {
                if scala_is_local_function_definition_bounded(session, node)?
                    && scala_node_declares_name_before_bounded(
                        session,
                        node,
                        source,
                        name,
                        0,
                        cutoff_start,
                    )?
                {
                    return Some(true);
                }
            }
            "case_clause" => {
                if let Some(pattern) = node.child_by_field_name("pattern") {
                    if !session.scope_step() {
                        return None;
                    }
                    if pattern.end_byte() <= cutoff_start
                        && scala_pattern_declares_name_bounded(session, pattern, source, name)?
                    {
                        return Some(true);
                    }
                }
            }
            "val_definition" | "var_definition"
                if !scala_is_direct_member_value_definition_bounded(session, node)?
                    && scala_node_declares_name_before_bounded(
                        session,
                        node,
                        source,
                        name,
                        0,
                        cutoff_start,
                    )? =>
            {
                return Some(true);
            }
            _ => {}
        }

        let mut cursor = node.walk();
        let mut children = Vec::new();
        for child in node.named_children(&mut cursor) {
            if !session.scope_step() {
                return None;
            }
            if child.start_byte() >= cutoff_start {
                break;
            }
            children.push(child);
        }
        children.reverse();
        stack.extend(children);
    }
    Some(false)
}

fn scala_lexical_binding_declares_name_before(
    root: Node<'_>,
    source: &str,
    name: &str,
    cutoff_start: usize,
) -> bool {
    scala_active_path_declares_name_before_mode(root, source, name, cutoff_start, false)
}

fn scala_active_path_declares_name_before_mode(
    root: Node<'_>,
    source: &str,
    name: &str,
    cutoff_start: usize,
    include_callable_names: bool,
) -> bool {
    let mut stack = vec![root];
    while let Some(node) = stack.pop() {
        if node.start_byte() >= cutoff_start {
            continue;
        }
        let enters_scope = SCALA_SCOPE_NODES.contains(&node.kind());
        let contains_cutoff = node.start_byte() <= cutoff_start && cutoff_start < node.end_byte();
        if enters_scope && !contains_cutoff {
            if node.kind() == "function_definition"
                && (include_callable_names || scala_is_local_function_definition(node))
                && scala_node_declares_name_before(node, source, name, 0, cutoff_start)
            {
                return true;
            }
            continue;
        }

        match node.kind() {
            "class_definition" | "extension_definition" | "function_definition" => {
                if scala_parameters_declare_name_before(node, source, name, cutoff_start) {
                    return true;
                }
                if node.kind() == "function_definition"
                    && scala_is_local_function_definition(node)
                    && scala_node_declares_name_before(node, source, name, 0, cutoff_start)
                {
                    return true;
                }
            }
            "case_clause"
                if node.child_by_field_name("pattern").is_some_and(|pattern| {
                    pattern.end_byte() <= cutoff_start
                        && scala_pattern_binder_names(pattern, source).contains(&name)
                }) =>
            {
                return true;
            }
            "val_definition" | "var_definition"
                if !scala_is_direct_member_value_definition(node)
                    && scala_node_declares_name_before(node, source, name, 0, cutoff_start) =>
            {
                return true;
            }
            _ => {}
        }

        let mut cursor = node.walk();
        let mut children: Vec<_> = node
            .named_children(&mut cursor)
            .take_while(|child| child.start_byte() < cutoff_start)
            .collect();
        children.reverse();
        stack.extend(children);
    }
    false
}

fn scala_parameters_declare_name_before(
    node: Node<'_>,
    source: &str,
    name: &str,
    cutoff_start: usize,
) -> bool {
    scala_parameters_declare_name_before_with_step(
        node,
        cutoff_start,
        || true,
        |child| {
            Some(scala_node_declares_name_before(
                child,
                source,
                name,
                0,
                cutoff_start,
            ))
        },
    )
    .expect("unbounded Scala parameter lookup cannot exhaust its scope")
}

fn scala_parameters_declare_name_before_with_step(
    node: Node<'_>,
    cutoff_start: usize,
    mut scope_step: impl FnMut() -> bool,
    mut declares_before: impl FnMut(Node<'_>) -> Option<bool>,
) -> Option<bool> {
    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) {
        if !scope_step() {
            return None;
        }
        if matches!(child.kind(), "parameters" | "class_parameters")
            && child.start_byte() < cutoff_start
            && declares_before(child)?
        {
            return Some(true);
        }
    }
    Some(false)
}

fn scala_parameters_declare_name_before_bounded(
    session: &ResolutionSession,
    node: Node<'_>,
    source: &str,
    name: &str,
    cutoff_start: usize,
) -> Option<bool> {
    scala_parameters_declare_name_before_with_step(
        node,
        cutoff_start,
        || session.scope_step(),
        |child| {
            scala_node_declares_name_before_bounded(session, child, source, name, 0, cutoff_start)
        },
    )
}

fn scala_active_path_declares_name_after(
    node: Node<'_>,
    source: &str,
    name: &str,
    lower_bound: usize,
    target_byte: usize,
) -> bool {
    if target_byte < node.start_byte() || node.end_byte() <= target_byte {
        return false;
    }

    let mut containing_child = None;
    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) {
        if child.start_byte() <= target_byte && target_byte < child.end_byte() {
            containing_child = Some(child);
        }
        if child.start_byte() >= target_byte || child.end_byte() <= lower_bound {
            continue;
        }
        if scala_node_declares_name_before(child, source, name, lower_bound, target_byte) {
            return true;
        }
    }

    containing_child.is_some_and(|child| {
        scala_active_path_declares_name_after(child, source, name, lower_bound, target_byte)
    })
}

fn scala_node_declares_name_before(
    node: Node<'_>,
    source: &str,
    name: &str,
    lower_bound: usize,
    target_byte: usize,
) -> bool {
    match node.kind() {
        "parameter" | "class_parameter" => {
            node.child_by_field_name("name").is_some_and(|name_node| {
                lower_bound <= name_node.start_byte()
                    && name_node.start_byte() < target_byte
                    && scala_node_text(name_node, source).trim() == name
            })
        }
        "parameters" | "class_parameters" => {
            let mut cursor = node.walk();
            node.named_children(&mut cursor).any(|child| {
                scala_node_declares_name_before(child, source, name, lower_bound, target_byte)
            })
        }
        "val_definition" | "var_definition" => {
            if node.start_byte() >= target_byte {
                return false;
            }
            node.child_by_field_name("pattern").is_some_and(|pattern| {
                lower_bound <= pattern.start_byte()
                    && scala_definition_binder_names(pattern, source).contains(&name)
            })
        }
        "enumerator" => {
            scala_enumerator_visible_pattern(node, target_byte).is_some_and(|pattern| {
                lower_bound <= pattern.start_byte()
                    && scala_pattern_binder_names(pattern, source).contains(&name)
            })
        }
        "function_definition" => node.child_by_field_name("name").is_some_and(|name_node| {
            lower_bound <= name_node.start_byte()
                && name_node.start_byte() < target_byte
                && scala_node_text(name_node, source).trim() == name
        }),
        _ => false,
    }
}

fn scala_node_declares_name_before_bounded(
    session: &ResolutionSession,
    node: Node<'_>,
    source: &str,
    name: &str,
    lower_bound: usize,
    target_byte: usize,
) -> Option<bool> {
    match node.kind() {
        "parameter" | "class_parameter" => {
            let Some(name_node) = node.child_by_field_name("name") else {
                return Some(false);
            };
            if !session.scope_step() {
                return None;
            }
            Some(
                lower_bound <= name_node.start_byte()
                    && name_node.start_byte() < target_byte
                    && scala_node_text(name_node, source).trim() == name,
            )
        }
        "parameters" | "class_parameters" => {
            let mut cursor = node.walk();
            for child in node.named_children(&mut cursor) {
                if !session.scope_step() {
                    return None;
                }
                if scala_node_declares_name_before_bounded(
                    session,
                    child,
                    source,
                    name,
                    lower_bound,
                    target_byte,
                )? {
                    return Some(true);
                }
            }
            Some(false)
        }
        "val_definition" | "var_definition" => {
            if node.start_byte() >= target_byte {
                return Some(false);
            }
            let Some(pattern) = node.child_by_field_name("pattern") else {
                return Some(false);
            };
            if !session.scope_step() {
                return None;
            }
            if lower_bound > pattern.start_byte() {
                return Some(false);
            }
            scala_definition_declares_name_bounded(session, pattern, source, name)
        }
        "enumerator" => {
            let Some(pattern) =
                scala_enumerator_visible_pattern_bounded(session, node, target_byte)?
            else {
                return Some(false);
            };
            if lower_bound > pattern.start_byte() {
                return Some(false);
            }
            scala_pattern_declares_name_bounded(session, pattern, source, name)
        }
        "function_definition" => {
            let Some(name_node) = node.child_by_field_name("name") else {
                return Some(false);
            };
            if !session.scope_step() {
                return None;
            }
            Some(
                lower_bound <= name_node.start_byte()
                    && name_node.start_byte() < target_byte
                    && scala_node_text(name_node, source).trim() == name,
            )
        }
        _ => Some(false),
    }
}

fn scala_enumerator_visible_pattern(
    enumerator: Node<'_>,
    reference_byte: usize,
) -> Option<Node<'_>> {
    scala_enumerator_visible_pattern_checked(enumerator, reference_byte, || true).flatten()
}

fn scala_enumerator_visible_pattern_bounded<'tree>(
    session: &ResolutionSession,
    enumerator: Node<'tree>,
    reference_byte: usize,
) -> Option<Option<Node<'tree>>> {
    scala_enumerator_visible_pattern_checked(enumerator, reference_byte, || session.scope_step())
}

fn scala_enumerator_visible_pattern_checked<'tree>(
    enumerator: Node<'tree>,
    reference_byte: usize,
    mut scope_step: impl FnMut() -> bool,
) -> Option<Option<Node<'tree>>> {
    let Some(pattern) = enumerator.named_child(0) else {
        return Some(None);
    };
    if !scope_step() {
        return None;
    }
    if pattern.kind() == "guard" {
        return Some(None);
    }
    let mut cursor = enumerator.walk();
    for child in enumerator.named_children(&mut cursor) {
        if !scope_step() {
            return None;
        }
        if child.start_byte() >= pattern.end_byte() && child.kind() != "guard" {
            return Some((child.end_byte() <= reference_byte).then_some(pattern));
        }
    }
    Some(None)
}

fn scala_pattern_declares_name_bounded(
    session: &ResolutionSession,
    pattern: Node<'_>,
    source: &str,
    name: &str,
) -> Option<bool> {
    if !scala_charge_named_descendants(session, pattern) {
        return None;
    }
    Some(scala_pattern_binder_names(pattern, source).contains(&name))
}

fn scala_definition_declares_name_bounded(
    session: &ResolutionSession,
    pattern: Node<'_>,
    source: &str,
    name: &str,
) -> Option<bool> {
    if !scala_charge_named_descendants(session, pattern) {
        return None;
    }
    Some(scala_definition_binder_names(pattern, source).contains(&name))
}

fn scala_charge_named_descendants(session: &ResolutionSession, root: Node<'_>) -> bool {
    let mut stack = vec![root];
    while let Some(node) = stack.pop() {
        let mut cursor = node.walk();
        for child in node.named_children(&mut cursor) {
            if !session.scope_step() {
                return false;
            }
            stack.push(child);
        }
    }
    true
}

fn scala_is_direct_member_value_definition_bounded(
    session: &ResolutionSession,
    node: Node<'_>,
) -> Option<bool> {
    scala_definition_boundary_with_step(node, || session.scope_step())
        .map(|boundary| boundary == ScalaDefinitionBoundary::TemplateMember)
}

fn scala_is_local_function_definition_bounded(
    session: &ResolutionSession,
    node: Node<'_>,
) -> Option<bool> {
    scala_definition_boundary_with_step(node, || session.scope_step())
        .map(|boundary| boundary == ScalaDefinitionBoundary::Local)
}

fn scala_existing_package_type_fqn(
    support: &dyn BoundedDefinitionLookup,
    package: &str,
    type_text: &str,
) -> Option<String> {
    let fqn = scala_package_type_fqn(package, type_text)?;
    support
        .fqn(&fqn)
        .into_iter()
        .any(|unit| unit.is_class() && unit.fq_name() == fqn)
        .then_some(fqn)
}

fn scala_package_type_fqn(package: &str, type_text: &str) -> Option<String> {
    let simple = scala_simple_name(type_text);
    if simple.is_empty() || !brokk_bifrost_jvm::scala::scala_type_is_single_segment(type_text) {
        return None;
    }
    if package.is_empty() {
        Some(simple.to_string())
    } else {
        Some(format!("{package}.{simple}"))
    }
}

fn scala_resolve_visible_type_annotation(
    ctx: ScalaLookupCtx<'_>,
    token: QueryToken<'_>,
    resolver: &ScalaNameResolver,
    type_text: &str,
    reference_byte: usize,
) -> Option<String> {
    if let Some(base) = type_text.trim().strip_suffix(".type") {
        return match resolver.resolve_owner(base, ScalaOwnerKind::SingletonObject) {
            ScalaNameResolution::Resolved(owner) => Some(owner.fqn),
            ScalaNameResolution::MissingExplicitImport
            | ScalaNameResolution::Ambiguous(_)
            | ScalaNameResolution::Unresolved => None,
        };
    }
    let base = scala_type_base_text(type_text.trim()).unwrap_or(type_text);
    match resolver.resolve_owner(base, ScalaOwnerKind::Class) {
        ScalaNameResolution::Resolved(owner) => return Some(owner.fqn),
        // An explicit import binds this name to a declaration the workspace
        // does not index, so the shared external declaration surface is the
        // only remaining party that can name the type the annotation denotes
        // (#3454). The import is structured evidence -- `import java.net.URL`
        // makes the annotation `URL` denote `java.net.URL` -- and the ladder
        // that says so is the one boundary refinement reads. A surface that
        // names nothing keeps the annotation exactly as unresolved as it was.
        ScalaNameResolution::MissingExplicitImport => {
            return scala_external_type_fqn(ctx, token, base);
        }
        ScalaNameResolution::Ambiguous(_) => return None,
        ScalaNameResolution::Unresolved => {}
    }
    if scala_type_annotation_has_explicit_import(ctx, token, type_text) {
        return None;
    }
    scala_package_name_of(ctx.scala, ctx.file)
        .and_then(|package| scala_existing_package_type_fqn(ctx.support, &package, type_text))
        .or_else(|| scala_enclosing_type_fqn(ctx, type_text, reference_byte))
        .or_else(|| scala_builtin_type_name(type_text).map(str::to_string))
        // A written qualified name (`java.net.URL`), a `java.lang` name, a
        // wildcard import, or a sibling in a jar-held package reaches
        // outside the workspace with no explicit import to say so; the same
        // external ladder names those from the spelling alone.
        .or_else(|| scala_external_type_fqn(ctx, token, base))
}

/// The fully-qualified name of the external type a written Scala type
/// spelling names, or `None` when the shared surface names none (#3454).
///
/// Used where workspace type resolution has already declined, so the
/// spelling is one no indexed declaration answers. The answer is the owner
/// half of the canonical external-callee identity a receiver of this type
/// publishes, which is what lets a modeled declaration -- the reviewed JDK
/// network model, for one -- bind through the JVM external route.
fn scala_external_type_fqn(
    ctx: ScalaLookupCtx<'_>,
    token: QueryToken<'_>,
    spelling: &str,
) -> Option<String> {
    if !ctx.scope_step() {
        return None;
    }
    ctx.scala.external_type_name(
        token,
        crate::analyzer::jvm::external::ConsumedJvmModels::read(ctx.analyzer),
        ctx.file,
        spelling,
    )
}

fn scala_resolve_visible_type_node(
    ctx: ScalaLookupCtx<'_>,
    token: QueryToken<'_>,
    resolver: &ScalaNameResolver,
    node: Node<'_>,
) -> Option<String> {
    let segments = scala_type_lookup_segments(node, ctx.source);
    if segments.is_empty() {
        return None;
    }
    match scala_early_visible_type_resolution(ctx, token, resolver, node) {
        ScalaTypeNamespaceResolution::Resolved(declaration) => {
            return Some(declaration.fq_name());
        }
        ScalaTypeNamespaceResolution::AuthoritativeMiss
        | ScalaTypeNamespaceResolution::Ambiguous(_) => return None,
        ScalaTypeNamespaceResolution::NoMatch => {}
    }
    scala_resolve_visible_type_node_after_lexical_miss(ctx, token, resolver, node)
}

fn scala_resolve_visible_type_declaration(
    ctx: ScalaLookupCtx<'_>,
    token: QueryToken<'_>,
    resolver: &ScalaNameResolver<'_>,
    node: Node<'_>,
) -> Option<CodeUnit> {
    match scala_early_visible_type_resolution(ctx, token, resolver, node) {
        ScalaTypeNamespaceResolution::Resolved(declaration) => return Some(declaration),
        ScalaTypeNamespaceResolution::AuthoritativeMiss
        | ScalaTypeNamespaceResolution::Ambiguous(_) => return None,
        ScalaTypeNamespaceResolution::NoMatch => {}
    }

    let segments = scala_type_lookup_segments(node, ctx.source);
    let kind = scala_type_node_owner_kind(node);
    if !segments.is_empty() {
        match scala_same_file_type_owner(ctx, &segments, kind) {
            ScalaNameResolution::Resolved(owner) => return Some(owner._declaration),
            ScalaNameResolution::Ambiguous(_) | ScalaNameResolution::MissingExplicitImport => {
                return None;
            }
            ScalaNameResolution::Unresolved => {}
        }
    }

    match resolver.resolve_type_node(node, ctx.source, kind) {
        ScalaNameResolution::Resolved(owner) => Some(owner._declaration),
        ScalaNameResolution::MissingExplicitImport
        | ScalaNameResolution::Ambiguous(_)
        | ScalaNameResolution::Unresolved => None,
    }
}

fn scala_wildcard_owner_segment_candidates(
    owners: impl IntoIterator<Item = ScalaWildcardImportOwner>,
    segments: &[String],
) -> Vec<String> {
    owners
        .into_iter()
        .flat_map(|owner| {
            let singleton = owner.is_singleton();
            scala_nested_type_candidates(owner.fqn, segments, singleton)
        })
        .collect()
}

fn scala_resolved_owner_fqn(resolution: ScalaNameResolution) -> Option<String> {
    match resolution {
        ScalaNameResolution::Resolved(owner) => Some(owner.fqn),
        ScalaNameResolution::MissingExplicitImport
        | ScalaNameResolution::Ambiguous(_)
        | ScalaNameResolution::Unresolved => None,
    }
}

fn scala_early_visible_type_resolution(
    ctx: ScalaLookupCtx<'_>,
    token: QueryToken<'_>,
    resolver: &ScalaNameResolver<'_>,
    node: Node<'_>,
) -> ScalaTypeNamespaceResolution {
    match scala_exact_lexical_type_namespace(ctx, token, resolver, node) {
        ScalaTypeNamespaceResolution::NoMatch => {}
        resolution => return resolution,
    }
    scala_exact_exported_qualified_type(ctx, resolver, node)
}

fn scala_resolve_visible_type_node_after_lexical_miss(
    ctx: ScalaLookupCtx<'_>,
    token: QueryToken<'_>,
    resolver: &ScalaNameResolver,
    node: Node<'_>,
) -> Option<String> {
    let segments = scala_type_lookup_segments(node, ctx.source);
    if segments.is_empty() {
        return None;
    }
    let kind = scala_type_node_owner_kind(node);
    let type_text = scala_node_text(node, ctx.source);
    if let Some(local) =
        scala_resolve_enclosing_qualified_type(ctx, resolver, node, &segments, kind)
    {
        return Some(local);
    }
    if !scala_type_annotation_has_explicit_import(ctx, token, type_text)
        && let Some(local) = scala_same_file_type_fqn(ctx, &segments, kind)
    {
        return Some(local);
    }
    match resolver.resolve_type_node(node, ctx.source, kind) {
        ScalaNameResolution::Resolved(owner) => Some(owner.fqn),
        ScalaNameResolution::MissingExplicitImport | ScalaNameResolution::Ambiguous(_) => None,
        // A structured qualified path is authoritative. Falling back to its
        // terminal spelling would allow `java.lang.Long` or
        // `_root_.scala.Boolean` to bind an unrelated root-level fixture.
        ScalaNameResolution::Unresolved if segments.len() > 1 => None,
        ScalaNameResolution::Unresolved => scala_resolve_visible_type_annotation(
            ctx,
            token,
            resolver,
            scala_node_text(node, ctx.source),
            node.start_byte(),
        ),
    }
}

/// Indexed template declarations enclosing `node`, innermost first.
///
/// Start from the analyzer's exact enclosing declaration and retain structured
/// parent identities throughout. This supplies the same lexical template chain
/// to ordinary type lookup and to the dedicated `private[X]` / `X.this`
/// namespace without reconstructing owners from rendered names.
fn scala_enclosing_template_units(
    scala: &ScalaAnalyzer,
    analyzer: &dyn IAnalyzer,
    file: &ProjectFile,
    node: Node<'_>,
) -> Vec<CodeUnit> {
    let range = Range {
        start_byte: node.start_byte(),
        end_byte: node.end_byte(),
        start_line: node.start_position().row,
        end_line: node.end_position().row,
    };
    brokk_bifrost_jvm::scala::imports::scala_enclosing_template_owner_units(
        analyzer.enclosing_code_unit(file, &range),
        |unit| scala.structural_parent_of(unit),
    )
}

/// The innermost `template_body` enclosing `node`: the scope in which the
/// members of the nearest enclosing class, trait, object or enum bind.
fn scala_enclosing_template_body_range(node: Node<'_>) -> Option<(usize, usize)> {
    let mut current = node.parent();
    while let Some(parent) = current {
        if parent.kind() == "template_body" {
            return Some((parent.start_byte(), parent.end_byte()));
        }
        current = parent.parent();
    }
    None
}

/// Whether an explicit Scala import binds `name` in a scope strictly nested
/// inside the innermost template body that encloses `node`.
///
/// SLS 2 ranks a local or inherited definition above an explicit import, but
/// that precedence only decides between bindings introduced in the SAME scope,
/// which is the reading [`resolve_scala_type`] applies when it runs this ladder
/// before import lookup. An import declared in a block or method body inside
/// the template that declares the name introduces its binding in an inner
/// scope, so it binds nearer the reference than the template's own member and
/// the precedence comparison never arises. This ladder only ever answers with a
/// member of an enclosing template, so it reports no match and lets the
/// import-tier probes answer instead.
///
/// The import's own lexical scope chain is parser-derived
/// ([`StructuredImportPath::lexical_scopes`], outermost to innermost), so the
/// comparison is a containment test between recorded scope spans.
fn scala_explicit_import_binds_below_enclosing_template(
    resolver: &ScalaNameResolver<'_>,
    node: Node<'_>,
    name: &str,
) -> bool {
    let Some(body) = scala_enclosing_template_body_range(node) else {
        return false;
    };
    resolver.visible_imports().any(|import| {
        if import.is_wildcard || import.local_name() != Some(name) {
            return false;
        }
        import.path.as_ref().is_some_and(|path| {
            path.declaration_start_byte <= node.start_byte()
                && path.lexical_scopes.last().is_some_and(|scope| {
                    let scope = (scope.start_byte, scope.end_byte);
                    // Strictly inside the template body, and still covering the
                    // reference: an import in a sibling block binds nothing here.
                    body.0 <= scope.0
                        && scope.1 <= body.1
                        && scope != body
                        && scope.0 <= node.start_byte()
                        && node.end_byte() <= scope.1
                })
        })
    })
}

fn scala_exact_lexical_type_namespace(
    ctx: ScalaLookupCtx<'_>,
    token: QueryToken<'_>,
    resolver: &ScalaNameResolver<'_>,
    node: Node<'_>,
) -> ScalaTypeNamespaceResolution {
    let lookup_node = scala_qualified_type_root(node);
    if scala_type_reference_is_singleton(lookup_node) {
        return ScalaTypeNamespaceResolution::NoMatch;
    }
    let segments = scala_type_lookup_segments(lookup_node, ctx.source);
    let Some(root_name) = segments.first() else {
        return ScalaTypeNamespaceResolution::NoMatch;
    };
    if let Some(binding) = scala_nearest_unindexed_type_binding(ctx.source, lookup_node, root_name)
    {
        return match binding {
            ScalaUnindexedTypeBinding::Authoritative => {
                ScalaTypeNamespaceResolution::AuthoritativeMiss
            }
            ScalaUnindexedTypeBinding::AnonymousRefinement(instance) => {
                if segments.len() > 1 {
                    ScalaTypeNamespaceResolution::AuthoritativeMiss
                } else {
                    scala_type_member_before_anonymous_refinement(
                        ctx,
                        token,
                        resolver,
                        lookup_node,
                        instance,
                        root_name,
                    )
                }
            }
        };
    }
    if scala_explicit_import_binds_below_enclosing_template(resolver, lookup_node, root_name) {
        return ScalaTypeNamespaceResolution::NoMatch;
    }
    let owners = scala_enclosing_template_units(ctx.scala, ctx.analyzer, ctx.file, node);
    // The exact type members one enclosing owner declares in its own body, in
    // the type namespace: nested classes and traits (never their companion
    // objects) plus type aliases.
    let mut direct_type_members = |owner: &CodeUnit, member: &str| -> Vec<CodeUnit> {
        ctx.direct_children_for_owner(owner)
            .into_iter()
            .filter(|unit| unit.identifier() == member)
            .filter(|unit| unit.source() == owner.source())
            .filter(|unit| ctx.scala.structural_parent_of(unit).as_ref() == Some(owner))
            .filter(|unit| {
                unit.is_class() && !unit.short_name().ends_with('$')
                    || ctx.scala.is_type_alias(unit)
            })
            .collect()
    };
    if segments.len() == 1
        && let Some(self_index) = owners.iter().position(|owner| {
            !owner.short_name().ends_with('$') && owner.identifier() == root_name.as_str()
        })
    {
        // SLS 2: a template's own name binds in the scope that encloses the
        // template, while the type members it declares bind inside its body.
        // A member type alias or nested type therefore shadows the enclosing
        // same-named template, as scalacheck's `private type Commands` inside
        // `trait Commands` does (#2175). Probe the owners at and inside the
        // self-named one for such a declaration before the self name wins.
        //
        // Only direct declarations shadow here: an enclosing class introduces
        // its own exact type name before any INHERITED type member, so this
        // probe supplies no ancestors and cannot be made ambiguous by an
        // incomplete supertype (for example an unindexed `Serializable` mixin).
        match resolve_exact_lexical_type_namespace(
            owners[..=self_index].iter().cloned(),
            root_name,
            false,
            &mut direct_type_members,
            |_| ScalaDirectAncestorResolution::Resolved(Vec::new()),
        ) {
            ScalaTypeNamespaceResolution::NoMatch => {
                return ScalaTypeNamespaceResolution::Resolved(owners[self_index].clone());
            }
            shadowing => return shadowing,
        }
    }
    if segments.len() > 1 {
        if let Some(owner) = owners
            .iter()
            .find(|owner| owner.identifier().trim_end_matches('$') == root_name)
        {
            let mut roots = if owner.short_name().ends_with('$') {
                vec![owner.clone()]
            } else {
                ctx.support
                    .fqn(&format!("{}$", owner.fq_name()))
                    .into_iter()
                    .filter(|candidate| {
                        candidate.is_class()
                            && candidate.short_name().ends_with('$')
                            && candidate.source() == owner.source()
                    })
                    .collect::<Vec<_>>()
            };
            sort_units(&mut roots);
            roots.dedup();
            return match roots.as_slice() {
                [] => ScalaTypeNamespaceResolution::AuthoritativeMiss,
                [_] => scala_exact_namespace_descendant(
                    ctx,
                    roots,
                    &segments[1..],
                    scala_type_node_owner_kind(lookup_node),
                ),
                // no contenders: the tie is the PATH ROOT's, so no declaration
                // of the terminal segment was ever in hand (#2167).
                [_, _, ..] => ScalaTypeNamespaceResolution::Ambiguous(Vec::new()),
            };
        }
        for owner in owners {
            let candidates =
                match scala_exact_owner_namespace_children(ctx, token, &owner, &segments[0]) {
                    ScalaExactMemberResolution::Found(candidates) => candidates,
                    // no contenders: the tie is an INTERMEDIATE segment's, so no
                    // declaration of the terminal segment was ever in hand (#2167).
                    ScalaExactMemberResolution::Ambiguous(_) => {
                        return ScalaTypeNamespaceResolution::Ambiguous(Vec::new());
                    }
                    ScalaExactMemberResolution::NoMatch => continue,
                };
            return scala_exact_namespace_descendant(
                ctx,
                candidates,
                &segments[1..],
                scala_type_node_owner_kind(lookup_node),
            );
        }
        return ScalaTypeNamespaceResolution::NoMatch;
    }
    let [name] = segments.as_slice() else {
        return ScalaTypeNamespaceResolution::NoMatch;
    };
    let lexical = resolve_exact_lexical_type_namespace(
        owners.iter().cloned(),
        name,
        false,
        &mut direct_type_members,
        |owner| ctx.direct_ancestors_for_owner(token, owner),
    );
    match lexical {
        ScalaTypeNamespaceResolution::NoMatch => {}
        other => return other,
    }
    if !matches!(
        resolver
            .resolve_explicit_owner_segments(&segments, scala_type_node_owner_kind(lookup_node)),
        ScalaNameResolution::Unresolved
    ) {
        return ScalaTypeNamespaceResolution::NoMatch;
    }

    for owner in owners {
        if owner.short_name().ends_with('$') {
            continue;
        }
        let companion_fqn = format!("{}$", owner.fq_name());
        let mut companions = ctx
            .support
            .fqn(&companion_fqn)
            .into_iter()
            .filter(|candidate| {
                candidate.is_class()
                    && candidate.fq_name() == companion_fqn
                    && candidate.source() == owner.source()
            })
            .collect::<Vec<_>>();
        sort_units(&mut companions);
        companions.dedup();
        let [companion] = companions.as_slice() else {
            if companions.is_empty() {
                continue;
            }
            // no contenders: the tie is the COMPANION owner's, so no
            // declaration of `name` was ever in hand (#2167).
            return ScalaTypeNamespaceResolution::Ambiguous(Vec::new());
        };
        let members = scala_exact_direct_namespace_children(
            ctx,
            companion,
            name,
            Some(ScalaOwnerKind::TypeNamespace),
        );
        match members.as_slice() {
            [member] => return ScalaTypeNamespaceResolution::Resolved(member.clone()),
            [_, _, ..] => return ScalaTypeNamespaceResolution::Ambiguous(members),
            [] => {}
        }
    }
    ScalaTypeNamespaceResolution::NoMatch
}

fn scala_exact_namespace_descendant(
    ctx: ScalaLookupCtx<'_>,
    mut candidates: Vec<CodeUnit>,
    segments: &[String],
    terminal_kind: ScalaOwnerKind,
) -> ScalaTypeNamespaceResolution {
    for (index, segment) in segments.iter().enumerate() {
        let terminal = index + 1 == segments.len();
        let mut next = candidates
            .iter()
            .flat_map(|candidate| {
                scala_exact_direct_namespace_children(
                    ctx,
                    candidate,
                    segment,
                    terminal.then_some(terminal_kind),
                )
            })
            .collect::<Vec<_>>();
        sort_units(&mut next);
        next.dedup();
        if next.is_empty() {
            return ScalaTypeNamespaceResolution::AuthoritativeMiss;
        }
        candidates = next;
    }
    match candidates.as_slice() {
        [declaration] => ScalaTypeNamespaceResolution::Resolved(declaration.clone()),
        [_, _, ..] => ScalaTypeNamespaceResolution::Ambiguous(candidates),
        [] => ScalaTypeNamespaceResolution::AuthoritativeMiss,
    }
}

fn scala_type_member_before_anonymous_refinement(
    ctx: ScalaLookupCtx<'_>,
    token: QueryToken<'_>,
    resolver: &ScalaNameResolver<'_>,
    lookup_node: Node<'_>,
    binding_instance: Node<'_>,
    name: &str,
) -> ScalaTypeNamespaceResolution {
    let mut current = Some(lookup_node);
    while let Some(node) = current {
        if node.kind() == "template_body" {
            let (owner, binding_tier) =
                if let Some(instance) = scala_anonymous_instance_for_template(node) {
                    let Some(ScalaExactArgument::Constructed(owner)) =
                        scala_exact_constructed_argument(ctx, token, resolver, instance)
                    else {
                        return ScalaTypeNamespaceResolution::AuthoritativeMiss;
                    };
                    (owner, instance == binding_instance)
                } else {
                    let Some(named_owner) = scala_named_template_owner(node) else {
                        return ScalaTypeNamespaceResolution::AuthoritativeMiss;
                    };
                    let ranges = ctx.analyzer.class_range_index(ctx.file);
                    let Some(owner) = ranges
                        .unit_for_exact_span(named_owner.start_byte(), named_owner.end_byte())
                        .cloned()
                    else {
                        return ScalaTypeNamespaceResolution::AuthoritativeMiss;
                    };
                    (owner, false)
                };
            match resolve_exact_lexical_type_namespace(
                std::iter::once(owner),
                name,
                false,
                |owner, member| {
                    scala_exact_direct_namespace_children(
                        ctx,
                        owner,
                        member,
                        Some(ScalaOwnerKind::TypeNamespace),
                    )
                },
                |owner| ctx.direct_ancestors_for_owner(token, owner),
            ) {
                ScalaTypeNamespaceResolution::Resolved(member) => {
                    return ScalaTypeNamespaceResolution::Resolved(member);
                }
                ScalaTypeNamespaceResolution::Ambiguous(_)
                | ScalaTypeNamespaceResolution::AuthoritativeMiss => {
                    return ScalaTypeNamespaceResolution::AuthoritativeMiss;
                }
                ScalaTypeNamespaceResolution::NoMatch if binding_tier => {
                    return ScalaTypeNamespaceResolution::AuthoritativeMiss;
                }
                ScalaTypeNamespaceResolution::NoMatch => {}
            }
        }
        current = node.parent();
    }
    ScalaTypeNamespaceResolution::AuthoritativeMiss
}

fn scala_exact_owner_namespace_children(
    ctx: ScalaLookupCtx<'_>,
    token: QueryToken<'_>,
    owner: &CodeUnit,
    name: &str,
) -> ScalaExactMemberResolution {
    let direct = scala_exact_direct_namespace_children(ctx, owner, name, None);
    if !direct.is_empty() {
        return ScalaExactMemberResolution::Found(direct);
    }

    let ControlFlow::Continue(mut frontier) =
        ScalaAncestorFrontier::new(owner, ctx.direct_ancestors_for_owner(token, owner))
    else {
        return ScalaExactMemberResolution::Ambiguous(Vec::new());
    };
    while let Some((level, tied)) = frontier.advance() {
        let mut matches = scala_tied_tier_declarations(&tied, name, |owner, member| {
            scala_exact_direct_namespace_children(ctx, owner, member, None)
        });
        for ancestor in level {
            if !frontier.mark_seen(&ancestor) {
                continue;
            }
            matches.extend(scala_exact_direct_namespace_children(
                ctx, &ancestor, name, None,
            ));
            if let ControlFlow::Break(()) =
                frontier.enqueue(ctx.direct_ancestors_for_owner(token, &ancestor))
            {
                return ScalaExactMemberResolution::Ambiguous(Vec::new());
            }
        }
        sort_units(&mut matches);
        matches.dedup();
        if !matches.is_empty() {
            return ScalaExactMemberResolution::Found(matches);
        }
    }
    ScalaExactMemberResolution::NoMatch
}

fn scala_exact_direct_namespace_children(
    ctx: ScalaLookupCtx<'_>,
    owner: &CodeUnit,
    name: &str,
    terminal_kind: Option<ScalaOwnerKind>,
) -> Vec<CodeUnit> {
    let mut candidates = ctx
        .direct_children_for_owner(owner)
        .into_iter()
        .filter(|unit| unit.identifier().trim_end_matches('$') == name)
        .filter(|unit| unit.source() == owner.source())
        .filter(|unit| ctx.scala.structural_parent_of(unit).as_ref() == Some(owner))
        .filter(|unit| {
            terminal_kind.map_or_else(
                || unit.is_class() && !unit.is_synthetic(),
                |kind| scala_unit_matches_owner_kind(ctx.scala, unit, kind),
            )
        })
        .collect::<Vec<_>>();
    sort_units(&mut candidates);
    candidates.dedup();
    candidates
}

fn scala_same_file_type_fqn(
    ctx: ScalaLookupCtx<'_>,
    segments: &[String],
    kind: ScalaOwnerKind,
) -> Option<String> {
    scala_resolved_owner_fqn(scala_same_file_type_owner(ctx, segments, kind))
}

/// The compilation unit's own package declarations bind before its imports.
/// Keep the exact declaration and ambiguity so term and type lookups share
/// this tier without promoting a package declaration from another file.
fn scala_same_file_type_owner(
    ctx: ScalaLookupCtx<'_>,
    segments: &[String],
    kind: ScalaOwnerKind,
) -> ScalaNameResolution {
    let package = scala_package_name_of(ctx.scala, ctx.file).unwrap_or_default();
    let candidates = scala_nested_type_candidates(package, segments, false);
    let mut matches = Vec::new();
    for candidate in candidates {
        let fqn = kind.exact_name(candidate);
        matches.extend(ctx.support.fqn(&fqn).into_iter().filter(|unit| {
            unit.fq_name() == fqn
                && unit.source() == ctx.file
                && scala_unit_matches_owner_kind(ctx.scala, unit, kind)
        }));
    }
    sort_units(&mut matches);
    matches.dedup();
    let owners = matches
        .into_iter()
        .map(|unit| ScalaOwnerIdentity {
            fqn: unit.fq_name(),
            kind,
            _declaration: unit,
        })
        .collect::<Vec<_>>();
    match owners.as_slice() {
        [] => ScalaNameResolution::Unresolved,
        [owner] => ScalaNameResolution::Resolved(owner.clone()),
        _ => ScalaNameResolution::Ambiguous(owners),
    }
}

fn scala_type_node_owner_kind(node: Node<'_>) -> ScalaOwnerKind {
    let mut current = Some(node);
    while let Some(node) = current {
        if node.kind() == "singleton_type" {
            return ScalaOwnerKind::SingletonObject;
        }
        current = node.parent().filter(|parent| {
            matches!(
                parent.kind(),
                "singleton_type" | "stable_type_identifier" | "generic_type"
            )
        });
    }
    ScalaOwnerKind::TypeNamespace
}

fn scala_resolve_enclosing_qualified_type(
    ctx: ScalaLookupCtx<'_>,
    resolver: &ScalaNameResolver,
    node: Node<'_>,
    type_segments: &[String],
    kind: ScalaOwnerKind,
) -> Option<String> {
    let mut owners = Vec::new();
    let mut current = node.parent();
    while let Some(parent) = current {
        if matches!(
            parent.kind(),
            "class_definition" | "object_definition" | "trait_definition" | "enum_definition"
        ) && let Some(name) = parent.child_by_field_name("name")
        {
            let name = scala_node_text(name, ctx.source).trim();
            if !name.is_empty() {
                owners.push(name.to_string());
            }
        }
        current = parent.parent();
    }
    owners.reverse();

    for prefix_len in (1..=owners.len()).rev() {
        let mut candidate = Vec::with_capacity(prefix_len + type_segments.len());
        candidate.extend(owners[..prefix_len].iter().cloned());
        candidate.extend(type_segments.iter().cloned());
        for package_prefix in resolver
            .package_prefixes
            .iter()
            .rev()
            .filter(|prefix| !prefix.is_empty())
        {
            match resolver.resolve_candidate_tier(
                scala_nested_type_candidates(package_prefix.clone(), &candidate, false),
                kind,
            ) {
                ScalaNameResolution::Resolved(owner) => return Some(owner.fqn),
                ScalaNameResolution::MissingExplicitImport | ScalaNameResolution::Ambiguous(_) => {
                    return None;
                }
                ScalaNameResolution::Unresolved => {}
            }
        }
        if resolver.package_prefixes.iter().all(String::is_empty) {
            match resolver.resolve_candidate_tier(
                scala_nested_type_candidates(String::new(), &candidate, false),
                kind,
            ) {
                ScalaNameResolution::Resolved(owner) => return Some(owner.fqn),
                ScalaNameResolution::MissingExplicitImport | ScalaNameResolution::Ambiguous(_) => {
                    return None;
                }
                ScalaNameResolution::Unresolved => {}
            }
        }
    }
    None
}

fn scala_resolve_receiver_type_annotation(
    ctx: ScalaLookupCtx<'_>,
    token: QueryToken<'_>,
    resolver: &ScalaNameResolver,
    type_text: &str,
    reference_byte: usize,
) -> Option<String> {
    scala_resolve_visible_type_annotation(ctx, token, resolver, type_text, reference_byte)
}

fn scala_enclosing_type_fqn(
    ctx: ScalaLookupCtx<'_>,
    type_text: &str,
    reference_byte: usize,
) -> Option<String> {
    let simple = scala_simple_name(type_text);
    if simple.is_empty() || !brokk_bifrost_jvm::scala::scala_type_is_single_segment(type_text) {
        return None;
    }
    let owner = scala_enclosing_class(ctx.analyzer, ctx.support, ctx.file, reference_byte)?;
    let candidate = format!("{}.{simple}", owner.fq_name());
    // A type alias is a `Class` unit too (#2878), but naming one here would
    // report the alias itself as the annotation's owner, and this path has no
    // way to follow the alias to what it stands for. Declining it keeps the
    // annotation unresolved, which is what lets a `val`'s initializer supply
    // the receiver type.
    ctx.analyzer
        .definitions(&candidate)
        .any(|unit| unit.is_class() && !ctx.scala.is_type_alias(&unit))
        .then_some(candidate)
}

fn scala_resolve_visible_term(
    ctx: ScalaLookupCtx<'_>,
    token: QueryToken<'_>,
    resolver: &ScalaNameResolver,
    node: Node<'_>,
    name: &str,
) -> Option<String> {
    if let Some(owner) =
        scala_enclosing_class(ctx.analyzer, ctx.support, ctx.file, node.start_byte())
        && owner.identifier().trim_end_matches('$') == name
    {
        let companion = format!("{}$", owner.fq_name().trim_end_matches('$'));
        if ctx
            .support
            .fqn(&companion)
            .into_iter()
            .any(|unit| unit.is_class() && unit.fq_name() == companion)
        {
            return Some(companion);
        }
    }
    if let Some(singleton) = scala_resolve_enclosing_qualified_type(
        ctx,
        resolver,
        node,
        &[name.to_string()],
        ScalaOwnerKind::SingletonObject,
    ) {
        return Some(singleton);
    }
    if let Some(singleton) = resolver.resolve_singleton(name) {
        return Some(singleton);
    }
    let owner =
        scala_resolve_visible_type_annotation(ctx, token, resolver, name, node.start_byte())?;
    if owner.ends_with('$') {
        return Some(owner);
    }
    let companion = format!("{owner}$");
    (!ctx.support.fqn(&companion).is_empty()).then_some(companion)
}

fn scala_resolve_visible_term_owner(
    ctx: ScalaLookupCtx<'_>,
    token: QueryToken<'_>,
    resolver: &ScalaNameResolver,
    root: Node<'_>,
    node: Node<'_>,
    name: &str,
) -> Option<String> {
    let bindings = scala_bindings_before(ctx, token, resolver, root, node.start_byte());
    if bindings.is_shadowed(name) {
        return precise_scala_binding(&bindings, name).and_then(|binding| binding.receiver_type);
    }
    scala_resolve_visible_term(ctx, token, resolver, node, name)
}

fn scala_type_annotation_has_explicit_import(
    ctx: ScalaLookupCtx<'_>,
    token: QueryToken<'_>,
    type_text: &str,
) -> bool {
    let simple = scala_simple_name(type_text);
    ctx.scala
        .import_info_of(token, ctx.file)
        .into_iter()
        .any(|import| {
            if import.is_wildcard {
                return false;
            }
            let Some(_path) = scala_import_path(&import) else {
                return false;
            };
            import.local_name() == Some(simple)
        })
}

fn scala_type_base_text(type_text: &str) -> Option<&str> {
    let base = brokk_bifrost_jvm::scala::scala_type_text_head(type_text, &['[', '<']).trim();
    (!base.is_empty() && base != type_text.trim()).then_some(base)
}

fn scala_fqn_outcome(
    support: &dyn BoundedDefinitionLookup,
    fqn: &str,
    reference: &str,
) -> DefinitionLookupOutcome {
    let candidates = scala_fqn_candidates(support, fqn, |_| true);
    scala_fqn_lookup_outcome(candidates, fqn, reference)
}

fn scala_type_fqn_outcome(
    ctx: ScalaLookupCtx<'_>,
    fqn: &str,
    reference: &str,
    kind: ScalaOwnerKind,
) -> DefinitionLookupOutcome {
    let candidates = scala_fqn_candidates(ctx.support, fqn, |unit| {
        scala_unit_matches_owner_kind(ctx.scala, unit, kind)
    });
    scala_fqn_lookup_outcome(candidates, fqn, reference)
}

fn scala_fqn_candidates(
    support: &dyn BoundedDefinitionLookup,
    fqn: &str,
    mut accepts: impl FnMut(&CodeUnit) -> bool,
) -> Vec<CodeUnit> {
    let mut candidates = support
        .fqn(fqn)
        .into_iter()
        .filter(|unit| accepts(unit))
        .collect::<Vec<_>>();
    if candidates.is_empty() {
        candidates = support
            .fqn_in_language(fqn, Language::Java)
            .into_iter()
            .filter(|unit| accepts(unit))
            .collect();
    }
    candidates
}

fn scala_fqn_lookup_outcome(
    candidates: Vec<CodeUnit>,
    fqn: &str,
    reference: &str,
) -> DefinitionLookupOutcome {
    if candidates.is_empty() {
        no_definition(
            "no_indexed_definition",
            format!("`{reference}` resolved to `{fqn}`, but no indexed definition was found"),
        )
    } else {
        candidates_outcome(candidates)
    }
}

fn scala_enclosing_class(
    analyzer: &dyn IAnalyzer,
    _support: &dyn BoundedDefinitionLookup,
    file: &ProjectFile,
    byte: usize,
) -> Option<CodeUnit> {
    analyzer
        .class_range_index(file)
        .enclosing_unit(byte)
        .cloned()
}

#[allow(clippy::too_many_arguments)]
fn scala_enclosing_member_shadows_bare_call(
    scala: &ScalaAnalyzer,
    analyzer: &dyn IAnalyzer,
    token: QueryToken<'_>,
    support: &dyn BoundedDefinitionLookup,
    cache: &ScalaLookupCache,
    file: &ProjectFile,
    byte: usize,
    name: &str,
) -> bool {
    let Some(owner) = scala_enclosing_class(analyzer, support, file, byte) else {
        return false;
    };
    if owner.identifier().trim_end_matches('$') == name {
        return false;
    }
    let ctx = ScalaLookupCtx {
        scala,
        token,
        analyzer,
        support,
        cache,
        file,
        source: "",
        session: None,
    };
    match scala_exact_owner_member_candidate_units(ctx, token, &owner, name, false) {
        // A bare call is shadowed by an enclosing member only when that member
        // is a term: a function, or a field. Since #2878 a Scala type alias is
        // a `Class`, so `is_field` alone answers the term-namespace question.
        ScalaExactMemberResolution::Found(candidates) => candidates
            .into_iter()
            .any(|unit| !unit.is_synthetic() && (unit.is_function() || unit.is_field())),
        ScalaExactMemberResolution::Ambiguous(_) => true,
        ScalaExactMemberResolution::NoMatch => false,
    }
}

fn scala_imported_member_shadows_bare_call(
    scala: &ScalaAnalyzer,
    token: QueryToken<'_>,
    support: &dyn BoundedDefinitionLookup,
    batch: &ScalaDefinitionContext,
    file: &ProjectFile,
    name: &str,
    call_shape: Option<&ScalaCallSiteShape>,
) -> bool {
    let file_package: &str = &batch.package;
    // One resolver for every wildcard import in the file: `for_file` re-derives
    // the file's package and import list, and this loop used to build it once
    // per wildcard import, once per occurrence (#2679).
    let mut wildcard_resolver = None;
    for import in batch.imports.iter() {
        let Some(path) = scala_import_path(import) else {
            continue;
        };
        if import.is_wildcard {
            let enclosing_owners = import
                .path
                .as_ref()
                .map(|structured_path| {
                    scala_enclosing_template_owner_fq_names(
                        scala,
                        scala,
                        file,
                        structured_path.declaration_start_byte,
                    )
                })
                .unwrap_or_default();
            let segments = import
                .path
                .as_ref()
                .map(|structured_path| structured_path.segments.as_slice())
                .unwrap_or(&[]);
            let resolver = wildcard_resolver.get_or_insert_with(|| {
                ForwardScalaNameResolver::for_file(scala, token, support, file)
            });
            if scala_wildcard_imported_member_units(
                scala,
                token,
                support,
                resolver,
                &path,
                file_package,
                &enclosing_owners,
                segments,
                name,
            )
            .into_iter()
            .filter(|unit| !scala.is_type_alias(unit))
            .any(|unit| {
                scala_member_unit_applies(
                    scala,
                    &unit,
                    call_shape,
                    ScalaCallableSiteRole::Ordinary,
                    false,
                )
            }) {
                return true;
            }
            continue;
        }

        if import.local_name() != Some(name) {
            continue;
        }
        for candidate in import_candidate_fq_names(&path, file_package) {
            let normalized = scala_normalized_fq_name(&candidate);
            if support
                .fqn(&candidate)
                .into_iter()
                .chain(support.fqn(&normalized))
                .chain(support.fqn(&format!("{candidate}$")))
                .any(|unit| (unit.is_function() || unit.is_field()) && !scala.is_type_alias(&unit))
            {
                return true;
            }
        }
    }
    false
}

const SCALA_SCOPE_NODES: &[&str] = &[
    "class_definition",
    "object_definition",
    "trait_definition",
    "enum_definition",
    "extension_definition",
    "function_definition",
    "block",
    "indented_block",
    "case_clause",
    "lambda_expression",
];

// #1337: `scala_active_path_node_visits_for_test` counts every AST node the active-path
// walk below visits while seeding the binding prefix visible at a cutoff. Issue #910's fix
// ("Bound Scala receiver binding inference") made that walk run once per lookup and thread
// its shared prefix down instead of recursively rebuilding it per receiver; a regression
// back to per-receiver rebuilding would make this count scale with the number of preceding
// factory-valued declarations instead of staying flat. `scala_receiver_binding_seed_is_bounded_across_repeated_companion_factories`
// pins that count directly instead of a wall-clock elapsed budget, which flaked under box
// load without actually verifying the algorithmic-complexity property it was meant to guard.
#[cfg(any(test, feature = "test-support"))]
thread_local! {
    static SCALA_ACTIVE_PATH_NODE_VISITS_FOR_TEST: std::cell::Cell<usize> =
        const { std::cell::Cell::new(0) };
}

/// Test-only counter of AST nodes visited by [`scala_seed_active_path`] on the calling
/// thread since the last [`reset_scala_active_path_node_visits_for_test`]. See #1337.
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn scala_active_path_node_visits_for_test() -> usize {
    SCALA_ACTIVE_PATH_NODE_VISITS_FOR_TEST.with(std::cell::Cell::get)
}

/// Resets the counter read by [`scala_active_path_node_visits_for_test`]. See #1337.
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn reset_scala_active_path_node_visits_for_test() {
    SCALA_ACTIVE_PATH_NODE_VISITS_FOR_TEST.with(|cell| cell.set(0));
}

fn scala_bindings_before(
    ctx: ScalaLookupCtx<'_>,
    token: QueryToken<'_>,
    resolver: &ScalaNameResolver,
    root: Node<'_>,
    cutoff_start: usize,
) -> LocalInferenceEngine<ScalaLocalBinding> {
    let mut bindings = LocalInferenceEngine::new(LocalInferenceConfig::default());
    scala_seed_active_path(ctx, token, resolver, root, cutoff_start, &mut bindings);
    bindings
}

fn scala_seed_active_path(
    ctx: ScalaLookupCtx<'_>,
    token: QueryToken<'_>,
    resolver: &ScalaNameResolver,
    node: Node<'_>,
    cutoff_start: usize,
    bindings: &mut LocalInferenceEngine<ScalaLocalBinding>,
) {
    let root = node;
    let mut stack = vec![node];
    while let Some(node) = stack.pop() {
        #[cfg(any(test, feature = "test-support"))]
        SCALA_ACTIVE_PATH_NODE_VISITS_FOR_TEST.with(|cell| cell.set(cell.get() + 1));
        if !ctx.scope_step() {
            return;
        }
        if node.start_byte() >= cutoff_start {
            continue;
        }
        let enters_scope = SCALA_SCOPE_NODES.contains(&node.kind());
        if enters_scope && !(node.start_byte() <= cutoff_start && cutoff_start < node.end_byte()) {
            if node.kind() == "function_definition"
                && scala_is_local_function_definition(node)
                && let Some(name) = node
                    .child_by_field_name("name")
                    .filter(|name| name.start_byte() < cutoff_start)
            {
                let name = scala_node_text(name, ctx.source).trim();
                if !name.is_empty() {
                    bindings.declare_shadow(name.to_string());
                }
            }
            continue;
        }
        if enters_scope {
            bindings.enter_scope();
        }
        match node.kind() {
            "class_definition" | "extension_definition" => {
                scala_seed_parameters(ctx, token, resolver, node, cutoff_start, bindings)
            }
            "function_definition" => {
                if scala_is_local_function_definition(node)
                    && let Some(name) = node.child_by_field_name("name")
                {
                    let name = scala_node_text(name, ctx.source).trim();
                    if !name.is_empty() {
                        bindings.declare_shadow(name.to_string());
                    }
                }
                scala_seed_parameters(ctx, token, resolver, node, cutoff_start, bindings);
            }
            "case_clause" => {
                if let Some(pattern) = node
                    .child_by_field_name("pattern")
                    .filter(|pattern| pattern.end_byte() <= cutoff_start)
                {
                    for name in scala_pattern_binder_names(pattern, ctx.source) {
                        bindings.declare_shadow(name.to_string());
                    }
                }
            }
            "enumerator" => {
                if let Some(pattern) = scala_enumerator_visible_pattern(node, cutoff_start) {
                    for name in scala_pattern_binder_names(pattern, ctx.source) {
                        bindings.declare_shadow(name.to_string());
                    }
                }
            }
            "val_definition" | "var_definition" if node.start_byte() < cutoff_start => {
                scala_seed_value_definition(
                    ctx,
                    token,
                    resolver,
                    root,
                    node,
                    cutoff_start,
                    bindings,
                )
            }
            "assignment_expression"
                if node.end_byte() <= cutoff_start && !is_scala_named_argument_assignment(node) =>
            {
                scala_refresh_assignment(ctx, token, resolver, root, node, bindings)
            }
            _ => {}
        }

        let mut cursor = node.walk();
        let mut children = Vec::new();
        for child in node.named_children(&mut cursor) {
            if !ctx.scope_step() {
                return;
            }
            if child.start_byte() >= cutoff_start {
                break;
            }
            children.push(child);
        }
        children.reverse();
        stack.extend(children);
    }
}

// A locally shadowed bare term is not a speculative object or type name.
fn scala_is_local_term(
    source: &str,
    value: Node<'_>,
    bindings: &LocalInferenceEngine<ScalaLocalBinding>,
) -> bool {
    let value = brokk_bifrost_core::analyzer::tree_walk::unwrap_parenthesized_expression(value);
    matches!(value.kind(), "identifier" | "operator_identifier")
        && bindings.is_shadowed(scala_node_text(value, source).trim())
}

fn scala_refresh_assignment(
    ctx: ScalaLookupCtx<'_>,
    token: QueryToken<'_>,
    resolver: &ScalaNameResolver,
    root: Node<'_>,
    node: Node<'_>,
    bindings: &mut LocalInferenceEngine<ScalaLocalBinding>,
) {
    let (Some(left), Some(right)) = (
        node.child_by_field_name("left"),
        node.child_by_field_name("right"),
    ) else {
        return;
    };
    if !matches!(left.kind(), "identifier" | "operator_identifier") {
        return;
    }
    let name = scala_node_text(left, ctx.source).trim();
    if name.is_empty() || !bindings.is_shadowed(name) {
        return;
    }
    let declaration_owner =
        precise_scala_binding(bindings, name).and_then(|binding| binding.declaration_owner);
    let receiver_type = (!scala_is_local_term(ctx.source, right, bindings))
        .then(|| scala_constructed_type(ctx, token, right, resolver))
        .flatten()
        .or_else(|| {
            scala_call_result_type(
                ctx,
                token,
                resolver,
                root,
                right,
                right.start_byte(),
                bindings,
            )
        })
        .or_else(|| {
            matches!(right.kind(), "identifier" | "operator_identifier")
                .then(|| {
                    precise_scala_binding(bindings, scala_node_text(right, ctx.source).trim())
                        .and_then(|binding| binding.receiver_type)
                })
                .flatten()
        });
    seed_scala_binding(name, receiver_type, declaration_owner, bindings);
}

fn scala_seed_parameters(
    ctx: ScalaLookupCtx<'_>,
    token: QueryToken<'_>,
    resolver: &ScalaNameResolver,
    node: Node<'_>,
    cutoff_start: usize,
    bindings: &mut LocalInferenceEngine<ScalaLocalBinding>,
) {
    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) {
        if !ctx.scope_step() {
            return;
        }
        if !matches!(child.kind(), "parameters" | "class_parameters")
            || child.start_byte() >= cutoff_start
        {
            continue;
        }
        let mut inner = child.walk();
        for parameter in child.named_children(&mut inner) {
            if !ctx.scope_step() {
                return;
            }
            if matches!(parameter.kind(), "parameter" | "class_parameter")
                && parameter.start_byte() < cutoff_start
            {
                scala_seed_parameter(ctx, token, resolver, parameter, cutoff_start, bindings);
            }
        }
    }
}

fn scala_seed_parameter(
    ctx: ScalaLookupCtx<'_>,
    token: QueryToken<'_>,
    resolver: &ScalaNameResolver,
    parameter: Node<'_>,
    cutoff_start: usize,
    bindings: &mut LocalInferenceEngine<ScalaLocalBinding>,
) {
    let Some(name) = parameter.child_by_field_name("name") else {
        return;
    };
    if name.start_byte() >= cutoff_start {
        return;
    }
    let binding_name = scala_node_text(name, ctx.source).trim();
    if binding_name.is_empty() {
        return;
    }
    let type_node = parameter
        .child_by_field_name("type")
        .filter(|type_node| type_node.end_byte() <= cutoff_start);
    if let Some(declaration) = type_node.and_then(|type_node| {
        scala_resolve_visible_type_declaration(ctx, token, resolver, type_node)
    }) {
        seed_scala_binding_with_receiver_declaration(binding_name, declaration, None, bindings);
        return;
    }
    let resolved = type_node.and_then(|type_node| {
        let type_text = scala_node_text(type_node, ctx.source);
        scala_resolve_receiver_type_annotation(
            ctx,
            token,
            resolver,
            type_text,
            type_node.start_byte(),
        )
    });
    scala_seed_typed(binding_name, resolved, false, bindings);
}

fn scala_seed_value_definition(
    ctx: ScalaLookupCtx<'_>,
    token: QueryToken<'_>,
    resolver: &ScalaNameResolver,
    root: Node<'_>,
    node: Node<'_>,
    cutoff_start: usize,
    bindings: &mut LocalInferenceEngine<ScalaLocalBinding>,
) {
    let local_term = node
        .child_by_field_name("value")
        .filter(|value| value.end_byte() <= cutoff_start)
        .is_some_and(|value| scala_is_local_term(ctx.source, value, bindings));
    let exact_stable_owner = node
        .child_by_field_name("type")
        .is_none()
        .then(|| {
            if local_term {
                return None;
            }
            node.child_by_field_name("value")
                .filter(|value| value.end_byte() <= cutoff_start)
                .and_then(|value| scala_exact_stable_value_owner(ctx, resolver, value))
        })
        .flatten();
    let resolved = node
        .child_by_field_name("type")
        .filter(|type_node| type_node.end_byte() <= cutoff_start)
        .and_then(|type_node| {
            scala_resolve_visible_type_declaration(ctx, token, resolver, type_node)
                .filter(|declaration| !ctx.scala.is_type_alias(declaration))
                .map(|declaration| declaration.fq_name())
                .or_else(|| {
                    scala_resolve_receiver_type_annotation(
                        ctx,
                        token,
                        resolver,
                        scala_node_text(type_node, ctx.source),
                        type_node.start_byte(),
                    )
                })
        })
        .or_else(|| {
            node.child_by_field_name("value")
                .filter(|value| value.end_byte() <= cutoff_start)
                .filter(|_| !local_term)
                .and_then(|value| scala_constructed_type(ctx, token, value, resolver))
                .or_else(|| {
                    node.child_by_field_name("value")
                        .filter(|value| value.end_byte() <= cutoff_start)
                        .and_then(|value| {
                            // The active-path walk seeds definitions in source order, so
                            // `bindings` already is the exact prefix visible to this value.
                            // Rebuilding that prefix here recursively re-enters every earlier
                            // factory-valued definition and amplifies large files exponentially.
                            scala_call_result_type(
                                ctx,
                                token,
                                resolver,
                                root,
                                value,
                                value.start_byte(),
                                bindings,
                            )
                        })
                })
                .or_else(|| {
                    (!local_term)
                        .then(|| scala_constructor_type_text(scala_node_text(node, ctx.source)))
                        .flatten()
                        .and_then(|type_text| {
                            scala_resolve_visible_type_annotation(
                                ctx,
                                token,
                                resolver,
                                type_text,
                                node.start_byte(),
                            )
                        })
                })
        });
    let Some(pattern) = node.child_by_field_name("pattern") else {
        return;
    };
    if pattern.start_byte() >= cutoff_start {
        return;
    }
    let declaration_owner = scala_is_direct_member_value_definition(node)
        .then(|| {
            ctx.analyzer
                .class_range_index(ctx.file)
                .enclosing_unit(node.start_byte())
                .cloned()
        })
        .flatten();
    for name in scala_definition_binder_names(pattern, ctx.source) {
        if let Some(owner) = exact_stable_owner.clone() {
            seed_scala_binding_with_receiver_declaration(
                name,
                owner,
                declaration_owner.clone(),
                bindings,
            );
        } else {
            seed_scala_binding(name, resolved.clone(), declaration_owner.clone(), bindings);
        }
    }
}

fn scala_exact_stable_value_owner(
    ctx: ScalaLookupCtx<'_>,
    resolver: &ScalaNameResolver<'_>,
    value: Node<'_>,
) -> Option<CodeUnit> {
    if !matches!(
        value.kind(),
        "identifier" | "stable_identifier" | "field_expression"
    ) {
        return None;
    }
    let segments = scala_type_lookup_segments(value, ctx.source);
    let mut lexical_owner = ctx
        .analyzer
        .class_range_index(ctx.file)
        .enclosing_unit(value.start_byte())
        .cloned();
    while let Some(owner) = lexical_owner {
        if segments
            .first()
            .is_some_and(|root| root == &scala_simple_type_name(&owner))
            && let Some(exact) = scala_exact_nested_singleton_owner(ctx, &owner, &segments[1..])
        {
            return Some(exact);
        }
        lexical_owner = ctx.scala.structural_parent_of(&owner);
    }
    match resolver.resolve_owner_segments(&segments, ScalaOwnerKind::SingletonObject) {
        ScalaNameResolution::Resolved(owner) => Some(owner._declaration),
        ScalaNameResolution::MissingExplicitImport
        | ScalaNameResolution::Ambiguous(_)
        | ScalaNameResolution::Unresolved => None,
    }
}

fn scala_call_result_type(
    ctx: ScalaLookupCtx<'_>,
    token: QueryToken<'_>,
    resolver: &ScalaNameResolver,
    root: Node<'_>,
    value: Node<'_>,
    cutoff_start: usize,
    bindings: &LocalInferenceEngine<ScalaLocalBinding>,
) -> Option<String> {
    if value.kind() != "call_expression" {
        return None;
    }
    let function = value.child_by_field_name("function")?;
    match function.kind() {
        "field_expression" => {
            let receiver = function.child_by_field_name("value")?;
            let field = function.child_by_field_name("field")?;
            let member = scala_node_text(field, ctx.source).trim();
            if member.is_empty() {
                return None;
            }
            let owner =
                scala_receiver_type_fqn_with_bindings(ctx, token, resolver, receiver, bindings)?;
            if member == "copy" && scala_case_class_owner(ctx, &owner).is_some() {
                return Some(owner);
            }
            let include_companion = scala_receiver_allows_companion_lookup_with_bindings(
                ctx,
                token,
                resolver,
                root,
                receiver,
                cutoff_start,
                &owner,
                bindings,
            );
            let call_shape = scala_call_site_shape(ctx, token, root, field);
            let candidates = scala_applicable_member_candidate_units(
                ctx,
                token,
                &owner,
                member,
                include_companion,
                call_shape.as_ref(),
            );
            scala_coherent_function_return_type(ctx, candidates)
        }
        "identifier" => {
            let name = scala_node_text(function, ctx.source).trim();
            if name.is_empty() {
                return None;
            }
            if let Some(member_fqn) = resolver.resolve_member(name) {
                let call_shape = scala_call_site_shape(ctx, token, root, function);
                let candidates = scala_applicable_callable_candidate_units(
                    ctx,
                    ctx.support.fqn(&member_fqn),
                    call_shape.as_ref(),
                );
                // An explicit/direct imported member is an authoritative tier.
                // If its applicable overloads do not have one coherent return
                // type, do not fall through to an enclosing same-name member.
                return scala_coherent_function_return_type(ctx, candidates);
            }
            if let Some(unit) = resolve_in_enclosing_scopes(
                ctx.analyzer,
                ctx.file,
                name,
                function.start_byte(),
                |unit| unit.is_function(),
            ) {
                let call_shape = scala_call_site_shape(ctx, token, root, function);
                let candidates = scala_applicable_callable_candidate_units(
                    ctx,
                    ctx.support.fqn(&unit.fq_name()),
                    call_shape.as_ref(),
                );
                return scala_coherent_function_return_type(ctx, candidates);
            }
            let owner =
                scala_enclosing_class(ctx.analyzer, ctx.support, ctx.file, function.start_byte());
            if owner.is_none() {
                let root_candidates = scala_same_file_root_function_units(ctx, name);
                let call_shape = scala_call_site_shape(ctx, token, root, function);
                let candidates = scala_applicable_callable_candidate_units(
                    ctx,
                    root_candidates,
                    call_shape.as_ref(),
                );
                if let Some(result) = scala_coherent_function_return_type(ctx, candidates) {
                    return Some(result);
                }
            }
            let owner = owner?;
            let call_shape = scala_call_site_shape(ctx, token, root, function);
            let ScalaExactMemberResolution::Found(candidates) =
                scala_exact_owner_member_candidate_units(ctx, token, &owner, name, false)
            else {
                return None;
            };
            let candidates =
                scala_applicable_callable_candidate_units(ctx, candidates, call_shape.as_ref());
            scala_coherent_function_return_type(ctx, candidates)
        }
        _ => None,
    }
}

fn scala_function_return_type(ctx: ScalaLookupCtx<'_>, unit: &CodeUnit) -> Option<String> {
    let bundle = ctx.scala.canonical_source_facts(unit.source());
    let metadata;
    let (path, singleton) = if let Some(bundle) = &bundle {
        let callable = bundle
            .for_unit(unit)
            .find_map(|fact| fact.callable.as_ref())?;
        (
            callable
                .return_type_expression
                .as_ref()?
                .segments
                .as_slice(),
            callable.return_type_is_singleton,
        )
    } else {
        if brokk_bifrost_core::analyzer::common::language_for_file(unit.source()) == Language::Scala
        {
            return None;
        }
        metadata = ctx.scala.signature_metadata(unit).into_iter().next()?;
        (
            metadata.return_type_identity()?.nominal_name()?.path(),
            false,
        )
    };
    let kind = if singleton {
        ScalaOwnerKind::SingletonObject
    } else {
        ScalaOwnerKind::Class
    };
    let resolver = scala_name_resolver_for_unit(ctx.scala, ctx.token, ctx.support, unit);
    match resolver.resolve_owner_segments(path, kind) {
        ScalaNameResolution::Resolved(owner) => Some(if singleton {
            owner.fqn
        } else {
            owner.fqn.trim_end_matches('$').to_string()
        }),
        _ => None,
    }
}

fn scala_coherent_function_return_type(
    ctx: ScalaLookupCtx<'_>,
    candidates: Vec<CodeUnit>,
) -> Option<String> {
    let mut resolved = None;
    let mut matched = false;
    for unit in candidates.into_iter().filter(CodeUnit::is_function) {
        let return_type = scala_function_return_type(ctx, &unit)?;
        if resolved
            .as_ref()
            .is_some_and(|current| current != &return_type)
        {
            return None;
        }
        resolved = Some(return_type);
        matched = true;
    }
    matched.then_some(resolved).flatten()
}

fn scala_constructed_type(
    ctx: ScalaLookupCtx<'_>,
    token: QueryToken<'_>,
    node: Node<'_>,
    resolver: &ScalaNameResolver,
) -> Option<String> {
    if node.kind() == "call_expression"
        && let Some(function) = node
            .child_by_field_name("function")
            .or_else(|| node.named_child(0))
    {
        return scala_constructed_type(ctx, token, function, resolver);
    }
    if !matches!(
        node.kind(),
        "instance_expression" | "generic_type" | "type_identifier" | "identifier"
    ) {
        return None;
    }
    scala_constructed_type_child(node)
        .or_else(|| {
            matches!(
                node.kind(),
                "type_identifier" | "generic_type" | "identifier"
            )
            .then_some(node)
        })
        .and_then(|type_node| scala_resolve_visible_type_node(ctx, token, resolver, type_node))
}

fn scala_constructor_type_text(value_text: &str) -> Option<&str> {
    let trimmed = value_text.trim_start();
    let value = if let Some(after_keyword) = trimmed
        .strip_prefix("val ")
        .or_else(|| trimmed.strip_prefix("var "))
    {
        after_keyword.split_once('=')?.1.trim_start()
    } else {
        trimmed
    };
    let value = value.strip_prefix("new ").unwrap_or(value).trim_start();
    let end = value
        .find(|ch: char| !(ch.is_ascii_alphanumeric() || ch == '_' || ch == '.'))
        .unwrap_or(value.len());
    if end == 0 {
        return None;
    }
    let type_text = &value[..end];
    // `type_text` was scanned above as alphanumeric/`_`/`.` only, so `.` is the
    // only delimiter the shared splitter can find in it; taking its last
    // segment reproduces `rsplit('.').next()` exactly.
    let simple_name =
        brokk_bifrost_core::analyzer::symbol_path::parse_symbol_path(Language::Scala, type_text)
            .pop()
            .unwrap_or_else(|| type_text.to_string());
    simple_name
        .chars()
        .next()
        .is_some_and(|ch| ch.is_ascii_uppercase())
        .then_some(type_text)
}

fn scala_seed_typed(
    name: &str,
    resolved: Option<String>,
    _is_direct_member: bool,
    bindings: &mut LocalInferenceEngine<ScalaLocalBinding>,
) {
    seed_scala_binding(name, resolved, None, bindings);
}

/// The ancestor kinds that end the "is this declaration a template member or a
/// local?" walk with *member*.
///
/// `template_body` and `instance_expression` carry the anonymous class of
/// `new T { ... }`, which owns its members exactly like a named template does.
/// Without them the walk sailed past the anonymous body and reached whatever
/// block the layout happened to wrap the `new` in. A continuation-line
/// `val x =` followed by an indented `new T { ... }` gets an `indented_block`,
/// and a same-line one does not, so the same code was called local or not
/// depending on where the line broke (#1857). The declaration pass now models
/// these members under a synthetic owner (#1860). This boundary keeps them out
/// of the enclosing scope.
const SCALA_TEMPLATE_MEMBER_BOUNDARIES: [&str; 6] = [
    "class_definition",
    "object_definition",
    "trait_definition",
    "enum_definition",
    "template_body",
    "instance_expression",
];

const SCALA_LOCAL_DEFINITION_BOUNDARIES: [&str; 6] = [
    "function_definition",
    "block",
    "block_expression",
    "indented_block",
    "case_clause",
    "lambda_expression",
];

fn scala_is_direct_member_definition(node: Node<'_>) -> bool {
    scala_definition_boundary(node) == ScalaDefinitionBoundary::TemplateMember
}

fn scala_is_direct_member_value_definition(node: Node<'_>) -> bool {
    scala_is_direct_member_definition(node)
}

fn scala_is_local_function_definition(node: Node<'_>) -> bool {
    scala_definition_boundary(node) == ScalaDefinitionBoundary::Local
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ScalaDefinitionBoundary {
    Local,
    TemplateMember,
    Outside,
}

fn scala_definition_boundary(node: Node<'_>) -> ScalaDefinitionBoundary {
    scala_definition_boundary_with_step(node, || true)
        .expect("unbounded Scala definition lookup cannot exhaust its scope")
}

fn scala_definition_boundary_with_step(
    node: Node<'_>,
    mut scope_step: impl FnMut() -> bool,
) -> Option<ScalaDefinitionBoundary> {
    let mut current = node.parent();
    while let Some(ancestor) = current {
        if !scope_step() {
            return None;
        }
        if SCALA_LOCAL_DEFINITION_BOUNDARIES.contains(&ancestor.kind()) {
            return Some(ScalaDefinitionBoundary::Local);
        }
        if SCALA_TEMPLATE_MEMBER_BOUNDARIES.contains(&ancestor.kind()) {
            return Some(ScalaDefinitionBoundary::TemplateMember);
        }
        current = ancestor.parent();
    }
    Some(ScalaDefinitionBoundary::Outside)
}

fn scala_import_boundary_for_name(
    scala: &ScalaAnalyzer,
    token: QueryToken<'_>,
    support: &dyn BoundedDefinitionLookup,
    file: &ProjectFile,
    name: &str,
) -> bool {
    let simple = scala_simple_name(name);
    for import in scala.import_info_of(token, file) {
        let Some(path) = scala_import_path(&import) else {
            continue;
        };
        if import.is_wildcard {
            if !scala_workspace_package_exists(support, &path) {
                return true;
            }
            continue;
        }
        if import.local_name() == Some(simple)
            && supportless_scala_import_target_missing(support, &path)
        {
            return true;
        }
    }
    false
}

fn supportless_scala_import_target_missing(
    support: &dyn BoundedDefinitionLookup,
    path: &str,
) -> bool {
    let normalized = path.replace("$.", ".").trim_end_matches('$').to_string();
    !support.fqn_exists(path) && !support.fqn_exists(&normalized)
}

fn scala_workspace_package_exists(support: &dyn BoundedDefinitionLookup, package: &str) -> bool {
    support.package_exists(package)
}

fn scala_simple_name(name: &str) -> &str {
    brokk_bifrost_jvm::scala::scala_type_text_head(name, &['[', '(', '{', '.', ' ', '<']).trim()
}

use brokk_bifrost_analysis::analyzer::usages::get_definition::call_sites::CallSignatureContext;

use brokk_bifrost_analysis::analyzer::usages::get_definition::call_sites::is_call_expression_node;

use brokk_bifrost_analysis::analyzer::usages::get_definition::call_sites::scala_constructor_type_node;

use brokk_bifrost_analysis::analyzer::usages::get_definition::call_sites::scala_terminal_callee_leaf;

pub(crate) fn scala_call_reference_candidate(node: Node<'_>) -> bool {
    let mut current = node;
    while let Some(parent) = current.parent() {
        if is_call_expression_node(parent, Language::Scala)
            && scala_callee_node_for_call(parent).and_then(scala_terminal_callee_leaf) == Some(node)
        {
            return true;
        }
        current = parent;
    }
    false
}

pub(crate) fn scala_callee_node_for_call(node: Node<'_>) -> Option<Node<'_>> {
    match node.kind() {
        "call_expression" => node.child_by_field_name("function"),
        "instance_expression" => scala_constructor_type_node(node),
        "infix_expression" | "postfix_expression" => {
            brokk_bifrost_jvm::scala::structural::scala_call_function_node(node)
        }
        _ => None,
    }
}

pub(crate) fn scala_call_signature_context_for_node(
    node: Node<'_>,
    byte_offset: usize,
) -> Option<CallSignatureContext> {
    match node.kind() {
        "infix_expression" => {
            let operator = node.child_by_field_name("operator")?;
            let right = node.child_by_field_name("right")?;
            if byte_offset < right.start_byte() || byte_offset > right.end_byte() {
                return None;
            }
            Some(CallSignatureContext {
                callee_range: node_range(operator),
                active_parameter: 0,
            })
        }
        "postfix_expression" => {
            let method = scala_postfix_method_node(node)?;
            if byte_offset < method.start_byte() || byte_offset > method.end_byte() {
                return None;
            }
            Some(CallSignatureContext {
                callee_range: node_range(method),
                active_parameter: 0,
            })
        }
        _ => None,
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn resolve_definition_dispatch<'a>(
    analyzer: &'a dyn brokk_bifrost_analysis::analyzer::i_analyzer::IAnalyzer,
    token: brokk_bifrost_core::analyzer::query_token::QueryToken<'_>,
    context: &mut brokk_bifrost_analysis::analyzer::usages::get_definition::DefinitionBatchContext<
        'a,
        '_,
    >,
    request: &brokk_bifrost_analysis::analyzer::usages::get_definition::DefinitionLookupRequest,
    source: &std::sync::Arc<str>,
    tree: &Option<tree_sitter::Tree>,
    site: &brokk_bifrost_core::analyzer::usages::reference_site::ResolvedReferenceSite,
    _operation: Option<brokk_bifrost_analysis::navigation::NavigationOperation>,
    cancellation: Option<&brokk_bifrost_core::cancellation::CancellationToken>,
    _go_session: Option<
        &brokk_bifrost_core::analyzer::usages::resolution_session::ResolutionSession,
    >,
) -> std::ops::ControlFlow<
    brokk_bifrost_analysis::analyzer::usages::get_definition::DefinitionResolution,
    brokk_bifrost_analysis::analyzer::usages::get_definition::DefinitionResolution,
> {
    let mut outcome = scala::resolve_scala(
        analyzer,
        token,
        context,
        &request.file,
        source,
        tree.as_ref(),
        site,
    );
    // Navigation renders the incumbent resolver's outcome. A call's proof is
    // the selected native answer's, the same evidence Kotlin and the native
    // Scala route take.
    let evidence = crate::analyzer::jvm::native_points::scala_native_call_evidence(
        brokk_bifrost_analysis::analyzer::languages::BoundedReceiverQuery {
            analyzer,
            file: &request.file,
            source,
            tree: tree.as_ref(),
            site,
            budget: brokk_bifrost_core::analyzer::usages::receiver_analysis::INTERACTIVE_TYPE_LOOKUP_BUDGET,
            cancellation,
        },
        &mut outcome,
    );
    std::ops::ControlFlow::Continue(DefinitionResolution {
        outcome,
        evidence,
        call_binding_discharge_digests: Vec::new(),
    })
}

#[cfg(test)]
mod bounded_ast_tests {

    use crate::analyzer::usages::get_definition::scala::*;

    use brokk_bifrost_core::analyzer::usages::receiver_analysis::ReceiverAnalysisBudget;

    use brokk_bifrost_core::analyzer::config::AnalyzerConfig;

    use brokk_bifrost_analysis::analyzer::i_analyzer::InformationTier;

    use brokk_bifrost_core::analyzer::model::Language;

    use brokk_bifrost_core::analyzer::project::Project;

    use brokk_bifrost_core::analyzer::model::Range;

    use brokk_bifrost_core::analyzer::project::TestProject;

    use brokk_bifrost_analysis::analyzer::workspace::WorkspaceAnalyzer;

    use brokk_bifrost_core::path_utils::rel_path_string;

    use brokk_bifrost_analysis::test_support::AnalyzerFixture;
    use git2::{IndexAddOption, Repository, Signature};
    use std::sync::Arc;

    fn parse_scala(source: &str) -> Tree {
        brokk_bifrost_analysis::test_support::parse_fixture_tree(
            source,
            brokk_bifrost_jvm::scala::language::LANGUAGE.into(),
        )
    }

    #[test]
    fn bounded_lexical_context_scan_stops_on_cancellation() {
        let source = r#"
package alpha.beta

object Demo {
  def use(): Unit = Factory()
}
"#;
        let tree = parse_scala(source);
        let root = tree.root_node();
        let start = source.find("Factory").expect("Factory reference");
        let reference =
            scala_smallest_named_node_covering(None, root, start, start + "Factory".len())
                .expect("reference node");
        let cancellation = CancellationToken::cancel_after_checks_for_test(2);
        let session =
            ResolutionSession::bounded(ReceiverAnalysisBudget::default(), Some(&cancellation));

        assert!(scala_lexical_context_at(Some(&session), root, source, reference, start).is_none());
        assert!(matches!(
            session.finish(()),
            BoundedResolution::Cancelled { .. }
        ));
    }

    #[test]
    fn bounded_bare_apply_shadow_scan_stops_on_cancellation() {
        let source = r#"
object Demo {
  def use(): Unit = {
    val first = 1
    val second = 2
    Factory()
  }
}
"#;
        let tree = parse_scala(source);
        let root = tree.root_node();
        let cutoff = source.find("Factory").expect("Factory reference");
        let cancellation = CancellationToken::cancel_after_checks_for_test(3);
        let session =
            ResolutionSession::bounded(ReceiverAnalysisBudget::default(), Some(&cancellation));

        assert_eq!(
            scala_active_path_declares_name_before_in_session(
                Some(&session),
                root,
                source,
                "Factory",
                cutoff,
            ),
            None
        );
        assert!(matches!(
            session.finish(()),
            BoundedResolution::Cancelled { .. }
        ));
    }

    #[test]
    fn bounded_scala_full_lookup_observes_mid_walk_cancellation() {
        let mut source = String::from(
            r#"
class Service
object Factory {
  def makeService(): Service = new Service()
}
object Caller {
  def use(): Unit = {
"#,
        );
        for index in 0..96 {
            source.push_str(&format!("    val sibling{index} = {index}\n"));
        }
        source.push_str(
            r#"    Factory.makeService()
  }
}
"#,
        );
        let fixture =
            AnalyzerFixture::new_for_language(Language::Scala, &[("Receiver.scala", &source)]);
        let file = ProjectFile::new(fixture.project_root(), "Receiver.scala");
        let tree = parse_scala(&source);
        let start = source
            .find("Factory.makeService()")
            .expect("factory reference");
        let site = ResolvedReferenceSite {
            path: rel_path_string(&file),
            text: "Factory.makeService()".to_string(),
            range: Range {
                start_byte: start,
                end_byte: start + "Factory.makeService()".len(),
                start_line: 1,
                end_line: 1,
            },
            focus_start_byte: start,
            focus_end_byte: start + "Factory.makeService()".len(),
        };
        let scala =
            resolve_analyzer::<ScalaAnalyzer>(fixture.analyzer.analyzer()).expect("Scala analyzer");
        let cancellation = CancellationToken::new();
        let session =
            ResolutionSession::bounded(ReceiverAnalysisBudget::default(), Some(&cancellation));
        let provider = ScalaDefinitionProvider::new(scala, None, &session);
        let scope = AnalyzerQueryScope::new(fixture.analyzer.analyzer());
        let token = scope.token();
        let batch = bounded_scala_definition_context(scala, token, &file, &session);
        let walk = ScalaBoundedWalk::cancelling_after(&session, cancellation.clone(), 32);

        let resolution = bounded_scala_type_lookup_resolution(
            scala,
            token,
            &provider,
            &batch,
            &file,
            &source,
            tree.root_node(),
            &site,
            &walk,
        );
        let steps = walk.steps.get();
        let outcome = session.finish(resolution);

        assert_eq!(steps, 32, "cancellation must happen during the AST walk");
        assert!(
            matches!(
                outcome,
                BoundedResolution::Cancelled { work } if work.scope_nodes > 0
            ),
            "{outcome:#?}"
        );
    }

    #[test]
    fn bounded_scala_extension_lookup_keeps_budget_and_cancellation_terminal() {
        const SOURCE: &str = r#"
package app

trait Base
class Service extends Base

object Ops {
  extension (service: Base)
    def enhance(): Unit = ()
}

object Caller {
  import Ops.*

  def use(): Unit = {
    val service: Service = new Service()
    service.enhance()
  }
}
"#;
        let fixture =
            AnalyzerFixture::new_for_language(Language::Scala, &[("Receiver.scala", SOURCE)]);
        let file = ProjectFile::new(fixture.project_root(), "Receiver.scala");
        let tree = parse_scala(SOURCE);
        let start = SOURCE.rfind("enhance").expect("extension call");
        let site = ResolvedReferenceSite {
            path: rel_path_string(&file),
            text: "enhance".to_string(),
            range: Range {
                start_byte: start,
                end_byte: start + "enhance".len(),
                start_line: 1,
                end_line: 1,
            },
            focus_start_byte: start,
            focus_end_byte: start + "enhance".len(),
        };
        let scope = AnalyzerQueryScope::new(fixture.analyzer.analyzer());
        let token = scope.token();
        let complete = resolve_scala_bounded(
            fixture.analyzer.analyzer(),
            token,
            &file,
            SOURCE,
            Some(&tree),
            &site,
            ReceiverAnalysisBudget::default(),
            None,
        );
        let BoundedResolution::Complete { value, .. } = &complete else {
            panic!("bounded hierarchy extension lookup did not complete: {complete:#?}");
        };
        assert_eq!(
            value.status,
            DefinitionLookupStatus::Resolved,
            "{complete:#?}"
        );
        assert!(
            matches!(
                value.definitions.as_slice(),
                [definition] if definition.fq_name() == "app.Ops$.enhance"
            ),
            "{complete:#?}"
        );

        let cancellation = CancellationToken::new();
        cancellation.cancel();
        let cancelled = resolve_scala_bounded(
            fixture.analyzer.analyzer(),
            token,
            &file,
            SOURCE,
            Some(&tree),
            &site,
            ReceiverAnalysisBudget::default(),
            Some(&cancellation),
        );
        assert!(
            matches!(cancelled, BoundedResolution::Cancelled { .. }),
            "{cancelled:#?}"
        );
    }

    /// An inherited Scala member call, whose owner is only reachable through
    /// the declaring type's supertypes.
    const COLD_HIERARCHY_SOURCE: &str = r#"
package app

trait Base {
  def run(): Unit = ()
}

trait OtherBase {
  def run(): Unit = ()
}

class Child extends Base

object Caller {
  def use(): Unit = {
    val child: Child = new Child()
    child.run()
  }
}
"#;

    /// A warm reopen of a persisted store holding [`COLD_HIERARCHY_SOURCE`],
    /// with no file state retained in this process: every projection the
    /// resolution reads must come from the store.
    fn cold_scala_hierarchy_workspace(root: &std::path::Path) -> WorkspaceAnalyzer {
        let file = ProjectFile::new(root.to_path_buf(), "Hierarchy.scala");
        file.write(COLD_HIERARCHY_SOURCE)
            .expect("write Scala hierarchy fixture");

        let repository = Repository::init(root).expect("git repository");
        let mut config = repository.config().expect("git config");
        config
            .set_str("user.name", "Bifrost Test")
            .expect("git user name");
        config
            .set_str("user.email", "bifrost@example.com")
            .expect("git user email");
        let mut index = repository.index().expect("git index");
        index
            .add_all(["*"], IndexAddOption::DEFAULT, None)
            .expect("stage Scala fixture");
        index.write().expect("write git index");
        let tree_id = index.write_tree().expect("write git tree");
        let git_tree = repository.find_tree(tree_id).expect("git tree");
        let signature =
            Signature::now("Bifrost Test", "bifrost@example.com").expect("git signature");
        repository
            .commit(Some("HEAD"), &signature, &signature, "init", &git_tree, &[])
            .expect("commit Scala fixture");

        let project: Arc<dyn Project> =
            Arc::new(TestProject::new(root.to_path_buf(), Language::Scala));
        let cold =
            WorkspaceAnalyzer::build_persisted(Arc::clone(&project), AnalyzerConfig::default())
                .expect("cold persisted Scala analyzer");
        drop(cold);
        WorkspaceAnalyzer::build_persisted(project, AnalyzerConfig::default())
            .expect("warm persisted Scala analyzer")
    }

    /// The `child.run()` call site in [`COLD_HIERARCHY_SOURCE`].
    fn cold_scala_hierarchy_site(file: &ProjectFile) -> ResolvedReferenceSite {
        let start = COLD_HIERARCHY_SOURCE
            .rfind("run")
            .expect("inherited member call");
        ResolvedReferenceSite {
            path: rel_path_string(file),
            text: "run".to_string(),
            range: Range {
                start_byte: start,
                end_byte: start + "run".len(),
                start_line: 1,
                end_line: 1,
            },
            focus_start_byte: start,
            focus_end_byte: start + "run".len(),
        }
    }

    #[test]
    fn cold_bounded_scala_hierarchy_uses_limited_supertype_projection() {
        const SOURCE: &str = COLD_HIERARCHY_SOURCE;
        let _gc_guard =
            brokk_bifrost_analysis::analyzer::store::gc::set_min_interval_secs_for_test(i64::MAX);
        let temp = tempfile::tempdir().expect("temp dir");
        let root = temp.path().canonicalize().expect("canonical temp dir");
        let file = ProjectFile::new(root.clone(), "Hierarchy.scala");
        let warm = cold_scala_hierarchy_workspace(&root);
        let analyzer = warm.analyzer();
        analyzer
            .test_hooks()
            .reset_candidate_hydration_count_for_test();
        let scala = resolve_analyzer::<ScalaAnalyzer>(analyzer).expect("warm Scala analyzer");
        let tree = parse_scala(SOURCE);
        let site = cold_scala_hierarchy_site(&file);

        let scope = AnalyzerQueryScope::new(analyzer);
        let token = scope.token();
        let outcome = resolve_scala_bounded(
            analyzer,
            token,
            &file,
            SOURCE,
            Some(&tree),
            &site,
            ReceiverAnalysisBudget::default(),
            None,
        );
        let BoundedResolution::Complete { value, .. } = &outcome else {
            panic!("cold bounded Scala hierarchy did not complete: {outcome:#?}");
        };
        assert_eq!(
            value.status,
            DefinitionLookupStatus::Resolved,
            "{outcome:#?}"
        );
        assert!(
            matches!(
                value.definitions.as_slice(),
                [definition] if definition.fq_name() == "app.Base.run"
            ),
            "{outcome:#?}"
        );
        assert!(
            value
                .definitions
                .iter()
                .all(|definition| definition.fq_name() != "app.OtherBase.run"),
            "NULL-key fallback must retain owner-qualified short-name discrimination: {outcome:#?}"
        );
        assert_eq!(
            scala.full_hydration_count_for_test(),
            0,
            "bounded hierarchy lookup must not point-hydrate cold file state"
        );
        assert_eq!(
            scala.bulk_hydration_count_for_test(),
            0,
            "bounded hierarchy lookup must not bulk-hydrate cold file state"
        );
    }

    /// The supertype tier is crossed, exactly once, and counted -- issue #2423
    /// milestone C.
    ///
    /// Every other `InformationTier::Supertypes` pin in the suite asserts
    /// *zero*, because on a freshly analyzed project the answer is served from
    /// retained file state before `raw_supertypes_limited` reaches its store
    /// read. A counter only ever asserted zero cannot tell "the query stayed
    /// off the tier" from "the increment was deleted". This is the positive
    /// half: a warm reopen of a persisted store retains no file state for
    /// `Hierarchy.scala`, so resolving the inherited `child.run()` must fall
    /// through to `raw_supertypes_for_unit_limited` for `app.Child` -- once,
    /// for the one declaring type whose supertypes the resolution needs.
    #[test]
    fn cold_bounded_scala_hierarchy_counts_one_supertype_tier_crossing() {
        let _gc_guard =
            brokk_bifrost_analysis::analyzer::store::gc::set_min_interval_secs_for_test(i64::MAX);
        let temp = tempfile::tempdir().expect("temp dir");
        let root = temp.path().canonicalize().expect("canonical temp dir");
        let file = ProjectFile::new(root.clone(), "Hierarchy.scala");
        let warm = cold_scala_hierarchy_workspace(&root);
        let analyzer = warm.analyzer();
        let tree = parse_scala(COLD_HIERARCHY_SOURCE);
        let site = cold_scala_hierarchy_site(&file);

        let scope = AnalyzerQueryScope::new(analyzer);
        let outcome = resolve_scala_bounded(
            analyzer,
            scope.token(),
            &file,
            COLD_HIERARCHY_SOURCE,
            Some(&tree),
            &site,
            ReceiverAnalysisBudget::default(),
            None,
        );

        let BoundedResolution::Complete { value, .. } = &outcome else {
            panic!("cold bounded Scala hierarchy did not complete: {outcome:#?}");
        };
        assert!(
            matches!(
                value.definitions.as_slice(),
                [definition] if definition.fq_name() == "app.Base.run"
            ),
            "the counted crossing is the one that produced the answer: {outcome:#?}"
        );
        assert_eq!(
            scope.tier_access_count(InformationTier::Supertypes),
            1,
            "one supertype-storage read, for the one declaring type `app.Child`"
        );
        assert_eq!(
            scope.tier_access_count(InformationTier::UsageGraph),
            0,
            "a bounded definition lookup must not build the workspace usage index"
        );
    }

    #[test]
    fn bounded_scala_provider_resolves_java_member_by_exact_fqn() {
        const JAVA_SOURCE: &str = r#"
package java.sql;

public interface Statement {
    boolean execute(String sql);
}
"#;
        const SCALA_SOURCE: &str = r#"
package app

final class Caller {
  def invoke(statement: java.sql.Statement): Boolean = {
    statement.execute("select 1")
  }
}
"#;
        let fixture = AnalyzerFixture::new(&[
            ("Statement.java", JAVA_SOURCE),
            ("Caller.scala", SCALA_SOURCE),
        ]);
        let analyzer = fixture.analyzer.analyzer();
        let scala = resolve_analyzer::<ScalaAnalyzer>(analyzer).expect("Scala analyzer");
        let java = resolve_analyzer::<JavaAnalyzer>(analyzer).expect("Java analyzer");
        let session = ResolutionSession::bounded(ReceiverAnalysisBudget::default(), None);
        let provider = ScalaDefinitionProvider::new(scala, Some(java), &session);

        let candidates = provider.fqn_in_language("java.sql.Statement.execute", Language::Java);

        assert!(
            candidates.iter().any(|candidate| {
                candidate.fq_name() == "java.sql.Statement.execute"
                    && candidate.source().language() == Language::Java
            }),
            "Scala's bounded provider must retain the exact Java member: {candidates:?}"
        );
        assert!(matches!(
            session.finish(()),
            BoundedResolution::Complete { .. }
        ));
    }

    #[test]
    fn bounded_scala_member_resolution_reaches_java_declaration() {
        const JAVA_SOURCE: &str = r#"
package java.sql;

public interface Statement {
    boolean execute(String sql);
}
"#;
        const SCALA_SOURCE: &str = r#"
import java.sql.Statement

object JdbcCalls {
  def statement(target: Statement, sql: String): Boolean = target.execute(sql)
}
"#;
        let fixture = AnalyzerFixture::new(&[
            ("java/sql/Statement.java", JAVA_SOURCE),
            ("JdbcCalls.scala", SCALA_SOURCE),
        ]);
        let analyzer = fixture.analyzer.analyzer();
        let file = ProjectFile::new(fixture.project_root(), "JdbcCalls.scala");
        let tree = parse_scala(SCALA_SOURCE);
        let start = SCALA_SOURCE.find("execute").expect("execute call");
        let site = ResolvedReferenceSite {
            path: rel_path_string(&file),
            text: "execute".to_owned(),
            range: Range {
                start_byte: start,
                end_byte: start + "execute".len(),
                start_line: 3,
                end_line: 3,
            },
            focus_start_byte: start,
            focus_end_byte: start + "execute".len(),
        };
        let scope = AnalyzerQueryScope::new(analyzer);
        let outcome = resolve_scala_bounded(
            analyzer,
            scope.token(),
            &file,
            SCALA_SOURCE,
            Some(&tree),
            &site,
            ReceiverAnalysisBudget::default(),
            None,
        );
        let BoundedResolution::Complete { value, .. } = outcome else {
            panic!("bounded Scala Java-member lookup did not complete: {outcome:#?}");
        };
        assert_eq!(value.status, DefinitionLookupStatus::Resolved, "{value:#?}");
        assert!(
            value.definitions.iter().any(|definition| {
                definition.fq_name() == "java.sql.Statement.execute"
                    && definition.source().language() == Language::Java
            }),
            "Scala member lookup must retain the exact Java declaration: {value:#?}"
        );
    }
}

#[cfg(test)]
mod batch_context_tests {
    #[test]
    #[brokk_bifrost_test_macros::hardwon("#7026: a backtick type name was cut at its space")]
    fn scala_quoted_type_dot_keeps_package_fqn() {
        assert_eq!(
            super::scala_package_type_fqn("sample", "`A.B`[Int]"),
            Some("sample.`A.B`".to_string())
        );
        assert_eq!(super::scala_type_base_text("`A[B`[Int]"), Some("`A[B`"));
        // A qualified spelling is not a type of this package, quoted or not.
        assert_eq!(
            super::scala_package_type_fqn("sample", "`A.B`.Missing"),
            None
        );
        assert_eq!(
            super::scala_package_type_fqn("sample", "Outer.Missing[Int]"),
            None
        );
        assert_eq!(
            super::scala_package_type_fqn("sample", "`A.B` . Missing"),
            None
        );
        assert_eq!(
            super::scala_package_type_fqn("sample", "::[Int]"),
            Some("sample.::".to_string())
        );
    }
    use brokk_bifrost_analysis::analyzer::usages::get_definition::test_support::resolve_definition_requests;

    use crate::analyzer::usages::get_definition::scala::*;

    use brokk_bifrost_analysis::test_support::AnalyzerFixture;
    use brokk_bifrost_test_macros::hardwon;
    #[test]
    #[hardwon(
        "04c089199ae3: Scala named-argument fixture verifies direct-child lookup state is reused without changing parameter resolution"
    )]
    fn scala_batch_context_reuses_direct_children_for_named_arguments() {
        // Asserts an incumbent-only cache counter; the native trial answers before that cache, so this moves or dies at the Scala flip.
        if std::env::var_os("BIFROST_TRIAL_NATIVE_SCALA").is_some() {
            return;
        }
        let source = "package demo\nobject Main {\n  class Widget(val alpha: Boolean, val beta: Boolean)\n  val widget = new Widget(alpha = true, beta = false)\n}\n";
        let fixture = AnalyzerFixture::new_for_language(Language::Scala, &[("main.scala", source)]);
        let file = ProjectFile::new(fixture.project_root(), "main.scala");
        let analyzer = fixture.analyzer.analyzer();
        let scope = AnalyzerQueryScope::new(analyzer);
        let mut context = DefinitionBatchContext::new(analyzer, scope.token());
        let requests = ["alpha", "beta"]
            .into_iter()
            .map(|needle| {
                let start_byte = source.rfind(needle).expect("named argument in source");
                DefinitionLookupRequest {
                    file: file.clone(),
                    line: None,
                    column: None,
                    start_byte: Some(start_byte),
                    end_byte: Some(start_byte + needle.len()),
                }
            })
            .collect::<Vec<_>>();

        let scope = AnalyzerQueryScope::new(analyzer);
        let token = scope.token();
        let _outcomes =
            resolve_definition_requests(analyzer, token, &mut context, requests, None, None);
        assert_eq!(
            context
                .language_state::<ScalaDefinitionState>()
                .scala_lookup_cache_counts(),
            (1, 0)
        );
    }
}

#[cfg(test)]
use brokk_bifrost_analysis::analyzer::{AnalyzerQueryScope, QueryScope};
