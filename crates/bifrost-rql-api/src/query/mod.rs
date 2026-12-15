//! The canonical typed IR for structural queries (issue #328), plus the JSON
//! frontends. JSON and RQL both parse into this same `CodeQuery` so the
//! matcher never sees syntax.
//!
//! Decoding is hand-rolled over `serde_json::Value` rather than derived: every
//! error carries the JSON path of the offending field (e.g.
//! `match.callee.name`), which is what lets agent callers self-correct, and
//! rules like "role `callee` requires a pattern kind that supports it" are
//! validation, not shape.

mod decode;
pub mod domain;
mod features;
mod ir;
mod json;
pub mod partition;
pub mod schema;
pub mod sexp;
mod source;

use regex::Regex;
use std::cell::RefCell;
use std::collections::HashMap;

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
enum RegexOptions {
    StringDefaults,
}

#[derive(Debug, Eq, Hash, PartialEq)]
struct RegexCacheKey {
    source: String,
    options: RegexOptions,
}

type CachedRegex = Result<Regex, regex::Error>;

struct RegexCache {
    scopes: usize,
    entries: HashMap<RegexCacheKey, CachedRegex>,
}

thread_local! {
    static REGEX_CACHE: RefCell<Option<RegexCache>> = const { RefCell::new(None) };
}

#[cfg(any(test, feature = "test-support"))]
thread_local! {
    static REGEX_COMPILATIONS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Owns a scoped regex cache until dropped.
#[must_use = "the cache lives until the guard is dropped"]
pub struct RegexCacheScope {
    _thread_bound: std::marker::PhantomData<std::rc::Rc<()>>,
}

impl Drop for RegexCacheScope {
    fn drop(&mut self) {
        REGEX_CACHE.with(|cache| {
            let mut cache = cache.borrow_mut();
            let active = cache.as_mut().expect("regex cache scope remains active");
            active.scopes -= 1;
            if active.scopes == 0 {
                *cache = None;
            }
        });
    }
}

/// Share a regex cache with enclosing scopes on this thread until all guards drop.
pub fn regex_cache_scope() -> RegexCacheScope {
    REGEX_CACHE.with(|cache| {
        let mut cache = cache.borrow_mut();
        let active = cache.get_or_insert_with(|| RegexCache {
            scopes: 0,
            entries: HashMap::new(),
        });
        active.scopes += 1;
    });
    RegexCacheScope {
        _thread_bound: std::marker::PhantomData,
    }
}

#[cfg(debug_assertions)]
#[doc(hidden)]
pub fn debug_assert_regex_cache_inactive() {
    REGEX_CACHE
        .with(|cache| debug_assert!(cache.borrow().is_none(), "regex decode pass must not nest"));
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn reset_regex_compilation_count_for_tests() {
    REGEX_COMPILATIONS.with(|count| count.set(0));
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn regex_compilation_count_for_tests() -> usize {
    REGEX_COMPILATIONS.with(|count| count.get())
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn regex_cache_active_for_tests() -> bool {
    REGEX_CACHE.with(|cache| cache.borrow().is_some())
}

fn compile_regex_uncached(source: &str) -> CachedRegex {
    #[cfg(any(test, feature = "test-support"))]
    REGEX_COMPILATIONS.with(|count| count.set(count.get() + 1));
    Regex::new(source)
}

fn cached_regex(source: &str) -> Option<CachedRegex> {
    let key = RegexCacheKey {
        source: source.to_owned(),
        options: RegexOptions::StringDefaults,
    };
    REGEX_CACHE.with(|cache| {
        cache
            .borrow()
            .as_ref()
            .and_then(|cache| cache.entries.get(&key).cloned())
    })
}

/// Retain only patterns decoded into query objects; validation-only patterns
/// are checked without insertion. A decode-pass scope retains only automata
/// also held by that pass's decoded query, plus small cached errors; it ends
/// with the pass and deliberately gives up cross-pass reuse.
fn compile_regex_retained(source: &str) -> CachedRegex {
    let cache_enabled = REGEX_CACHE.with(|cache| cache.borrow().is_some());
    if !cache_enabled {
        return compile_regex_uncached(source);
    }
    let key = RegexCacheKey {
        source: source.to_owned(),
        options: RegexOptions::StringDefaults,
    };
    if let Some(result) = cached_regex(source) {
        return result;
    }
    let result = compile_regex_uncached(source);
    REGEX_CACHE.with(|cache| {
        cache
            .borrow_mut()
            .as_mut()
            .expect("regex cache scope remains active")
            .entries
            .insert(key, result.clone());
    });
    result
}

fn check_regex(source: &str) -> CachedRegex {
    cached_regex(source).unwrap_or_else(|| compile_regex_uncached(source))
}

fn child_path(path: &str, field: &str) -> String {
    if path.is_empty() {
        field.to_string()
    } else {
        format!("{path}.{field}")
    }
}

fn index_path(path: &str, index: usize) -> String {
    format!("{path}[{index}]")
}

pub use ir::plan_code_languages;
pub use json::{configuration_facts_seed_to_json, plan_to_json};
use source::EnvironmentOptionKind;

pub use brokk_bifrost_core::analyzer::configuration::{
    ConfigurationMemberRole, ConfigurationScalarKind, ConfigurationValueProvenance,
};
pub use domain::*;
pub use ir::{
    AbsentMemberProofFilter, ArityConstraint, AssignmentRelationFilter, AssignmentRelationKind,
    BindingFilter, BindingOfOptions, BindingSeed, BranchRelationFilter, BranchRelationKind,
    CSharpRule, CallArgumentSelector, CallIdentity, CallInputSelector, CallReachability,
    CallSiteTraversalFilter, CallTraversalFilter, CandidateFilter, CandidateOutcomeLabel,
    CodeQuery, CodeQueryPlan, CodeQueryPlanSource, CodeQueryResultDetail, CodeQuerySeed,
    ConfigurationAbsenceScope, ConfigurationCodeMatch, ConfigurationCodeRelation,
    ConfigurationCompletenessFilter, ConfigurationFactsFilter, ConfigurationFactsSeed,
    ConfigurationKeyRelation, ConfigurationNodeKindFilter, ConfigurationRouteFilter,
    ConfigurationRouteSegmentFilter, ControlRelationFilter, CppProvenanceFilter, CppRule,
    CrossDomainCorrelation, CrossDomainRelation, CrossDomainRequirement, DEFAULT_LIMIT,
    DeclarationModifier, DeclarationStateFilter, DecoratorBindingFilter,
    DependencyConfigurationRelation, DependencyEvidenceFilter, DependencyEvidenceSeed, EdgeFilter,
    EnclosingPattern, ExportFilter, ExportSeed, FailureUseConsumer, FailureUseProvenance,
    FieldWriteValueTraversal, FlowRelationFilter, GenerationSiteFilter, GenerationSiteSeed,
    HierarchyTraversal, InstantiatedType, JavaRule, JoinKind, JoinPlan, JsRule,
    JsxAttributeValueTraversal, JsxElementIdentity, KeyedReadKeySelector, KeyedReadValueTraversal,
    LanguageRule, LanguageScopeConflict, MAX_ARITY, MAX_BINDING_NAME_LENGTH, MAX_CAPTURE_LENGTH,
    MAX_CONFIGURATION_FILTER_ENTRIES, MAX_CONFIGURATION_KEY_LENGTH,
    MAX_CONFIGURATION_ROUTE_SEGMENTS, MAX_CORRELATION_DOCUMENTS,
    MAX_DECORATOR_BINDING_FILTER_LENGTH, MAX_ENVIRONMENT_FILTER_ENTRIES, MAX_GLOB_LENGTH,
    MAX_KIND_LIST_ENTRIES, MAX_KWARG_NAME_LENGTH, MAX_KWARGS, MAX_LANGUAGE_FILTERS,
    MAX_OCCURRENCE_FILTER_ENTRIES, MAX_PATTERN_DEPTH, MAX_PATTERN_NODES, MAX_QUERY_BRANCHES,
    MAX_QUERY_PLAN_DEPTH, MAX_QUERY_PLAN_NODES, MAX_QUERY_STEPS, MAX_ROLE_LIST_ENTRIES,
    MAX_ROW_PREDICATES, MAX_STRING_PREDICATE_LENGTH, MAX_WHERE_GLOBS, OccurrenceFilter,
    OccurrenceSeed, PathFilter, PathSeed, Pattern, QueryError, QueryPathEntry, QueryPathScope,
    QueryPathScopeError, QueryPathSubtreeGlob, QueryRowLiteral, QueryRowPredicate,
    QueryRowPredicateOp, QueryRowPredicateOperand, QueryRowProjectionColumn, QueryStep,
    QueryValueKind, ReceiverTraversalFilter, ReferenceTraversalFilter, ResolvedCallFilter,
    ResolvedCallIdentity, ResolvedCallIdentityKind, ResolvedCallProof, ResolvedCallReceiverType,
    ResolvedValueAccess, ResolvedValueFilter, ResultContractFailureUseFilter, RewritePathFilter,
    RustRule, SCHEMA_VERSION, ScopeFilter, ScopeSeed, SegmentsOfOptions, SetOperator,
    StateEventFilter, StringPredicate, TaintTraversal, TypestateTraversal, UNATTRIBUTED_TIER_LABEL,
    ValueFlowTraversal, WitnessTraversal, compile_path_entry, exact_path_globs,
    intersect_language_scopes,
};
pub use partition::{IntersectCut, PlanPartitioning, PlanWidenDetail};
pub use schema::{
    ALL_CODE_QUERY_EXECUTION_MODES, CallTraversalCompleteness, CodeQueryExecutionMode,
    ConfigurationFactsFilterField, QueryStepOp, QueryStepShape, RuntimeKeyKind,
};
pub use source::{
    QuerySourceDiagnostic, QuerySourceEdit, QuerySourceFix, QuerySourceHelp, query_source_help_at,
    validate_query_source,
};

pub use json::dependency_evidence_seed_to_json;

#[cfg(test)]
mod author_contracts;

#[cfg(test)]
mod tests;
