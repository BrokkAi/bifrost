use super::child_path;
use super::domain::ConfigurationFormat;
use super::schema::{
    CallTraversalCompleteness, CodeQueryExecutionMode, QuerySemanticFacet, QueryStepOp,
    RuntimeKeyKind,
};
use crate::refs::{ProtocolRef, TaintResultRef, ValueFlowPlanRef};
use crate::structural::{
    CodeQueryJoinKey, CodeQueryRowField, CodeQueryRowScalarType, DetailedCodeQueryDomain,
};
use crate::structural::{
    ContractCaseKindFilter, GuardedPathDirection, GuardedPathEventFilter, ValueTransferDirection,
    ValueTransferPort,
};
use brokk_bifrost_analysis::analyzer::common::find_by_label;
use brokk_bifrost_core::analyzer::Language;
use brokk_bifrost_core::analyzer::configuration::{
    ConfigurationMemberRole, ConfigurationScalarKind, ConfigurationValueProvenance,
};
use brokk_bifrost_core::analyzer::cpp_class_facts::CppClassFactKind;
use brokk_bifrost_core::analyzer::cpp_facts::CppProvenanceRule;
use brokk_bifrost_core::analyzer::statement_facts::StatementFactKind;
use brokk_bifrost_core::analyzer::structural::body_relations::{BodyOwner, BodyState};
use brokk_bifrost_core::analyzer::structural::control_relation::{
    ControlExitPartition, ControlRelationKind,
};
use brokk_bifrost_core::analyzer::structural::edges::{OwnerRelation, SiteClass};
use brokk_bifrost_core::analyzer::structural::facts::{ArgumentMode, AssignmentSequenceKind};
use brokk_bifrost_core::analyzer::structural::flow_state::{
    FlowCertainty, FlowRelation as FlowRelationLabel, FlowSubjectKind, StateEventClass,
    StateEventReadCause,
};
use brokk_bifrost_core::analyzer::structural::kinds::{NormalizedKind, Role};
use brokk_bifrost_core::analyzer::structural::materialization::{
    DeclarationOrigin, ExportForm, GenerationInputClass, GenerationKind,
};
use brokk_bifrost_core::analyzer::structural::occurrences::{
    ALL_OCCURRENCE_ROLES, Namespace, OccurrenceClass, OccurrenceRole,
};
use brokk_bifrost_core::analyzer::structural::resolution::{
    BindingKind, BoundaryStatus, CandidateOutcome, DeclaredVisibility, HoistingClass,
    PrecedenceTier, RejectionReason,
};
use brokk_bifrost_core::analyzer::structural::rewrite_path::{
    RewriteDomainKind, RewriteOutcomeKind,
};
use brokk_bifrost_core::analyzer::usages::model::{
    ReferenceKind, UsageHitKind, UsageHitSurface, UsageProof,
};
use regex::Regex;
use std::fmt;
use std::num::NonZeroUsize;
use std::ops::Range;
use std::sync::LazyLock;

/// Error returned when conjoined path-scope groups exceed the query budget.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QueryPathScopeError {
    EmptyGroup,
    TooManyGlobs { count: usize, max: usize },
}

impl fmt::Display for QueryPathScopeError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyGroup => {
                formatter.write_str("a nested where group must contain at least one glob")
            }
            Self::TooManyGlobs { count, max } => {
                write!(formatter, "at most {max} globs are allowed, got {count}")
            }
        }
    }
}

impl std::error::Error for QueryPathScopeError {}

/// The glob `<entry>/**` derived from a glob `where` entry.
///
/// This is advice only: it names the subtree below the directory the authored
/// glob tried to select. Keeping the compiled pattern here means a caller
/// outside this crate never needs to know how `where` entries are compiled.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QueryPathSubtreeGlob(glob::Pattern);

impl QueryPathSubtreeGlob {
    /// The suggested glob text, `<entry>/**`.
    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }

    /// Whether the suggested glob selects `path`.
    pub fn matches(&self, path: &str) -> bool {
        self.0.matches(path)
    }
}

/// One compiled `where` entry: a literal path prefix or a glob.
///
/// A literal entry is an authored path with no glob syntax. It selects that
/// path itself and every path under it, so a directory name selects its
/// subtree and the empty entry (the workspace root, as normalization writes
/// it) selects every path. A trailing `/` is trimmed while compiling, so `src` and `src/`
/// compile to the same entry. An entry that contains any glob syntax keeps
/// ordinary glob semantics; it does not gain an implicit subtree.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum QueryPathEntry {
    /// A `where` entry with no glob syntax and no trailing `/`.
    LiteralPrefix(String),
    /// A `where` entry with glob syntax, matched exactly as authored.
    Glob(glob::Pattern),
}

impl QueryPathEntry {
    /// The authored entry text, with a literal entry's trailing `/` trimmed.
    pub fn as_str(&self) -> &str {
        match self {
            Self::LiteralPrefix(prefix) => prefix,
            Self::Glob(pattern) => pattern.as_str(),
        }
    }

    /// The glob `<entry>/**`, when this entry is a glob and that pattern is
    /// valid. The advisory that reports an unmatched glob uses it to suggest
    /// selecting everything below the directory the glob names.
    pub fn subtree_glob(&self) -> Option<QueryPathSubtreeGlob> {
        match self {
            Self::Glob(_) => {
                // Following the advice must give a query that still validates.
                // A glob that already ends in `/` names the directory itself.
                let text = format!("{}/**", self.as_str().trim_end_matches('/'));
                if text.len() > MAX_GLOB_LENGTH {
                    return None;
                }
                glob::Pattern::new(&text).ok().map(QueryPathSubtreeGlob)
            }
            Self::LiteralPrefix(_) => None,
        }
    }

    /// Whether this entry selects `path`.
    pub fn matches(&self, path: &str) -> bool {
        match self {
            // The empty prefix is the workspace root (for example its own
            // absolute path, normalized), which contains every path.
            Self::LiteralPrefix(prefix) => {
                prefix.is_empty()
                    || path == prefix
                    || path
                        .strip_prefix(prefix.as_str())
                        .is_some_and(|rest| rest.starts_with('/'))
            }
            Self::Glob(pattern) => pattern.matches(path),
        }
    }
}

/// Workspace-relative path scope as conjunctions of entry alternatives.
///
/// An empty group list means unscoped. Each inner group is the historical
/// flat `where` list: a path matches if any entry in every group matches it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct QueryPathScope {
    groups: Vec<Vec<QueryPathEntry>>,
}

impl QueryPathScope {
    pub fn from_flat(entries: Vec<QueryPathEntry>) -> Self {
        Self {
            groups: if entries.is_empty() {
                Vec::new()
            } else {
                vec![entries]
            },
        }
    }

    pub fn try_from_groups(groups: Vec<Vec<QueryPathEntry>>) -> Result<Self, QueryPathScopeError> {
        if groups.iter().any(|group| group.is_empty()) {
            return Err(QueryPathScopeError::EmptyGroup);
        }
        let count = groups.iter().map(Vec::len).sum::<usize>();
        if count > MAX_WHERE_GLOBS {
            return Err(QueryPathScopeError::TooManyGlobs {
                count,
                max: MAX_WHERE_GLOBS,
            });
        }
        let mut unique = Vec::with_capacity(groups.len());
        for group in groups {
            if !unique.contains(&group) {
                unique.push(group);
            }
        }
        Ok(Self { groups: unique })
    }

    /// Conjoin `self` with `other`, retaining the receiver's group order first.
    /// Identical redundant groups collapse; one surviving group remains flat.
    pub fn combine(&self, other: &Self) -> Result<Self, QueryPathScopeError> {
        let mut groups = self.groups.clone();
        for group in &other.groups {
            if !groups.contains(group) {
                groups.push(group.clone());
            }
        }
        Self::try_from_groups(groups)
    }

    pub fn groups(&self) -> &[Vec<QueryPathEntry>] {
        &self.groups
    }

    /// Every entry in every group, in group order.
    pub fn entries(&self) -> impl Iterator<Item = &QueryPathEntry> {
        self.groups.iter().flatten()
    }

    pub fn is_empty(&self) -> bool {
        self.groups.is_empty()
    }

    pub fn matches(&self, path: &str) -> bool {
        self.groups.is_empty()
            || self
                .groups
                .iter()
                .all(|group| group.iter().any(|entry| entry.matches(path)))
    }
}

/// Compile one authored `where` entry at the shared RQL boundary.
///
/// An entry with no glob syntax is a literal path prefix; a trailing `/` is
/// trimmed because it names a directory. Any `*`, `?`, `[` or `{` makes the
/// entry a glob, and globs keep their existing semantics.
pub fn compile_path_entry(text: &str) -> Result<QueryPathEntry, String> {
    if text.len() > MAX_GLOB_LENGTH {
        return Err(format!("glob must be at most {MAX_GLOB_LENGTH} bytes"));
    }
    if brokk_bifrost_core::path_utils::contains_glob_syntax(text) {
        return glob::Pattern::new(text)
            .map(QueryPathEntry::Glob)
            .map_err(|error| format!("invalid glob: {error}"));
    }
    // `/` alone stays as authored: it is not a workspace-relative directory,
    // so it must not trim to the empty workspace-root entry and select every
    // file.
    let prefix = match text.trim_end_matches('/') {
        "" => text,
        trimmed => trimmed,
    };
    Ok(QueryPathEntry::LiteralPrefix(prefix.to_owned()))
}

/// Conflict from conjoining two non-empty explicit language scopes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LanguageScopeConflict {
    pub local: Vec<String>,
    pub shared: Vec<String>,
}

impl fmt::Display for LanguageScopeConflict {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "language scopes are disjoint: {:?} and {:?}",
            self.local, self.shared
        )
    }
}

impl std::error::Error for LanguageScopeConflict {}

/// Intersect explicit language filters, preserving the local scope's order.
/// An empty vector means all languages and is not a statically disjoint scope.
pub fn intersect_language_scopes(
    local: &[Language],
    shared: &[Language],
) -> Result<Vec<Language>, LanguageScopeConflict> {
    if local.is_empty() {
        return Ok(shared.to_vec());
    }
    if shared.is_empty() {
        return Ok(local.to_vec());
    }
    let combined = local
        .iter()
        .filter(|language| shared.contains(language))
        .copied()
        .collect::<Vec<_>>();
    if combined.is_empty() {
        return Err(LanguageScopeConflict {
            local: local
                .iter()
                .map(|language| language.config_label().to_string())
                .collect(),
            shared: shared
                .iter()
                .map(|language| language.config_label().to_string())
                .collect(),
        });
    }
    Ok(combined)
}

pub const DEFAULT_LIMIT: usize = 100;
pub const MAX_WHERE_GLOBS: usize = 128;
pub const MAX_GLOB_LENGTH: usize = 1024;
pub const MAX_LANGUAGE_FILTERS: usize = 32;
pub const MAX_PATTERN_DEPTH: usize = 64;
pub const MAX_PATTERN_NODES: usize = 256;
pub const MAX_KIND_LIST_ENTRIES: usize = 32;
pub const MAX_ROLE_LIST_ENTRIES: usize = 64;
pub const MAX_KWARGS: usize = 64;
pub const MAX_STRING_PREDICATE_LENGTH: usize = 4096;
pub const MAX_CAPTURE_LENGTH: usize = 128;
pub const MAX_KWARG_NAME_LENGTH: usize = 128;
pub const MAX_QUERY_STEPS: usize = 16;
pub const MAX_ROW_PREDICATES: usize = 16;
pub const MAX_ROW_PREDICATE_SET_MEMBERS: usize = 64;
pub const MAX_ROW_PROJECTION_COLUMNS: usize = 32;
pub const MAX_ROW_FIELD_NAME_LENGTH: usize = 256;
pub const MAX_QUERY_BRANCHES: usize = 16;
pub const MAX_QUERY_PLAN_DEPTH: usize = 16;
pub const MAX_QUERY_PLAN_NODES: usize = 64;
/// Upper bound on entries in one occurrence-seed constrained-value filter.
pub const MAX_OCCURRENCE_FILTER_ENTRIES: usize = 32;
/// Upper bound on entries in one lexical-environment constrained-value filter.
/// Shared by the scope, binding and candidate filters for the same reason the
/// occurrence bound exists: a filter is an author's enumeration, not a data set.
pub const MAX_ENVIRONMENT_FILTER_ENTRIES: usize = 32;
/// Upper bound on the length of one `:name` entry of a binding filter.
pub const MAX_BINDING_NAME_LENGTH: usize = 256;
/// Upper bound on one exact decorator-binding identity filter value.
pub const MAX_DECORATOR_BINDING_FILTER_LENGTH: usize = 4096;
/// Upper bound on entries in one configuration-fact constrained-value filter.
pub const MAX_CONFIGURATION_FILTER_ENTRIES: usize = 32;
/// Upper bound on one exact configuration key in a route filter.
pub const MAX_CONFIGURATION_KEY_LENGTH: usize = 4096;
/// Upper bound on one decoded configuration scalar value in a seed filter.
pub const MAX_CONFIGURATION_VALUE_LENGTH: usize = 16 * 1024;
/// Upper bound on ordered segments in one configuration route alternative.
pub const MAX_CONFIGURATION_ROUTE_SEGMENTS: usize = 64;
/// The single supported CodeQuery/RQL schema version. The pre-1.0 lineage of
/// auto-compatible versions was collapsed to 1; a new version is minted only
/// when an existing query stops parsing or changes meaning.
///
/// A breaking rename made before RQL has any consumer outside this repository
/// does not mint a version either. Instead the renaming change migrates every
/// query written inside the repository -- policy packs, executable docs, test
/// fixtures, the MCP and Python surfaces, the editor grammar -- in the same
/// commit, so no reader is left holding an old spelling. Issue #1480 renamed
/// the lexical `reaching-binding` step to `binding-of` and the `assert-reaching`
/// policy family to `assert-binding-scope` under exactly this rule. Mint a
/// version once an out-of-repository consumer exists.
pub const SCHEMA_VERSION: u64 = 1;

/// Closed C/C++ declaration and preprocessor relations supported by the
/// declaration parity adapter.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CppRule {
    DuplicateIncludeGuard,
    MissingHeaderGuard,
    DeclarationHidesParameter,
    DeclarationHidesVariable,
    FunctionInBlock,
    LocalVariableHidesGlobalVariable,
    ShortGlobalName,
    CallWithNullSal,
    IgnoreReturnValueSal,
    InconsistentSal,
}

impl CppRule {
    pub const ALL: [Self; 10] = [
        Self::DuplicateIncludeGuard,
        Self::MissingHeaderGuard,
        Self::DeclarationHidesParameter,
        Self::DeclarationHidesVariable,
        Self::FunctionInBlock,
        Self::LocalVariableHidesGlobalVariable,
        Self::ShortGlobalName,
        Self::CallWithNullSal,
        Self::IgnoreReturnValueSal,
        Self::InconsistentSal,
    ];

    pub const fn label(self) -> &'static str {
        match self {
            Self::DuplicateIncludeGuard => "cpp/duplicate-include-guard",
            Self::MissingHeaderGuard => "cpp/missing-header-guard",
            Self::DeclarationHidesParameter => "cpp/declaration-hides-parameter",
            Self::DeclarationHidesVariable => "cpp/declaration-hides-variable",
            Self::FunctionInBlock => "cpp/function-in-block",
            Self::LocalVariableHidesGlobalVariable => "cpp/local-variable-hides-global-variable",
            Self::ShortGlobalName => "cpp/short-global-name",
            Self::CallWithNullSal => "cpp/call-with-null-sal",
            Self::IgnoreReturnValueSal => "cpp/ignore-return-value-sal",
            Self::InconsistentSal => "cpp/inconsistent-sal",
        }
    }

    pub fn from_label(label: &str) -> Option<Self> {
        find_by_label(Self::ALL.iter().copied(), label, Self::label)
    }
}

/// Closed C# structural relations that remain language-specific after generic
/// RQL facts have selected the ordinary declaration shapes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CSharpRule {
    StaticArray,
    UseNumberConstant,
    MissingXmldocParameter,
    UnknownXmldocParameter,
    MissingXmldocTypeParameter,
    UnknownXmldocTypeParameter,
}

impl CSharpRule {
    pub const ALL: [Self; 6] = [
        Self::StaticArray,
        Self::UseNumberConstant,
        Self::MissingXmldocParameter,
        Self::UnknownXmldocParameter,
        Self::MissingXmldocTypeParameter,
        Self::UnknownXmldocTypeParameter,
    ];

    pub const fn label(self) -> &'static str {
        match self {
            Self::StaticArray => "cs/static-array",
            Self::UseNumberConstant => "cs/use-number-constant",
            Self::MissingXmldocParameter => "csharp/missing-xmldoc-parameter",
            Self::UnknownXmldocParameter => "csharp/unknown-xmldoc-parameter",
            Self::MissingXmldocTypeParameter => "csharp/missing-xmldoc-type-parameter",
            Self::UnknownXmldocTypeParameter => "csharp/unknown-xmldoc-type-parameter",
        }
    }

    pub fn from_label(label: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|rule| rule.label() == label)
    }
}

/// Closed Java structural and declaration/type-shape relations used by the
/// CodeQL parity adapter.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum JavaRule {
    NonFinalImmutableField,
    NonPrivateField,
    MisnamedConstant,
    MisnamedVariable,
    UnderscoreIdentifier,
    EnumIdentifier,
    ConstructorTypo,
    RawConstructorInvocation,
    RawReturnType,
    RawVariable,
    TypeBoundExtendsFinal,
    TypeVariableHidesType,
    InconsistentJavadocThrows,
    UnknownJavadocParameter,
    UndocumentedException,
    UndocumentedFunction,
    UndocumentedParameter,
    UndocumentedReturnValue,
    UndocumentedType,
}

impl JavaRule {
    pub const ALL: [Self; 19] = [
        Self::NonFinalImmutableField,
        Self::NonPrivateField,
        Self::MisnamedConstant,
        Self::MisnamedVariable,
        Self::UnderscoreIdentifier,
        Self::EnumIdentifier,
        Self::ConstructorTypo,
        Self::RawConstructorInvocation,
        Self::RawReturnType,
        Self::RawVariable,
        Self::TypeBoundExtendsFinal,
        Self::TypeVariableHidesType,
        Self::InconsistentJavadocThrows,
        Self::UnknownJavadocParameter,
        Self::UndocumentedException,
        Self::UndocumentedFunction,
        Self::UndocumentedParameter,
        Self::UndocumentedReturnValue,
        Self::UndocumentedType,
    ];

    pub const fn label(self) -> &'static str {
        match self {
            Self::NonFinalImmutableField => "java/non-final-immutable-field",
            Self::NonPrivateField => "java/non-private-field",
            Self::MisnamedConstant => "java/misnamed-constant",
            Self::MisnamedVariable => "java/misnamed-variable",
            Self::UnderscoreIdentifier => "java/underscore-identifier",
            Self::EnumIdentifier => "java/enum-identifier",
            Self::ConstructorTypo => "java/constructor-typo",
            Self::RawConstructorInvocation => "java/raw-constructor-invocation",
            Self::RawReturnType => "java/raw-return-type",
            Self::RawVariable => "java/raw-variable",
            Self::TypeBoundExtendsFinal => "java/type-bound-extends-final",
            Self::TypeVariableHidesType => "java/type-variable-hides-type",
            Self::InconsistentJavadocThrows => "java/inconsistent-javadoc-throws",
            Self::UnknownJavadocParameter => "java/unknown-javadoc-parameter",
            Self::UndocumentedException => "java/undocumented-exception",
            Self::UndocumentedFunction => "java/undocumented-function",
            Self::UndocumentedParameter => "java/undocumented-parameter",
            Self::UndocumentedReturnValue => "java/undocumented-return-value",
            Self::UndocumentedType => "java/undocumented-type",
        }
    }

    pub fn from_label(label: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|rule| rule.label() == label)
    }
}

/// Closed JavaScript/TypeScript declaration, scope, and structural relations
/// used by the CodeQL parity adapter.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum JsRule {
    FunctionDeclarationConflict,
    VariableRedeclaration,
    VariableInitializationConflict,
    MissingVariableDeclaration,
    NestedFunctionReferenceInDefaultParameter,
    MissingThisQualifier,
    MixedStaticInstanceThisAccess,
    OverwrittenProperty,
    MisspelledIdentifier,
}

impl JsRule {
    pub const ALL: [Self; 9] = [
        Self::FunctionDeclarationConflict,
        Self::VariableRedeclaration,
        Self::VariableInitializationConflict,
        Self::MissingVariableDeclaration,
        Self::NestedFunctionReferenceInDefaultParameter,
        Self::MissingThisQualifier,
        Self::MixedStaticInstanceThisAccess,
        Self::OverwrittenProperty,
        Self::MisspelledIdentifier,
    ];

    pub const fn label(self) -> &'static str {
        match self {
            Self::FunctionDeclarationConflict => "js/function-declaration-conflict",
            Self::VariableRedeclaration => "js/variable-redeclaration",
            Self::VariableInitializationConflict => "js/variable-initialization-conflict",
            Self::MissingVariableDeclaration => "js/missing-variable-declaration",
            Self::NestedFunctionReferenceInDefaultParameter => {
                "js/nested-function-reference-in-default-parameter"
            }
            Self::MissingThisQualifier => "js/missing-this-qualifier",
            Self::MixedStaticInstanceThisAccess => "js/mixed-static-instance-this-access",
            Self::OverwrittenProperty => "js/overwritten-property",
            Self::MisspelledIdentifier => "js/misspelled-identifier",
        }
    }

    pub fn from_label(label: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|rule| rule.label() == label)
    }
}

/// One language-owned relation selected by the shared RQL seed path. The
/// prefixed CodeQL id determines which language hook evaluates the relation;
/// decoding and seed handling remain language-neutral.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum LanguageRule {
    Cpp(CppRule),
    CSharp(CSharpRule),
    Java(JavaRule),
    Js(JsRule),
    Rust(RustRule),
}

impl LanguageRule {
    pub fn from_label(label: &str) -> Option<Self> {
        CppRule::from_label(label)
            .map(Self::Cpp)
            .or_else(|| CSharpRule::from_label(label).map(Self::CSharp))
            .or_else(|| JavaRule::from_label(label).map(Self::Java))
            .or_else(|| JsRule::from_label(label).map(Self::Js))
            .or_else(|| RustRule::from_label(label).map(Self::Rust))
    }

    pub const fn label(self) -> &'static str {
        match self {
            Self::Cpp(rule) => rule.label(),
            Self::CSharp(rule) => rule.label(),
            Self::Java(rule) => rule.label(),
            Self::Js(rule) => rule.label(),
            Self::Rust(rule) => rule.label(),
        }
    }

    pub fn all_labels() -> Vec<&'static str> {
        CppRule::ALL
            .iter()
            .map(|rule| rule.label())
            .chain(CSharpRule::ALL.iter().map(|rule| rule.label()))
            .chain(JavaRule::ALL.iter().map(|rule| rule.label()))
            .chain(JsRule::ALL.iter().map(|rule| rule.label()))
            .chain(RustRule::ALL.iter().map(|rule| rule.label()))
            .collect()
    }
}

/// Canonical Rust framework source shapes selected with declaration authority.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RustRule {
    PoemHandlerParam,
}

impl RustRule {
    pub const ALL: [Self; 1] = [Self::PoemHandlerParam];

    pub const fn label(self) -> &'static str {
        match self {
            Self::PoemHandlerParam => "rust/poem-handler-param",
        }
    }

    pub fn from_label(label: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|rule| rule.label() == label)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QueryValueKind {
    /// A query-local pair whose two native shapes are tracked separately.
    Pair,
    StructuralMatch,
    Declaration,
    GuardedPath,
    ContractCase,
    ValueTransfer,
    Procedure,
    ProgramPoint,
    ControlEdge,
    TypestateFinding,
    TypestateWitness,
    FlowEndpoint,
    FlowWitness,
    ClassSetRow,
    AbsentMemberFinding,
    AbsentMemberWitness,
    TaintFinding,
    ReferenceSite,
    CallSite,
    ExpressionSite,
    /// The exact normalized operand selected from a JSX attribute value.
    ///
    /// This is deliberately distinct from [`StructuralMatch`]: the terminal
    /// source range is the expression operand, not the enclosing attribute,
    /// which lets policy adapters use the row as a sink subject.
    JsxAttributeValue,
    ReceiverAnalysis,
    MemberTargetAnalysis,
    KeyedReadValue,
    ReceiverOutcome,
    ReceiverEvidence,
    PointsToCandidate,
    /// Exact right-hand operand of a proven static member assignment.
    FieldWriteValue,
    /// One modeled field store of a field declaration.
    FieldWrite,
    /// One modeled field load of a field declaration.
    FieldRead,
    CallShape,
    CallResult,
    ResultSubjectUse,
    CallArgumentGroup,
    CallArgument,
    CallBinding,
    CallEffect,
    CallResultContract,
    CallResultObligation,
    ResultContractUse,
    ResultContractFailureUse,
    NilnessOperation,
    SwitchCoverage,
    AssignmentRelation,
    DetachedTaskTransfer,
    ProcedureEffect,
    CallableSignature,
    LiteralOccurrence,
    CallableMetrics,
    SignatureParameter,
    DecoratedParameter,
    CallableApplicability,
    OverloadSelection,
    MemberSelection,
    DispatchOutcome,
    DispatchTarget,
    MemberFamily,
    MemberFamilyEdge,
    PythonHierarchyFact,
    Occurrence,
    LexicalScope,
    Binding,
    ResolutionCandidate,
    CandidateHop,
    ReferenceEdge,
    StateEvent,
    BindingInitializerCall,
    FlowRelation,
    ControlRelation,
    BranchRelation,
    Directive,
    CppExpression,
    LoopRelation,
    FailureHandlerState,
    StatementReachability,
    PendingCleanupFlow,
    PythonRuleFact,
    RustMarkerImpl,
    RustPointerFinding,
    Guard,
    LockHeld,
    SourceSet,
    BuildTarget,
    TopologyEdge,
    BuildConfiguration,
    RewritePath,
    QualifiedPath,
    PathSegment,
    GenerationSite,
    Export,
    DeclarationState,
    ConfigurationFact,
    CrossDomain,
    DependencyEvidence,
    File,
    FileTargetOwnership,
}

/// The value kinds `file_of` accepts. Its transition arm, its validator
/// message ([`file_of_input_expectation`]), and its registry signature
/// (`schema.rs`) all read this list.
pub const FILE_OF_INPUT_KINDS: &[QueryValueKind] = &[
    QueryValueKind::StructuralMatch,
    QueryValueKind::Declaration,
    QueryValueKind::GuardedPath,
    QueryValueKind::ContractCase,
    QueryValueKind::Procedure,
    QueryValueKind::ProgramPoint,
    QueryValueKind::ControlEdge,
    QueryValueKind::TypestateFinding,
    QueryValueKind::TypestateWitness,
    QueryValueKind::FlowEndpoint,
    QueryValueKind::FlowWitness,
    QueryValueKind::ClassSetRow,
    QueryValueKind::AbsentMemberFinding,
    QueryValueKind::AbsentMemberWitness,
    QueryValueKind::TaintFinding,
    QueryValueKind::ReferenceSite,
    QueryValueKind::CallSite,
    QueryValueKind::ExpressionSite,
    QueryValueKind::JsxAttributeValue,
    QueryValueKind::ReceiverAnalysis,
    QueryValueKind::MemberTargetAnalysis,
    QueryValueKind::KeyedReadValue,
    QueryValueKind::ReceiverOutcome,
    QueryValueKind::ReceiverEvidence,
    QueryValueKind::FieldWriteValue,
    QueryValueKind::FieldWrite,
    QueryValueKind::FieldRead,
    QueryValueKind::CallShape,
    QueryValueKind::CallResult,
    QueryValueKind::ResultSubjectUse,
    QueryValueKind::CallArgumentGroup,
    QueryValueKind::CallArgument,
    QueryValueKind::CallBinding,
    QueryValueKind::CallEffect,
    QueryValueKind::CallResultContract,
    QueryValueKind::CallResultObligation,
    QueryValueKind::ResultContractUse,
    QueryValueKind::ResultContractFailureUse,
    QueryValueKind::ProcedureEffect,
    QueryValueKind::CallableSignature,
    QueryValueKind::LiteralOccurrence,
    QueryValueKind::CallableMetrics,
    QueryValueKind::SignatureParameter,
    QueryValueKind::DecoratedParameter,
    QueryValueKind::CallableApplicability,
    QueryValueKind::OverloadSelection,
    QueryValueKind::MemberSelection,
    QueryValueKind::DispatchOutcome,
    QueryValueKind::DispatchTarget,
    QueryValueKind::MemberFamily,
    QueryValueKind::MemberFamilyEdge,
    QueryValueKind::PythonHierarchyFact,
    QueryValueKind::Occurrence,
    QueryValueKind::LexicalScope,
    QueryValueKind::Binding,
    QueryValueKind::QualifiedPath,
    QueryValueKind::PathSegment,
    QueryValueKind::StateEvent,
    QueryValueKind::BranchRelation,
    QueryValueKind::Directive,
    QueryValueKind::CppExpression,
    QueryValueKind::LoopRelation,
    QueryValueKind::FailureHandlerState,
    QueryValueKind::StatementReachability,
    QueryValueKind::PendingCleanupFlow,
];

/// The located value kinds currently supported by `enclosing_decl`. Each
/// accepted kind carries a project file and one source range. Its transition
/// arm, its validator message ([`enclosing_decl_input_expectation`]) and its registry signature
/// (`schema.rs`) all read this list, and `located_range_of_pipeline_value`
/// (the executor's extractor) must name exactly these kinds.
pub const ENCLOSING_DECL_INPUT_KINDS: &[QueryValueKind] = &[
    QueryValueKind::StructuralMatch,
    QueryValueKind::ReceiverAnalysis,
    QueryValueKind::MemberTargetAnalysis,
    QueryValueKind::ReceiverOutcome,
    QueryValueKind::ReceiverEvidence,
    QueryValueKind::CallShape,
    QueryValueKind::DispatchOutcome,
    QueryValueKind::CallableApplicability,
    QueryValueKind::OverloadSelection,
    QueryValueKind::MemberSelection,
    QueryValueKind::JsxAttributeValue,
    QueryValueKind::PointsToCandidate,
    QueryValueKind::AssignmentRelation,
    QueryValueKind::CallResultContract,
    QueryValueKind::CallResultObligation,
    QueryValueKind::Binding,
    QueryValueKind::QualifiedPath,
    QueryValueKind::PathSegment,
    QueryValueKind::BranchRelation,
    QueryValueKind::Directive,
    QueryValueKind::CppExpression,
    QueryValueKind::LoopRelation,
    QueryValueKind::FailureHandlerState,
    QueryValueKind::StatementReachability,
    QueryValueKind::PendingCleanupFlow,
    QueryValueKind::PythonRuleFact,
    QueryValueKind::DispatchTarget,
    QueryValueKind::ReferenceSite,
    QueryValueKind::CallSite,
    QueryValueKind::ExpressionSite,
    QueryValueKind::FieldWriteValue,
    QueryValueKind::FieldWrite,
    QueryValueKind::FieldRead,
    QueryValueKind::KeyedReadValue,
    QueryValueKind::Occurrence,
    QueryValueKind::LiteralOccurrence,
    QueryValueKind::DecoratedParameter,
];

/// [`ENCLOSING_DECL_INPUT_KINDS`] as the validator's English list.
pub fn enclosing_decl_input_expectation() -> &'static str {
    static TEXT: LazyLock<String> = LazyLock::new(|| {
        let labels = ENCLOSING_DECL_INPUT_KINDS
            .iter()
            .map(|kind| kind.label())
            .collect::<Vec<_>>();
        let (last, leading) = labels
            .split_last()
            .expect("enclosing_decl accepts at least one kind");
        format!("{}, or {last}", leading.join(", "))
    });
    TEXT.as_str()
}

/// [`FILE_OF_INPUT_KINDS`] as the validator's English list, `a, b, or c`.
pub fn file_of_input_expectation() -> &'static str {
    static TEXT: LazyLock<String> = LazyLock::new(|| {
        let labels = FILE_OF_INPUT_KINDS
            .iter()
            .map(|kind| kind.label())
            .collect::<Vec<_>>();
        let (last, leading) = labels
            .split_last()
            .expect("file_of accepts at least one kind");
        format!("{}, or {last}", leading.join(", "))
    });
    TEXT.as_str()
}

impl QueryValueKind {
    /// The input domain this row kind belongs to. Heterogeneous cross-domain
    /// rows belong to neither single domain, and neither does dependency
    /// evidence: it has an ecosystem axis rather than a programming-language
    /// or configuration-format axis, so it stays outside the code and
    /// configuration composition rules.
    pub const fn domain_kind(self) -> Option<super::domain::DomainKind> {
        match self {
            Self::ConfigurationFact => Some(super::domain::DomainKind::Configuration),
            Self::CrossDomain | Self::DependencyEvidence | Self::Pair => None,
            Self::StructuralMatch
            | Self::Declaration
            | Self::GuardedPath
            | Self::ContractCase
            | Self::ValueTransfer
            | Self::Procedure
            | Self::ProgramPoint
            | Self::ControlEdge
            | Self::TypestateFinding
            | Self::TypestateWitness
            | Self::FlowEndpoint
            | Self::FlowWitness
            | Self::ClassSetRow
            | Self::AbsentMemberFinding
            | Self::AbsentMemberWitness
            | Self::TaintFinding
            | Self::ReferenceSite
            | Self::CallSite
            | Self::ExpressionSite
            | Self::JsxAttributeValue
            | Self::ReceiverAnalysis
            | Self::MemberTargetAnalysis
            | Self::KeyedReadValue
            | Self::ReceiverOutcome
            | Self::ReceiverEvidence
            | Self::PointsToCandidate
            | Self::FieldWriteValue
            | Self::FieldWrite
            | Self::FieldRead
            | Self::CallShape
            | Self::CallResult
            | Self::ResultSubjectUse
            | Self::CallArgumentGroup
            | Self::CallArgument
            | Self::CallBinding
            | Self::CallEffect
            | Self::CallResultContract
            | Self::CallResultObligation
            | Self::ResultContractUse
            | Self::ResultContractFailureUse
            | Self::NilnessOperation
            | Self::SwitchCoverage
            | Self::AssignmentRelation
            | Self::DetachedTaskTransfer
            | Self::ProcedureEffect
            | Self::CallableSignature
            | Self::LiteralOccurrence
            | Self::CallableMetrics
            | Self::SignatureParameter
            | Self::DecoratedParameter
            | Self::CallableApplicability
            | Self::OverloadSelection
            | Self::MemberSelection
            | Self::DispatchOutcome
            | Self::DispatchTarget
            | Self::MemberFamily
            | Self::MemberFamilyEdge
            | Self::PythonHierarchyFact
            | Self::Occurrence
            | Self::LexicalScope
            | Self::Binding
            | Self::ResolutionCandidate
            | Self::CandidateHop
            | Self::ReferenceEdge
            | Self::StateEvent
            | Self::BindingInitializerCall
            | Self::FlowRelation
            | Self::ControlRelation
            | Self::BranchRelation
            | Self::Directive
            | Self::CppExpression
            | Self::LoopRelation
            | Self::FailureHandlerState
            | Self::StatementReachability
            | Self::PendingCleanupFlow
            | Self::PythonRuleFact
            | Self::RustMarkerImpl
            | Self::RustPointerFinding
            | Self::Guard
            | Self::LockHeld
            | Self::SourceSet
            | Self::BuildTarget
            | Self::FileTargetOwnership
            | Self::TopologyEdge
            | Self::BuildConfiguration
            | Self::RewritePath
            | Self::QualifiedPath
            | Self::PathSegment
            | Self::GenerationSite
            | Self::Export
            | Self::DeclarationState
            | Self::File => Some(super::domain::DomainKind::Code),
        }
    }

    pub const fn label(self) -> &'static str {
        match self {
            Self::Pair => "pair",
            Self::StructuralMatch => "structural_match",
            Self::Declaration => "declaration",
            Self::GuardedPath => "guarded_path",
            Self::ContractCase => "contract_case",
            Self::ValueTransfer => "value_transfer",
            Self::Procedure => "procedure",
            Self::ProgramPoint => "program_point",
            Self::ControlEdge => "control_edge",
            Self::TypestateFinding => "typestate_finding",
            Self::TypestateWitness => "typestate_witness",
            Self::FlowEndpoint => "flow_endpoint",
            Self::FlowWitness => "flow_witness",
            Self::ClassSetRow => "class_set_row",
            Self::AbsentMemberFinding => "absent_member_finding",
            Self::AbsentMemberWitness => "absent_member_witness",
            Self::TaintFinding => "taint_finding",
            Self::ReferenceSite => "reference_site",
            Self::CallSite => "call_site",
            Self::ExpressionSite => "expression_site",
            Self::JsxAttributeValue => "jsx_attribute_value",
            Self::ReceiverAnalysis => "receiver_analysis",
            Self::MemberTargetAnalysis => "member_target_analysis",
            Self::KeyedReadValue => "keyed_read_value",
            Self::ReceiverOutcome => "receiver_outcome",
            Self::ReceiverEvidence => "receiver_evidence",
            Self::PointsToCandidate => "points_to_candidate",
            Self::FieldWriteValue => "field_write_value",
            Self::FieldWrite => "field_write",
            Self::FieldRead => "field_read",
            Self::CallShape => "call_shape",
            Self::CallResult => "call_result",
            Self::ResultSubjectUse => "result_subject_use",
            Self::CallArgumentGroup => "call_argument_group",
            Self::CallArgument => "call_argument",
            Self::CallBinding => "call_binding",
            Self::CallEffect => "call_effect",
            Self::CallResultContract => "call_result_contract",
            Self::CallResultObligation => "call_result_obligation",
            Self::ResultContractUse => "result_contract_use",
            Self::ResultContractFailureUse => "result_contract_failure_use",
            Self::NilnessOperation => "nilness_operation",
            Self::SwitchCoverage => "switch_coverage",
            Self::AssignmentRelation => "assignment_relation",
            Self::DetachedTaskTransfer => "detached_task_transfer",
            Self::ProcedureEffect => "procedure_effect",
            Self::CallableSignature => "callable_signature",
            Self::LiteralOccurrence => "literal_occurrence",
            Self::CallableMetrics => "callable_metrics",
            Self::SignatureParameter => "signature_parameter",
            Self::DecoratedParameter => "decorated_parameter",
            Self::CallableApplicability => "callable_applicability",
            Self::OverloadSelection => "overload_selection",
            Self::MemberSelection => "member_selection",
            Self::DispatchOutcome => "dispatch_outcome",
            Self::DispatchTarget => "dispatch_target",
            Self::MemberFamily => "member_family",
            Self::MemberFamilyEdge => "member_family_edge",
            Self::PythonHierarchyFact => "python_hierarchy_fact",
            Self::Occurrence => "occurrence",
            Self::LexicalScope => "lexical_scope",
            Self::Binding => "binding",
            Self::ResolutionCandidate => "resolution_candidate",
            Self::CandidateHop => "candidate_hop",
            Self::ReferenceEdge => "reference_edge",
            Self::StateEvent => "state_event",
            Self::BindingInitializerCall => "binding_initializer_call",
            Self::FlowRelation => "flow_relation",
            Self::ControlRelation => "control_relation",
            Self::BranchRelation => "branch_relation",
            Self::Directive => "directive",
            Self::CppExpression => "cpp_expression",
            Self::LoopRelation => "loop_relation",
            Self::FailureHandlerState => "failure_handler_state",
            Self::StatementReachability => "statement_reachability",
            Self::PendingCleanupFlow => "pending_cleanup_flow",
            Self::PythonRuleFact => "python_rule_fact",
            Self::RustMarkerImpl => "rust_marker_impl",
            Self::RustPointerFinding => "rust_pointer_finding",
            Self::Guard => "guard",
            Self::LockHeld => "lock_held",
            Self::SourceSet => "source_set",
            Self::BuildTarget => "build_target",
            Self::FileTargetOwnership => "file_target_ownership",
            Self::TopologyEdge => "topology_edge",
            Self::BuildConfiguration => "build_configuration",
            Self::RewritePath => "rewrite_path",
            Self::QualifiedPath => "qualified_path",
            Self::PathSegment => "path_segment",
            Self::GenerationSite => "generation_site",
            Self::Export => "export",
            Self::DeclarationState => "declaration_state",
            Self::ConfigurationFact => "configuration_fact",
            Self::CrossDomain => "cross_domain",
            Self::DependencyEvidence => "dependency_evidence",
            Self::File => "file",
        }
    }
}

/// The visible kinds of a configuration fact's structured node.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ConfigurationNodeKindFilter {
    Document,
    Object,
    Section,
    Sequence,
    Member,
    Scalar,
}

impl ConfigurationNodeKindFilter {
    pub const LABELS: &[&str] = &[
        "document", "object", "section", "sequence", "member", "scalar",
    ];
    pub const ALL: [Self; 6] = [
        Self::Document,
        Self::Object,
        Self::Section,
        Self::Sequence,
        Self::Member,
        Self::Scalar,
    ];

    pub const fn label(self) -> &'static str {
        match self {
            Self::Document => "document",
            Self::Object => "object",
            Self::Section => "section",
            Self::Sequence => "sequence",
            Self::Member => "member",
            Self::Scalar => "scalar",
        }
    }

    pub fn from_label(label: &str) -> Option<Self> {
        find_by_label(Self::ALL.iter().copied(), label, Self::label)
    }
}

/// The document-level completeness boundary visible to a configuration fact.
///
/// Recovery detail remains on typed diagnostics and the result row; this axis
/// only selects whether the author asked for facts from complete or recovered
/// documents. It never turns a recovered document into a complete one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ConfigurationCompletenessFilter {
    Complete,
    Incomplete,
}

impl ConfigurationCompletenessFilter {
    pub const LABELS: &[&str] = &["complete", "incomplete"];
    pub const ALL: [Self; 2] = [Self::Complete, Self::Incomplete];

    pub const fn label(self) -> &'static str {
        match self {
            Self::Complete => "complete",
            Self::Incomplete => "incomplete",
        }
    }

    pub fn from_label(label: &str) -> Option<Self> {
        find_by_label(Self::ALL, label, Self::label)
    }
}

/// One exact ordered configuration route segment.
///
/// A key segment matches only a key selector with that exact text; an index
/// segment matches only an index selector with that zero-based ordinal. `Any`
/// is a typed wildcard for a segment whose identity is not constrained.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConfigurationRouteSegmentFilter {
    Key(String),
    Index(u32),
    Any,
}

/// One exact-length ordered route alternative. An empty alternative selects
/// the document fact itself; an unconstrained query has no route alternatives.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ConfigurationRouteFilter(pub Vec<ConfigurationRouteSegmentFilter>);

/// Region searched by a configuration absence step.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ConfigurationAbsenceScope {
    #[default]
    Document,
    Subtree,
}

/// Constrained-value filter over authored configuration-document facts.
///
/// Every axis is an author's enumeration: an empty axis means every value,
/// never no value. Route alternatives are exact-length and order-sensitive.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ConfigurationFactsFilter {
    pub absence_scope: ConfigurationAbsenceScope,
    pub formats: Vec<ConfigurationFormat>,
    pub node_kinds: Vec<ConfigurationNodeKindFilter>,
    pub roles: Vec<ConfigurationMemberRole>,
    pub scalar_kinds: Vec<ConfigurationScalarKind>,
    pub keys: Vec<String>,
    pub values: Vec<String>,
    pub values_ignore_case: Vec<String>,
    pub value_regex: Option<ConfigurationValueRegex>,
    pub value_lt: Option<String>,
    pub value_le: Option<String>,
    pub value_gt: Option<String>,
    pub value_ge: Option<String>,
    /// Require an XML fact to be enclosed by an element whose exact name is
    /// one of these keys. The relation is structural and applies only to
    /// XML element/attribute facts.
    pub xml_parent_keys: Vec<String>,
    /// Require an XML fact to have a preceding element sibling whose exact
    /// name is one of these keys. This preserves authored sibling order for
    /// configuration policies without making order a source-text concern.
    pub xml_preceding_sibling_keys: Vec<String>,
    /// Require an XML fact's containing element to have a sibling attribute
    /// with this exact key.
    pub xml_sibling_attribute_keys: Vec<String>,
    /// Constrain the value of the required sibling attribute by exact
    /// decoded equality.
    pub xml_sibling_attribute_values: Vec<String>,
    /// Constrain the value of the required sibling attribute by
    /// case-insensitive decoded equality.
    pub xml_sibling_attribute_values_ignore_case: Vec<String>,
    /// On an XML declaration element, require an incoming same-document
    /// reference whose attribute key is one of these values. On an XML child
    /// element, these keys identify the outgoing reference attributes used by
    /// the target-child comparison relation.
    pub xml_reference_source_keys: Vec<String>,
    /// Attribute keys on the target XML element that identify a reference
    /// target, such as `id` or `name`.
    pub xml_reference_target_keys: Vec<String>,
    /// Optional element names that are allowed to receive a same-document
    /// reference. This remains a generic XML shape constraint.
    pub xml_reference_target_element_keys: Vec<String>,
    /// Require an XML child element to equal a child of its referenced target
    /// element, using these target-child element names.
    pub xml_reference_target_child_keys: Vec<String>,
    /// Peer XML element names considered by the generic same-class/property
    /// set relation.
    pub xml_peer_element_keys: Vec<String>,
    /// Attribute keys whose decoded values must match on peer elements.
    pub xml_peer_attribute_keys: Vec<String>,
    /// Direct child XML element names whose structural signatures are
    /// compared between peer elements.
    pub xml_peer_child_keys: Vec<String>,
    /// Minimum number of equal child signatures required for the peer
    /// relation. The compared sets must also have equal cardinality.
    pub xml_peer_min_shared_children: Option<u32>,
    pub routes: Vec<ConfigurationRouteFilter>,
    pub fact_ordinals: Vec<u32>,
    pub provenances: Vec<ConfigurationValueProvenance>,
    pub completenesses: Vec<ConfigurationCompletenessFilter>,
}

#[derive(Debug, Clone)]
pub struct ConfigurationValueRegex(pub Regex);

impl PartialEq for ConfigurationValueRegex {
    fn eq(&self, other: &Self) -> bool {
        self.0.as_str() == other.0.as_str()
    }
}

impl Eq for ConfigurationValueRegex {}

/// A non-structural seed producing authored configuration facts directly from
/// workspace documents.
///
/// Configuration has no language axis: it is a distinct input domain, and a
/// shared `language` wrapper is rejected instead of silently ignored.
#[derive(Debug, Clone, Default)]
pub struct ConfigurationFactsSeed {
    pub where_globs: QueryPathScope,
    pub filter: ConfigurationFactsFilter,
}

/// Upper bound on documents one configuration-key relation may declare.
pub const MAX_CORRELATION_DOCUMENTS: usize = 32;
pub const MAX_DEPENDENCY_CONFIGURATION_OWNER_LENGTH: usize = 1024;
pub const MAX_DEPENDENCY_CONFIGURATION_OVERRIDES: usize = 128;
pub const MAX_DEPENDENCY_CONFIGURATION_VALUES: usize = 32;
pub const MAX_DEPENDENCY_CONFIGURATION_VALUE_LENGTH: usize = 16 * 1024;

/// The typed relation a `correlate` source uses to pair a code row with a
/// configuration row. A relation is structural evidence, never a name,
/// spelling, file-name, or co-occurrence join.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CrossDomainRelation {
    ConfigurationKey(ConfigurationKeyRelation),
    ConfigurationCode(ConfigurationCodeRelation),
    DependencyConfiguration(DependencyConfigurationRelation),
}

impl CrossDomainRelation {
    pub const fn label(&self) -> &'static str {
        match self {
            Self::ConfigurationKey(_) => "configuration_key",
            Self::ConfigurationCode(_) => "configuration_code",
            Self::DependencyConfiguration(_) => "dependency_configuration",
        }
    }

    /// The registered operator that evaluates this relation.
    pub const fn operator(&self) -> super::domain::CrossDomainOperatorKind {
        match self {
            Self::ConfigurationKey(_) => {
                super::domain::CrossDomainOperatorKind::CorrelateConfigurationKey
            }
            Self::ConfigurationCode(_) => {
                super::domain::CrossDomainOperatorKind::CorrelateConfigurationCode
            }
            Self::DependencyConfiguration(_) => {
                super::domain::CrossDomainOperatorKind::CorrelateDependencyConfiguration
            }
        }
    }
}

/// A plain string literal passed at a resolver-proven call input names one
/// flat key of a configuration document the author declares explicitly.
///
/// The code row must be an `expression_site`: the actual argument bound to a
/// formal parameter of a resolved callee. The configuration row must be a
/// member whose route is exactly one key segment equal to the decoded
/// literal, inside one of `documents`. Documents are exact workspace-relative
/// paths rather than globs, because a glob would turn the declaration back
/// into a same-repository co-occurrence join.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigurationKeyRelation {
    /// Canonical (sorted, deduplicated) `/`-separated relative paths.
    pub documents: Vec<String>,
}

/// The structured join a configuration scalar/document makes to a code
/// declaration or same-project code fact. Negative forms are anti-joins: they
/// emit a configuration witness only after both inputs are complete.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ConfigurationCodeMatch {
    ScalarDeclaration,
    ScalarOwner,
    ScalarMember,
    SameProject,
}

impl ConfigurationCodeMatch {
    pub const ALL: [Self; 4] = [
        Self::ScalarDeclaration,
        Self::ScalarOwner,
        Self::ScalarMember,
        Self::SameProject,
    ];

    pub const fn label(self) -> &'static str {
        match self {
            Self::ScalarDeclaration => "scalar-declaration",
            Self::ScalarOwner => "scalar-owner",
            Self::ScalarMember => "scalar-member",
            Self::SameProject => "same-project",
        }
    }

    pub fn from_label(label: &str) -> Option<Self> {
        match label {
            "scalar-declaration" | "scalar_declaration" => Some(Self::ScalarDeclaration),
            "scalar-owner" | "scalar_owner" => Some(Self::ScalarOwner),
            "scalar-member" | "scalar_member" => Some(Self::ScalarMember),
            "same-project" | "same_project" => Some(Self::SameProject),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigurationCodeRelation {
    pub match_kind: ConfigurationCodeMatch,
    pub absence: bool,
}

/// Explicit reviewed applicability and precedence for a version-specific
/// dependency mitigation. Identity is the shared declared_by topology identity;
/// no path or repository co-occurrence establishes the relation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DependencyConfigurationRelation {
    pub owner: String,
    pub ecosystem: String,
    pub version_ranges: Vec<String>,
    pub documents: Vec<String>,
    /// Authored lower-to-higher edges; order is preserved.
    pub overrides: Vec<[String; 2]>,
    pub values: Vec<String>,
}

/// A `correlate` plan source: typed related pairs or retained dependency
/// witnesses whose mitigation could not be proved.
#[derive(Debug, Clone)]
pub struct CrossDomainCorrelation {
    pub relation: CrossDomainRelation,
    pub code: CodeQueryPlan,
    pub configuration: CodeQueryPlan,
}

/// A `require-both` plan source: boolean satisfaction of a code predicate
/// and a configuration predicate. It never pairs rows; it returns each
/// contributing row tagged with its own domain, and only when both inputs
/// produced rows.
#[derive(Debug, Clone)]
pub struct CrossDomainRequirement {
    pub code: CodeQueryPlan,
    pub configuration: CodeQueryPlan,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ReferenceTraversalFilter {
    pub reference_kinds: Vec<ReferenceKind>,
    pub enclosing: Option<Box<EnclosingPattern>>,
    pub proof: Option<UsageProof>,
    pub surface: UsageHitSurface,
}

/// A validated structural pattern with its canonical representation for
/// query-step equality. Regex-backed patterns cannot derive `Eq` directly.
#[derive(Debug, Clone)]
pub struct EnclosingPattern {
    pub pattern: Pattern,
    pub canonical: serde_json::Value,
}

impl PartialEq for EnclosingPattern {
    fn eq(&self, other: &Self) -> bool {
        self.canonical == other.canonical
    }
}

impl Eq for EnclosingPattern {}

/// Constrained-value filter over canonical reference-edge rows.
///
/// Unlike [`ReferenceTraversalFilter`], `surface` is optional with no default:
/// the canonical edge domain's complete answer includes editor-only rows
/// (imports, self receivers, definition sites), and silently defaulting to the
/// external-usages surface would make the parity comparison's ground set a
/// filtered one without the author saying so.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct EdgeFilter {
    pub reference_kinds: Vec<ReferenceKind>,
    pub enclosing: Option<Box<EnclosingPattern>>,
    pub proof: Option<UsageProof>,
    pub surface: Option<UsageHitSurface>,
    pub usage_kinds: Vec<UsageHitKind>,
    pub relations: Vec<OwnerRelation>,
    pub site_classes: Vec<SiteClass>,
}

/// Constrained-value filter over flow-sensitive state-event rows (#1480).
///
/// Empty selectors mean every value. A filter never hides a reason that
/// blocks an axis the filtered answer publishes; subject and relation selectors
/// choose those axes; class, read-cause and certainty do not.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct StateEventFilter {
    pub classes: Vec<StateEventClass>,
    pub subjects: Vec<FlowSubjectKind>,
    pub read_causes: Vec<StateEventReadCause>,
}

/// Constrained-value filter over flow-relation rows (#1480).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct FlowRelationFilter {
    pub relations: Vec<FlowRelationLabel>,
    pub certainties: Vec<FlowCertainty>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FailureUseProvenance {
    ConditionResult,
    DistinctZeroBinding,
    DistinctBinding,
    Independent,
    Unknown,
}

impl FailureUseProvenance {
    pub const LABELS: &[&str] = &[
        "condition_result",
        "distinct_zero_binding",
        "distinct_binding",
        "independent",
        "unknown",
    ];
    pub const ALL: [Self; 5] = [
        Self::ConditionResult,
        Self::DistinctZeroBinding,
        Self::DistinctBinding,
        Self::Independent,
        Self::Unknown,
    ];

    pub const fn label(self) -> &'static str {
        match self {
            Self::ConditionResult => "condition_result",
            Self::DistinctZeroBinding => "distinct_zero_binding",
            Self::DistinctBinding => "distinct_binding",
            Self::Independent => "independent",
            Self::Unknown => "unknown",
        }
    }

    pub fn from_label(label: &str) -> Option<Self> {
        find_by_label(Self::ALL, label, Self::label)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FailureUseConsumer {
    Return,
    ReturnedCallArgument,
    CallArgument,
}

impl FailureUseConsumer {
    pub const LABELS: &[&str] = &["return", "returned_call_argument", "call_argument"];
    pub const ALL: [Self; 3] = [Self::Return, Self::ReturnedCallArgument, Self::CallArgument];

    pub const fn label(self) -> &'static str {
        match self {
            Self::Return => "return",
            Self::ReturnedCallArgument => "returned_call_argument",
            Self::CallArgument => "call_argument",
        }
    }

    pub fn from_label(label: &str) -> Option<Self> {
        find_by_label(Self::ALL, label, Self::label)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ResultContractFailureUseFilter {
    pub provenances: Vec<FailureUseProvenance>,
    pub consumers: Vec<FailureUseConsumer>,
}

impl ResultContractFailureUseFilter {
    pub fn accepts(&self, provenance: FailureUseProvenance, consumer: FailureUseConsumer) -> bool {
        (self.provenances.is_empty() || self.provenances.contains(&provenance))
            && (self.consumers.is_empty() || self.consumers.contains(&consumer))
    }
}

/// Constrained-value filter over control-relation rows (#2443).
///
/// Both axes are enumerations the author writes, so an empty axis means "every
/// value", never "no value". A filter never turns an incomplete derivation into
/// a complete one: the diagnostics the derivation reports are emitted before any
/// filter runs, so a `:relation postdominates` filter that drops every row still
/// leaves the reason the row set is partial on the response.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ControlRelationFilter {
    pub relations: Vec<ControlRelationKind>,
    pub exit_partitions: Vec<ControlExitPartition>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AssignmentRelationKind {
    SelfAssignment,
    SelfInitializer,
    FailedSwap,
    OverwrittenUnread,
    DeadWrite,
}

impl AssignmentRelationKind {
    pub const fn label(self) -> &'static str {
        match self {
            Self::SelfAssignment => "self_assignment",
            Self::SelfInitializer => "self_initializer",
            Self::FailedSwap => "failed_swap",
            Self::OverwrittenUnread => "overwritten_unread",
            Self::DeadWrite => "dead_write",
        }
    }

    pub fn from_label(label: &str) -> Option<Self> {
        match label {
            "self_assignment" => Some(Self::SelfAssignment),
            "self_initializer" => Some(Self::SelfInitializer),
            "failed_swap" => Some(Self::FailedSwap),
            "overwritten_unread" => Some(Self::OverwrittenUnread),
            "dead_write" => Some(Self::DeadWrite),
            _ => None,
        }
    }
}

/// Which proof tier of absent-member findings one `absent_member` step keeps.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum AbsentMemberProofFilter {
    /// Findings on a fully known receiver set.
    #[default]
    Proven,
    /// Findings for a class that certainly reaches the access and lacks the
    /// member while other receiver values may remain unclassified. It can also
    /// retain listed global writes only when every write has no receiver bound
    /// and an Any member-name set, or a DeclaredParameter whose annotation
    /// names one closed workspace class with no subclasses, unresolved or
    /// unmodeled external bases, or attribute hooks.
    Conditional,
    Any,
}

impl AbsentMemberProofFilter {
    pub const ALL: [Self; 3] = [Self::Proven, Self::Conditional, Self::Any];

    pub const fn label(self) -> &'static str {
        match self {
            Self::Proven => "proven",
            Self::Conditional => "conditional",
            Self::Any => "any",
        }
    }

    pub fn from_label(label: &str) -> Option<Self> {
        find_by_label(Self::ALL, label, Self::label)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct AssignmentRelationFilter {
    pub relations: Vec<AssignmentRelationKind>,
}

impl AssignmentRelationFilter {
    pub fn includes(&self, relation: AssignmentRelationKind) -> bool {
        if self.relations.is_empty() {
            relation == AssignmentRelationKind::SelfAssignment
        } else {
            self.relations.contains(&relation)
        }
    }
}

/// Relation families accepted by the branch-relations step.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BranchRelationKind {
    IdenticalBodies,
    RepeatedCondition,
    ContradictoryCondition,
    SubsumedCondition,
    RedundantBooleanReturn,
    EmptyArm,
}

impl BranchRelationKind {
    pub const ALL: &[Self] = &[
        Self::IdenticalBodies,
        Self::RepeatedCondition,
        Self::ContradictoryCondition,
        Self::SubsumedCondition,
        Self::RedundantBooleanReturn,
        Self::EmptyArm,
    ];

    pub const fn label(self) -> &'static str {
        match self {
            Self::IdenticalBodies => "identical_bodies",
            Self::RepeatedCondition => "repeated_condition",
            Self::ContradictoryCondition => "contradictory_condition",
            Self::SubsumedCondition => "subsumed_condition",
            Self::RedundantBooleanReturn => "redundant_boolean_return",
            Self::EmptyArm => "empty_arm",
        }
    }

    pub fn from_label(label: &str) -> Option<Self> {
        find_by_label(Self::ALL.iter().copied(), label, Self::label)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct BranchRelationFilter {
    pub relations: Vec<BranchRelationKind>,
}

/// Restrict direct C/C++ provenance observations to one or more rule families.
/// An empty selection means every rule supported by the adapter.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CppProvenanceFilter {
    pub rules: Vec<CppProvenanceRule>,
}

impl BranchRelationFilter {
    pub fn accepts(&self, label: &str) -> bool {
        self.relations.is_empty() || self.relations.iter().any(|kind| kind.label() == label)
    }
}

/// Constrained-value filter over bounded rewrite-path rows (#1480).
///
/// Both axes are enumerations the author writes, so an empty axis means "every
/// value", never "no value". Filtering on `:outcome cycle` narrows the rows;
/// it never turns an incomplete derivation into a complete one, because the
/// derivation's diagnostics are emitted before any filter runs.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RewritePathFilter {
    pub domains: Vec<RewriteDomainKind>,
    pub outcomes: Vec<RewriteOutcomeKind>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CallTraversalFilter {
    pub depth: NonZeroUsize,
    pub proof: Option<UsageProof>,
    pub completeness: CallTraversalCompleteness,
}

impl Default for CallTraversalFilter {
    fn default() -> Self {
        Self {
            depth: NonZeroUsize::MIN,
            proof: None,
            completeness: CallTraversalCompleteness::Exhaustive,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CallSiteTraversalFilter {
    pub proof: Option<UsageProof>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ReceiverTraversalFilter {
    pub capture: Option<String>,
    /// For `member-targets` only (#10229): keep a row whose single exact
    /// target has one of these declaration forms. Labels come from
    /// `MEMBER_FORM_LABELS`; empty means the step does not filter on form.
    pub member_form: Vec<&'static str>,
    /// For `member-targets` only (#10229): keep a row whose single exact
    /// target is, or is not, a trivial property.
    pub trivial_property: Option<bool>,
}

impl ReceiverTraversalFilter {
    /// Whether the step decides rows by the target's declaration (#10229).
    pub fn filters_members(&self) -> bool {
        !self.member_form.is_empty() || self.trivial_property.is_some()
    }
}

/// Exact identity constraints for a field-write terminal. These compare only
/// analyzer/model identities already proven by `member_targets`; they never
/// inspect source spelling or recover a target from an expression range.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct FieldWriteValueTraversal {
    pub receiver_identity_id: Option<String>,
    pub member_target_id: Option<String>,
}

/// Typed identity constraints for one activation-aware runtime keyed load.
/// The semantic oracle owns proof and completeness; this is authored selector
/// data and never a proof shortcut.
/// One authored key-selection mode for a runtime keyed load. Exact selectors
/// retain their historical meaning; family selectors admit every static key of
/// the stated kind, with optional inclusive bounds for indices.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeyedReadKeySelector {
    ExactProperty(String),
    ExactIndex(u128),
    StaticProperty,
    StaticIndexRange {
        min: Option<u128>,
        max: Option<u128>,
    },
}

impl KeyedReadKeySelector {
    pub const fn key_kind(&self) -> Option<RuntimeKeyKind> {
        match self {
            Self::ExactProperty(_) | Self::StaticProperty => Some(RuntimeKeyKind::StaticProperty),
            Self::ExactIndex(_) | Self::StaticIndexRange { .. } => {
                Some(RuntimeKeyKind::StaticIndex)
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyedReadValueTraversal {
    pub runtime: String,
    pub global: String,
    pub container: String,
    pub key: Option<KeyedReadKeySelector>,
    pub pristine_input: bool,
}

impl KeyedReadValueTraversal {
    pub fn new(
        runtime: String,
        global: String,
        container: String,
        key: KeyedReadKeySelector,
        pristine_input: bool,
    ) -> Self {
        Self {
            runtime,
            global,
            container,
            key: Some(key),
            pristine_input,
        }
    }
}

impl Default for KeyedReadValueTraversal {
    fn default() -> Self {
        Self {
            runtime: "node".to_owned(),
            global: "process".to_owned(),
            container: "env".to_owned(),
            key: None,
            pristine_input: false,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JsxElementIdentity {
    Intrinsic,
    Component,
    Unknown,
}

impl JsxElementIdentity {
    pub const ALL: [Self; 3] = [Self::Intrinsic, Self::Component, Self::Unknown];

    pub const fn label(self) -> &'static str {
        match self {
            Self::Intrinsic => "intrinsic",
            Self::Component => "component",
            Self::Unknown => "unknown",
        }
    }

    pub fn from_label(label: &str) -> Option<Self> {
        match label {
            "intrinsic" => Some(Self::Intrinsic),
            "component" => Some(Self::Component),
            "unknown" => Some(Self::Unknown),
            _ => None,
        }
    }
}

/// Filters for the typed JSX value projection.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct JsxAttributeValueTraversal {
    pub identity: Option<JsxElementIdentity>,
    pub element_name: Option<String>,
    pub property_name: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TypestateTraversal {
    pub protocol_ref: ProtocolRef,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValueFlowTraversal {
    pub plan_ref: ValueFlowPlanRef,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TaintTraversal {
    pub taint_ref: TaintResultRef,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct WitnessTraversal {
    pub max_steps: Option<usize>,
    pub max_bytes: Option<usize>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CallInputSelector {
    Receiver,
    ParameterIndex(usize),
    ParameterName(String),
}

/// One callable or receiver-type identity used by `resolved_call`.
///
/// JSON authors state the kind explicitly. RQL authors get the same typed
/// distinction from syntax: an unquoted symbol is a stable identity and a
/// quoted string is a qualified locator that a loaded policy resolves before
/// execution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CallIdentity {
    Stable(String),
    Qualified {
        value: String,
        /// Exact RQL source range, populated only by the S-expression
        /// frontend. It does not participate in canonical query JSON.
        source_range: Option<Range<usize>>,
        /// The typed identity selected at the loaded-policy boundary. Generic
        /// query execution leaves qualified locators unresolved and therefore
        /// cannot accidentally compare a display name with a stable identity.
        resolved: Option<ResolvedCallIdentity>,
    },
}

impl CallIdentity {
    /// The Rust callable name recorded during qualified locator resolution.
    /// Stable model aliases do not certify a callable name. This is a lookup
    /// hint; execution must attest it against the target identity.
    pub fn callable_name(&self) -> Option<&str> {
        match self {
            Self::Qualified {
                resolved: Some(resolved),
                ..
            } => resolved.callable_name.as_deref(),
            _ => None,
        }
    }

    pub fn effective_identity(&self) -> Option<&str> {
        match self {
            Self::Stable(identity) => Some(identity),
            Self::Qualified {
                resolved: Some(resolved),
                ..
            } => Some(&resolved.identity),
            Self::Qualified { resolved: None, .. } => None,
        }
    }

    pub fn is_resolved_workspace_declaration(&self) -> bool {
        matches!(
            self,
            Self::Qualified {
                resolved: Some(ResolvedCallIdentity {
                    kind: ResolvedCallIdentityKind::WorkspaceDeclaration,
                    ..
                }),
                ..
            }
        )
    }

    pub fn is_resolved_possible_semantic_model(&self) -> bool {
        matches!(
            self,
            Self::Qualified {
                resolved: Some(ResolvedCallIdentity {
                    kind: ResolvedCallIdentityKind::PossibleSemanticModel,
                    ..
                }),
                ..
            }
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResolvedCallIdentityKind {
    WorkspaceDeclaration,
    ActiveSemanticModel,
    /// The known members of an active-model overload family that no model
    /// certifies complete (#10761). Every call it selects is a possible
    /// match, reported incomplete.
    PossibleSemanticModel,
}

/// Resolution result retained on a qualified RQL locator.
///
/// Model provenance stays policy-owned; this query-level record carries only
/// the stable identity and which structured identity domain selected it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedCallIdentity {
    /// Rust callable-name hint retained at first locator resolution. Decoded
    /// input is not exclusion authority; execution attests the target identity.
    pub callable_name: Option<String>,
    pub kind: ResolvedCallIdentityKind,
    pub identity: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResolvedCallProof {
    Exact,
    Declared,
}

/// Receiver-owner constraint applied by `resolved_call`.
///
/// An assignable constraint retains its authored root and the inclusive,
/// sorted declaration-identity family materialized at the loaded-policy
/// boundary. An empty family is unresolved and cannot execute.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResolvedCallReceiverType {
    Exact(CallIdentity),
    AssignableTo {
        root: CallIdentity,
        resolved_identities: Vec<String>,
    },
}

impl ResolvedCallReceiverType {
    pub fn root(&self) -> &CallIdentity {
        match self {
            Self::Exact(identity) | Self::AssignableTo { root: identity, .. } => identity,
        }
    }

    pub fn root_mut(&mut self) -> &mut CallIdentity {
        match self {
            Self::Exact(identity) | Self::AssignableTo { root: identity, .. } => identity,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedCallFilter {
    pub resolves_to: CallIdentity,
    pub proof: ResolvedCallProof,
    pub receiver_type: Option<ResolvedCallReceiverType>,
}

impl ResolvedCallFilter {
    /// Read the loaded plan's identity state without performing a new lookup.
    /// Admission and execution must agree on whether the plan-wide invalid
    /// locator/receiver guard can run.
    pub fn identities_are_resolved(&self) -> bool {
        self.resolves_to.effective_identity().is_some()
            && self
                .receiver_type
                .as_ref()
                .is_none_or(|receiver| match receiver {
                    ResolvedCallReceiverType::Exact(identity) => {
                        identity.effective_identity().is_some()
                    }
                    ResolvedCallReceiverType::AssignableTo {
                        root,
                        resolved_identities,
                    } => root.effective_identity().is_some() && !resolved_identities.is_empty(),
                })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResolvedValueAccess {
    Read,
    Write,
    Any,
}

impl ResolvedValueAccess {
    pub const ALL: [Self; 3] = [Self::Read, Self::Write, Self::Any];
    pub const fn label(self) -> &'static str {
        match self {
            Self::Read => "read",
            Self::Write => "write",
            Self::Any => "any",
        }
    }
    pub fn from_label(label: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|value| value.label() == label)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedValueFilter {
    pub resolves_to: CallIdentity,
    pub proof: ResolvedCallProof,
    pub access: Option<ResolvedValueAccess>,
}

/// One typed scalar literal in a row-local query predicate.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum QueryRowLiteral {
    String(String),
    StringList(Vec<String>),
    IntegerList(Vec<u64>),
    Integer(u64),
    Boolean(bool),
    /// A typed null site constant.
    SiteNull,
    /// A public label from the selected field's constrained value domain.
    ConstrainedEnum(String),
}

impl QueryRowLiteral {
    pub const fn scalar_type(&self) -> CodeQueryRowScalarType {
        match self {
            Self::String(_) => CodeQueryRowScalarType::String,
            Self::StringList(_) => CodeQueryRowScalarType::StringList,
            Self::IntegerList(_) => CodeQueryRowScalarType::IntegerList,
            Self::Integer(_) => CodeQueryRowScalarType::Integer,
            Self::Boolean(_) => CodeQueryRowScalarType::Boolean,
            Self::SiteNull => CodeQueryRowScalarType::SiteValue,
            Self::ConstrainedEnum(_) => CodeQueryRowScalarType::ConstrainedEnum,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum QueryRowPredicateOp {
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
    /// Match a bounded regular expression against a string-valued row field.
    /// The field is already selected structurally by the query row domain;
    /// this operator classifies its published value.
    Regex,
    IsNull,
    IsNotNull,
    In,
}

impl QueryRowPredicateOp {
    pub const ALL: &'static [Self] = &[
        Self::Eq,
        Self::Ne,
        Self::Lt,
        Self::Le,
        Self::Gt,
        Self::Ge,
        Self::Regex,
        Self::IsNull,
        Self::IsNotNull,
        Self::In,
    ];

    pub const fn label(self) -> &'static str {
        match self {
            Self::Eq => "eq",
            Self::Ne => "ne",
            Self::Lt => "lt",
            Self::Le => "le",
            Self::Gt => "gt",
            Self::Ge => "ge",
            Self::Regex => "regex",
            Self::IsNull => "is-null",
            Self::IsNotNull => "is-not-null",
            Self::In => "in",
        }
    }

    pub fn from_label(label: &str) -> Option<Self> {
        find_by_label(Self::ALL.iter().copied(), label, Self::label)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum QueryRowPredicateOperand {
    Literal(QueryRowLiteral),
    Field(String),
    Set(Vec<QueryRowLiteral>),
    None,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QueryRowPredicate {
    pub field: String,
    pub op: QueryRowPredicateOp,
    pub operand: QueryRowPredicateOperand,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QueryRowProjectionColumn {
    pub source: String,
    pub name: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CallArgumentSelector {
    FormalName(String),
    FormalIndex(usize),
    /// The qualified name of a Java annotation or C# attribute that the bound
    /// formal carries in the callee's own declaration.
    FormalAnnotationType(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HierarchyTraversal {
    Direct,
    Depth(NonZeroUsize),
    Transitive,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum QueryStep {
    Filter(Vec<QueryRowPredicate>),
    Project(Vec<QueryRowProjectionColumn>),
    LeftOf,
    RightOf,
    CaptureAnchor(String),
    IdenticalCaptures {
        left: String,
        right: String,
    },
    ConfigurationAbsence(Box<ConfigurationFactsFilter>),
    StatementFacts(StatementFactKind),
    CppFacts(CppClassFactKind),
    EnclosingDecl,
    ContractCases {
        kind: ContractCaseKindFilter,
        depth: u8,
    },
    ValueTransfers {
        direction: ValueTransferDirection,
        port: ValueTransferPort,
        depth: u8,
    },
    GuardedPaths {
        direction: GuardedPathDirection,
        event: GuardedPathEventFilter,
        depth: u8,
    },
    ProcedureOf,
    ProgramPointOf,
    ProgramPointById {
        id: String,
    },
    CfgEntry,
    CfgExits,
    CfgSuccessorEdges,
    CfgPredecessorEdges,
    CfgEdgeSource,
    CfgEdgeTarget,
    Typestate(TypestateTraversal),
    ValueFlow(ValueFlowTraversal),
    ClassSet,
    AbsentMember(AbsentMemberProofFilter),
    Taint(TaintTraversal),
    Witness(WitnessTraversal),
    FileOf,
    ImportsOf,
    ImportersOf,
    PythonImportSite,
    PythonImportCycles,
    PythonCommentedOutCode,
    Supertypes(HierarchyTraversal),
    Subtypes(HierarchyTraversal),
    ClassHierarchy,
    ClassBases,
    ClassMro,
    MroMembers,
    PythonOverrides,
    PythonCallRelations,
    PythonOverrideSignatures,
    Members,
    Owner,
    ReferencesOf(ReferenceTraversalFilter),
    UsedBy(ReferenceTraversalFilter),
    Uses(ReferenceTraversalFilter),
    Callers(CallTraversalFilter),
    Callees(CallTraversalFilter),
    CallSitesTo(CallSiteTraversalFilter),
    CallSitesFrom(CallSiteTraversalFilter),
    CallInput(CallInputSelector),
    JsxAttributeValue(JsxAttributeValueTraversal),
    ReceiverTargets(ReceiverTraversalFilter),
    PointsTo(ReceiverTraversalFilter),
    MemberTargets(ReceiverTraversalFilter),
    KeyedReadValue(KeyedReadValueTraversal),
    FieldWriteValue(FieldWriteValueTraversal),
    ReceiverOutcome,
    ReceiverEvidence,
    PointsToCandidates,
    CallShape,
    ExactExternalCallee(Option<CallIdentity>),
    CallResults,
    ResultSubjectUses,
    CallArgumentGroups,
    CallArguments,
    CallBindings,
    ResolvedCall(ResolvedCallFilter),
    ResolvedValue(ResolvedValueFilter),
    CallArgument(CallArgumentSelector),
    SiblingArgument {
        selector: CallArgumentSelector,
        predicates: Vec<QueryRowPredicate>,
    },
    CppBadStrncpySize,
    CppNetworkToHostFunctionAsArrayBound,
    CppNonConstantFormat,
    CppWrongNumberFormatArguments,
    CppTooManyFormatArguments,
    CppWrongTypeFormatArgument,
    CppNonPortablePrintf,
    CppOverflowingSnprintf,
    CallEffects,
    ResultContractCalls,
    CallResultContracts,
    CallResultObligations,
    ProcedureReturnProfile,
    PythonIteratorReturnProtocol,
    PythonBuiltinIdentity,
    PythonUninitializedVariable,
    PythonRaiseNotImplemented,
    PythonUnsafeCyclicImport,
    PythonDocumentation,
    PythonUselessClass,
    PythonAttributeShadowsMethod,
    PythonModificationOfDefaultValue,
    PythonOverlyComplexDelete,
    CallResultUse,
    PythonAssertionContext,
    TupleReturnAssignment,
    PythonImplicitStringConcatenation,
    TupleReturnGroups,
    LambdaForwarding,
    PythonFormatIssues,
    PythonUrlConstruction,

    PythonRaiseLegality,
    PythonSpecialMethodRaise,
    ResultContractUses,
    ResultContractOperationUses,
    ResultContractFailureUses(ResultContractFailureUseFilter),
    NilnessOperations,
    SwitchCoverage,
    AssignmentRelations(AssignmentRelationFilter),
    DetachedTaskTransfers,
    ProcedureEffects,
    CallableSignature,
    LiteralOccurrences,
    CallableMetrics,
    SignatureParameters,
    DecoratorBindings(DecoratorBindingFilter),
    CallableApplicability,
    OverloadSelection,
    MemberSelection,
    DispatchOutcome,
    DispatchTargets,
    MemberFamily,
    FamilyEdges,
    OccurrencesOf(OccurrenceFilter),
    OccurrencesIn(OccurrenceFilter),
    OccurrenceTarget,
    ScopeOf,
    ScopeAncestors,
    BindingsIn(BindingFilter),
    BindingOf(BindingOfOptions),
    PythonComparisonConstants,
    PythonComparisonUsingIs,
    PythonComparisonUsingIsNonPortable,
    BindingOccurrence,
    BindingUses,
    PythonVariableOf,
    PythonVariableDefinitions,
    PythonVariableUses,
    PythonVariablePeers,
    PythonVariableNestedLoops,
    IdenticalOperands,
    PythonMissingSelf,
    CandidatesOf(CandidateFilter),
    CandidateHierarchy,
    CandidateTarget,
    EdgesOf(EdgeFilter),
    EdgesFrom(EdgeFilter),
    EdgeTarget,
    StateEventsOf(StateEventFilter),
    BindingInitializerCallsOf,
    SelectedPropertyRelationsOf,
    FieldWritesOf,
    FieldReadsOf,
    FlowRelationsOf(FlowRelationFilter),
    FlowSource,
    FlowTarget,
    ControlRelations(ControlRelationFilter),
    BranchRelations(BranchRelationFilter),
    DirectivesOf,
    CppExpressions,
    CppInconsistentLoopDirection,
    CppUnsafeArrayForDaysOfTheYear,
    CppProvenance(CppProvenanceFilter),
    LoopRelations,
    FailureHandlerState,
    StatementReachability,
    PendingCleanupFlows,
    RustMarkerImplsOf,
    RustPointerFindings,
    GuardsOf,
    LocksHeldAt,
    TargetOf,
    SourceSetOf,
    TopologyEdgesOf,
    BuildConfigurationOf,
    RewritePathsOf(RewritePathFilter),
    SegmentsOf(SegmentsOfOptions),
    SegmentTarget,
    Generates,
    GeneratedBy,
    DeclarationStateOf(DeclarationStateFilter),
    ImplementationOf,
    StubsOf,
    ExportTarget,
    FileTargetOwnershipOf,
}

/// Constrained-value filter over lexical scope rows.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ScopeFilter {
    /// Normalized kinds a scope's anchoring fact may carry. The synthesized
    /// file scope has no anchoring fact and therefore no kind, so a non-empty
    /// `kinds` never selects it -- which is the honest reading of "give me the
    /// block scopes".
    pub kinds: Vec<NormalizedKind>,
}

impl ScopeFilter {
    pub fn matches(&self, kind: Option<NormalizedKind>) -> bool {
        if self.kinds.is_empty() {
            return true;
        }
        kind.is_some_and(|kind| self.kinds.iter().any(|wanted| kind.satisfies(*wanted)))
    }
}

/// Constrained-value filter over binding rows.
///
/// `names` is an exact-match disjunction rather than a string predicate: a
/// binding name is an identifier the author already knows when they write the
/// filter, and admitting a regex here would add a second predicate dialect to
/// the row surface for no capability the `bindings-in` plus `where` composition
/// does not already give.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct BindingFilter {
    pub kinds: Vec<BindingKind>,
    pub names: Vec<String>,
    pub hoisting: Vec<HoistingClass>,
}

/// Exact imported-module and imported-symbol filters for decorator-binding
/// rows. These are deliberately scalar exact strings: a policy needs to name
/// the resolved import identity, not approximate it with a local alias or a
/// second predicate dialect.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DecoratorBindingFilter {
    pub module: Option<String>,
    pub imported_name: Option<String>,
    /// Exact qualified name of a resolved Java annotation type.
    pub annotation_type: Option<String>,
}

impl BindingFilter {
    pub fn matches(&self, kind: BindingKind, name: &str, hoisting: HoistingClass) -> bool {
        self.matches_identity(kind, name)
            && (self.hoisting.is_empty() || self.hoisting.contains(&hoisting))
    }

    pub fn matches_identity(&self, kind: BindingKind, name: &str) -> bool {
        (self.kinds.is_empty() || self.kinds.contains(&kind))
            && (self.names.is_empty() || self.names.iter().any(|wanted| wanted == name))
    }
}

/// Constrained-value filter over resolution-candidate rows.
///
/// `unattributed_tier` is a filter value of its own rather than an absent
/// filter: the row tier is an `Option`, so "the seam could not name a tier" is a real answer an author
/// must be able to select, and it must never be confused with any named tier.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CandidateFilter {
    pub tiers: Vec<PrecedenceTier>,
    /// `true` when the `:tier` filter listed the `unattributed` marker.
    pub unattributed_tier: bool,
    /// Coarse outcomes (`selected` / `rejected`) the row must be one of.
    pub outcomes: Vec<CandidateOutcomeLabel>,
    /// Typed rejection reasons the row must carry; implies `rejected`.
    pub rejection_reasons: Vec<RejectionReason>,
    pub boundaries: Vec<BoundaryStatus>,
}

/// The coarse two-value outcome vocabulary an author filters on. The typed
/// rejection reason is a separate axis, so `:outcome rejected` stays readable
/// while `:outcome shadowed_by_nearer` stays exact.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CandidateOutcomeLabel {
    Selected,
    Rejected,
}

impl CandidateOutcomeLabel {
    pub const fn label(self) -> &'static str {
        match self {
            Self::Selected => "selected",
            Self::Rejected => "rejected",
        }
    }
}

/// The `unattributed` spelling of the `:tier` filter axis, which selects the
/// rows whose recording seam could not name a precedence tier.
pub const UNATTRIBUTED_TIER_LABEL: &str = "unattributed";

impl CandidateFilter {
    pub fn matches(
        &self,
        tier: Option<PrecedenceTier>,
        outcome: CandidateOutcome,
        boundary: BoundaryStatus,
    ) -> bool {
        let tier_ok = if self.tiers.is_empty() && !self.unattributed_tier {
            true
        } else {
            match tier {
                Some(tier) => self.tiers.contains(&tier),
                None => self.unattributed_tier,
            }
        };
        let coarse = match outcome {
            CandidateOutcome::Selected => CandidateOutcomeLabel::Selected,
            CandidateOutcome::Rejected(_) => CandidateOutcomeLabel::Rejected,
        };
        let outcome_ok = self.outcomes.is_empty() || self.outcomes.contains(&coarse);
        let reason_ok = self.rejection_reasons.is_empty()
            || outcome
                .rejection()
                .is_some_and(|reason| self.rejection_reasons.contains(&reason));
        tier_ok
            && outcome_ok
            && reason_ok
            && (self.boundaries.is_empty() || self.boundaries.contains(&boundary))
    }

    /// Whether this filter can only be answered by a trace that records
    /// rejections. A `SelectionOnly` trace answering it must report incomplete.
    pub fn depends_on_rejections(&self) -> bool {
        !self.rejection_reasons.is_empty()
            || self.outcomes.contains(&CandidateOutcomeLabel::Rejected)
    }
}

/// Constrained-value filter over generation-site rows.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct GenerationSiteFilter {
    pub kinds: Vec<GenerationKind>,
    pub inputs: Vec<GenerationInputClass>,
}

impl GenerationSiteFilter {
    pub fn matches(&self, kind: GenerationKind, input: GenerationInputClass) -> bool {
        (self.kinds.is_empty() || self.kinds.contains(&kind))
            && (self.inputs.is_empty() || self.inputs.contains(&input))
    }
}

/// Constrained-value filter over export rows. `names` is an exact-match
/// disjunction for the same reason binding `:name` is: an exported name is an
/// identifier the author already knows.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ExportFilter {
    pub forms: Vec<ExportForm>,
    pub names: Vec<String>,
}

impl ExportFilter {
    pub fn matches(&self, form: ExportForm, name: &str) -> bool {
        (self.forms.is_empty() || self.forms.contains(&form))
            && (self.names.is_empty() || self.names.iter().any(|wanted| wanted == name))
    }
}

/// Constrained-value filter over declaration-state rows. The two boolean axes
/// are three-valued: absent means "either".
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DeclarationStateFilter {
    pub origins: Vec<DeclarationOrigin>,
    pub declaration_only: Option<bool>,
    pub config_gated: Option<bool>,
}

impl DeclarationStateFilter {
    pub fn matches(
        &self,
        origin: DeclarationOrigin,
        declaration_only: bool,
        config_gated: bool,
    ) -> bool {
        (self.origins.is_empty() || self.origins.contains(&origin))
            && self
                .declaration_only
                .is_none_or(|wanted| wanted == declaration_only)
            && self
                .config_gated
                .is_none_or(|wanted| wanted == config_gated)
    }
}

/// Options of the `binding-of` step.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct BindingOfOptions {
    /// Emit the shadowed bindings alongside the winner, so the multi-row
    /// answer that "more than one binding of this name is in effect" becomes
    /// visible rather than being collapsed to the winner.
    pub include_shadowed: bool,
}

/// The constrained-value filters shared by the occurrence seed and by the two
/// occurrence-producing steps. An empty vector means "unconstrained"; the
/// filters are conjunctive across axes and disjunctive within one axis.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct OccurrenceFilter {
    pub classes: Vec<OccurrenceClass>,
    pub roles: Vec<OccurrenceRole>,
    pub namespaces: Vec<Namespace>,
}

impl OccurrenceFilter {
    pub fn matches(
        &self,
        class: OccurrenceClass,
        role: OccurrenceRole,
        namespace: Namespace,
    ) -> bool {
        (self.classes.is_empty() || self.classes.contains(&class))
            && (self.roles.is_empty() || self.roles.contains(&role))
            && (self.namespaces.is_empty() || self.namespaces.contains(&namespace))
    }

    /// The occurrence roles this filter depends on being classified, which is
    /// what capability reporting needs in order to decide whether an empty
    /// answer is trustworthy. An unconstrained filter depends on every role.
    pub fn required_roles(&self) -> Vec<OccurrenceRole> {
        if !self.roles.is_empty() {
            return self.roles.clone();
        }
        if !self.classes.is_empty() {
            return ALL_OCCURRENCE_ROLES
                .iter()
                .copied()
                .filter(|role| self.classes.contains(&role.class()))
                .collect();
        }
        ALL_OCCURRENCE_ROLES.to_vec()
    }
}

/// A non-structural seed producing occurrence rows directly from workspace
/// facts.
///
/// There is deliberately no `inside`/`not_inside` here: lexical containment for
/// occurrences is expressed by `occurrences-in` over a structural query, so the
/// containment verifier exists exactly once (see the ExecPlan decision log).
#[derive(Debug, Clone, Default)]
pub struct OccurrenceSeed {
    pub where_globs: QueryPathScope,
    pub languages: Vec<Language>,
    pub filter: OccurrenceFilter,
}

impl OccurrenceSeed {
    /// Scan exactly the named workspace-relative files for the named roles.
    ///
    /// Paths are glob-escaped, so a file whose name contains `[`, `?` or `*`
    /// selects itself instead of a wider set. This is the shape a correlated
    /// join needs: the subject rows already named their files, and naming the
    /// roles is what narrows capability reporting to the roles actually being
    /// depended on.
    pub fn for_exact_paths<'a>(
        paths: impl IntoIterator<Item = &'a str>,
        roles: Vec<OccurrenceRole>,
    ) -> Result<Self, glob::PatternError> {
        Ok(Self {
            where_globs: exact_path_globs(paths)?,
            languages: Vec::new(),
            filter: OccurrenceFilter {
                classes: Vec::new(),
                roles,
                namespaces: Vec::new(),
            },
        })
    }
}

/// Entries that select exactly the named workspace-relative files.
///
/// Each entry is what decoding its rendered text yields, so a correlated
/// scope survives a canonical JSON round trip unchanged. A path without glob
/// syntax is a literal prefix: it names a file, and nothing lies below a file,
/// so the prefix selects just that file. A path with glob syntax is escaped
/// here rather than in each seed, so a file whose name contains `[`, `?` or
/// `*` selects itself on every correlated surface.
pub fn exact_path_globs<'a>(
    paths: impl IntoIterator<Item = &'a str>,
) -> Result<QueryPathScope, glob::PatternError> {
    paths
        .into_iter()
        .map(|path| {
            if brokk_bifrost_core::path_utils::contains_glob_syntax(path) {
                glob::Pattern::new(&glob::Pattern::escape(path)).map(QueryPathEntry::Glob)
            } else {
                Ok(QueryPathEntry::LiteralPrefix(path.to_owned()))
            }
        })
        .collect::<Result<Vec<_>, _>>()
        .map(QueryPathScope::from_flat)
}

/// A non-structural seed producing lexical scope rows directly from workspace
/// facts.
///
/// Like the occurrence seed it has no `inside`/`not_inside`: containment over
/// scope rows is `scope-of` and `scope-ancestors`, which are real steps, so the
/// containment verifier stays in one place.
#[derive(Debug, Clone, Default)]
pub struct ScopeSeed {
    pub where_globs: QueryPathScope,
    pub languages: Vec<Language>,
    pub filter: ScopeFilter,
}

impl ScopeSeed {
    /// Scan exactly the named workspace-relative files for every scope.
    pub fn for_exact_paths<'a>(
        paths: impl IntoIterator<Item = &'a str>,
    ) -> Result<Self, glob::PatternError> {
        Ok(Self {
            where_globs: exact_path_globs(paths)?,
            languages: Vec::new(),
            filter: ScopeFilter::default(),
        })
    }
}

/// Constrained-value filter over qualified-path rows.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PathFilter {
    /// Keep only paths with at least this many segments. A path always has at
    /// least two (one segment is a bare identifier, not a path), so values
    /// below three never filter anything.
    pub min_segments: Option<u32>,
}

/// Options of the `segments-of` step.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SegmentsOfOptions {
    /// Derive each segment's prefix resolution (one resolver batch per file)
    /// so rows carry a status, targets, and a resolution-decided namespace.
    /// Off by default: a query that never asks never pays.
    pub resolved: bool,
}

/// A non-structural seed producing qualified-path rows directly from
/// workspace facts (#1475).
#[derive(Debug, Clone, Default)]
pub struct PathSeed {
    pub where_globs: QueryPathScope,
    pub languages: Vec<Language>,
    pub filter: PathFilter,
}

/// A non-structural seed producing binding rows directly from workspace facts.
#[derive(Debug, Clone, Default)]
pub struct BindingSeed {
    pub where_globs: QueryPathScope,
    pub languages: Vec<Language>,
    pub filter: BindingFilter,
}

/// A non-structural seed producing generation-site rows directly from
/// recorded materialization provenance (issue #1476).
#[derive(Debug, Clone, Default)]
pub struct GenerationSiteSeed {
    pub where_globs: QueryPathScope,
    pub languages: Vec<Language>,
    pub filter: GenerationSiteFilter,
}

impl GenerationSiteSeed {
    /// Scan exactly the named workspace-relative files for every site.
    pub fn for_exact_paths<'a>(
        paths: impl IntoIterator<Item = &'a str>,
    ) -> Result<Self, glob::PatternError> {
        Ok(Self {
            where_globs: exact_path_globs(paths)?,
            languages: Vec::new(),
            filter: GenerationSiteFilter::default(),
        })
    }
}

/// A non-structural seed producing export rows directly from recorded
/// materialization provenance (issue #1476).
#[derive(Debug, Clone, Default)]
pub struct ExportSeed {
    pub where_globs: QueryPathScope,
    pub languages: Vec<Language>,
    pub filter: ExportFilter,
}

impl QueryStep {
    pub fn label(&self) -> &'static str {
        self.op().label()
    }

    /// Semantic work is needed only when this selection asks for a scalar
    /// condition proof; the structural branch families do not materialize IR.
    pub fn semantic_facets(&self) -> &'static [QuerySemanticFacet] {
        match self {
            Self::StatementFacts(StatementFactKind::NestedLoopsWithSameVariable) => {
                &[QuerySemanticFacet::Procedures]
            }
            Self::BranchRelations(filter)
                if filter.relations.is_empty()
                    || filter
                        .relations
                        .contains(&BranchRelationKind::ContradictoryCondition)
                    || filter
                        .relations
                        .contains(&BranchRelationKind::RepeatedCondition) =>
            {
                &[
                    QuerySemanticFacet::Procedures,
                    QuerySemanticFacet::ProgramPoints,
                    QuerySemanticFacet::ControlEdges,
                ]
            }
            _ => self.op().semantic_facets(),
        }
    }

    pub fn op(&self) -> QueryStepOp {
        match self {
            Self::Filter(_) => QueryStepOp::Filter,
            Self::Project(_) => QueryStepOp::Project,
            Self::LeftOf => QueryStepOp::LeftOf,
            Self::RightOf => QueryStepOp::RightOf,
            Self::CaptureAnchor(_) => QueryStepOp::CaptureAnchor,
            Self::IdenticalCaptures { .. } => QueryStepOp::IdenticalCaptures,
            Self::ConfigurationAbsence(_) => QueryStepOp::ConfigurationAbsence,
            Self::StatementFacts(_) => QueryStepOp::StatementFacts,
            Self::CppFacts(_) => QueryStepOp::CppFacts,
            Self::EnclosingDecl => QueryStepOp::EnclosingDecl,
            Self::GuardedPaths { .. } => QueryStepOp::GuardedPaths,
            Self::ContractCases { .. } => QueryStepOp::ContractCases,
            Self::ValueTransfers { .. } => QueryStepOp::ValueTransfers,
            Self::ProcedureOf => QueryStepOp::ProcedureOf,
            Self::ProgramPointOf => QueryStepOp::ProgramPointOf,
            Self::ProgramPointById { .. } => QueryStepOp::ProgramPointById,
            Self::CfgEntry => QueryStepOp::CfgEntry,
            Self::CfgExits => QueryStepOp::CfgExits,
            Self::CfgSuccessorEdges => QueryStepOp::CfgSuccessorEdges,
            Self::CfgPredecessorEdges => QueryStepOp::CfgPredecessorEdges,
            Self::CfgEdgeSource => QueryStepOp::CfgEdgeSource,
            Self::CfgEdgeTarget => QueryStepOp::CfgEdgeTarget,
            Self::Typestate(_) => QueryStepOp::Typestate,
            Self::ValueFlow(_) => QueryStepOp::ValueFlow,
            Self::ClassSet => QueryStepOp::ClassSet,
            Self::AbsentMember(_) => QueryStepOp::AbsentMember,
            Self::Taint(_) => QueryStepOp::Taint,
            Self::Witness(_) => QueryStepOp::Witness,
            Self::FileOf => QueryStepOp::FileOf,
            Self::ImportsOf => QueryStepOp::ImportsOf,
            Self::ImportersOf => QueryStepOp::ImportersOf,
            Self::PythonImportSite => QueryStepOp::PythonImportSite,
            Self::PythonImportCycles => QueryStepOp::PythonImportCycles,
            Self::PythonCommentedOutCode => QueryStepOp::PythonCommentedOutCode,
            Self::Supertypes(_) => QueryStepOp::Supertypes,
            Self::Subtypes(_) => QueryStepOp::Subtypes,
            Self::ClassHierarchy => QueryStepOp::ClassHierarchy,
            Self::ClassBases => QueryStepOp::ClassBases,
            Self::ClassMro => QueryStepOp::ClassMro,
            Self::MroMembers => QueryStepOp::MroMembers,
            Self::PythonOverrides => QueryStepOp::PythonOverrides,
            Self::PythonCallRelations => QueryStepOp::PythonCallRelations,
            Self::PythonOverrideSignatures => QueryStepOp::PythonOverrideSignatures,
            Self::Members => QueryStepOp::Members,
            Self::Owner => QueryStepOp::Owner,
            Self::ReferencesOf(_) => QueryStepOp::ReferencesOf,
            Self::UsedBy(_) => QueryStepOp::UsedBy,
            Self::Uses(_) => QueryStepOp::Uses,
            Self::Callers(_) => QueryStepOp::Callers,
            Self::Callees(_) => QueryStepOp::Callees,
            Self::CallSitesTo(_) => QueryStepOp::CallSitesTo,
            Self::CallSitesFrom(_) => QueryStepOp::CallSitesFrom,
            Self::CallInput(_) => QueryStepOp::CallInput,
            Self::JsxAttributeValue(_) => QueryStepOp::JsxAttributeValue,
            Self::ReceiverTargets(_) => QueryStepOp::ReceiverTargets,
            Self::PointsTo(_) => QueryStepOp::PointsTo,
            Self::MemberTargets(_) => QueryStepOp::MemberTargets,
            Self::KeyedReadValue(_) => QueryStepOp::KeyedReadValue,
            Self::FieldWriteValue(_) => QueryStepOp::FieldWriteValue,
            Self::ReceiverOutcome => QueryStepOp::ReceiverOutcome,
            Self::ReceiverEvidence => QueryStepOp::ReceiverEvidence,
            Self::PointsToCandidates => QueryStepOp::PointsToCandidates,
            Self::CallShape => QueryStepOp::CallShape,
            Self::ExactExternalCallee(_) => QueryStepOp::ExactExternalCallee,
            Self::CallResults => QueryStepOp::CallResults,
            Self::ResultSubjectUses => QueryStepOp::ResultSubjectUses,
            Self::CallArgumentGroups => QueryStepOp::CallArgumentGroups,
            Self::CallArguments => QueryStepOp::CallArguments,
            Self::CallBindings => QueryStepOp::CallBindings,
            Self::ResolvedCall(_) => QueryStepOp::ResolvedCall,
            Self::ResolvedValue(_) => QueryStepOp::ResolvedValue,
            Self::CallArgument(_) => QueryStepOp::CallArgument,
            Self::SiblingArgument { .. } => QueryStepOp::SiblingArgument,
            Self::CppBadStrncpySize => QueryStepOp::CppBadStrncpySize,
            Self::CppNetworkToHostFunctionAsArrayBound => {
                QueryStepOp::CppNetworkToHostFunctionAsArrayBound
            }
            Self::CppNonConstantFormat => QueryStepOp::CppNonConstantFormat,
            Self::CppWrongNumberFormatArguments => QueryStepOp::CppWrongNumberFormatArguments,
            Self::CppTooManyFormatArguments => QueryStepOp::CppTooManyFormatArguments,
            Self::CppWrongTypeFormatArgument => QueryStepOp::CppWrongTypeFormatArgument,
            Self::CppNonPortablePrintf => QueryStepOp::CppNonPortablePrintf,
            Self::CppOverflowingSnprintf => QueryStepOp::CppOverflowingSnprintf,
            Self::CallEffects => QueryStepOp::CallEffects,
            Self::ResultContractCalls => QueryStepOp::ResultContractCalls,
            Self::CallResultContracts => QueryStepOp::CallResultContracts,
            Self::CallResultObligations => QueryStepOp::CallResultObligations,
            Self::ProcedureReturnProfile => QueryStepOp::ProcedureReturnProfile,
            Self::PythonIteratorReturnProtocol => QueryStepOp::PythonIteratorReturnProtocol,
            Self::PythonBuiltinIdentity => QueryStepOp::PythonBuiltinIdentity,
            Self::PythonUninitializedVariable => QueryStepOp::PythonUninitializedVariable,
            Self::PythonRaiseNotImplemented => QueryStepOp::PythonRaiseNotImplemented,
            Self::PythonUnsafeCyclicImport => QueryStepOp::PythonUnsafeCyclicImport,
            Self::PythonDocumentation => QueryStepOp::PythonDocumentation,
            Self::PythonUselessClass => QueryStepOp::PythonUselessClass,
            Self::PythonAttributeShadowsMethod => QueryStepOp::PythonAttributeShadowsMethod,
            Self::PythonModificationOfDefaultValue => QueryStepOp::PythonModificationOfDefaultValue,
            Self::PythonOverlyComplexDelete => QueryStepOp::PythonOverlyComplexDelete,
            Self::CallResultUse => QueryStepOp::CallResultUse,
            Self::PythonAssertionContext => QueryStepOp::PythonAssertionContext,
            Self::TupleReturnAssignment => QueryStepOp::TupleReturnAssignment,
            Self::PythonImplicitStringConcatenation => {
                QueryStepOp::PythonImplicitStringConcatenation
            }
            Self::TupleReturnGroups => QueryStepOp::TupleReturnGroups,
            Self::LambdaForwarding => QueryStepOp::LambdaForwarding,
            Self::PythonFormatIssues => QueryStepOp::PythonFormatIssues,
            Self::PythonUrlConstruction => QueryStepOp::PythonUrlConstruction,

            Self::PythonRaiseLegality => QueryStepOp::PythonRaiseLegality,
            Self::PythonSpecialMethodRaise => QueryStepOp::PythonSpecialMethodRaise,
            Self::ResultContractUses => QueryStepOp::ResultContractUses,
            Self::ResultContractOperationUses => QueryStepOp::ResultContractOperationUses,
            Self::ResultContractFailureUses(_) => QueryStepOp::ResultContractFailureUses,
            Self::NilnessOperations => QueryStepOp::NilnessOperations,
            Self::SwitchCoverage => QueryStepOp::SwitchCoverage,
            Self::AssignmentRelations(_) => QueryStepOp::AssignmentRelations,
            Self::DetachedTaskTransfers => QueryStepOp::DetachedTaskTransfers,
            Self::ProcedureEffects => QueryStepOp::ProcedureEffects,
            Self::CallableSignature => QueryStepOp::CallableSignature,
            Self::LiteralOccurrences => QueryStepOp::LiteralOccurrences,
            Self::CallableMetrics => QueryStepOp::CallableMetrics,
            Self::SignatureParameters => QueryStepOp::SignatureParameters,
            Self::DecoratorBindings(_) => QueryStepOp::DecoratorBindings,
            Self::CallableApplicability => QueryStepOp::CallableApplicability,
            Self::OverloadSelection => QueryStepOp::OverloadSelection,
            Self::MemberSelection => QueryStepOp::MemberSelection,
            Self::DispatchOutcome => QueryStepOp::DispatchOutcome,
            Self::DispatchTargets => QueryStepOp::DispatchTargets,
            Self::MemberFamily => QueryStepOp::MemberFamily,
            Self::FamilyEdges => QueryStepOp::FamilyEdges,
            Self::OccurrencesOf(_) => QueryStepOp::OccurrencesOf,
            Self::OccurrencesIn(_) => QueryStepOp::OccurrencesIn,
            Self::OccurrenceTarget => QueryStepOp::OccurrenceTarget,
            Self::ScopeOf => QueryStepOp::ScopeOf,
            Self::ScopeAncestors => QueryStepOp::ScopeAncestors,
            Self::BindingsIn(_) => QueryStepOp::BindingsIn,
            Self::BindingOf(_) => QueryStepOp::BindingOf,
            Self::PythonComparisonConstants => QueryStepOp::PythonComparisonConstants,
            Self::PythonComparisonUsingIs => QueryStepOp::PythonComparisonUsingIs,
            Self::PythonComparisonUsingIsNonPortable => {
                QueryStepOp::PythonComparisonUsingIsNonPortable
            }
            Self::BindingOccurrence => QueryStepOp::BindingOccurrence,
            Self::BindingUses => QueryStepOp::BindingUses,
            Self::PythonVariableOf => QueryStepOp::PythonVariableOf,
            Self::PythonVariableDefinitions => QueryStepOp::PythonVariableDefinitions,
            Self::PythonVariableUses => QueryStepOp::PythonVariableUses,
            Self::PythonVariablePeers => QueryStepOp::PythonVariablePeers,
            Self::PythonVariableNestedLoops => QueryStepOp::PythonVariableNestedLoops,
            Self::IdenticalOperands => QueryStepOp::IdenticalOperands,
            Self::PythonMissingSelf => QueryStepOp::PythonMissingSelf,
            Self::CandidatesOf(_) => QueryStepOp::CandidatesOf,
            Self::CandidateHierarchy => QueryStepOp::CandidateHierarchy,
            Self::Generates => QueryStepOp::Generates,
            Self::GeneratedBy => QueryStepOp::GeneratedBy,
            Self::DeclarationStateOf(_) => QueryStepOp::DeclarationStateOf,
            Self::ImplementationOf => QueryStepOp::ImplementationOf,
            Self::StubsOf => QueryStepOp::StubsOf,
            Self::ExportTarget => QueryStepOp::ExportTarget,
            Self::CandidateTarget => QueryStepOp::CandidateTarget,
            Self::EdgesOf(_) => QueryStepOp::EdgesOf,
            Self::EdgesFrom(_) => QueryStepOp::EdgesFrom,
            Self::EdgeTarget => QueryStepOp::EdgeTarget,
            Self::StateEventsOf(_) => QueryStepOp::StateEventsOf,
            Self::BindingInitializerCallsOf => QueryStepOp::BindingInitializerCallsOf,
            Self::SelectedPropertyRelationsOf => QueryStepOp::SelectedPropertyRelationsOf,
            Self::FieldWritesOf => QueryStepOp::FieldWritesOf,
            Self::FieldReadsOf => QueryStepOp::FieldReadsOf,
            Self::FlowRelationsOf(_) => QueryStepOp::FlowRelationsOf,
            Self::FlowSource => QueryStepOp::FlowSource,
            Self::FlowTarget => QueryStepOp::FlowTarget,
            Self::ControlRelations(_) => QueryStepOp::ControlRelations,
            Self::BranchRelations(_) => QueryStepOp::BranchRelations,
            Self::DirectivesOf => QueryStepOp::DirectivesOf,
            Self::CppExpressions => QueryStepOp::CppExpressions,
            Self::CppInconsistentLoopDirection => QueryStepOp::CppInconsistentLoopDirection,
            Self::CppUnsafeArrayForDaysOfTheYear => QueryStepOp::CppUnsafeArrayForDaysOfTheYear,
            Self::CppProvenance(_) => QueryStepOp::CppProvenance,
            Self::LoopRelations => QueryStepOp::LoopRelations,
            Self::FailureHandlerState => QueryStepOp::FailureHandlerState,
            Self::StatementReachability => QueryStepOp::StatementReachability,
            Self::PendingCleanupFlows => QueryStepOp::PendingCleanupFlows,
            Self::RustMarkerImplsOf => QueryStepOp::RustMarkerImplsOf,
            Self::RustPointerFindings => QueryStepOp::RustPointerFindings,
            Self::GuardsOf => QueryStepOp::GuardsOf,
            Self::LocksHeldAt => QueryStepOp::LocksHeldAt,
            Self::TargetOf => QueryStepOp::TargetOf,
            Self::FileTargetOwnershipOf => QueryStepOp::FileTargetOwnershipOf,
            Self::SourceSetOf => QueryStepOp::SourceSetOf,
            Self::TopologyEdgesOf => QueryStepOp::TopologyEdgesOf,
            Self::BuildConfigurationOf => QueryStepOp::BuildConfigurationOf,
            Self::RewritePathsOf(_) => QueryStepOp::RewritePathsOf,
            Self::SegmentsOf(_) => QueryStepOp::SegmentsOf,
            Self::SegmentTarget => QueryStepOp::SegmentTarget,
        }
    }

    pub fn from_label(label: &str) -> Option<Self> {
        match QueryStepOp::from_label(label)? {
            QueryStepOp::Filter | QueryStepOp::Project => None,
            QueryStepOp::LeftOf => Some(Self::LeftOf),
            QueryStepOp::RightOf => Some(Self::RightOf),
            QueryStepOp::CaptureAnchor => Some(Self::CaptureAnchor(String::new())),
            QueryStepOp::IdenticalCaptures => Some(Self::IdenticalCaptures {
                left: String::new(),
                right: String::new(),
            }),
            QueryStepOp::ConfigurationAbsence => Some(Self::ConfigurationAbsence(Box::default())),
            QueryStepOp::StatementFacts => {
                Some(Self::StatementFacts(StatementFactKind::AllocaInLoop))
            }
            QueryStepOp::CppFacts => Some(Self::CppFacts(
                CppClassFactKind::AssignmentDoesNotReturnThis,
            )),
            QueryStepOp::EnclosingDecl => Some(Self::EnclosingDecl),
            QueryStepOp::ContractCases => Some(Self::ContractCases {
                kind: ContractCaseKindFilter::All,
                depth: 1,
            }),
            QueryStepOp::ValueTransfers => Some(Self::ValueTransfers {
                direction: ValueTransferDirection::Upstream,
                port: ValueTransferPort::Return,
                depth: 2,
            }),
            QueryStepOp::GuardedPaths => Some(Self::GuardedPaths {
                direction: GuardedPathDirection::Outgoing,
                event: GuardedPathEventFilter::All,
                depth: 1,
            }),
            QueryStepOp::ProcedureOf => Some(Self::ProcedureOf),
            QueryStepOp::ProgramPointOf => Some(Self::ProgramPointOf),
            QueryStepOp::ProgramPointById => None,
            QueryStepOp::CfgEntry => Some(Self::CfgEntry),
            QueryStepOp::CfgExits => Some(Self::CfgExits),
            QueryStepOp::CfgSuccessorEdges => Some(Self::CfgSuccessorEdges),
            QueryStepOp::CfgPredecessorEdges => Some(Self::CfgPredecessorEdges),
            QueryStepOp::CfgEdgeSource => Some(Self::CfgEdgeSource),
            QueryStepOp::CfgEdgeTarget => Some(Self::CfgEdgeTarget),
            QueryStepOp::Typestate
            | QueryStepOp::ValueFlow
            | QueryStepOp::Taint
            | QueryStepOp::Witness => None,
            QueryStepOp::ClassSet => Some(Self::ClassSet),
            QueryStepOp::AbsentMember => {
                Some(Self::AbsentMember(AbsentMemberProofFilter::default()))
            }
            QueryStepOp::FileOf => Some(Self::FileOf),
            QueryStepOp::ImportsOf => Some(Self::ImportsOf),
            QueryStepOp::ImportersOf => Some(Self::ImportersOf),
            QueryStepOp::PythonImportSite => Some(Self::PythonImportSite),
            QueryStepOp::PythonImportCycles => Some(Self::PythonImportCycles),
            QueryStepOp::PythonCommentedOutCode => Some(Self::PythonCommentedOutCode),
            QueryStepOp::Supertypes => Some(Self::Supertypes(HierarchyTraversal::Direct)),
            QueryStepOp::Subtypes => Some(Self::Subtypes(HierarchyTraversal::Direct)),
            QueryStepOp::ClassHierarchy => Some(Self::ClassHierarchy),
            QueryStepOp::ClassBases => Some(Self::ClassBases),
            QueryStepOp::ClassMro => Some(Self::ClassMro),
            QueryStepOp::MroMembers => Some(Self::MroMembers),
            QueryStepOp::PythonOverrides => Some(Self::PythonOverrides),
            QueryStepOp::PythonCallRelations => Some(Self::PythonCallRelations),
            QueryStepOp::PythonOverrideSignatures => Some(Self::PythonOverrideSignatures),
            QueryStepOp::Members => Some(Self::Members),
            QueryStepOp::Owner => Some(Self::Owner),
            QueryStepOp::ReferencesOf => {
                Some(Self::ReferencesOf(ReferenceTraversalFilter::default()))
            }
            QueryStepOp::UsedBy => Some(Self::UsedBy(ReferenceTraversalFilter::default())),
            QueryStepOp::Uses => Some(Self::Uses(ReferenceTraversalFilter::default())),
            QueryStepOp::Callers => Some(Self::Callers(CallTraversalFilter::default())),
            QueryStepOp::Callees => Some(Self::Callees(CallTraversalFilter::default())),
            QueryStepOp::CallSitesTo => Some(Self::CallSitesTo(CallSiteTraversalFilter::default())),
            QueryStepOp::CallSitesFrom => {
                Some(Self::CallSitesFrom(CallSiteTraversalFilter::default()))
            }
            QueryStepOp::CallInput => Some(Self::CallInput(CallInputSelector::Receiver)),
            QueryStepOp::JsxAttributeValue => Some(Self::JsxAttributeValue(
                JsxAttributeValueTraversal::default(),
            )),
            QueryStepOp::ReceiverTargets => {
                Some(Self::ReceiverTargets(ReceiverTraversalFilter::default()))
            }
            QueryStepOp::PointsTo => Some(Self::PointsTo(ReceiverTraversalFilter::default())),
            QueryStepOp::MemberTargets => {
                Some(Self::MemberTargets(ReceiverTraversalFilter::default()))
            }
            QueryStepOp::KeyedReadValue => {
                Some(Self::KeyedReadValue(KeyedReadValueTraversal::default()))
            }
            QueryStepOp::FieldWriteValue => {
                Some(Self::FieldWriteValue(FieldWriteValueTraversal::default()))
            }
            QueryStepOp::ReceiverOutcome => Some(Self::ReceiverOutcome),
            QueryStepOp::ReceiverEvidence => Some(Self::ReceiverEvidence),
            QueryStepOp::PointsToCandidates => Some(Self::PointsToCandidates),
            QueryStepOp::CallShape => Some(Self::CallShape),
            QueryStepOp::ExactExternalCallee => Some(Self::ExactExternalCallee(None)),
            QueryStepOp::CallResults => Some(Self::CallResults),
            QueryStepOp::ResultSubjectUses => Some(Self::ResultSubjectUses),
            QueryStepOp::CallArgumentGroups => Some(Self::CallArgumentGroups),
            QueryStepOp::CallArguments => Some(Self::CallArguments),
            QueryStepOp::CallBindings => Some(Self::CallBindings),
            QueryStepOp::ResolvedCall
            | QueryStepOp::ResolvedValue
            | QueryStepOp::CallArgument
            | QueryStepOp::SiblingArgument => None,
            QueryStepOp::CppBadStrncpySize => Some(Self::CppBadStrncpySize),
            QueryStepOp::CppNetworkToHostFunctionAsArrayBound => {
                Some(Self::CppNetworkToHostFunctionAsArrayBound)
            }
            QueryStepOp::CppNonConstantFormat => Some(Self::CppNonConstantFormat),
            QueryStepOp::CppWrongNumberFormatArguments => Some(Self::CppWrongNumberFormatArguments),
            QueryStepOp::CppTooManyFormatArguments => Some(Self::CppTooManyFormatArguments),
            QueryStepOp::CppWrongTypeFormatArgument => Some(Self::CppWrongTypeFormatArgument),
            QueryStepOp::CppNonPortablePrintf => Some(Self::CppNonPortablePrintf),
            QueryStepOp::CppOverflowingSnprintf => Some(Self::CppOverflowingSnprintf),
            QueryStepOp::CallEffects => Some(Self::CallEffects),
            QueryStepOp::ResultContractCalls => Some(Self::ResultContractCalls),
            QueryStepOp::CallResultContracts => Some(Self::CallResultContracts),
            QueryStepOp::CallResultObligations => Some(Self::CallResultObligations),
            QueryStepOp::ProcedureReturnProfile => Some(Self::ProcedureReturnProfile),
            QueryStepOp::PythonIteratorReturnProtocol => Some(Self::PythonIteratorReturnProtocol),
            QueryStepOp::PythonBuiltinIdentity => Some(Self::PythonBuiltinIdentity),
            QueryStepOp::PythonUninitializedVariable => Some(Self::PythonUninitializedVariable),
            QueryStepOp::PythonRaiseNotImplemented => Some(Self::PythonRaiseNotImplemented),
            QueryStepOp::PythonUnsafeCyclicImport => Some(Self::PythonUnsafeCyclicImport),
            QueryStepOp::PythonDocumentation => Some(Self::PythonDocumentation),
            QueryStepOp::PythonUselessClass => Some(Self::PythonUselessClass),
            QueryStepOp::PythonAttributeShadowsMethod => Some(Self::PythonAttributeShadowsMethod),
            QueryStepOp::PythonModificationOfDefaultValue => {
                Some(Self::PythonModificationOfDefaultValue)
            }
            QueryStepOp::PythonOverlyComplexDelete => Some(Self::PythonOverlyComplexDelete),
            QueryStepOp::CallResultUse => Some(Self::CallResultUse),
            QueryStepOp::PythonAssertionContext => Some(Self::PythonAssertionContext),
            QueryStepOp::TupleReturnAssignment => Some(Self::TupleReturnAssignment),
            QueryStepOp::PythonImplicitStringConcatenation => {
                Some(Self::PythonImplicitStringConcatenation)
            }
            QueryStepOp::TupleReturnGroups => Some(Self::TupleReturnGroups),
            QueryStepOp::LambdaForwarding => Some(Self::LambdaForwarding),
            QueryStepOp::PythonFormatIssues => Some(Self::PythonFormatIssues),
            QueryStepOp::PythonUrlConstruction => Some(Self::PythonUrlConstruction),

            QueryStepOp::PythonRaiseLegality => Some(Self::PythonRaiseLegality),
            QueryStepOp::PythonSpecialMethodRaise => Some(Self::PythonSpecialMethodRaise),
            QueryStepOp::ResultContractUses => Some(Self::ResultContractUses),
            QueryStepOp::ResultContractOperationUses => Some(Self::ResultContractOperationUses),
            QueryStepOp::ResultContractFailureUses => Some(Self::ResultContractFailureUses(
                ResultContractFailureUseFilter::default(),
            )),
            QueryStepOp::NilnessOperations => Some(Self::NilnessOperations),
            QueryStepOp::SwitchCoverage => Some(Self::SwitchCoverage),
            QueryStepOp::AssignmentRelations => Some(Self::AssignmentRelations(
                AssignmentRelationFilter::default(),
            )),
            QueryStepOp::DetachedTaskTransfers => Some(Self::DetachedTaskTransfers),
            QueryStepOp::ProcedureEffects => Some(Self::ProcedureEffects),
            QueryStepOp::CallableSignature => Some(Self::CallableSignature),
            QueryStepOp::LiteralOccurrences => Some(Self::LiteralOccurrences),
            QueryStepOp::CallableMetrics => Some(Self::CallableMetrics),
            QueryStepOp::SignatureParameters => Some(Self::SignatureParameters),
            QueryStepOp::DecoratorBindings => {
                Some(Self::DecoratorBindings(DecoratorBindingFilter::default()))
            }
            QueryStepOp::CallableApplicability => Some(Self::CallableApplicability),
            QueryStepOp::OverloadSelection => Some(Self::OverloadSelection),
            QueryStepOp::MemberSelection => Some(Self::MemberSelection),
            QueryStepOp::DispatchOutcome => Some(Self::DispatchOutcome),
            QueryStepOp::DispatchTargets => Some(Self::DispatchTargets),
            QueryStepOp::MemberFamily => Some(Self::MemberFamily),
            QueryStepOp::FamilyEdges => Some(Self::FamilyEdges),
            QueryStepOp::OccurrencesOf => Some(Self::OccurrencesOf(OccurrenceFilter::default())),
            QueryStepOp::OccurrencesIn => Some(Self::OccurrencesIn(OccurrenceFilter::default())),
            QueryStepOp::OccurrenceTarget => Some(Self::OccurrenceTarget),
            QueryStepOp::ScopeOf => Some(Self::ScopeOf),
            QueryStepOp::ScopeAncestors => Some(Self::ScopeAncestors),
            QueryStepOp::BindingsIn => Some(Self::BindingsIn(BindingFilter::default())),
            QueryStepOp::BindingOf => Some(Self::BindingOf(BindingOfOptions::default())),
            QueryStepOp::PythonComparisonConstants => Some(Self::PythonComparisonConstants),
            QueryStepOp::PythonComparisonUsingIs => Some(Self::PythonComparisonUsingIs),
            QueryStepOp::PythonComparisonUsingIsNonPortable => {
                Some(Self::PythonComparisonUsingIsNonPortable)
            }
            QueryStepOp::BindingOccurrence => Some(Self::BindingOccurrence),
            QueryStepOp::BindingUses => Some(Self::BindingUses),
            QueryStepOp::PythonVariableOf => Some(Self::PythonVariableOf),
            QueryStepOp::PythonVariableDefinitions => Some(Self::PythonVariableDefinitions),
            QueryStepOp::PythonVariableUses => Some(Self::PythonVariableUses),
            QueryStepOp::PythonVariablePeers => Some(Self::PythonVariablePeers),
            QueryStepOp::PythonVariableNestedLoops => Some(Self::PythonVariableNestedLoops),
            QueryStepOp::IdenticalOperands => Some(Self::IdenticalOperands),
            QueryStepOp::PythonMissingSelf => Some(Self::PythonMissingSelf),
            QueryStepOp::CandidatesOf => Some(Self::CandidatesOf(CandidateFilter::default())),
            QueryStepOp::CandidateHierarchy => Some(Self::CandidateHierarchy),
            QueryStepOp::CandidateTarget => Some(Self::CandidateTarget),
            QueryStepOp::EdgesOf => Some(Self::EdgesOf(EdgeFilter::default())),
            QueryStepOp::EdgesFrom => Some(Self::EdgesFrom(EdgeFilter::default())),
            QueryStepOp::EdgeTarget => Some(Self::EdgeTarget),
            QueryStepOp::StateEventsOf => Some(Self::StateEventsOf(StateEventFilter::default())),
            QueryStepOp::BindingInitializerCallsOf => Some(Self::BindingInitializerCallsOf),
            QueryStepOp::SelectedPropertyRelationsOf => Some(Self::SelectedPropertyRelationsOf),
            QueryStepOp::FieldWritesOf => Some(Self::FieldWritesOf),
            QueryStepOp::FieldReadsOf => Some(Self::FieldReadsOf),
            QueryStepOp::FlowRelationsOf => {
                Some(Self::FlowRelationsOf(FlowRelationFilter::default()))
            }
            QueryStepOp::FlowSource => Some(Self::FlowSource),
            QueryStepOp::FlowTarget => Some(Self::FlowTarget),
            QueryStepOp::TargetOf => Some(Self::TargetOf),
            QueryStepOp::FileTargetOwnershipOf => Some(Self::FileTargetOwnershipOf),
            QueryStepOp::SourceSetOf => Some(Self::SourceSetOf),
            QueryStepOp::TopologyEdgesOf => Some(Self::TopologyEdgesOf),
            QueryStepOp::BuildConfigurationOf => Some(Self::BuildConfigurationOf),
            QueryStepOp::GuardsOf => Some(Self::GuardsOf),
            QueryStepOp::LocksHeldAt => Some(Self::LocksHeldAt),
            QueryStepOp::FailureHandlerState => Some(Self::FailureHandlerState),
            QueryStepOp::ControlRelations => {
                Some(Self::ControlRelations(ControlRelationFilter::default()))
            }
            QueryStepOp::BranchRelations => {
                Some(Self::BranchRelations(BranchRelationFilter::default()))
            }
            QueryStepOp::DirectivesOf => Some(Self::DirectivesOf),
            QueryStepOp::CppExpressions => Some(Self::CppExpressions),
            QueryStepOp::CppInconsistentLoopDirection => Some(Self::CppInconsistentLoopDirection),
            QueryStepOp::CppUnsafeArrayForDaysOfTheYear => {
                Some(Self::CppUnsafeArrayForDaysOfTheYear)
            }
            QueryStepOp::CppProvenance => Some(Self::CppProvenance(CppProvenanceFilter::default())),
            QueryStepOp::LoopRelations => Some(Self::LoopRelations),
            QueryStepOp::StatementReachability => Some(Self::StatementReachability),
            QueryStepOp::PendingCleanupFlows => Some(Self::PendingCleanupFlows),
            QueryStepOp::RustMarkerImplsOf => Some(Self::RustMarkerImplsOf),
            QueryStepOp::RustPointerFindings => Some(Self::RustPointerFindings),
            QueryStepOp::RewritePathsOf => Some(Self::RewritePathsOf(RewritePathFilter::default())),
            QueryStepOp::SegmentsOf => Some(Self::SegmentsOf(SegmentsOfOptions::default())),
            QueryStepOp::SegmentTarget => Some(Self::SegmentTarget),
            QueryStepOp::Generates => Some(Self::Generates),
            QueryStepOp::GeneratedBy => Some(Self::GeneratedBy),
            QueryStepOp::DeclarationStateOf => {
                Some(Self::DeclarationStateOf(DeclarationStateFilter::default()))
            }
            QueryStepOp::ImplementationOf => Some(Self::ImplementationOf),
            QueryStepOp::StubsOf => Some(Self::StubsOf),
            QueryStepOp::ExportTarget => Some(Self::ExportTarget),
        }
    }

    pub fn output_kind(&self, input: QueryValueKind) -> Option<QueryValueKind> {
        match (self, input) {
            (Self::Filter(_) | Self::Project(_), input) => Some(input),
            (Self::CaptureAnchor(_), QueryValueKind::StructuralMatch) => {
                Some(QueryValueKind::StructuralMatch)
            }
            (Self::IdenticalCaptures { .. }, QueryValueKind::StructuralMatch) => {
                Some(QueryValueKind::StructuralMatch)
            }
            (Self::ConfigurationAbsence(_), QueryValueKind::ConfigurationFact) => {
                Some(QueryValueKind::ConfigurationFact)
            }
            (Self::StatementFacts(_) | Self::CppFacts(_), QueryValueKind::StructuralMatch) => {
                Some(QueryValueKind::StructuralMatch)
            }
            (Self::EnclosingDecl, kind) if ENCLOSING_DECL_INPUT_KINDS.contains(&kind) => {
                Some(QueryValueKind::Declaration)
            }
            (
                Self::GuardedPaths { .. },
                QueryValueKind::Procedure
                | QueryValueKind::CallSite
                | QueryValueKind::StructuralMatch,
            ) => Some(QueryValueKind::GuardedPath),
            (Self::ContractCases { .. }, QueryValueKind::Procedure) => {
                Some(QueryValueKind::ContractCase)
            }
            (Self::ValueTransfers { .. }, QueryValueKind::Procedure) => {
                Some(QueryValueKind::ValueTransfer)
            }
            (Self::ProcedureOf, QueryValueKind::StructuralMatch | QueryValueKind::Declaration) => {
                Some(QueryValueKind::Procedure)
            }
            (Self::ProgramPointOf, QueryValueKind::StructuralMatch) => {
                Some(QueryValueKind::ProgramPoint)
            }
            (Self::ProgramPointById { .. }, QueryValueKind::Procedure) => {
                Some(QueryValueKind::ProgramPoint)
            }
            (Self::CfgEntry | Self::CfgExits, QueryValueKind::Procedure) => {
                Some(QueryValueKind::ProgramPoint)
            }
            (Self::CfgSuccessorEdges | Self::CfgPredecessorEdges, QueryValueKind::ProgramPoint) => {
                Some(QueryValueKind::ControlEdge)
            }
            (Self::CfgEdgeSource | Self::CfgEdgeTarget, QueryValueKind::ControlEdge) => {
                Some(QueryValueKind::ProgramPoint)
            }
            (Self::Typestate(_), QueryValueKind::Procedure) => {
                Some(QueryValueKind::TypestateFinding)
            }
            (Self::ValueFlow(_), QueryValueKind::Procedure) => Some(QueryValueKind::FlowEndpoint),
            (Self::ClassSet, QueryValueKind::Procedure) => Some(QueryValueKind::ClassSetRow),
            (Self::AbsentMember(_), QueryValueKind::Procedure) => {
                Some(QueryValueKind::AbsentMemberFinding)
            }
            (Self::Taint(_), QueryValueKind::Procedure) => Some(QueryValueKind::TaintFinding),
            (Self::Witness(_), QueryValueKind::TypestateFinding) => {
                Some(QueryValueKind::TypestateWitness)
            }
            (Self::Witness(_), QueryValueKind::FlowEndpoint) => Some(QueryValueKind::FlowWitness),
            (Self::Witness(_), QueryValueKind::AbsentMemberFinding) => {
                Some(QueryValueKind::AbsentMemberWitness)
            }
            (Self::FileOf, kind) if FILE_OF_INPUT_KINDS.contains(&kind) => {
                Some(QueryValueKind::File)
            }
            (Self::ImportsOf | Self::ImportersOf, QueryValueKind::File) => {
                Some(QueryValueKind::File)
            }
            (Self::PythonImportSite, QueryValueKind::StructuralMatch) => {
                Some(QueryValueKind::StructuralMatch)
            }
            (Self::PythonImportCycles, QueryValueKind::StructuralMatch) => {
                Some(QueryValueKind::StructuralMatch)
            }
            (Self::PythonCommentedOutCode, QueryValueKind::StructuralMatch) => {
                Some(QueryValueKind::PythonRuleFact)
            }
            (
                Self::Supertypes(_) | Self::Subtypes(_) | Self::Members | Self::Owner,
                QueryValueKind::Declaration,
            ) => Some(QueryValueKind::Declaration),
            (
                Self::ClassHierarchy | Self::ClassBases | Self::ClassMro | Self::MroMembers,
                QueryValueKind::Declaration,
            ) => Some(QueryValueKind::PythonHierarchyFact),
            (
                Self::PythonOverrides | Self::PythonCallRelations | Self::PythonOverrideSignatures,
                QueryValueKind::Declaration,
            ) => Some(QueryValueKind::PythonHierarchyFact),
            (Self::ReferencesOf(_), QueryValueKind::Declaration) => {
                Some(QueryValueKind::ReferenceSite)
            }
            (Self::UsedBy(_) | Self::Uses(_), QueryValueKind::Declaration) => {
                Some(QueryValueKind::Declaration)
            }
            (Self::Callers(_) | Self::Callees(_), QueryValueKind::Declaration) => {
                Some(QueryValueKind::Declaration)
            }
            (Self::Callees(_), QueryValueKind::Procedure) => Some(QueryValueKind::Procedure),
            (Self::CallSitesTo(_) | Self::CallSitesFrom(_), QueryValueKind::Declaration) => {
                Some(QueryValueKind::CallSite)
            }
            (Self::CallInput(_), QueryValueKind::CallSite) => Some(QueryValueKind::ExpressionSite),
            (Self::JsxAttributeValue(_), QueryValueKind::StructuralMatch) => {
                Some(QueryValueKind::JsxAttributeValue)
            }
            (Self::KeyedReadValue(_), QueryValueKind::StructuralMatch) => {
                Some(QueryValueKind::KeyedReadValue)
            }
            (
                Self::ReceiverTargets(_),
                QueryValueKind::StructuralMatch
                | QueryValueKind::ReferenceSite
                | QueryValueKind::CallSite
                | QueryValueKind::ExpressionSite
                | QueryValueKind::Occurrence,
            ) => Some(QueryValueKind::ReceiverAnalysis),
            (
                Self::PointsTo(_),
                QueryValueKind::StructuralMatch
                | QueryValueKind::ReferenceSite
                | QueryValueKind::ExpressionSite
                | QueryValueKind::Occurrence,
            ) => Some(QueryValueKind::ReceiverAnalysis),
            (
                Self::MemberTargets(_),
                QueryValueKind::StructuralMatch
                | QueryValueKind::ReferenceSite
                | QueryValueKind::Occurrence,
            ) => Some(QueryValueKind::MemberTargetAnalysis),
            (Self::FieldWriteValue(_), QueryValueKind::MemberTargetAnalysis) => {
                Some(QueryValueKind::FieldWriteValue)
            }
            (
                Self::ReceiverOutcome,
                QueryValueKind::StructuralMatch
                | QueryValueKind::ReferenceSite
                | QueryValueKind::CallSite
                | QueryValueKind::ExpressionSite
                | QueryValueKind::Occurrence
                | QueryValueKind::ReceiverAnalysis
                | QueryValueKind::MemberTargetAnalysis,
            ) => Some(QueryValueKind::ReceiverOutcome),
            (
                Self::ReceiverEvidence,
                QueryValueKind::StructuralMatch
                | QueryValueKind::ReferenceSite
                | QueryValueKind::CallSite
                | QueryValueKind::ExpressionSite
                | QueryValueKind::Occurrence
                | QueryValueKind::ReceiverAnalysis,
            ) => Some(QueryValueKind::ReceiverEvidence),
            (Self::PointsToCandidates, QueryValueKind::ReceiverAnalysis) => {
                Some(QueryValueKind::PointsToCandidate)
            }
            (
                Self::CallShape,
                QueryValueKind::StructuralMatch
                | QueryValueKind::CallSite
                | QueryValueKind::Occurrence,
            ) => Some(QueryValueKind::CallShape),
            (Self::ExactExternalCallee(_), QueryValueKind::CallShape) => {
                Some(QueryValueKind::CallShape)
            }
            (Self::CallArgumentGroups, QueryValueKind::CallShape) => {
                Some(QueryValueKind::CallArgumentGroup)
            }
            (Self::CallResults, QueryValueKind::CallShape) => Some(QueryValueKind::CallResult),
            (Self::ResultSubjectUses, QueryValueKind::CallResult) => {
                Some(QueryValueKind::ResultSubjectUse)
            }
            (Self::CallArguments, QueryValueKind::CallArgumentGroup) => {
                Some(QueryValueKind::CallArgument)
            }
            (Self::CallBindings, QueryValueKind::CallShape) => Some(QueryValueKind::CallBinding),
            (
                Self::ResolvedCall(_) | Self::CallArgument(_) | Self::SiblingArgument { .. },
                QueryValueKind::CallBinding,
            ) => Some(QueryValueKind::CallBinding),
            (
                Self::CppBadStrncpySize | Self::CppNetworkToHostFunctionAsArrayBound,
                QueryValueKind::CallBinding,
            ) => Some(QueryValueKind::StructuralMatch),
            (
                Self::CppNonConstantFormat
                | Self::CppWrongNumberFormatArguments
                | Self::CppTooManyFormatArguments
                | Self::CppWrongTypeFormatArgument
                | Self::CppNonPortablePrintf
                | Self::CppOverflowingSnprintf,
                QueryValueKind::CallBinding,
            ) => Some(QueryValueKind::StructuralMatch),
            (
                Self::ResolvedValue(_),
                input @ (QueryValueKind::CallBinding | QueryValueKind::StructuralMatch),
            ) => Some(input),
            (Self::CallEffects, QueryValueKind::CallShape) => Some(QueryValueKind::CallEffect),
            (Self::ResultContractCalls, QueryValueKind::CallShape) => {
                Some(QueryValueKind::CallShape)
            }
            (Self::CallResultContracts, QueryValueKind::CallShape) => {
                Some(QueryValueKind::CallResultContract)
            }
            (Self::CallResultObligations, QueryValueKind::CallShape) => {
                Some(QueryValueKind::CallResultObligation)
            }
            (Self::ProcedureReturnProfile | Self::TupleReturnGroups, QueryValueKind::Procedure) => {
                Some(QueryValueKind::PythonRuleFact)
            }
            (Self::PythonIteratorReturnProtocol, QueryValueKind::Procedure) => {
                Some(QueryValueKind::PythonRuleFact)
            }
            (Self::PythonBuiltinIdentity, QueryValueKind::Occurrence) => {
                Some(QueryValueKind::PythonRuleFact)
            }
            (Self::PythonUninitializedVariable, QueryValueKind::Occurrence) => {
                Some(QueryValueKind::PythonRuleFact)
            }
            (Self::PythonRaiseNotImplemented, QueryValueKind::StructuralMatch) => {
                Some(QueryValueKind::PythonRuleFact)
            }
            (Self::PythonUnsafeCyclicImport, QueryValueKind::StructuralMatch) => {
                Some(QueryValueKind::PythonRuleFact)
            }
            (Self::PythonDocumentation, QueryValueKind::Declaration) => {
                Some(QueryValueKind::PythonRuleFact)
            }
            (Self::PythonUselessClass, QueryValueKind::Declaration) => {
                Some(QueryValueKind::PythonRuleFact)
            }
            (Self::PythonAttributeShadowsMethod, QueryValueKind::Declaration) => {
                Some(QueryValueKind::PythonRuleFact)
            }
            (Self::PythonModificationOfDefaultValue, QueryValueKind::Declaration) => {
                Some(QueryValueKind::PythonRuleFact)
            }
            (Self::PythonOverlyComplexDelete, QueryValueKind::Declaration) => {
                Some(QueryValueKind::PythonRuleFact)
            }
            (Self::CallResultUse, QueryValueKind::CallShape) => {
                Some(QueryValueKind::PythonRuleFact)
            }
            (Self::PythonAssertionContext, QueryValueKind::StructuralMatch) => {
                Some(QueryValueKind::PythonRuleFact)
            }
            (Self::TupleReturnAssignment, QueryValueKind::StructuralMatch) => {
                Some(QueryValueKind::PythonRuleFact)
            }
            (Self::PythonImplicitStringConcatenation, QueryValueKind::StructuralMatch) => {
                Some(QueryValueKind::PythonRuleFact)
            }
            (Self::LambdaForwarding, QueryValueKind::StructuralMatch) => {
                Some(QueryValueKind::PythonRuleFact)
            }
            (Self::PythonFormatIssues, QueryValueKind::StructuralMatch) => {
                Some(QueryValueKind::PythonRuleFact)
            }
            (Self::PythonUrlConstruction, QueryValueKind::StructuralMatch) => {
                Some(QueryValueKind::PythonRuleFact)
            }

            (
                Self::PythonRaiseLegality | Self::PythonSpecialMethodRaise,
                QueryValueKind::StructuralMatch,
            ) => Some(QueryValueKind::PythonRuleFact),
            (Self::ResultContractUses, QueryValueKind::CallResultContract) => {
                Some(QueryValueKind::CallResultContract)
            }
            (Self::ResultContractOperationUses, QueryValueKind::CallResultContract) => {
                Some(QueryValueKind::ResultContractUse)
            }
            (Self::ResultContractFailureUses(_), QueryValueKind::CallResultContract) => {
                Some(QueryValueKind::ResultContractFailureUse)
            }
            (Self::NilnessOperations, QueryValueKind::Procedure) => {
                Some(QueryValueKind::NilnessOperation)
            }
            (Self::SwitchCoverage, QueryValueKind::Procedure) => {
                Some(QueryValueKind::SwitchCoverage)
            }
            (Self::AssignmentRelations(_), QueryValueKind::Procedure) => {
                Some(QueryValueKind::AssignmentRelation)
            }
            (Self::DetachedTaskTransfers, QueryValueKind::Procedure) => {
                Some(QueryValueKind::DetachedTaskTransfer)
            }
            (Self::ProcedureEffects, QueryValueKind::Declaration | QueryValueKind::Procedure) => {
                Some(QueryValueKind::ProcedureEffect)
            }
            (Self::CallableSignature, QueryValueKind::Declaration) => {
                Some(QueryValueKind::CallableSignature)
            }
            (Self::LiteralOccurrences, QueryValueKind::StructuralMatch) => {
                Some(QueryValueKind::LiteralOccurrence)
            }
            (Self::CallableMetrics, QueryValueKind::Declaration) => {
                Some(QueryValueKind::CallableMetrics)
            }
            (Self::SignatureParameters, QueryValueKind::CallableSignature) => {
                Some(QueryValueKind::SignatureParameter)
            }
            (Self::DecoratorBindings(_), QueryValueKind::StructuralMatch) => {
                Some(QueryValueKind::DecoratedParameter)
            }
            (Self::CallableApplicability, QueryValueKind::Occurrence) => {
                Some(QueryValueKind::CallableApplicability)
            }
            (Self::OverloadSelection, QueryValueKind::Occurrence) => {
                Some(QueryValueKind::OverloadSelection)
            }
            (Self::MemberSelection, QueryValueKind::Occurrence) => {
                Some(QueryValueKind::MemberSelection)
            }
            (
                Self::DispatchOutcome,
                QueryValueKind::StructuralMatch
                | QueryValueKind::CallSite
                | QueryValueKind::ReferenceSite
                | QueryValueKind::Occurrence,
            ) => Some(QueryValueKind::DispatchOutcome),
            (
                Self::DispatchTargets,
                QueryValueKind::StructuralMatch
                | QueryValueKind::CallSite
                | QueryValueKind::ReferenceSite
                | QueryValueKind::Occurrence,
            ) => Some(QueryValueKind::DispatchTarget),
            (Self::MemberFamily, QueryValueKind::Declaration) => Some(QueryValueKind::MemberFamily),
            (Self::FamilyEdges, QueryValueKind::Declaration) => {
                Some(QueryValueKind::MemberFamilyEdge)
            }
            (Self::OccurrencesOf(_), QueryValueKind::Declaration) => {
                Some(QueryValueKind::Occurrence)
            }
            (
                Self::OccurrencesIn(_),
                QueryValueKind::StructuralMatch
                | QueryValueKind::CallShape
                | QueryValueKind::LexicalScope
                | QueryValueKind::File,
            ) => Some(QueryValueKind::Occurrence),
            (Self::OccurrenceTarget, QueryValueKind::Occurrence) => {
                Some(QueryValueKind::Declaration)
            }
            (
                Self::ScopeOf,
                QueryValueKind::Binding
                | QueryValueKind::Occurrence
                | QueryValueKind::StructuralMatch,
            ) => Some(QueryValueKind::LexicalScope),
            (Self::ScopeAncestors, QueryValueKind::LexicalScope) => {
                Some(QueryValueKind::LexicalScope)
            }
            (
                Self::BindingsIn(_),
                QueryValueKind::LexicalScope | QueryValueKind::StructuralMatch,
            ) => Some(QueryValueKind::Binding),
            (Self::BindingOf(_), QueryValueKind::Occurrence) => Some(QueryValueKind::Binding),
            (Self::BindingOccurrence, QueryValueKind::Binding) => Some(QueryValueKind::Occurrence),
            (Self::BindingUses, QueryValueKind::Binding) => Some(QueryValueKind::Occurrence),
            (Self::PythonVariableOf, QueryValueKind::Binding | QueryValueKind::Occurrence) => {
                Some(QueryValueKind::PythonRuleFact)
            }
            (
                Self::PythonVariableDefinitions | Self::PythonVariableUses,
                QueryValueKind::PythonRuleFact,
            ) => Some(QueryValueKind::PythonRuleFact),
            (Self::PythonVariablePeers, QueryValueKind::PythonRuleFact) => {
                Some(QueryValueKind::PythonRuleFact)
            }
            (Self::PythonVariableNestedLoops, QueryValueKind::PythonRuleFact) => {
                Some(QueryValueKind::PythonRuleFact)
            }
            (
                Self::IdenticalOperands
                | Self::PythonMissingSelf
                | Self::PythonComparisonConstants
                | Self::PythonComparisonUsingIs
                | Self::PythonComparisonUsingIsNonPortable,
                QueryValueKind::StructuralMatch,
            ) => Some(QueryValueKind::StructuralMatch),
            (Self::CandidatesOf(_), QueryValueKind::Occurrence) => {
                Some(QueryValueKind::ResolutionCandidate)
            }
            (Self::CandidateHierarchy, QueryValueKind::Occurrence) => {
                Some(QueryValueKind::CandidateHop)
            }
            (Self::SegmentsOf(_), QueryValueKind::QualifiedPath) => {
                Some(QueryValueKind::PathSegment)
            }
            (Self::SegmentTarget, QueryValueKind::PathSegment) => Some(QueryValueKind::Declaration),
            (Self::CandidateTarget, QueryValueKind::ResolutionCandidate) => {
                Some(QueryValueKind::Declaration)
            }
            (Self::Generates, QueryValueKind::GenerationSite) => {
                Some(QueryValueKind::DeclarationState)
            }
            (Self::GeneratedBy, QueryValueKind::Declaration | QueryValueKind::DeclarationState) => {
                Some(QueryValueKind::GenerationSite)
            }
            (Self::DeclarationStateOf(_), QueryValueKind::Declaration) => {
                Some(QueryValueKind::DeclarationState)
            }
            (
                Self::ImplementationOf,
                QueryValueKind::Declaration | QueryValueKind::DeclarationState,
            ) => Some(QueryValueKind::Declaration),
            (Self::StubsOf, QueryValueKind::Declaration) => Some(QueryValueKind::DeclarationState),
            (Self::ExportTarget, QueryValueKind::Export) => Some(QueryValueKind::Declaration),
            (Self::EdgesOf(_), QueryValueKind::Declaration) => Some(QueryValueKind::ReferenceEdge),
            (Self::EdgesFrom(_), QueryValueKind::Occurrence) => Some(QueryValueKind::ReferenceEdge),
            (Self::EdgeTarget, QueryValueKind::ReferenceEdge) => Some(QueryValueKind::Declaration),
            (Self::StateEventsOf(_), QueryValueKind::Procedure | QueryValueKind::Declaration) => {
                Some(QueryValueKind::StateEvent)
            }
            (Self::BindingInitializerCallsOf, QueryValueKind::StateEvent) => {
                Some(QueryValueKind::BindingInitializerCall)
            }
            (Self::SelectedPropertyRelationsOf, QueryValueKind::ProgramPoint) => {
                Some(QueryValueKind::FlowRelation)
            }
            (Self::FieldWritesOf, QueryValueKind::Declaration) => Some(QueryValueKind::FieldWrite),
            (Self::FieldReadsOf, QueryValueKind::Declaration) => Some(QueryValueKind::FieldRead),
            (Self::FlowRelationsOf(_), QueryValueKind::StateEvent | QueryValueKind::Procedure) => {
                Some(QueryValueKind::FlowRelation)
            }
            (Self::FlowSource | Self::FlowTarget, QueryValueKind::FlowRelation) => {
                Some(QueryValueKind::StateEvent)
            }
            (Self::ControlRelations(_), QueryValueKind::Procedure) => {
                Some(QueryValueKind::ControlRelation)
            }
            (Self::FailureHandlerState, QueryValueKind::StructuralMatch) => {
                Some(QueryValueKind::FailureHandlerState)
            }
            (Self::BranchRelations(_), QueryValueKind::StructuralMatch) => {
                Some(QueryValueKind::BranchRelation)
            }
            (
                Self::DirectivesOf,
                QueryValueKind::StructuralMatch
                | QueryValueKind::File
                | QueryValueKind::Declaration,
            ) => Some(QueryValueKind::Directive),
            (Self::CppExpressions, QueryValueKind::StructuralMatch) => {
                Some(QueryValueKind::CppExpression)
            }
            (
                Self::CppInconsistentLoopDirection | Self::CppUnsafeArrayForDaysOfTheYear,
                QueryValueKind::StructuralMatch,
            ) => Some(QueryValueKind::StructuralMatch),
            (
                Self::CppProvenance(_),
                QueryValueKind::StructuralMatch | QueryValueKind::CallBinding,
            ) => Some(QueryValueKind::StructuralMatch),
            (Self::LoopRelations, QueryValueKind::Procedure) => Some(QueryValueKind::LoopRelation),
            (Self::StatementReachability, QueryValueKind::Procedure) => {
                Some(QueryValueKind::StatementReachability)
            }
            (Self::PendingCleanupFlows, QueryValueKind::Procedure) => {
                Some(QueryValueKind::PendingCleanupFlow)
            }
            (
                Self::RustMarkerImplsOf,
                QueryValueKind::StructuralMatch | QueryValueKind::Declaration,
            ) => Some(QueryValueKind::RustMarkerImpl),
            (Self::RustPointerFindings, QueryValueKind::Procedure) => {
                Some(QueryValueKind::RustPointerFinding)
            }
            (Self::GuardsOf, QueryValueKind::Procedure) => Some(QueryValueKind::Guard),
            (Self::LocksHeldAt, QueryValueKind::CallSite) => Some(QueryValueKind::LockHeld),
            // Project topology (#2448). A file's owner is what the build
            // declares about it, so both ownership steps are seeded from a
            // file, and the dependency step is seeded from the target whose
            // declared dependencies it returns.
            (Self::TargetOf, QueryValueKind::File) => Some(QueryValueKind::BuildTarget),
            (Self::FileTargetOwnershipOf, QueryValueKind::File) => {
                Some(QueryValueKind::FileTargetOwnership)
            }
            (Self::SourceSetOf, QueryValueKind::File) => Some(QueryValueKind::SourceSet),
            (Self::TopologyEdgesOf, QueryValueKind::BuildTarget) => {
                Some(QueryValueKind::TopologyEdge)
            }
            (Self::BuildConfigurationOf, QueryValueKind::File) => {
                Some(QueryValueKind::BuildConfiguration)
            }
            (Self::RewritePathsOf(_), QueryValueKind::File) => Some(QueryValueKind::RewritePath),
            _ => None,
        }
    }
}

/// A capture label bound inside an `each` belongs to that `each` alone. The
/// decoders and [`CodeQuery::validate_steps`] both check it, because
/// embedders can build the public IR directly.
pub(super) fn validate_each_capture_scopes<'a>(
    roots: impl IntoIterator<Item = &'a Pattern>,
    path: &str,
) -> Result<(), QueryError> {
    let mut labels = std::collections::HashMap::<&str, usize>::new();
    let mut next_scope = 0;
    let mut stack = roots
        .into_iter()
        .map(|pattern| (pattern, 0))
        .collect::<Vec<_>>();
    while let Some((pattern, scope)) = stack.pop() {
        if let Some(root) = &pattern.qualifying_type {
            if pattern.kinds.is_empty()
                || pattern
                    .kinds
                    .iter()
                    .any(|kind| !kind.satisfies(NormalizedKind::Call))
            {
                return Err(QueryError::new(
                    child_query_path(path, "qualifying_type"),
                    "qualifying_type requires kind call",
                ));
            }
            let mut pending = vec![(root, 0)];
            let mut count = 0;
            while let Some((ty, depth)) = pending.pop() {
                count += 1;
                if depth > MAX_PATTERN_DEPTH || count > MAX_PATTERN_NODES {
                    return Err(QueryError::new(
                        child_query_path(path, "qualifying_type"),
                        "instantiated-type nesting or node budget exceeded",
                    ));
                }
                let valid = match &ty.identity {
                    CallIdentity::Stable(value) => {
                        !value.is_empty() && value.len() <= MAX_STRING_PREDICATE_LENGTH
                    }
                    CallIdentity::Qualified {
                        value,
                        resolved: None,
                        ..
                    } => !value.is_empty() && value.len() <= MAX_STRING_PREDICATE_LENGTH,
                    CallIdentity::Qualified {
                        resolved: Some(resolved),
                        ..
                    } => {
                        resolved.kind != ResolvedCallIdentityKind::PossibleSemanticModel
                            && !resolved.identity.is_empty()
                    }
                };
                if !valid
                    || ty.resolved_identities.len() > MAX_PATTERN_NODES
                    || ty.resolved_identities.iter().any(|identity| {
                        identity.kind == ResolvedCallIdentityKind::PossibleSemanticModel
                            || identity.identity.is_empty()
                            || identity.identity.len() > MAX_STRING_PREDICATE_LENGTH
                    })
                {
                    return Err(QueryError::new(
                        child_query_path(path, "qualifying_type.identity"),
                        "expected bounded canonical type identities",
                    ));
                }
                pending.extend(ty.arguments.iter().map(|argument| (argument, depth + 1)));
            }
        }

        if let Some(label) = pattern.capture.as_deref()
            && let Some(previous) = labels.insert(label, scope)
            && previous != scope
        {
            return Err(QueryError::new(
                path,
                format!(
                    "capture label '{label}' is bound both inside and outside an each, or in different each predicates"
                ),
            ));
        }
        for child in pattern.nested_patterns() {
            let child_scope = if pattern
                .each
                .as_deref()
                .is_some_and(|each| std::ptr::eq(each, child))
            {
                next_scope += 1;
                next_scope
            } else {
                scope
            };
            stack.push((child, child_scope));
        }
    }
    Ok(())
}

/// Embedders can build a filter directly, so execution checks what the
/// decoders check: every numeric bound is a decimal that the configuration
/// number grammar reads.
fn validate_configuration_bounds(
    filter: &ConfigurationFactsFilter,
    path: &str,
) -> Result<(), QueryError> {
    for (field, bound) in [
        ("value_lt", &filter.value_lt),
        ("value_le", &filter.value_le),
        ("value_gt", &filter.value_gt),
        ("value_ge", &filter.value_ge),
    ] {
        if let Some(bound) = bound
            && brokk_bifrost_analysis::analyzer::configuration::ConfigurationNumber::parse(bound)
                .is_none()
        {
            return Err(QueryError::new(
                child_path(path, field),
                "expected a decimal numeric bound string whose exponent fits a 64-bit integer",
            ));
        }
    }
    Ok(())
}

fn validate_query_steps(
    steps: &[QueryStep],
    input: &ValidatedDomain,
    path: &str,
) -> Result<ValidatedDomain, QueryError> {
    if steps.len() > MAX_QUERY_STEPS {
        return Err(QueryError::new(
            path,
            format!("at most {MAX_QUERY_STEPS} query steps are allowed"),
        ));
    }

    let mut domain = input.clone();
    let mut value_kind = domain.kind;
    let mut projected_fields = domain.projected_fields.clone();
    let mut projected_key_sources = domain.projected_key_sources.clone();
    for (index, step) in steps.iter().enumerate() {
        let step_path = format!("{path}[{index}]");
        if matches!(step, QueryStep::LeftOf | QueryStep::RightOf) {
            domain.projected_fields = projected_fields;
            domain.projected_key_sources = projected_key_sources;
            domain = domain.select_pair_side(matches!(step, QueryStep::LeftOf), &step_path)?;
            value_kind = domain.kind;
            projected_fields = domain.projected_fields.clone();
            projected_key_sources = domain.projected_key_sources.clone();
            continue;
        }
        let pair_fields = if projected_fields.is_none() && domain.pair.is_some() {
            Some(domain.fields())
        } else {
            None
        };
        let visible_fields = projected_fields.as_deref().or(pair_fields.as_deref());
        let captures: Vec<(&str, &str)> = match step {
            QueryStep::CaptureAnchor(capture) => vec![("capture", capture)],
            QueryStep::IdenticalCaptures { left, right } => vec![("left", left), ("right", right)],
            QueryStep::ReceiverTargets(filter)
            | QueryStep::PointsTo(filter)
            | QueryStep::MemberTargets(filter) => filter
                .capture
                .as_deref()
                .map_or_else(Vec::new, |capture| vec![("capture", capture)]),
            _ => Vec::new(),
        };
        for (field, capture) in captures {
            let capture_path = format!("{step_path}.{field}");
            if value_kind != QueryValueKind::StructuralMatch {
                return Err(QueryError::new(
                    capture_path,
                    "capture is allowed only when the preceding stage produces structural_match",
                ));
            }
            if capture.is_empty() {
                return Err(QueryError::new(
                    capture_path,
                    "capture name must not be empty",
                ));
            }
            if capture.len() > MAX_CAPTURE_LENGTH {
                return Err(QueryError::new(
                    capture_path,
                    format!("capture name must be at most {MAX_CAPTURE_LENGTH} bytes"),
                ));
            }
            if !domain
                .captures
                .as_ref()
                .is_some_and(|captures| captures.contains(capture))
            {
                return Err(QueryError::new(
                    capture_path,
                    format!(
                        "capture {capture:?} is not declared by a positive pattern in every contributing branch"
                    ),
                ));
            }
        }
        let enclosing = match step {
            QueryStep::ReferencesOf(filter)
            | QueryStep::UsedBy(filter)
            | QueryStep::Uses(filter) => filter.enclosing.as_deref(),
            QueryStep::EdgesOf(filter) | QueryStep::EdgesFrom(filter) => {
                filter.enclosing.as_deref()
            }
            _ => None,
        };
        if let Some(enclosing) = enclosing {
            validate_each_capture_scopes(
                [&enclosing.pattern],
                &child_path(&step_path, "enclosing"),
            )?;
        }
        if let QueryStep::ConfigurationAbsence(filter) = step {
            validate_configuration_bounds(filter, &step_path)?;
        }
        match step {
            QueryStep::ContractCases { depth, .. }
                if *depth > super::schema::MAX_GUARDED_PATH_DEPTH =>
            {
                return Err(QueryError::new(
                    child_path(&step_path, "depth"),
                    "contract-cases depth must be an integer from 0 through 8",
                ));
            }
            QueryStep::ValueTransfers { depth, .. }
                if *depth > super::schema::MAX_GUARDED_PATH_DEPTH =>
            {
                return Err(QueryError::new(
                    child_path(&step_path, "depth"),
                    "value-transfers depth must be an integer from 0 through 8",
                ));
            }
            QueryStep::GuardedPaths {
                direction,
                event,
                depth,
            } => {
                if *depth > super::schema::MAX_GUARDED_PATH_DEPTH {
                    return Err(QueryError::new(
                        child_path(&step_path, "depth"),
                        "guarded-paths depth must be an integer from 0 through 8",
                    ));
                }
                if matches!(
                    value_kind,
                    QueryValueKind::CallSite | QueryValueKind::StructuralMatch
                ) {
                    if *direction != GuardedPathDirection::Outgoing {
                        return Err(QueryError::new(
                            child_path(&step_path, "direction"),
                            "guarded-paths requires outgoing direction for call_site and structural_match seeds",
                        ));
                    }
                    if !matches!(
                        event,
                        GuardedPathEventFilter::Call | GuardedPathEventFilter::All
                    ) {
                        return Err(QueryError::new(
                            child_path(&step_path, "event"),
                            "guarded-paths requires call or all events for call_site and structural_match seeds",
                        ));
                    }
                }
            }
            QueryStep::SiblingArgument {
                selector,
                predicates,
            } => {
                if matches!(selector, CallArgumentSelector::FormalAnnotationType(_))
                    || predicates.iter().any(|predicate| {
                        predicate.field != "site.value"
                            || predicate.op != QueryRowPredicateOp::Eq
                            || !matches!(&predicate.operand, QueryRowPredicateOperand::Literal(_))
                    })
                {
                    return Err(QueryError::new(
                        &step_path,
                        "sibling_argument requires a formal name or index and site.value equality to a literal",
                    ));
                }
                validate_row_predicates(predicates, None, QueryValueKind::CallBinding, &step_path)?
            }
            QueryStep::Filter(predicates) => {
                validate_row_predicates(predicates, visible_fields, value_kind, &step_path)?
            }
            QueryStep::Project(columns) => {
                let mut current = domain.clone();
                current.kind = value_kind;
                current.projected_fields = projected_fields.clone();
                current.projected_key_sources = projected_key_sources;
                projected_key_sources = columns
                    .iter()
                    .filter_map(|column| {
                        current
                            .key_source(&column.source)
                            .map(|source| (column.name.clone(), source))
                    })
                    .collect();
                projected_fields = Some(validate_row_projection(
                    columns,
                    visible_fields,
                    value_kind,
                    &step_path,
                )?);
            }
            _ if projected_fields.is_some() => {
                return Err(QueryError::new(
                    step_path,
                    "after project, only further filter or project steps are allowed",
                ));
            }
            _ => {}
        }
        if let QueryStep::Callers(filter) | QueryStep::Callees(filter) = step
            && filter.completeness == CallTraversalCompleteness::ProvenSubset
        {
            if !matches!(step, QueryStep::Callers(_)) {
                return Err(QueryError::new(
                    format!("{step_path}.completeness"),
                    "proven_subset is currently supported only for callers",
                ));
            }
            if filter.proof != Some(UsageProof::Proven) {
                return Err(QueryError::new(
                    format!("{step_path}.completeness"),
                    "proven_subset requires proof to be proven",
                ));
            }
        }
        let expected_input = match step {
            QueryStep::Filter(_) | QueryStep::Project(_) => "a typed row",
            QueryStep::LeftOf | QueryStep::RightOf => "pair",
            QueryStep::CaptureAnchor(_) => "structural_match",
            QueryStep::IdenticalCaptures { .. } => "structural_match",
            QueryStep::ConfigurationAbsence(_) => "configuration_fact",
            QueryStep::StatementFacts(_) => "structural_match",
            QueryStep::CppFacts(_) => "structural_match",
            QueryStep::EnclosingDecl => enclosing_decl_input_expectation(),
            QueryStep::GuardedPaths { .. } => "procedure, call_site, or structural_match",
            QueryStep::ContractCases { .. } | QueryStep::ValueTransfers { .. } => "procedure",
            QueryStep::ProcedureOf => "structural_match or declaration",
            QueryStep::ProgramPointOf => "structural_match",
            QueryStep::ProgramPointById { .. } => "procedure",
            QueryStep::CfgEntry | QueryStep::CfgExits => "procedure",
            QueryStep::CfgSuccessorEdges | QueryStep::CfgPredecessorEdges => "program_point",
            QueryStep::CfgEdgeSource | QueryStep::CfgEdgeTarget => "control_edge",
            QueryStep::Typestate(_) => "procedure",
            QueryStep::ValueFlow(_) => "procedure",
            QueryStep::ClassSet | QueryStep::AbsentMember(_) => "procedure",
            QueryStep::Taint(_) => "procedure",
            QueryStep::Witness(_) => "typestate_finding, flow_endpoint, or absent_member_finding",
            QueryStep::FileOf => file_of_input_expectation(),
            QueryStep::ImportsOf | QueryStep::ImportersOf => "file",
            QueryStep::PythonImportSite
            | QueryStep::PythonImportCycles
            | QueryStep::PythonCommentedOutCode
            | QueryStep::PythonUnsafeCyclicImport => "structural_match",
            QueryStep::Supertypes(_)
            | QueryStep::Subtypes(_)
            | QueryStep::ClassHierarchy
            | QueryStep::ClassBases
            | QueryStep::ClassMro
            | QueryStep::MroMembers
            | QueryStep::PythonOverrides
            | QueryStep::PythonCallRelations
            | QueryStep::PythonOverrideSignatures
            | QueryStep::Members
            | QueryStep::Owner => "declaration",
            QueryStep::ReferencesOf(_) | QueryStep::UsedBy(_) | QueryStep::Uses(_) => "declaration",
            QueryStep::Callees(_) => "declaration or procedure",
            QueryStep::Callers(_) | QueryStep::CallSitesTo(_) | QueryStep::CallSitesFrom(_) => {
                "declaration"
            }
            QueryStep::CallInput(_) => "call_site",
            QueryStep::JsxAttributeValue(_) => "structural_match",
            QueryStep::ReceiverTargets(_) => {
                "structural_match, reference_site, call_site, expression_site, or occurrence"
            }
            QueryStep::PointsTo(_) => {
                "structural_match, reference_site, expression_site, or occurrence"
            }
            QueryStep::MemberTargets(_) => "structural_match, reference_site, or occurrence",
            QueryStep::KeyedReadValue(_) => "structural_match",
            QueryStep::FieldWriteValue(_) => "member_target_analysis",
            QueryStep::ReceiverOutcome => {
                "structural_match, reference_site, call_site, expression_site, occurrence, receiver_analysis, or member_target_analysis"
            }
            QueryStep::ReceiverEvidence => {
                "structural_match, reference_site, call_site, expression_site, occurrence, or receiver_analysis"
            }
            QueryStep::PointsToCandidates => "receiver_analysis",
            QueryStep::CallShape => "structural_match, call_site, or occurrence",
            QueryStep::ExactExternalCallee(_) => "call_shape",
            QueryStep::CallResults => "call_shape",
            QueryStep::ResultSubjectUses => "call_result",
            QueryStep::CallArgumentGroups => "call_shape",
            QueryStep::CallArguments => "call_argument_group",
            QueryStep::CallBindings => "call_shape",
            QueryStep::ResolvedCall(_)
            | QueryStep::CallArgument(_)
            | QueryStep::SiblingArgument { .. }
            | QueryStep::CppBadStrncpySize
            | QueryStep::CppNetworkToHostFunctionAsArrayBound
            | QueryStep::CppNonConstantFormat
            | QueryStep::CppWrongNumberFormatArguments
            | QueryStep::CppTooManyFormatArguments
            | QueryStep::CppWrongTypeFormatArgument
            | QueryStep::CppNonPortablePrintf
            | QueryStep::CppOverflowingSnprintf => "call_binding",
            QueryStep::ResolvedValue(_) => "call_binding or structural_match",
            QueryStep::CallEffects => "call_shape",
            QueryStep::ResultContractCalls => "call_shape",
            QueryStep::CallResultContracts => "call_shape",
            QueryStep::CallResultObligations => "call_shape",
            QueryStep::ProcedureReturnProfile | QueryStep::TupleReturnGroups => "procedure",
            QueryStep::PythonIteratorReturnProtocol => "procedure",
            QueryStep::PythonBuiltinIdentity => "occurrence",
            QueryStep::PythonUninitializedVariable => "occurrence",
            QueryStep::PythonRaiseNotImplemented => "structural_match",
            QueryStep::PythonDocumentation => "declaration",
            QueryStep::PythonUselessClass => "declaration",
            QueryStep::PythonAttributeShadowsMethod => "declaration",
            QueryStep::PythonModificationOfDefaultValue => "declaration",
            QueryStep::PythonOverlyComplexDelete => "declaration",
            QueryStep::CallResultUse => "call_shape",
            QueryStep::LambdaForwarding => "structural_match",
            QueryStep::PythonAssertionContext => "structural_match",
            QueryStep::TupleReturnAssignment => "structural_match",
            QueryStep::PythonImplicitStringConcatenation => "structural_match",
            QueryStep::PythonFormatIssues => "structural_match",
            QueryStep::PythonUrlConstruction => "structural_match",

            QueryStep::PythonRaiseLegality | QueryStep::PythonSpecialMethodRaise => {
                "structural_match"
            }
            QueryStep::ResultContractUses
            | QueryStep::ResultContractOperationUses
            | QueryStep::ResultContractFailureUses(_) => "call_result_contract",
            QueryStep::NilnessOperations => "procedure",
            QueryStep::SwitchCoverage => "procedure",
            QueryStep::AssignmentRelations(_) => "procedure",
            QueryStep::DetachedTaskTransfers => "procedure",
            QueryStep::ProcedureEffects => "declaration or procedure",
            QueryStep::CallableSignature => "declaration",
            QueryStep::LiteralOccurrences => "structural_match",
            QueryStep::CallableMetrics => "declaration",
            QueryStep::SignatureParameters => "callable_signature",
            QueryStep::DecoratorBindings(_) => "structural_match",
            QueryStep::CallableApplicability | QueryStep::OverloadSelection => "occurrence",
            QueryStep::MemberSelection => "occurrence",
            QueryStep::DispatchOutcome | QueryStep::DispatchTargets => {
                "structural_match, call_site, reference_site, or occurrence"
            }
            QueryStep::MemberFamily | QueryStep::FamilyEdges => "declaration",
            QueryStep::OccurrencesOf(_) => "declaration",
            QueryStep::OccurrencesIn(_) => "structural_match, call_shape, lexical_scope, or file",
            QueryStep::OccurrenceTarget => "occurrence",
            QueryStep::ScopeOf => "binding, occurrence, or structural_match",
            QueryStep::ScopeAncestors => "lexical_scope",
            QueryStep::BindingsIn(_) => "lexical_scope or structural_match",
            QueryStep::BindingOf(_) => "occurrence",
            QueryStep::BindingOccurrence => "binding",
            QueryStep::BindingUses => "binding",
            QueryStep::PythonVariableOf => "binding or occurrence",
            QueryStep::PythonVariableDefinitions | QueryStep::PythonVariableUses => {
                "python_rule_fact"
            }
            QueryStep::PythonVariablePeers => "python_rule_fact",
            QueryStep::PythonVariableNestedLoops => "python_rule_fact",
            QueryStep::IdenticalOperands
            | QueryStep::PythonMissingSelf
            | QueryStep::PythonComparisonConstants
            | QueryStep::PythonComparisonUsingIs
            | QueryStep::PythonComparisonUsingIsNonPortable => "structural_match",
            QueryStep::CandidatesOf(_) => "occurrence",
            QueryStep::CandidateHierarchy => "occurrence",
            QueryStep::CandidateTarget => "resolution_candidate",
            QueryStep::EdgesOf(_) => "declaration",
            QueryStep::EdgesFrom(_) => "occurrence",
            QueryStep::EdgeTarget => "reference_edge",
            QueryStep::StateEventsOf(_) => "procedure or declaration",
            QueryStep::BindingInitializerCallsOf => "state_event",
            QueryStep::SelectedPropertyRelationsOf => "program_point",
            QueryStep::FieldWritesOf | QueryStep::FieldReadsOf => "declaration",
            QueryStep::FlowRelationsOf(_) => "state_event or procedure",
            QueryStep::FlowSource | QueryStep::FlowTarget => "flow_relation",
            QueryStep::ControlRelations(_) => "procedure",
            QueryStep::BranchRelations(_) | QueryStep::FailureHandlerState => "structural_match",
            QueryStep::DirectivesOf => "file, declaration, or structural_match",
            QueryStep::CppExpressions => "structural_match",
            QueryStep::CppInconsistentLoopDirection | QueryStep::CppUnsafeArrayForDaysOfTheYear => {
                "structural_match"
            }
            QueryStep::CppProvenance(_) => "structural_match or call_binding",
            QueryStep::LoopRelations
            | QueryStep::StatementReachability
            | QueryStep::PendingCleanupFlows
            | QueryStep::RustPointerFindings => "procedure",
            QueryStep::RustMarkerImplsOf => "declaration or structural_match",
            QueryStep::GuardsOf => "procedure",
            QueryStep::LocksHeldAt => "call_site",
            QueryStep::TargetOf
            | QueryStep::FileTargetOwnershipOf
            | QueryStep::SourceSetOf
            | QueryStep::BuildConfigurationOf => "file",
            QueryStep::TopologyEdgesOf => "build_target",
            QueryStep::RewritePathsOf(_) => "file",
            QueryStep::SegmentsOf(_) => "qualified_path",
            QueryStep::SegmentTarget => "path_segment",
            QueryStep::Generates => "generation_site",
            QueryStep::GeneratedBy => "declaration or declaration_state",
            QueryStep::DeclarationStateOf(_) => "declaration",
            QueryStep::ImplementationOf => "declaration_state or declaration",
            QueryStep::StubsOf => "declaration",
            QueryStep::ExportTarget => "export",
        };
        value_kind = step.output_kind(value_kind).ok_or_else(|| {
            QueryError::new(
                step_path,
                format!(
                    "step {} requires {expected_input}, but the previous stage produces {}",
                    step.label(),
                    value_kind.label()
                ),
            )
        })?;
    }
    domain.kind = value_kind;
    domain.projected_fields = projected_fields;
    domain.projected_key_sources = projected_key_sources;
    if domain.row_kinds.len() <= 1 {
        domain.row_kinds = vec![value_kind];
    }
    if value_kind != QueryValueKind::StructuralMatch {
        domain.captures = None;
    }
    Ok(domain)
}

fn input_row_fields(
    projected: Option<&[(String, CodeQueryRowField)]>,
    kind: QueryValueKind,
) -> Vec<(String, CodeQueryRowField)> {
    projected.map_or_else(
        || {
            DetailedCodeQueryDomain::from_query_value_kind(kind)
                .row_fields()
                .iter()
                .map(|field| (field.name.to_string(), *field))
                .collect()
        },
        <[(String, CodeQueryRowField)]>::to_vec,
    )
}

fn validate_row_predicates(
    predicates: &[QueryRowPredicate],
    projected: Option<&[(String, CodeQueryRowField)]>,
    kind: QueryValueKind,
    path: &str,
) -> Result<(), QueryError> {
    if predicates.is_empty() || predicates.len() > MAX_ROW_PREDICATES {
        return Err(QueryError::new(
            path,
            format!("row predicates must contain from 1 through {MAX_ROW_PREDICATES} entries"),
        ));
    }
    let fields = input_row_fields(projected, kind);
    for (index, predicate) in predicates.iter().enumerate() {
        let predicate_path = format!("{path}.where[{index}]");
        validate_row_field_name(
            &predicate.field,
            &format!("{predicate_path}.field"),
            "row predicate field",
        )?;
        let Some((_, field)) = fields.iter().find(|(name, _)| name == &predicate.field) else {
            return Err(QueryError::new(
                format!("{predicate_path}.field"),
                format!(
                    "unknown row field {:?}; expected one of {:?}",
                    predicate.field,
                    fields.iter().map(|(name, _)| name).collect::<Vec<_>>()
                ),
            ));
        };
        match (predicate.op, &predicate.operand) {
            (
                QueryRowPredicateOp::IsNull | QueryRowPredicateOp::IsNotNull,
                QueryRowPredicateOperand::None,
            ) => {
                if !field.nullable {
                    return Err(QueryError::new(
                        predicate_path,
                        format!("row field {:?} is not nullable", predicate.field),
                    ));
                }
            }
            (QueryRowPredicateOp::In, QueryRowPredicateOperand::Set(values)) => {
                if values.is_empty() || values.len() > MAX_ROW_PREDICATE_SET_MEMBERS {
                    return Err(QueryError::new(
                        format!("{predicate_path}.values"),
                        format!(
                            "row membership set must contain from 1 through {MAX_ROW_PREDICATE_SET_MEMBERS} literals"
                        ),
                    ));
                }
                for (value_index, value) in values.iter().enumerate() {
                    validate_row_literal(
                        value,
                        *field,
                        &format!("{predicate_path}.values[{value_index}]"),
                    )?;
                }
            }
            (op, QueryRowPredicateOperand::Literal(value))
                if matches!(
                    op,
                    QueryRowPredicateOp::Eq
                        | QueryRowPredicateOp::Ne
                        | QueryRowPredicateOp::Lt
                        | QueryRowPredicateOp::Le
                        | QueryRowPredicateOp::Gt
                        | QueryRowPredicateOp::Ge
                ) =>
            {
                validate_ordered_row_operator(op, *field, &predicate_path)?;
                validate_row_literal(value, *field, &format!("{predicate_path}.value"))?;
            }
            (
                QueryRowPredicateOp::Regex,
                QueryRowPredicateOperand::Literal(QueryRowLiteral::String(pattern)),
            ) => {
                if !matches!(
                    field.scalar_type,
                    CodeQueryRowScalarType::StableId
                        | CodeQueryRowScalarType::String
                        | CodeQueryRowScalarType::DeclarationIdentity
                ) {
                    return Err(QueryError::new(
                        predicate_path,
                        "regex is defined only for string row fields",
                    ));
                }
                if pattern.is_empty() || pattern.len() > MAX_STRING_PREDICATE_LENGTH {
                    return Err(QueryError::new(
                        format!("{predicate_path}.value"),
                        format!(
                            "regex must contain from 1 through {MAX_STRING_PREDICATE_LENGTH} bytes"
                        ),
                    ));
                }
                super::check_regex(pattern).map_err(|error| {
                    QueryError::new(
                        format!("{predicate_path}.value"),
                        format!("invalid regex: {error}"),
                    )
                })?;
            }
            (op, QueryRowPredicateOperand::Field(other))
                if matches!(
                    op,
                    QueryRowPredicateOp::Eq
                        | QueryRowPredicateOp::Ne
                        | QueryRowPredicateOp::Lt
                        | QueryRowPredicateOp::Le
                        | QueryRowPredicateOp::Gt
                        | QueryRowPredicateOp::Ge
                ) =>
            {
                validate_row_field_name(
                    other,
                    &format!("{predicate_path}.value.field"),
                    "row operand field",
                )?;
                let Some((_, other_field)) = fields.iter().find(|(name, _)| name == other) else {
                    return Err(QueryError::new(
                        format!("{predicate_path}.value.field"),
                        format!(
                            "unknown row field {other:?}; expected one of {:?}",
                            fields.iter().map(|(name, _)| name).collect::<Vec<_>>()
                        ),
                    ));
                };
                if field.scalar_type != other_field.scalar_type {
                    return Err(QueryError::new(
                        format!("{predicate_path}.value.field"),
                        "compared row fields must have the same scalar type",
                    ));
                }
                validate_ordered_row_operator(op, *field, &predicate_path)?;
            }
            _ => {
                return Err(QueryError::new(
                    predicate_path,
                    "row predicate operator and operand have incompatible shapes",
                ));
            }
        }
    }
    Ok(())
}

fn validate_ordered_row_operator(
    op: QueryRowPredicateOp,
    field: CodeQueryRowField,
    path: &str,
) -> Result<(), QueryError> {
    if matches!(
        op,
        QueryRowPredicateOp::Lt
            | QueryRowPredicateOp::Le
            | QueryRowPredicateOp::Gt
            | QueryRowPredicateOp::Ge
    ) && field.scalar_type != CodeQueryRowScalarType::Integer
    {
        return Err(QueryError::new(
            path,
            "lt, le, gt, and ge are defined only for integer row fields",
        ));
    }
    Ok(())
}

fn validate_row_literal(
    literal: &QueryRowLiteral,
    field: CodeQueryRowField,
    path: &str,
) -> Result<(), QueryError> {
    if let QueryRowLiteral::ConstrainedEnum(label) = literal
        && label.is_empty()
    {
        return Err(QueryError::new(
            path,
            "constrained-enum labels must not be empty",
        ));
    }
    let type_matches = field
        .scalar_type
        .accepts_literal_type(literal.scalar_type());
    if !type_matches {
        return Err(QueryError::new(
            path,
            format!(
                "literal does not match {} row field",
                field.scalar_type.label()
            ),
        ));
    }
    if let QueryRowLiteral::ConstrainedEnum(label) = literal {
        let domain = field
            .value_domain
            .expect("constrained-enum row fields declare a value domain");
        if !domain.admits(label) {
            // Name the accepted labels: the author is choosing from a closed
            // public vocabulary, and the editor diagnostic is where they see it.
            let accepted = domain
                .labels()
                .expect("a domain that rejects a label enumerates its labels")
                .join(", ");
            return Err(QueryError::new(
                path,
                format!(
                    "`{label}` is not a value of `{}`; the accepted values are {accepted}",
                    field.name
                ),
            ));
        }
    }
    Ok(())
}

fn validate_row_projection(
    columns: &[QueryRowProjectionColumn],
    projected: Option<&[(String, CodeQueryRowField)]>,
    kind: QueryValueKind,
    path: &str,
) -> Result<Vec<(String, CodeQueryRowField)>, QueryError> {
    if columns.is_empty() || columns.len() > MAX_ROW_PROJECTION_COLUMNS {
        return Err(QueryError::new(
            path,
            format!(
                "row projection columns must contain from 1 through {MAX_ROW_PROJECTION_COLUMNS} entries"
            ),
        ));
    }
    let fields = input_row_fields(projected, kind);
    let mut output = Vec::with_capacity(columns.len());
    for (index, column) in columns.iter().enumerate() {
        let column_path = format!("{path}.columns[{index}]");
        validate_row_field_name(
            &column.source,
            &format!("{column_path}.source"),
            "row projection source",
        )?;
        validate_row_field_name(
            &column.name,
            &format!("{column_path}.name"),
            "row projection output",
        )?;
        let Some((_, field)) = fields.iter().find(|(name, _)| name == &column.source) else {
            return Err(QueryError::new(
                format!("{column_path}.source"),
                format!(
                    "unknown row field {:?}; expected one of {:?}",
                    column.source,
                    fields.iter().map(|(name, _)| name).collect::<Vec<_>>()
                ),
            ));
        };
        if output
            .iter()
            .any(|(name, _): &(String, CodeQueryRowField)| name == &column.name)
        {
            return Err(QueryError::new(
                format!("{column_path}.name"),
                format!("duplicate projected row field {:?}", column.name),
            ));
        }
        output.push((column.name.clone(), *field));
    }
    Ok(output)
}

fn validate_row_field_name(name: &str, path: &str, what: &str) -> Result<(), QueryError> {
    if !is_valid_row_field_name(name) {
        return Err(QueryError::new(
            path,
            format!("{what} must contain from 1 through {MAX_ROW_FIELD_NAME_LENGTH} bytes"),
        ));
    }
    Ok(())
}

pub(super) fn is_valid_row_field_name(name: &str) -> bool {
    !name.is_empty() && name.len() <= MAX_ROW_FIELD_NAME_LENGTH
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SetOperator {
    Union,
    Intersect,
    Except,
}

impl SetOperator {
    pub const ALL: [Self; 3] = [Self::Union, Self::Intersect, Self::Except];

    pub fn label(self) -> &'static str {
        match self {
            Self::Union => "union",
            Self::Intersect => "intersect",
            Self::Except => "except",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CodeQueryResultDetail {
    Compact,
    Full,
}

impl CodeQueryResultDetail {
    pub const ALL: [Self; 2] = [Self::Compact, Self::Full];

    pub fn label(self) -> &'static str {
        match self {
            Self::Compact => "compact",
            Self::Full => "full",
        }
    }

    pub fn from_label(label: &str) -> Option<Self> {
        match label {
            "compact" => Some(Self::Compact),
            "full" => Some(Self::Full),
            _ => None,
        }
    }

    pub fn is_compact(self) -> bool {
        matches!(self, Self::Compact)
    }
}

/// One structural seed before typed semantic pipeline transformations.
#[derive(Debug, Clone)]
pub struct CodeQuerySeed {
    /// Path globs relative to the workspace root; empty means all files.
    pub where_globs: QueryPathScope,
    /// Language filter; empty means all languages with structural adapters.
    pub languages: Vec<Language>,
    pub root: Pattern,
    /// The root match must be lexically contained in a node matching this.
    pub inside: Option<Pattern>,
    /// The root match must be inside a matching ancestor without crossing an
    /// intervening callable declaration. Rust impl members can also match the
    /// resolved type declaration that owns the impl, and out-of-line C++
    /// member definitions the class that declares them.
    pub inside_decl: Option<Pattern>,
    /// The root match is in a per-iteration part of a matching loop.
    pub inside_iteration: Option<Pattern>,
    /// Verifier-only negative containment: never used for candidate pruning.
    pub not_inside: Option<Pattern>,
}

impl CodeQuerySeed {
    pub fn constrains_qualifying_type(&self) -> bool {
        [
            Some(&self.root),
            self.inside.as_ref(),
            self.inside_decl.as_ref(),
            self.inside_iteration.as_ref(),
            self.not_inside.as_ref(),
        ]
        .into_iter()
        .flatten()
        .any(Pattern::constrains_qualifying_type)
    }

    pub fn constrains_language_rule(&self) -> bool {
        [
            Some(&self.root),
            self.inside.as_ref(),
            self.inside_decl.as_ref(),
            self.inside_iteration.as_ref(),
            self.not_inside.as_ref(),
        ]
        .into_iter()
        .flatten()
        .any(Pattern::constrains_language_rule)
    }

    pub(crate) fn constrains_body_state(&self) -> bool {
        [
            Some(&self.root),
            self.inside.as_ref(),
            self.inside_decl.as_ref(),
            self.inside_iteration.as_ref(),
            self.not_inside.as_ref(),
        ]
        .into_iter()
        .flatten()
        .any(Pattern::constrains_body_state)
    }

    /// Whether any pattern in this seed filters on recorded callable
    /// visibility or parameter-type spellings.
    pub fn constrains_callable_signature(&self) -> bool {
        self.root.constrains_callable_signature()
            || self
                .inside
                .as_ref()
                .is_some_and(Pattern::constrains_callable_signature)
            || self
                .inside_decl
                .as_ref()
                .is_some_and(Pattern::constrains_callable_signature)
            || self
                .inside_iteration
                .as_ref()
                .is_some_and(Pattern::constrains_callable_signature)
            || self
                .not_inside
                .as_ref()
                .is_some_and(Pattern::constrains_callable_signature)
    }

    pub fn constrains_local_value(&self) -> bool {
        self.root.constrains_local_value()
            || self
                .inside
                .as_ref()
                .is_some_and(Pattern::constrains_local_value)
            || self
                .inside_decl
                .as_ref()
                .is_some_and(Pattern::constrains_local_value)
            || self
                .inside_iteration
                .as_ref()
                .is_some_and(Pattern::constrains_local_value)
            || self
                .not_inside
                .as_ref()
                .is_some_and(Pattern::constrains_local_value)
    }

    /// Whether any pattern in this seed names `kind` as a required or excluded
    /// kind.
    pub fn mentions_kind(&self, kind: NormalizedKind) -> bool {
        self.root.mentions_kind(kind)
            || [
                &self.inside,
                &self.inside_decl,
                &self.inside_iteration,
                &self.not_inside,
            ]
            .into_iter()
            .flatten()
            .any(|pattern| pattern.mentions_kind(kind))
    }

    /// Whether any pattern in this seed filters on an exact normalized
    /// boolean-literal value.
    pub fn constrains_boolean_value(&self) -> bool {
        self.root.constrains_boolean_value()
            || self
                .inside
                .as_ref()
                .is_some_and(Pattern::constrains_boolean_value)
            || self
                .inside_decl
                .as_ref()
                .is_some_and(Pattern::constrains_boolean_value)
            || self
                .inside_iteration
                .as_ref()
                .is_some_and(Pattern::constrains_boolean_value)
            || self
                .not_inside
                .as_ref()
                .is_some_and(Pattern::constrains_boolean_value)
    }

    /// Whether any pattern in this seed filters on a Rust call's unsafe context.
    pub fn constrains_unsafe_context(&self) -> bool {
        self.root.constrains_unsafe_context()
            || self
                .inside
                .as_ref()
                .is_some_and(Pattern::constrains_unsafe_context)
            || self
                .inside_decl
                .as_ref()
                .is_some_and(Pattern::constrains_unsafe_context)
            || self
                .inside_iteration
                .as_ref()
                .is_some_and(Pattern::constrains_unsafe_context)
            || self
                .not_inside
                .as_ref()
                .is_some_and(Pattern::constrains_unsafe_context)
    }

    /// Whether a pattern constrains AST-backed callable asyncness.
    pub fn constrains_async_callable(&self) -> bool {
        self.root.constrains_async_callable()
            || self
                .inside
                .as_ref()
                .is_some_and(Pattern::constrains_async_callable)
            || self
                .inside_decl
                .as_ref()
                .is_some_and(Pattern::constrains_async_callable)
            || self
                .inside_iteration
                .as_ref()
                .is_some_and(Pattern::constrains_async_callable)
            || self
                .not_inside
                .as_ref()
                .is_some_and(Pattern::constrains_async_callable)
    }

    /// Whether any pattern in this seed filters on a decoded string-literal
    /// value.
    pub fn constrains_string_value(&self) -> bool {
        self.root.constrains_string_value()
            || self
                .inside
                .as_ref()
                .is_some_and(Pattern::constrains_string_value)
            || self
                .inside_decl
                .as_ref()
                .is_some_and(Pattern::constrains_string_value)
            || self
                .inside_iteration
                .as_ref()
                .is_some_and(Pattern::constrains_string_value)
            || self
                .not_inside
                .as_ref()
                .is_some_and(Pattern::constrains_string_value)
    }

    /// Whether any pattern in this seed asks for decoded dictionary-key
    /// equality.
    pub fn constrains_duplicate_dictionary_key(&self) -> bool {
        self.root.constrains_duplicate_dictionary_key()
            || self
                .inside
                .as_ref()
                .is_some_and(Pattern::constrains_duplicate_dictionary_key)
            || self
                .inside_decl
                .as_ref()
                .is_some_and(Pattern::constrains_duplicate_dictionary_key)
            || self
                .inside_iteration
                .as_ref()
                .is_some_and(Pattern::constrains_duplicate_dictionary_key)
            || self
                .not_inside
                .as_ref()
                .is_some_and(Pattern::constrains_duplicate_dictionary_key)
    }

    /// Whether any pattern in this seed selects direct assignment shapes.
    pub fn constrains_assignment_shape(&self) -> bool {
        self.root.constrains_assignment_shape()
            || self
                .inside
                .as_ref()
                .is_some_and(Pattern::constrains_assignment_shape)
            || self
                .inside_decl
                .as_ref()
                .is_some_and(Pattern::constrains_assignment_shape)
            || self
                .inside_iteration
                .as_ref()
                .is_some_and(Pattern::constrains_assignment_shape)
            || self
                .not_inside
                .as_ref()
                .is_some_and(Pattern::constrains_assignment_shape)
    }

    /// Whether any pattern in this seed selects exact integer-literal values.
    pub fn constrains_integer_literal_value(&self) -> bool {
        self.root.constrains_integer_literal_value()
            || self
                .inside
                .as_ref()
                .is_some_and(Pattern::constrains_integer_literal_value)
            || self
                .inside_decl
                .as_ref()
                .is_some_and(Pattern::constrains_integer_literal_value)
            || self
                .inside_iteration
                .as_ref()
                .is_some_and(Pattern::constrains_integer_literal_value)
            || self
                .not_inside
                .as_ref()
                .is_some_and(Pattern::constrains_integer_literal_value)
    }

    /// Whether any pattern selects comment-block text, which needs one
    /// request-local grouping pass for the file being matched.
    pub fn constrains_comment_block_text(&self) -> bool {
        self.root.constrains_comment_block_text()
            || self
                .inside
                .as_ref()
                .is_some_and(Pattern::constrains_comment_block_text)
            || self
                .inside_decl
                .as_ref()
                .is_some_and(Pattern::constrains_comment_block_text)
            || self
                .inside_iteration
                .as_ref()
                .is_some_and(Pattern::constrains_comment_block_text)
            || self
                .not_inside
                .as_ref()
                .is_some_and(Pattern::constrains_comment_block_text)
    }
}

/// Filters are exact alternatives within each axis, combined with AND across axes.
#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct DependencyEvidenceFilter {
    pub ecosystems: Vec<String>,
    pub packages: Vec<String>,
    pub kinds: Vec<String>,
    pub exact_versions: Vec<String>,
    pub version_ranges: Vec<String>,
    pub sources: Vec<String>,
    pub declared_by: Vec<String>,
    pub scopes: Vec<String>,
    pub features: Vec<String>,
    // A query axis added after policies were released must not change the
    // canonical form of a query that does not use it: that form is part of
    // every released policy's source identity (#11554). So a later axis is
    // omitted when empty. The axes above were always written and stay so,
    // because omitting them would move every released pin.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub lock_associations: Vec<String>,
}
#[derive(Debug, Clone)]
pub struct DependencyEvidenceSeed {
    pub where_globs: QueryPathScope,
    pub filter: DependencyEvidenceFilter,
}

/// An additive relation from exact source endpoints to reached static calls.
#[derive(Debug, Clone)]
pub struct CallReachability {
    pub sources: CodeQueryPlan,
    pub sinks: CodeQueryPlan,
    /// Omission is unbounded by depth; execution allowances still apply.
    pub depth: Option<NonZeroUsize>,
}

/// The source of values entering one typed pipeline suffix.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JoinKind {
    Inner,
    Anti,
}

impl JoinKind {
    pub const fn label(self) -> &'static str {
        match self {
            Self::Inner => "inner",
            Self::Anti => "anti",
        }
    }
}

/// A keyed equality over two independently evaluated authored query plans.
#[derive(Debug, Clone)]
pub struct JoinPlan {
    pub kind: JoinKind,
    pub on: [String; 2],
    pub left: CodeQueryPlan,
    pub right: CodeQueryPlan,
}

/// The source of values entering one typed pipeline suffix.
#[derive(Debug, Clone)]
pub enum CodeQueryPlanSource {
    Seed(Box<CodeQuerySeed>),
    Occurrences(Box<OccurrenceSeed>),
    Scopes(Box<ScopeSeed>),
    Bindings(Box<BindingSeed>),
    Paths(Box<PathSeed>),
    GenerationSites(Box<GenerationSiteSeed>),
    Exports(Box<ExportSeed>),
    ConfigurationFacts(Box<ConfigurationFactsSeed>),
    DependencyEvidence(Box<DependencyEvidenceSeed>),
    Set {
        op: SetOperator,
        branches: Vec<CodeQueryPlan>,
    },
    CallReachability(Box<CallReachability>),
    Correlate(Box<CrossDomainCorrelation>),
    RequireBoth(Box<CrossDomainRequirement>),
    Join(Box<JoinPlan>),
}

impl CodeQueryPlanSource {
    /// The nested plans this source reads, in authored order.
    pub fn child_plans(&self) -> Vec<&CodeQueryPlan> {
        match self {
            Self::Set { branches, .. } => branches.iter().collect(),
            Self::CallReachability(relation) => vec![&relation.sources, &relation.sinks],
            Self::Correlate(correlation) => vec![&correlation.code, &correlation.configuration],
            Self::RequireBoth(requirement) => vec![&requirement.code, &requirement.configuration],
            Self::Join(join) => vec![&join.left, &join.right],
            Self::Seed(_)
            | Self::Occurrences(_)
            | Self::Scopes(_)
            | Self::Bindings(_)
            | Self::Paths(_)
            | Self::GenerationSites(_)
            | Self::Exports(_)
            | Self::DependencyEvidence(_)
            | Self::ConfigurationFacts(_) => Vec::new(),
        }
    }

    /// The nested plans this source reads, mutably, in authored order.
    pub fn child_plans_mut(&mut self) -> Vec<&mut CodeQueryPlan> {
        match self {
            Self::Set { branches, .. } => branches.iter_mut().collect(),
            Self::CallReachability(relation) => vec![&mut relation.sources, &mut relation.sinks],
            Self::Correlate(correlation) => {
                vec![&mut correlation.code, &mut correlation.configuration]
            }
            Self::RequireBoth(requirement) => {
                vec![&mut requirement.code, &mut requirement.configuration]
            }
            Self::Join(join) => vec![&mut join.left, &mut join.right],
            Self::Seed(_)
            | Self::Occurrences(_)
            | Self::Scopes(_)
            | Self::Bindings(_)
            | Self::Paths(_)
            | Self::GenerationSites(_)
            | Self::Exports(_)
            | Self::DependencyEvidence(_)
            | Self::ConfigurationFacts(_) => Vec::new(),
        }
    }
}

impl CodeQueryPlanSource {
    /// Static file publications have their own selected inputs; programming
    /// language source files are not their enumeration or execution units.
    pub fn uses_only_file_facts(&self) -> bool {
        let mut pending = vec![self];
        while let Some(source) = pending.pop() {
            match source {
                Self::DependencyEvidence(_) | Self::ConfigurationFacts(_) => {}
                Self::Set { branches, .. } => {
                    pending.extend(branches.iter().map(|branch| &branch.source))
                }
                _ => return false,
            }
        }
        true
    }
}

/// A structural seed or compatible set composition followed by typed steps.
#[derive(Debug, Clone)]
pub struct CodeQueryPlan {
    pub source: CodeQueryPlanSource,
    pub steps: Vec<QueryStep>,
}

#[cfg(test)]
thread_local! {
    pub(super) static RECURSION_DEMAND_PRECISE_CHECKS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

impl CodeQueryPlan {
    /// Borrow an already-scoped plan, cloning only when execution can narrow a seed.
    pub fn with_intrinsic_language_scopes(&self) -> std::borrow::Cow<'_, Self> {
        fn intrinsic(plan: &CodeQueryPlan) -> Option<&'static [Language]> {
            for step in &plan.steps {
                if let Some(languages) = step.op().intrinsic_languages() {
                    return Some(languages);
                }
                if step.op().may_change_row_language() {
                    break;
                }
            }
            None
        }
        fn seed_needs(languages: &[Language], scope: &[Language]) -> bool {
            languages.is_empty()
                || (languages.iter().any(|language| scope.contains(language))
                    && languages.iter().any(|language| !scope.contains(language)))
        }
        fn children<'a>(source: &'a CodeQueryPlanSource, mut visit: impl FnMut(&'a CodeQueryPlan)) {
            match source {
                CodeQueryPlanSource::Set { branches, .. } => branches.iter().for_each(visit),
                CodeQueryPlanSource::CallReachability(relation) => {
                    visit(&relation.sources);
                    visit(&relation.sinks);
                }
                CodeQueryPlanSource::Correlate(relation) => {
                    visit(&relation.code);
                    visit(&relation.configuration);
                }
                CodeQueryPlanSource::RequireBoth(relation) => {
                    visit(&relation.code);
                    visit(&relation.configuration);
                }
                CodeQueryPlanSource::Join(join) => {
                    visit(&join.left);
                    visit(&join.right);
                }
                _ => {}
            }
        }
        fn source_needs(source: &CodeQueryPlanSource, scope: &[Language]) -> bool {
            let mut stack = [None; MAX_QUERY_PLAN_NODES];
            stack[0] = Some(source);
            let mut len = 1;
            while len > 0 {
                len -= 1;
                let source = stack[len].take().expect("stack entry is occupied");
                let languages = match source {
                    CodeQueryPlanSource::Seed(seed) => &seed.languages,
                    CodeQueryPlanSource::Occurrences(seed) => &seed.languages,
                    CodeQueryPlanSource::Scopes(seed) => &seed.languages,
                    CodeQueryPlanSource::Bindings(seed) => &seed.languages,
                    CodeQueryPlanSource::Paths(seed) => &seed.languages,
                    CodeQueryPlanSource::GenerationSites(seed) => &seed.languages,
                    CodeQueryPlanSource::Exports(seed) => &seed.languages,
                    CodeQueryPlanSource::Set { op, branches } => {
                        for (index, branch) in branches.iter().enumerate() {
                            if (*op == SetOperator::Union || index == 0)
                                && branch
                                    .steps
                                    .iter()
                                    .all(|step| !step.op().may_change_row_language())
                            {
                                assert!(len < stack.len(), "validated plan fits the worklist");
                                stack[len] = Some(&branch.source);
                                len += 1;
                            }
                        }
                        continue;
                    }
                    _ => continue,
                };
                if seed_needs(languages, scope) {
                    return true;
                }
            }
            false
        }
        fn narrow_source(source: &mut CodeQueryPlanSource, scope: &[Language]) {
            let mut pending = vec![source];
            while let Some(source) = pending.pop() {
                let languages = match source {
                    CodeQueryPlanSource::Seed(seed) => &mut seed.languages,
                    CodeQueryPlanSource::Occurrences(seed) => &mut seed.languages,
                    CodeQueryPlanSource::Scopes(seed) => &mut seed.languages,
                    CodeQueryPlanSource::Bindings(seed) => &mut seed.languages,
                    CodeQueryPlanSource::Paths(seed) => &mut seed.languages,
                    CodeQueryPlanSource::GenerationSites(seed) => &mut seed.languages,
                    CodeQueryPlanSource::Exports(seed) => &mut seed.languages,
                    CodeQueryPlanSource::Set { op, branches } => {
                        let op = *op;
                        pending.extend(branches.iter_mut().enumerate().filter_map(
                            |(index, branch)| {
                                ((op == SetOperator::Union || index == 0)
                                    && branch
                                        .steps
                                        .iter()
                                        .all(|step| !step.op().may_change_row_language()))
                                .then_some(&mut branch.source)
                            },
                        ));
                        continue;
                    }
                    _ => continue,
                };
                // A disjoint authored scope stays unchanged rather than becoming an error.
                if let Ok(intersection) = intersect_language_scopes(languages, scope) {
                    *languages = intersection;
                }
            }
        }
        // Refuse to clone invalid programmatic trees before the regular validator
        // returns its typed depth/node error. Both scans use bounded worklists.
        let mut stack = [None; MAX_QUERY_PLAN_NODES];
        stack[0] = Some((self, 0_usize));
        let mut len = 1;
        let mut nodes = 0;
        while len > 0 {
            len -= 1;
            let (plan, depth) = stack[len].take().expect("stack entry is occupied");
            nodes += 1;
            if depth > MAX_QUERY_PLAN_DEPTH || nodes > MAX_QUERY_PLAN_NODES {
                return std::borrow::Cow::Borrowed(self);
            }
            let mut overflow = false;
            children(&plan.source, |child| {
                if len == stack.len() {
                    overflow = true;
                } else {
                    stack[len] = Some((child, depth + 1));
                    len += 1;
                }
            });
            if overflow {
                return std::borrow::Cow::Borrowed(self);
            }
        }
        let mut scan = [None; MAX_QUERY_PLAN_NODES];
        scan[0] = Some(self);
        let mut len = 1;
        let mut needs_narrowing = false;
        while len > 0 {
            len -= 1;
            let plan = scan[len].take().expect("stack entry is occupied");
            if matches!(
                plan.source,
                CodeQueryPlanSource::Correlate(_) | CodeQueryPlanSource::RequireBoth(_)
            ) {
                continue;
            }
            needs_narrowing |=
                intrinsic(plan).is_some_and(|scope| source_needs(&plan.source, scope));
            children(&plan.source, |child| {
                assert!(len < scan.len(), "validated plan fits the worklist");
                scan[len] = Some(child);
                len += 1;
            });
        }
        if !needs_narrowing {
            return std::borrow::Cow::Borrowed(self);
        }
        let mut paths = Vec::new();
        let mut pending = vec![(self, Vec::new())];
        while let Some((plan, path)) = pending.pop() {
            if matches!(
                plan.source,
                CodeQueryPlanSource::Correlate(_) | CodeQueryPlanSource::RequireBoth(_)
            ) {
                continue;
            }
            paths.push(path.clone());
            for (index, child) in plan.source.child_plans().into_iter().enumerate() {
                let mut child_path = path.clone();
                child_path.push(index);
                pending.push((child, child_path));
            }
        }
        let mut effective = self.clone();
        for path in paths.into_iter().rev() {
            let mut plan = &mut effective;
            for index in path {
                plan = plan
                    .source
                    .child_plans_mut()
                    .into_iter()
                    .nth(index)
                    .expect("cloned plan retains child shape");
            }
            if let Some(languages) = intrinsic(plan) {
                narrow_source(&mut plan.source, languages);
            }
        }
        std::borrow::Cow::Owned(effective)
    }
}

impl CodeQueryPlan {
    /// Whether this plan uses a join or a join-side selector anywhere.
    pub fn contains_join(&self) -> bool {
        if self
            .steps
            .iter()
            .any(|step| matches!(step, QueryStep::LeftOf | QueryStep::RightOf))
        {
            return true;
        }
        // Common leaf plans do not allocate a traversal worklist on the
        // existing policy path. Programmatically authored plans may be deeper
        // than the decoder's limit, so composite traversal stays iterative.
        match &self.source {
            CodeQueryPlanSource::Join(_) => true,
            CodeQueryPlanSource::Set { .. }
            | CodeQueryPlanSource::CallReachability(_)
            | CodeQueryPlanSource::Correlate(_)
            | CodeQueryPlanSource::RequireBoth(_) => {
                let mut pending = self.source.child_plans();
                while let Some(plan) = pending.pop() {
                    if matches!(plan.source, CodeQueryPlanSource::Join(_))
                        || plan
                            .steps
                            .iter()
                            .any(|step| matches!(step, QueryStep::LeftOf | QueryStep::RightOf))
                    {
                        return true;
                    }
                    pending.extend(plan.source.child_plans());
                }
                false
            }
            _ => false,
        }
    }

    /// A later arm can supply a different payload for the same native row
    /// unless every arm has no row projection, no call-reachability path
    /// evidence, and outputs only a key-determined value family (`File` or
    /// `ConfigurationFact`) whose union key fixes its entire observable
    /// payload.
    #[doc(hidden)]
    pub fn union_arms_can_vary_representative(arms: &[Self]) -> bool {
        if arms.iter().any(|arm| {
            let kinds = arm.value_kinds();
            kinds.is_empty()
                || kinds.into_iter().any(|kind| {
                    !matches!(
                        kind,
                        QueryValueKind::File | QueryValueKind::ConfigurationFact
                    )
                })
        }) {
            return true;
        }
        let mut pending = arms.iter().collect::<Vec<_>>();
        while let Some(arm) = pending.pop() {
            if arm
                .steps
                .iter()
                .any(|step| matches!(step, QueryStep::Project(_)))
                || matches!(arm.source, CodeQueryPlanSource::CallReachability(_))
            {
                return true;
            }
            pending.extend(arm.source.child_plans());
        }
        false
    }
}

/// A canonical typed code query. Both JSON and RQL parse into this model.
#[derive(Debug, Clone)]
pub struct CodeQuery {
    pub schema_version: u64,
    pub plan: CodeQueryPlan,
    pub limit: usize,
    pub result_detail: CodeQueryResultDetail,
    pub execution_mode: CodeQueryExecutionMode,
}

impl CodeQuery {
    /// Build the execution query without changing authored selector identity.
    pub fn with_intrinsic_language_scopes(&self) -> std::borrow::Cow<'_, Self> {
        match self.plan.with_intrinsic_language_scopes() {
            std::borrow::Cow::Borrowed(_) => std::borrow::Cow::Borrowed(self),
            std::borrow::Cow::Owned(plan) => std::borrow::Cow::Owned(Self {
                schema_version: self.schema_version,
                plan,
                limit: self.limit,
                result_detail: self.result_detail,
                execution_mode: self.execution_mode,
            }),
        }
    }

    pub fn selected_guard_relation_id(&self) -> Option<&'static str> {
        self.plan.steps.iter().find_map(|step| match step {
            QueryStep::RustPointerFindings => Some("rust-pointer-findings"),
            _ => None,
        })
    }

    pub fn seed(&self) -> Option<&CodeQuerySeed> {
        match &self.plan.source {
            CodeQueryPlanSource::Seed(seed) => Some(seed),
            CodeQueryPlanSource::Occurrences(_)
            | CodeQueryPlanSource::Scopes(_)
            | CodeQueryPlanSource::Bindings(_)
            | CodeQueryPlanSource::Paths(_)
            | CodeQueryPlanSource::GenerationSites(_)
            | CodeQueryPlanSource::Exports(_)
            | CodeQueryPlanSource::DependencyEvidence(_)
            | CodeQueryPlanSource::ConfigurationFacts(_)
            | CodeQueryPlanSource::Set { .. }
            | CodeQueryPlanSource::CallReachability(_)
            | CodeQueryPlanSource::Correlate(_)
            | CodeQueryPlanSource::RequireBoth(_)
            | CodeQueryPlanSource::Join(_) => None,
        }
    }

    /// Conservatively classify whether pending models can affect this query.
    /// Only source-scoped seeds and file/import traversal are independent of
    /// model activation. Other operations retain pending coverage until their
    /// dependency contract proves otherwise.
    pub fn may_use_semantic_packs(&self) -> bool {
        let mut plans = vec![&self.plan];
        while let Some(plan) = plans.pop() {
            if plan.steps.iter().any(|step| {
                !matches!(
                    step,
                    QueryStep::FileOf
                        | QueryStep::ImportsOf
                        | QueryStep::ImportersOf
                        | QueryStep::PythonImportSite
                        | QueryStep::PythonImportCycles
                        | QueryStep::PythonCommentedOutCode
                        | QueryStep::PythonUnsafeCyclicImport
                )
            }) {
                return true;
            }
            match &plan.source {
                CodeQueryPlanSource::Set { branches, .. } => plans.extend(branches),
                CodeQueryPlanSource::Seed(seed) => {
                    // Unscoped declaration queries can include model overlays.
                    if seed.where_globs.is_empty() {
                        return true;
                    }
                    let mut patterns = vec![&seed.root];
                    patterns.extend(seed.inside.iter());
                    patterns.extend(seed.inside_decl.iter());
                    patterns.extend(seed.inside_iteration.iter());
                    patterns.extend(seed.not_inside.iter());
                    while let Some(pattern) = patterns.pop() {
                        // Role constraints may resolve call/receiver identity.
                        if pattern.has_role_constraints()
                            || pattern.kinds.is_empty()
                            || pattern
                                .kinds
                                .iter()
                                .any(|kind| !kind.satisfies(NormalizedKind::Declaration))
                        {
                            return true;
                        }
                        patterns.extend(pattern.has.as_deref());
                        patterns.extend(pattern.each.as_deref());
                        patterns.extend(pattern.local_value.as_deref());
                        patterns.extend(pattern.not_has.as_deref());
                        patterns.extend(pattern.count.iter().map(|count| count.pattern.as_ref()));
                    }
                }
                CodeQueryPlanSource::DependencyEvidence(_) => {}
                _ => return true,
            }
        }
        false
    }

    /// Whether a query explicitly reads a code row's path envelope.
    pub fn uses_row_envelope_path_fields(&self) -> bool {
        let mut pending = vec![&self.plan];
        while let Some(plan) = pending.pop() {
            for (index, step) in plan.steps.iter().enumerate() {
                let names: Vec<&str> = match step {
                    QueryStep::Filter(predicates) => predicates
                        .iter()
                        .flat_map(|predicate| {
                            std::iter::once(predicate.field.as_str()).chain(
                                match &predicate.operand {
                                    QueryRowPredicateOperand::Field(name) => Some(name.as_str()),
                                    _ => None,
                                },
                            )
                        })
                        .collect(),
                    QueryStep::Project(columns) => columns
                        .iter()
                        .map(|column| column.source.as_str())
                        .collect(),
                    _ => continue,
                };
                let mut prefix = plan.clone();
                prefix.steps.truncate(index);
                let mut nodes = 0;
                if let Ok(domain) = validate_plan(&prefix, "", 0, &mut nodes)
                    && domain.fields().iter().any(|(name, field)| {
                        names.contains(&name.as_str()) && field.row_envelope_path
                    })
                {
                    return true;
                }
            }
            pending.extend(plan.source.child_plans());
        }
        false
    }

    /// Whether a validated selector compares a site value to a literal,
    /// including through aliases and nested plans.
    pub fn uses_typed_site_value_literals(&self) -> bool {
        self.uses_typed_site_value_literals_with_output_fields(&[])
    }

    /// Also check output fields compared with typed literals by an enclosing
    /// relational policy. Names are resolved through the validated row schema.
    #[doc(hidden)]
    pub fn uses_typed_site_value_literals_with_output_fields(
        &self,
        output_fields: &[&str],
    ) -> bool {
        if !output_fields.is_empty() {
            let Ok((_, fields)) = self.validate_row_fields() else {
                // A policy with unresolved schema must not bypass admission.
                return true;
            };
            if fields.iter().any(|(name, field)| {
                output_fields.contains(&name.as_str())
                    && field.scalar_type == CodeQueryRowScalarType::SiteValue
            }) {
                return true;
            }
        }
        let mut pending = vec![&self.plan];
        while let Some(plan) = pending.pop() {
            for (index, step) in plan.steps.iter().enumerate() {
                if let QueryStep::SiblingArgument { predicates, .. } = step
                    && predicates.iter().any(|predicate| {
                        matches!(&predicate.operand, QueryRowPredicateOperand::Literal(_))
                    })
                {
                    return true;
                }
                let QueryStep::Filter(predicates) = step else {
                    continue;
                };
                let candidates = predicates
                    .iter()
                    .filter(|predicate| {
                        matches!(
                            &predicate.operand,
                            QueryRowPredicateOperand::Literal(_) | QueryRowPredicateOperand::Set(_)
                        )
                    })
                    .collect::<Vec<_>>();
                if candidates.is_empty() || !plan.filter_reads_site_value(index) {
                    continue;
                }
                let mut prefix = plan.clone();
                prefix.steps.truncate(index);
                let mut nodes = 0;
                let fields = validate_plan(&prefix, "", 0, &mut nodes)
                    .expect("a prefix of a validated plan validates")
                    .fields();
                if candidates.iter().any(|predicate| {
                    fields.iter().any(|(name, field)| {
                        name == &predicate.field
                            && field.scalar_type == CodeQueryRowScalarType::SiteValue
                    })
                }) {
                    return true;
                }
            }
            pending.extend(plan.source.child_plans());
        }
        false
    }

    /// Validate the semantic pipeline independently of its JSON/RQL origin.
    /// Embedders may construct this public IR directly, so execution cannot
    /// rely solely on decoder validation.
    ///
    /// A union of different row kinds reports its first branch's kind here;
    /// [`Self::validate_row_kinds`] lists every kind such a plan produces.
    pub fn validate_steps(&self) -> Result<QueryValueKind, QueryError> {
        self.validate_row_fields().map(|(kind, _)| kind)
    }

    /// Validate the plan and return every row kind its terminal can produce,
    /// in first-appearance order. The list has one entry unless a `union`
    /// combines branches of different row kinds, which is allowed when only
    /// `filter` and `project` follow it: each row keeps its own kind, and a
    /// consumer that admits rows by kind must admit every listed kind.
    pub fn validate_row_kinds(&self) -> Result<Vec<QueryValueKind>, QueryError> {
        let mut nodes = 0;
        validate_plan(&self.plan, "", 0, &mut nodes).map(|domain| domain.row_kinds)
    }

    /// Validate the complete plan and return its visible terminal row schema.
    /// Field names are query-local projection names; metadata remains the
    /// public type, nullability, and constrained-value domain of each source
    /// field.
    pub fn validate_row_fields(
        &self,
    ) -> Result<(QueryValueKind, Vec<(String, CodeQueryRowField)>), QueryError> {
        let mut nodes = 0;
        validate_plan(&self.plan, "", 0, &mut nodes)
            .map(|domain| (domain.kind, domain.output_fields()))
    }

    /// Validate the fields available to relational consumers of a row.
    pub fn validate_relational_row_fields(
        &self,
    ) -> Result<(QueryValueKind, Vec<(String, CodeQueryRowField)>), QueryError> {
        let mut nodes = 0;
        validate_plan(&self.plan, "", 0, &mut nodes)
            .map(|domain| (domain.kind, domain.relational_fields()))
    }

    /// Fields that query steps can explicitly request at this point, including
    /// demand-only fields which are not emitted by a default row projection.
    #[doc(hidden)]
    pub fn validate_available_row_fields(
        &self,
    ) -> Result<(QueryValueKind, Vec<(String, CodeQueryRowField)>), QueryError> {
        let mut nodes = 0;
        validate_plan(&self.plan, "", 0, &mut nodes).map(|domain| (domain.kind, domain.fields()))
    }
}

impl CodeQueryPlan {
    /// Whether this validated step explicitly reads the recursion-bound field,
    /// following projected aliases and pair paths through the input schema.
    #[doc(hidden)]
    pub fn step_reads_self_recursion_bound(&self, index: usize) -> bool {
        fn names_match(step: &QueryStep, matches: &impl Fn(&str) -> bool) -> bool {
            match step {
                QueryStep::Filter(predicates) => predicates.iter().any(|predicate| {
                    matches(&predicate.field)
                        || matches!(&predicate.operand, QueryRowPredicateOperand::Field(field) if matches(field))
                }),
                QueryStep::Project(columns) => columns.iter().any(|column| matches(&column.source)),
                _ => false,
            }
        }
        fn is_recursion_name(name: &str) -> bool {
            name == "self_recursion_bound" || name.ends_with(".self_recursion_bound")
        }
        fn scan_aliases(
            plan: &CodeQueryPlan,
            limit: usize,
            step: &QueryStep,
            origin: &mut bool,
            matched: &mut bool,
        ) {
            for previous in plan.steps.iter().take(limit) {
                if let QueryStep::Project(columns) = previous {
                    for column in columns {
                        *origin |=
                            is_recursion_name(&column.source) || is_recursion_name(&column.name);
                        *matched |= names_match(step, &|name| {
                            name == column.name
                                || name
                                    .strip_suffix(column.name.as_str())
                                    .is_some_and(|prefix| prefix.ends_with('.'))
                        });
                    }
                }
            }
            match &plan.source {
                CodeQueryPlanSource::Set { branches, .. } => {
                    for branch in branches {
                        scan_aliases(branch, usize::MAX, step, origin, matched);
                    }
                }
                CodeQueryPlanSource::Join(join) => {
                    scan_aliases(&join.left, usize::MAX, step, origin, matched);
                    scan_aliases(&join.right, usize::MAX, step, origin, matched);
                }
                CodeQueryPlanSource::CallReachability(relation) => {
                    scan_aliases(&relation.sources, usize::MAX, step, origin, matched);
                    scan_aliases(&relation.sinks, usize::MAX, step, origin, matched);
                }
                CodeQueryPlanSource::Correlate(relation) => {
                    scan_aliases(&relation.code, usize::MAX, step, origin, matched);
                    scan_aliases(&relation.configuration, usize::MAX, step, origin, matched);
                }
                CodeQueryPlanSource::RequireBoth(relation) => {
                    scan_aliases(&relation.code, usize::MAX, step, origin, matched);
                    scan_aliases(&relation.configuration, usize::MAX, step, origin, matched);
                }
                _ => {}
            }
        }
        let step = &self.steps[index];
        if !matches!(step, QueryStep::Filter(_) | QueryStep::Project(_)) {
            return false;
        }
        if !names_match(step, &is_recursion_name) {
            let (mut origin, mut matched) = (false, false);
            scan_aliases(self, index, step, &mut origin, &mut matched);
            if !origin || !matched {
                return false;
            }
        }
        #[cfg(test)]
        RECURSION_DEMAND_PRECISE_CHECKS.with(|count| count.set(count.get() + 1));
        let mut prefix = self.clone();
        prefix.steps.truncate(index);
        let mut nodes = 0;
        let fields = validate_plan(&prefix, "", 0, &mut nodes)
            .expect("a prefix of a validated plan validates")
            .fields();
        names_match(step, &|name| {
            fields.iter().any(|(visible, field)| {
                visible == name && field.name == "self_recursion_bound" && field.explicit_only
            })
        })
    }

    /// Whether a validated filter reads a site scalar in its input schema.
    /// Schema resolution already follows projections and nested pair sides.
    #[doc(hidden)]
    pub fn filter_reads_site_value(&self, index: usize) -> bool {
        let QueryStep::Filter(predicates) = &self.steps[index] else {
            return false;
        };
        fn has_projection(plan: &CodeQueryPlan) -> bool {
            if plan
                .steps
                .iter()
                .any(|step| matches!(step, QueryStep::Project(_)))
            {
                return true;
            }
            match &plan.source {
                CodeQueryPlanSource::Set { branches, .. } => branches.iter().any(has_projection),
                CodeQueryPlanSource::Join(join) => {
                    has_projection(&join.left) || has_projection(&join.right)
                }
                CodeQueryPlanSource::CallReachability(relation) => {
                    has_projection(&relation.sources) || has_projection(&relation.sinks)
                }
                CodeQueryPlanSource::Correlate(relation) => {
                    has_projection(&relation.code) || has_projection(&relation.configuration)
                }
                CodeQueryPlanSource::RequireBoth(relation) => {
                    has_projection(&relation.code) || has_projection(&relation.configuration)
                }
                CodeQueryPlanSource::Seed(_)
                | CodeQueryPlanSource::Occurrences(_)
                | CodeQueryPlanSource::Scopes(_)
                | CodeQueryPlanSource::Bindings(_)
                | CodeQueryPlanSource::Paths(_)
                | CodeQueryPlanSource::GenerationSites(_)
                | CodeQueryPlanSource::Exports(_)
                | CodeQueryPlanSource::DependencyEvidence(_)
                | CodeQueryPlanSource::ConfigurationFacts(_) => false,
            }
        }
        let names = || {
            predicates.iter().flat_map(|predicate| {
                std::iter::once(predicate.field.as_str()).chain(match &predicate.operand {
                    QueryRowPredicateOperand::Field(field) => Some(field.as_str()),
                    _ => None,
                })
            })
        };
        if !names().any(|name| name == "site.value" || name.ends_with(".site.value"))
            && !has_projection(self)
        {
            return false;
        }
        let mut prefix = self.clone();
        prefix.steps.truncate(index);
        let mut nodes = 0;
        let fields = validate_plan(&prefix, "", 0, &mut nodes)
            .expect("a prefix of a validated plan validates")
            .fields();
        names().any(|name| {
            fields.iter().any(|(field_name, field)| {
                field_name == name && field.scalar_type == CodeQueryRowScalarType::SiteValue
            })
        })
    }

    /// All output kinds, including those of a mixed union in a validated plan.
    pub fn value_kinds(&self) -> Vec<QueryValueKind> {
        let mut nodes = 0;
        validate_plan(self, "", 0, &mut nodes)
            .expect("a plan of a validated query validates")
            .row_kinds
    }

    /// The kind of this plan's rows. The plan must be part of a validated query.
    pub fn value_kind(&self) -> QueryValueKind {
        let mut nodes = 0;
        validate_plan(self, "", 0, &mut nodes)
            .expect("a plan of a validated query validates")
            .kind
    }

    /// The validated output after an authored step, including pair selection.
    ///
    /// Only the pair selectors need this shape-aware transition during
    /// lowering; ordinary steps use their existing direct kind transition.
    #[doc(hidden)]
    pub fn value_kind_through_step(&self, index: usize) -> QueryValueKind {
        let mut prefix = self.clone();
        prefix.steps.truncate(index + 1);
        prefix.value_kind()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct JoinKeySource {
    sides: Vec<usize>,
    kind: QueryValueKind,
    field: &'static str,
    producer: CodeQueryJoinKey,
}

#[derive(Debug, Clone)]
struct ValidatedDomain {
    /// The kind the typed step contract sees. A union of different row kinds
    /// reports its first branch's kind here; `row_kinds` lists every kind.
    kind: QueryValueKind,
    captures: Option<std::collections::HashSet<String>>,
    projected_fields: Option<Vec<(String, CodeQueryRowField)>>,
    projected_key_sources: std::collections::BTreeMap<String, JoinKeySource>,
    /// Every row kind the plan can produce, in first-appearance order. One
    /// entry unless a union combines branches of different row kinds (#5352).
    row_kinds: Vec<QueryValueKind>,
    pair: Option<Box<[ValidatedDomain; 2]>>,
}

impl ValidatedDomain {
    fn key_source(&self, name: &str) -> Option<JoinKeySource> {
        if self.projected_fields.is_some() {
            return self.projected_key_sources.get(name).cloned();
        }
        if let Some(pair) = &self.pair {
            let (side, field) = name.split_once('.')?;
            let index = match side {
                "left" => 0,
                "right" => 1,
                _ => return None,
            };
            let mut source = pair[index].key_source(field)?;
            source.sides.insert(0, index);
            return Some(source);
        }
        let (_, field) = self.fields().into_iter().find(|(field, _)| field == name)?;
        Some(JoinKeySource {
            sides: Vec::new(),
            kind: self.kind,
            field: field.name,
            producer: field.join_key?,
        })
    }
    fn fields(&self) -> Vec<(String, CodeQueryRowField)> {
        if let Some(projected) = &self.projected_fields {
            return projected.clone();
        }
        if let Some(pair) = &self.pair {
            return pair
                .iter()
                .zip(["left", "right"])
                .flat_map(|(side, prefix)| {
                    side.fields()
                        .into_iter()
                        .map(move |(name, field)| (format!("{prefix}.{name}"), field))
                })
                .collect();
        }
        input_row_fields(None, self.kind)
    }

    fn relational_fields(&self) -> Vec<(String, CodeQueryRowField)> {
        if let Some(projected) = &self.projected_fields {
            return projected.clone();
        }
        if let Some(pair) = &self.pair {
            return pair
                .iter()
                .zip(["left", "right"])
                .flat_map(|(side, prefix)| {
                    side.relational_fields()
                        .into_iter()
                        .map(move |(name, field)| (format!("{prefix}.{name}"), field))
                })
                .collect();
        }
        DetailedCodeQueryDomain::from_query_value_kind(self.kind)
            .row_fields()
            .iter()
            .filter(|field| !field.explicit_only)
            .map(|field| (field.name.to_string(), *field))
            .collect()
    }

    fn output_fields(&self) -> Vec<(String, CodeQueryRowField)> {
        if let Some(projected) = &self.projected_fields {
            return projected.clone();
        }
        if let Some(pair) = &self.pair {
            return pair
                .iter()
                .zip(["left", "right"])
                .flat_map(|(side, prefix)| {
                    side.output_fields()
                        .into_iter()
                        .map(move |(name, field)| (format!("{prefix}.{name}"), field))
                })
                .collect();
        }
        DetailedCodeQueryDomain::from_query_value_kind(self.kind)
            .default_row_fields()
            .map(|field| (field.name.to_string(), *field))
            .collect()
    }

    fn select_pair_side(&self, left: bool, path: &str) -> Result<Self, QueryError> {
        if self.projected_fields.is_some() {
            return Err(QueryError::new(
                path,
                "after project, only further filter or project steps are allowed",
            ));
        }
        let pair = self
            .pair
            .as_ref()
            .ok_or_else(|| QueryError::new(path, "left_of and right_of require a paired row"))?;
        Ok(pair[usize::from(!left)].clone())
    }
}

fn validate_plan(
    plan: &CodeQueryPlan,
    path: &str,
    depth: usize,
    nodes: &mut usize,
) -> Result<ValidatedDomain, QueryError> {
    if depth > MAX_QUERY_PLAN_DEPTH {
        return Err(QueryError::new(
            path,
            format!("query plan depth must be at most {MAX_QUERY_PLAN_DEPTH}"),
        ));
    }
    *nodes += 1;
    if *nodes > MAX_QUERY_PLAN_NODES {
        return Err(QueryError::new(
            path,
            format!("query plan may contain at most {MAX_QUERY_PLAN_NODES} nodes"),
        ));
    }

    if plan
        .steps
        .iter()
        .any(|step| matches!(step, QueryStep::ExactExternalCallee(Some(_))))
    {
        let languages = plan_code_languages(plan);
        if languages.is_empty() || languages.iter().any(|language| *language != Language::Rust) {
            return Err(QueryError::new(
                child_path(path, "steps"),
                "exact-external-callee :resolves-to requires an explicitly Rust-only input",
            ));
        }
    }

    let domain = match &plan.source {
        CodeQueryPlanSource::Seed(seed) => {
            validate_each_capture_scopes(
                [&seed.root]
                    .into_iter()
                    .chain(seed.inside.iter())
                    .chain(seed.inside_decl.iter())
                    .chain(seed.inside_iteration.iter())
                    .chain(seed.not_inside.iter()),
                path,
            )?;
            ValidatedDomain {
                kind: QueryValueKind::StructuralMatch,
                captures: Some(seed.positive_capture_names()),
                projected_fields: None,
                projected_key_sources: Default::default(),
                row_kinds: vec![QueryValueKind::StructuralMatch],
                pair: None,
            }
        }
        CodeQueryPlanSource::Occurrences(_) => ValidatedDomain {
            kind: QueryValueKind::Occurrence,
            captures: None,
            projected_fields: None,
            projected_key_sources: Default::default(),
            row_kinds: vec![QueryValueKind::Occurrence],
            pair: None,
        },
        CodeQueryPlanSource::Paths(_) => ValidatedDomain {
            kind: QueryValueKind::QualifiedPath,
            captures: None,
            projected_fields: None,
            projected_key_sources: Default::default(),
            row_kinds: vec![QueryValueKind::QualifiedPath],
            pair: None,
        },
        CodeQueryPlanSource::Scopes(_) => ValidatedDomain {
            kind: QueryValueKind::LexicalScope,
            captures: None,
            projected_fields: None,
            projected_key_sources: Default::default(),
            row_kinds: vec![QueryValueKind::LexicalScope],
            pair: None,
        },
        CodeQueryPlanSource::Bindings(_) => ValidatedDomain {
            kind: QueryValueKind::Binding,
            captures: None,
            projected_fields: None,
            projected_key_sources: Default::default(),
            row_kinds: vec![QueryValueKind::Binding],
            pair: None,
        },
        CodeQueryPlanSource::GenerationSites(_) => ValidatedDomain {
            kind: QueryValueKind::GenerationSite,
            captures: None,
            projected_fields: None,
            projected_key_sources: Default::default(),
            row_kinds: vec![QueryValueKind::GenerationSite],
            pair: None,
        },
        CodeQueryPlanSource::Exports(_) => ValidatedDomain {
            kind: QueryValueKind::Export,
            captures: None,
            projected_fields: None,
            projected_key_sources: Default::default(),
            row_kinds: vec![QueryValueKind::Export],
            pair: None,
        },
        CodeQueryPlanSource::DependencyEvidence(seed) => {
            super::decode::validate_dependency_evidence_filter(
                &seed.filter,
                &child_path(path, "dependency_evidence"),
            )?;
            ValidatedDomain {
                kind: QueryValueKind::DependencyEvidence,
                captures: None,
                projected_fields: None,
                projected_key_sources: Default::default(),
                row_kinds: vec![QueryValueKind::DependencyEvidence],
                pair: None,
            }
        }
        CodeQueryPlanSource::ConfigurationFacts(seed) => {
            validate_configuration_bounds(&seed.filter, &child_path(path, "configuration_facts"))?;
            ValidatedDomain {
                kind: QueryValueKind::ConfigurationFact,
                captures: None,
                projected_fields: None,
                projected_key_sources: Default::default(),
                row_kinds: vec![QueryValueKind::ConfigurationFact],
                pair: None,
            }
        }
        CodeQueryPlanSource::CallReachability(relation) => {
            let relation_path = child_path(path, "call_reachability");
            let sources = validate_plan(
                &relation.sources,
                &child_path(&relation_path, "sources"),
                depth + 1,
                nodes,
            )?;
            let sinks = validate_plan(
                &relation.sinks,
                &child_path(&relation_path, "sinks"),
                depth + 1,
                nodes,
            )?;
            if !matches!(
                sources.kind,
                QueryValueKind::StructuralMatch | QueryValueKind::Declaration
            ) {
                return Err(QueryError::new(
                    child_path(&relation_path, "sources"),
                    "call-reachability sources require exact structural or declaration rows",
                ));
            }
            if !matches!(
                sinks.kind,
                QueryValueKind::StructuralMatch
                    | QueryValueKind::CallSite
                    | QueryValueKind::DispatchTarget
            ) {
                return Err(QueryError::new(
                    child_path(&relation_path, "sinks"),
                    "call-reachability sinks require exact call-site or structural rows",
                ));
            }
            ValidatedDomain {
                kind: QueryValueKind::Declaration,
                captures: None,
                projected_fields: None,
                projected_key_sources: Default::default(),
                row_kinds: vec![QueryValueKind::Declaration],
                pair: None,
            }
        }
        CodeQueryPlanSource::Correlate(correlation) => {
            let op_path = child_path(path, "correlate");
            let (code, _) = validate_cross_domain_inputs(
                correlation.relation.operator(),
                &correlation.code,
                &correlation.configuration,
                &op_path,
                depth,
                nodes,
            )?;
            match &correlation.relation {
                CrossDomainRelation::ConfigurationKey(relation) => {
                    if code.kind != QueryValueKind::ExpressionSite {
                        return Err(QueryError::new(
                            child_path(&op_path, "code"),
                            format!(
                                "the configuration_key relation correlates expression_site rows (a call input bound to a resolved callee), but the code input produces {}",
                                code.kind.label()
                            ),
                        ));
                    }
                    validate_configuration_key_documents(
                        &relation.documents,
                        correlation.relation.operator(),
                        &child_path(&op_path, "relation.configuration_key.documents"),
                    )?;
                }
                CrossDomainRelation::ConfigurationCode(relation) => {
                    if !matches!(relation.match_kind, ConfigurationCodeMatch::SameProject)
                        && code.kind != QueryValueKind::Declaration
                    {
                        return Err(QueryError::new(
                            child_path(&op_path, "code"),
                            format!(
                                "the configuration_code {} relation correlates declaration rows, but the code input produces {}",
                                relation.match_kind.label(),
                                code.kind.label()
                            ),
                        ));
                    }
                }
                CrossDomainRelation::DependencyConfiguration(relation) => {
                    validate_dependency_configuration_relation(
                        relation,
                        &child_query_path(&op_path, "relation.dependency_configuration"),
                    )?;
                }
            }
            ValidatedDomain {
                kind: QueryValueKind::CrossDomain,
                captures: None,
                projected_fields: None,
                projected_key_sources: Default::default(),
                row_kinds: vec![QueryValueKind::CrossDomain],
                pair: None,
            }
        }
        CodeQueryPlanSource::RequireBoth(requirement) => {
            validate_cross_domain_inputs(
                super::domain::CrossDomainOperatorKind::RequireBoth,
                &requirement.code,
                &requirement.configuration,
                &child_path(path, "require_both"),
                depth,
                nodes,
            )?;
            ValidatedDomain {
                kind: QueryValueKind::CrossDomain,
                captures: None,
                projected_fields: None,
                projected_key_sources: Default::default(),
                row_kinds: vec![QueryValueKind::CrossDomain],
                pair: None,
            }
        }
        CodeQueryPlanSource::Join(join) => {
            let join_path = child_path(path, "join");
            let left = validate_plan(
                &join.left,
                &child_path(&join_path, "left"),
                depth + 1,
                nodes,
            )?;
            let right = validate_plan(
                &join.right,
                &child_path(&join_path, "right"),
                depth + 1,
                nodes,
            )?;
            for (index, domain) in [&left, &right].into_iter().enumerate() {
                let key_path = format!("{}.on[{index}]", join_path);
                validate_row_field_name(&join.on[index], &key_path, "join field")?;
                let fields = domain.fields();
                let field = fields.iter().find(|(name, _)| *name == join.on[index]);
                if !field.is_some_and(|(_, field)| field.join_key.is_some()) {
                    return Err(QueryError::new(
                        key_path,
                        "join field must be an audited CodeUnit identity or site.value; set branches must project the same field and pair-side path",
                    ));
                }
            }
            match join.kind {
                JoinKind::Anti => left,
                JoinKind::Inner => ValidatedDomain {
                    kind: QueryValueKind::Pair,
                    captures: None,
                    projected_fields: None,
                    projected_key_sources: Default::default(),
                    row_kinds: vec![QueryValueKind::Pair],
                    pair: Some(Box::new([left, right])),
                },
            }
        }
        CodeQueryPlanSource::Set { op, branches } => {
            let op_path = child_path(path, op.label());
            if branches.len() < 2 {
                return Err(QueryError::new(
                    &op_path,
                    format!("{} requires at least two branches", op.label()),
                ));
            }
            if branches.len() > MAX_QUERY_BRANCHES {
                return Err(QueryError::new(
                    &op_path,
                    format!("at most {MAX_QUERY_BRANCHES} branches are allowed"),
                ));
            }
            let mut branch_domains = Vec::with_capacity(branches.len());
            for (index, branch) in branches.iter().enumerate() {
                let branch_path = format!("{op_path}[{index}]");
                branch_domains.push(validate_plan(branch, &branch_path, depth + 1, nodes)?);
            }
            if branch_domains.iter().any(|domain| domain.pair.is_some()) {
                let pair = meet_paired_set(*op, &branch_domains, &op_path)?;
                return validate_query_steps(&plan.steps, &pair, &child_path(path, "steps"));
            }
            let expected = branch_domains[0].kind;
            let mut row_kinds = Vec::new();
            for branch in &branch_domains {
                for kind in &branch.row_kinds {
                    if !row_kinds.contains(kind) {
                        row_kinds.push(*kind);
                    }
                }
            }
            for (index, branch) in branch_domains.iter().enumerate().skip(1) {
                validate_set_branch_domain(*op, expected, branch.kind)
                    .map_err(|message| QueryError::new(format!("{op_path}[{index}]"), message))?;
                // Intersection and difference compare row identities across
                // branches, and rows of different kinds never share one, so
                // only a union may combine different row kinds (#5352).
                if branch.row_kinds != branch_domains[0].row_kinds && *op != SetOperator::Union {
                    return Err(QueryError::new(
                        format!("{op_path}[{index}]"),
                        format!(
                            "{} branch produces {}, but the first branch produces {}; only union combines different row kinds",
                            op.label(),
                            row_kind_labels(&branch.row_kinds),
                            row_kind_labels(&branch_domains[0].row_kinds)
                        ),
                    ));
                }
                if row_kinds.len() > 1 {
                    continue;
                }
                let expected_fields = branch_domains[0].output_fields();
                let actual_fields = branch.output_fields();
                if !row_schemas_compatible(&expected_fields, &actual_fields) {
                    return Err(QueryError::new(
                        format!("{op_path}[{index}]"),
                        format!(
                            "{} branch row schema {:?} differs from the first branch schema {:?}",
                            op.label(),
                            public_row_schema(&actual_fields),
                            public_row_schema(&expected_fields)
                        ),
                    ));
                }
            }
            if row_kinds.len() > 1 {
                // The rows keep their own kinds through execution; a consumer
                // reads them by their shared fields, their source location and
                // their finding terminal. Any step that needs one row kind is
                // refused here, before the typed step contract reports the
                // first branch's kind as if it were the only one.
                let steps_path = child_path(path, "steps");
                for (index, step) in plan.steps.iter().enumerate() {
                    if !matches!(step, QueryStep::Filter(_) | QueryStep::Project(_)) {
                        return Err(QueryError::new(
                            format!("{steps_path}[{index}]"),
                            format!(
                                "step {} requires rows of one kind, but the union produces {}; only filter and project may follow a union of different row kinds",
                                step.label(),
                                row_kind_labels(&row_kinds)
                            ),
                        ));
                    }
                }
                let fields = shared_row_fields(&branch_domains);
                let sources = projected_key_sources(&fields, &branch_domains[0]);
                ValidatedDomain {
                    kind: expected,
                    captures: None,
                    projected_fields: Some(fields),
                    projected_key_sources: sources,
                    row_kinds,
                    pair: None,
                }
            } else {
                validate_same_kind_set(*op, expected, &branch_domains)
            }
        }
    };

    let steps_path = child_path(path, "steps");
    validate_query_steps(&plan.steps, &domain, &steps_path)
}

fn meet_paired_set(
    op: SetOperator,
    branches: &[ValidatedDomain],
    path: &str,
) -> Result<ValidatedDomain, QueryError> {
    let pairs = branches
        .iter()
        .map(|branch| {
            branch.pair.as_deref().ok_or_else(|| {
                QueryError::new(path, "set branches cannot mix paired and native rows")
            })
        })
        .collect::<Result<Vec<_>, _>>()?;
    if branches
        .iter()
        .any(|branch| branch.projected_fields.is_some())
        && branches.iter().skip(1).any(|branch| {
            !row_schemas_compatible(&branches[0].output_fields(), &branch.output_fields())
        })
    {
        return Err(QueryError::new(path, "paired set row schemas differ"));
    }
    let mut sides = Vec::new();
    for index in 0..2 {
        let inputs = pairs
            .iter()
            .map(|pair| pair[index].clone())
            .collect::<Vec<_>>();
        let first = &inputs[0];
        let result = if inputs.iter().any(|input| input.pair.is_some()) {
            meet_paired_set(op, &inputs, path)?
        } else {
            let mut kinds = first.row_kinds.clone();
            for input in &inputs[1..] {
                validate_set_branch_domain(op, first.kind, input.kind)
                    .map_err(|error| QueryError::new(path, error))?;
                if op != SetOperator::Union && input.row_kinds != first.row_kinds {
                    return Err(QueryError::new(
                        path,
                        "intersect and except require compatible paired side kinds",
                    ));
                }
                for kind in &input.row_kinds {
                    if !kinds.contains(kind) {
                        kinds.push(*kind);
                    }
                }
                if input.kind == first.kind
                    && !row_schemas_compatible(&first.output_fields(), &input.output_fields())
                {
                    return Err(QueryError::new(path, "paired set side schemas differ"));
                }
            }
            if op == SetOperator::Except {
                first.clone()
            } else if kinds.len() == 1 {
                validate_same_kind_set(op, first.kind, &inputs)
            } else {
                let fields = shared_row_fields(&inputs);
                let sources = projected_key_sources(&fields, first);
                ValidatedDomain {
                    kind: first.kind,
                    captures: None,
                    projected_fields: Some(fields),
                    projected_key_sources: sources,
                    row_kinds: kinds,
                    pair: None,
                }
            }
        };
        sides.push(result);
    }
    let [left, right] = sides.try_into().expect("a pair has two sides");
    let mut result = branches[0].clone();
    if op != SetOperator::Except
        && branches
            .iter()
            .any(|branch| branch.projected_fields.is_some())
    {
        let mut fields = result.output_fields();
        meet_key_sources(&mut fields, branches);
        result.projected_key_sources = projected_key_sources(&fields, &branches[0]);
        result.projected_fields = Some(fields);
    }
    result.pair = Some(Box::new([left, right]));
    Ok(result)
}

/// A set operation whose branches all produce one row kind: the branches must
/// also publish one row schema, and a structural capture survives only when
/// every contributing branch binds it.
fn validate_same_kind_set(
    op: SetOperator,
    expected: QueryValueKind,
    branch_domains: &[ValidatedDomain],
) -> ValidatedDomain {
    let captures = if expected == QueryValueKind::StructuralMatch {
        let mut common = branch_domains[0].captures.clone().unwrap_or_default();
        if op != SetOperator::Except {
            for branch in &branch_domains[1..] {
                common.retain(|capture| {
                    branch
                        .captures
                        .as_ref()
                        .is_some_and(|captures| captures.contains(capture))
                });
            }
        }
        Some(common)
    } else {
        None
    };
    let mut projected_fields = branch_domains[0].projected_fields.clone();
    let mut sources = branch_domains[0].projected_key_sources.clone();
    if op != SetOperator::Except
        && branch_domains
            .iter()
            .any(|branch| branch.projected_fields.is_some())
    {
        let mut fields = branch_domains[0].output_fields();
        meet_key_sources(&mut fields, branch_domains);
        sources = projected_key_sources(&fields, &branch_domains[0]);
        projected_fields = Some(fields);
    }
    ValidatedDomain {
        kind: expected,
        captures,
        projected_fields,
        projected_key_sources: sources,
        row_kinds: vec![expected],
        pair: None,
    }
}

/// The fields every branch of a union of different row kinds publishes under
/// one name with one scalar type and value domain, in first-branch order. A
/// field that any branch may leave null is nullable in the union.
fn shared_row_fields(branches: &[ValidatedDomain]) -> Vec<(String, CodeQueryRowField)> {
    let mut shared = branches[0].output_fields();
    for branch in &branches[1..] {
        let fields = branch.output_fields();
        shared.retain_mut(|(name, field)| {
            fields
                .iter()
                .find(|(other_name, other)| {
                    other_name == name
                        && other.scalar_type == field.scalar_type
                        && other.value_domain == field.value_domain
                })
                .map(|(_, other)| {
                    field.nullable |= other.nullable;
                })
                .is_some()
        });
    }
    meet_key_sources(&mut shared, branches);
    shared
}

/// Set dedup retains one row projection, so a join alias is sound only when
/// every branch selects the same audited native field through the same sides.
fn meet_key_sources(fields: &mut [(String, CodeQueryRowField)], branches: &[ValidatedDomain]) {
    for (name, field) in fields {
        let source = branches[0].key_source(name);
        if source.is_none()
            || branches[1..]
                .iter()
                .any(|branch| branch.key_source(name) != source)
        {
            field.join_key = None;
        }
    }
}

fn projected_key_sources(
    fields: &[(String, CodeQueryRowField)],
    source: &ValidatedDomain,
) -> std::collections::BTreeMap<String, JoinKeySource> {
    fields
        .iter()
        .filter_map(|(name, field)| {
            field
                .join_key
                .and_then(|_| source.key_source(name))
                .map(|identity| (name.clone(), identity))
        })
        .collect()
}

fn row_kind_labels(kinds: &[QueryValueKind]) -> String {
    kinds
        .iter()
        .map(|kind| kind.label())
        .collect::<Vec<_>>()
        .join(" and ")
}

/// The representative row domain of a set branch for the #3274 composition
/// rules. Only the domain kind matters here: language and format selections
/// are checked where an operator consumes them. A kind outside the code and
/// configuration domains (dependency evidence) has no contract domain; the
/// ordinary same-kind rule alone governs its set operations.
fn set_branch_row_domain(kind: QueryValueKind) -> Option<super::domain::RowDomain> {
    use super::domain::{CrossDomainOperatorKind, DomainKind, RowDomain};
    match kind.domain_kind() {
        Some(DomainKind::Code) => Some(
            RowDomain::code(Language::ANALYZABLE)
                .expect("every analyzable language forms a code row domain"),
        ),
        Some(DomainKind::Configuration) => Some(
            RowDomain::configuration(ConfigurationFormat::ALL)
                .expect("every configuration format forms a configuration row domain"),
        ),
        None if kind == QueryValueKind::CrossDomain => Some(
            CrossDomainOperatorKind::RequireBoth
                .descriptor()
                .output()
                .clone(),
        ),
        None => None,
    }
}

/// Ordinary set composition stays single-domain. Code and configuration
/// branches, or heterogeneous cross-domain rows, are refused through the
/// contract's own composition functions so the refusal names its typed cause.
fn validate_set_branch_domain(
    op: SetOperator,
    first: QueryValueKind,
    branch: QueryValueKind,
) -> Result<(), String> {
    let (Some(left), Some(right)) = (set_branch_row_domain(first), set_branch_row_domain(branch))
    else {
        return Ok(());
    };
    let composed = match op {
        SetOperator::Union => left.union(&right, None, false).map(drop),
        SetOperator::Intersect | SetOperator::Except => left.intersect(&right).map(drop),
    };
    composed.map_err(|error| {
        format!(
            "{} cannot compose {} with {}: {error}; code and configuration rows combine only through a registered cross-domain operator (correlate or require-both)",
            op.label(),
            first.label(),
            branch.label()
        )
    })
}

/// The programming languages a code plan can select. An unconstrained seed
/// selects every analyzable language.
pub fn plan_code_languages(plan: &CodeQueryPlan) -> Vec<Language> {
    let mut languages = Vec::new();
    let mut pending = vec![plan];
    while let Some(plan) = pending.pop() {
        let selected = match &plan.source {
            CodeQueryPlanSource::Seed(seed) => &seed.languages,
            CodeQueryPlanSource::Occurrences(seed) => &seed.languages,
            CodeQueryPlanSource::Scopes(seed) => &seed.languages,
            CodeQueryPlanSource::Bindings(seed) => &seed.languages,
            CodeQueryPlanSource::Paths(seed) => &seed.languages,
            CodeQueryPlanSource::GenerationSites(seed) => &seed.languages,
            CodeQueryPlanSource::Exports(seed) => &seed.languages,
            CodeQueryPlanSource::DependencyEvidence(_)
            | CodeQueryPlanSource::ConfigurationFacts(_)
            | CodeQueryPlanSource::Set { .. }
            | CodeQueryPlanSource::CallReachability(_)
            | CodeQueryPlanSource::Correlate(_)
            | CodeQueryPlanSource::RequireBoth(_)
            | CodeQueryPlanSource::Join(_) => {
                pending.extend(plan.source.child_plans());
                continue;
            }
        };
        if selected.is_empty() {
            return Language::ANALYZABLE.to_vec();
        }
        languages.extend(selected.iter().copied());
    }
    languages
}

/// The configuration formats a configuration plan can select. A seed with no
/// format filter selects every registered format.
fn plan_configuration_formats(plan: &CodeQueryPlan) -> Vec<ConfigurationFormat> {
    let mut formats = Vec::new();
    let mut pending = vec![plan];
    while let Some(plan) = pending.pop() {
        match &plan.source {
            CodeQueryPlanSource::ConfigurationFacts(seed) => {
                if seed.filter.formats.is_empty() {
                    return ConfigurationFormat::ALL.to_vec();
                }
                formats.extend(seed.filter.formats.iter().copied());
            }
            source => pending.extend(source.child_plans()),
        }
    }
    formats
}

/// Validate the two inputs of a registered cross-domain operator and compose
/// them through the operator's typed descriptor.
fn validate_cross_domain_inputs(
    operator: super::domain::CrossDomainOperatorKind,
    code: &CodeQueryPlan,
    configuration: &CodeQueryPlan,
    op_path: &str,
    depth: usize,
    nodes: &mut usize,
) -> Result<(ValidatedDomain, ValidatedDomain), QueryError> {
    use super::domain::{DomainKind, QueryDomain, QueryRequirement, RowDomain};
    let code_path = child_path(op_path, "code");
    let configuration_path = child_path(op_path, "configuration");
    let code_domain = validate_plan(code, &code_path, depth + 1, nodes)?;
    let configuration_domain = validate_plan(configuration, &configuration_path, depth + 1, nodes)?;
    let dependency_relation =
        operator == super::domain::CrossDomainOperatorKind::CorrelateDependencyConfiguration;
    if dependency_relation && code_domain.kind != QueryValueKind::DependencyEvidence {
        return Err(QueryError::new(
            &code_path,
            format!(
                "the dependency_configuration relation requires dependency_evidence rows, but the code input produces {}",
                code_domain.kind.label()
            ),
        ));
    }
    let dependency_input = code_domain.kind == QueryValueKind::DependencyEvidence;
    // `require_both` claims only that each side exists, so a dependency row,
    // which has no programming-language axis, satisfies its code side as is.
    let accepts_dependency_input =
        dependency_relation || operator == super::domain::CrossDomainOperatorKind::RequireBoth;
    if code_domain.kind.domain_kind() != Some(DomainKind::Code)
        && !(dependency_input && accepts_dependency_input)
    {
        let accepted = if accepts_dependency_input {
            "programming-code or dependency_evidence rows"
        } else {
            "programming-code rows"
        };
        return Err(QueryError::new(
            code_path,
            format!(
                "the code input of {} must produce {accepted}, but it produces {}",
                operator.operator_label(),
                code_domain.kind.label()
            ),
        ));
    }
    if configuration_domain.kind != QueryValueKind::ConfigurationFact {
        return Err(QueryError::new(
            configuration_path,
            format!(
                "the configuration input of {} must produce configuration_fact rows, but it produces {}",
                operator.operator_label(),
                configuration_domain.kind.label()
            ),
        ));
    }
    for (input_path, domain) in [
        (&code_path, &code_domain),
        (&configuration_path, &configuration_domain),
    ] {
        if domain.projected_fields.is_some() {
            return Err(QueryError::new(
                input_path.as_str(),
                "a cross-domain input must keep its registered row domain; apply project after the operator",
            ));
        }
    }

    let descriptor = operator.descriptor();
    let accepted_code = QueryDomain::code(operator.code_languages().iter().copied())
        .expect("registered operators accept at least one language");
    let selected_code_languages = if dependency_input {
        Language::ANALYZABLE.to_vec()
    } else {
        plan_code_languages(code)
    };
    let code_input = QueryDomain::code(selected_code_languages)
        .expect("a validated code plan selects at least one analyzable language")
        .intersect(&accepted_code)
        .map_err(|error| {
            QueryError::new(
                &code_path,
                format!(
                    "{error}: {} accepts {:?} code, but the code input selects {:?}",
                    operator.operator_label(),
                    operator.code_languages(),
                    plan_code_languages(code)
                ),
            )
        })?;
    let accepted_configuration =
        QueryDomain::configuration(operator.configuration_formats().iter().copied())
            .expect("registered operators accept at least one format");
    let configuration_input = QueryDomain::configuration(plan_configuration_formats(configuration))
        .expect("a validated configuration plan selects at least one format")
        .intersect(&accepted_configuration)
        .map_err(|error| {
            QueryError::new(
                &configuration_path,
                format!(
                    "{error}: {} accepts {:?} configuration, but the configuration input selects {:?}",
                    operator.operator_label(),
                    operator.configuration_formats(),
                    plan_configuration_formats(configuration)
                ),
            )
        })?;
    let requirement = |input: QueryDomain| {
        let row = match &input {
            QueryDomain::Code { languages } => RowDomain::code(languages.iter().copied()),
            QueryDomain::Configuration { formats } => {
                RowDomain::configuration(formats.iter().copied())
            }
        }
        .expect("an intersected selection is non-empty");
        QueryRequirement::new(input, row)
    };
    let composed = requirement(code_input)
        .through_cross_domain_operator(&requirement(configuration_input), &descriptor)
        .expect("inputs inside the operator's declared domains compose through it");
    debug_assert_eq!(
        composed
            .input()
            .operator()
            .map(super::domain::OperatorId::as_str),
        Some(operator.id_label())
    );
    Ok((code_domain, configuration_domain))
}

/// Declared documents are exact relative paths of a format the operator
/// accepts. The checks use path components rather than text scanning, except
/// for the separator and glob characters a canonical declaration must not
/// contain.
fn validate_configuration_key_documents(
    documents: &[String],
    operator: super::domain::CrossDomainOperatorKind,
    path: &str,
) -> Result<(), QueryError> {
    use brokk_bifrost_core::analyzer::configuration::{
        ConfigurationPathClassification, classify_configuration_path,
    };
    if documents.is_empty() || documents.len() > MAX_CORRELATION_DOCUMENTS {
        return Err(QueryError::new(
            path,
            format!("the relation declares from 1 through {MAX_CORRELATION_DOCUMENTS} documents"),
        ));
    }
    for (index, document) in documents.iter().enumerate() {
        let document_path = format!("{path}[{index}]");
        let relative = std::path::Path::new(document);
        let exact = !document.is_empty()
            && document.len() <= MAX_GLOB_LENGTH
            && !document.contains(['\\', ':', '\0', '*', '?', '[', ']', '{', '}'])
            && document
                .split('/')
                .all(|segment| !segment.is_empty() && segment != "." && segment != "..")
            && relative
                .components()
                .all(|component| matches!(component, std::path::Component::Normal(_)));
        if !exact {
            return Err(QueryError::new(
                document_path,
                format!(
                    "declared document {document:?} must be an exact `/`-separated workspace-relative path without globs, `.` or `..` segments"
                ),
            ));
        }
        let format = match classify_configuration_path(relative) {
            ConfigurationPathClassification::Supported(format) => Some(format.into()),
            ConfigurationPathClassification::Unsupported => None,
        };
        if !format.is_some_and(|format| operator.configuration_formats().contains(&format)) {
            return Err(QueryError::new(
                document_path,
                format!(
                    "declared document {document:?} is not a {:?} document",
                    operator.configuration_formats()
                ),
            ));
        }
    }
    Ok(())
}

pub(super) fn validate_dependency_configuration_relation(
    relation: &DependencyConfigurationRelation,
    path: &str,
) -> Result<(), QueryError> {
    if relation.owner.trim().is_empty()
        || relation.owner.len() > MAX_DEPENDENCY_CONFIGURATION_OWNER_LENGTH
    {
        return Err(QueryError::new(
            child_query_path(path, "owner"),
            "owner must be a nonempty exact topology identity of at most 1024 bytes",
        ));
    }
    if !["npm", "cargo", "nuget"].contains(&relation.ecosystem.as_str()) {
        return Err(QueryError::new(
            child_query_path(path, "ecosystem"),
            "dependency_configuration supports exactly npm, cargo or nuget",
        ));
    }
    if relation.version_ranges.is_empty() || relation.version_ranges.len() > 32 {
        return Err(QueryError::new(
            child_query_path(path, "version_ranges"),
            "version_ranges requires from 1 through 32 supported ranges",
        ));
    }
    super::decode::validate_dependency_evidence_filter(
        &DependencyEvidenceFilter {
            ecosystems: vec![relation.ecosystem.clone()],
            version_ranges: relation.version_ranges.clone(),
            ..Default::default()
        },
        path,
    )?;
    validate_configuration_key_documents(
        &relation.documents,
        super::domain::CrossDomainOperatorKind::CorrelateDependencyConfiguration,
        &child_query_path(path, "documents"),
    )?;
    let mut declared_documents = std::collections::HashSet::new();
    for (index, document) in relation.documents.iter().enumerate() {
        if !declared_documents.insert(document) {
            return Err(QueryError::new(
                format!("{path}.documents[{index}]"),
                "dependency_configuration documents must be unique",
            ));
        }
    }
    if relation.values.is_empty() || relation.values.len() > MAX_DEPENDENCY_CONFIGURATION_VALUES {
        return Err(QueryError::new(
            child_query_path(path, "values"),
            "values requires from 1 through 32 exact property value strings",
        ));
    }
    for (index, value) in relation.values.iter().enumerate() {
        if value.len() > MAX_DEPENDENCY_CONFIGURATION_VALUE_LENGTH {
            return Err(QueryError::new(
                format!("{}.values[{index}]", path),
                "property value must be at most 16384 bytes",
            ));
        }
    }
    if relation.overrides.len() > MAX_DEPENDENCY_CONFIGURATION_OVERRIDES {
        return Err(QueryError::new(
            child_query_path(path, "overrides"),
            "overrides accepts at most 128 precedence edges",
        ));
    }
    let mut edges = std::collections::HashSet::new();
    let mut indegree = vec![0usize; relation.documents.len()];
    let mut outgoing = vec![Vec::new(); relation.documents.len()];
    for (index, edge) in relation.overrides.iter().enumerate() {
        let edge_path = format!("{}.overrides[{index}]", path);
        let mut endpoints = [0usize; 2];
        for (endpoint, document) in edge.iter().enumerate() {
            endpoints[endpoint] = relation
                .documents
                .iter()
                .position(|declared| declared == document)
                .ok_or_else(|| {
                    QueryError::new(
                        format!("{edge_path}[{endpoint}]"),
                        "override endpoints must be declared documents",
                    )
                })?;
        }
        if endpoints[0] == endpoints[1] || !edges.insert(edge) {
            return Err(QueryError::new(
                edge_path,
                "override edges must be unique and nonself",
            ));
        }
        outgoing[endpoints[0]].push(endpoints[1]);
        indegree[endpoints[1]] += 1;
    }
    let mut pending = indegree
        .iter()
        .enumerate()
        .filter_map(|(index, degree)| (*degree == 0).then_some(index))
        .collect::<Vec<_>>();
    let mut visited = 0;
    while let Some(document) = pending.pop() {
        visited += 1;
        for &higher in &outgoing[document] {
            indegree[higher] -= 1;
            if indegree[higher] == 0 {
                pending.push(higher);
            }
        }
    }
    if visited != relation.documents.len() {
        return Err(QueryError::new(
            child_query_path(path, "overrides"),
            "override precedence must be acyclic",
        ));
    }
    Ok(())
}

fn row_schemas_compatible(
    left: &[(String, CodeQueryRowField)],
    right: &[(String, CodeQueryRowField)],
) -> bool {
    left.len() == right.len()
        && left
            .iter()
            .zip(right)
            .all(|((left_name, left), (right_name, right))| {
                left_name == right_name
                    && left.scalar_type == right.scalar_type
                    && left.nullable == right.nullable
                    && left.value_domain == right.value_domain
            })
}

fn public_row_schema(fields: &[(String, CodeQueryRowField)]) -> Vec<(&str, &'static str, bool)> {
    fields
        .iter()
        .map(|(name, field)| (name.as_str(), field.scalar_type.label(), field.nullable))
        .collect()
}

fn child_query_path(path: &str, field: &str) -> String {
    if path.is_empty() {
        field.to_string()
    } else {
        format!("{path}.{field}")
    }
}

impl CodeQuerySeed {
    /// Every label the seed can bind: the union over all alternatives. An
    /// `each` contributes only the labels its child guarantees, because those
    /// are the only labels it exports to the enclosing pattern.
    pub fn positive_capture_names(&self) -> std::collections::HashSet<String> {
        let mut captures = std::collections::HashSet::new();
        let mut stack = vec![&self.root];
        if let Some(inside) = &self.inside {
            stack.push(inside);
        }
        if let Some(inside_iteration) = &self.inside_iteration {
            stack.push(inside_iteration);
        }
        if let Some(inside_decl) = &self.inside_decl {
            stack.push(inside_decl);
        }
        while let Some(pattern) = stack.pop() {
            if let Some(capture) = pattern.capture.as_deref() {
                captures.insert(capture.to_string());
            }
            if let Some(has) = pattern.has.as_deref() {
                stack.push(has);
            }
            if let Some(each) = pattern.each.as_deref() {
                captures.extend(each.guaranteed_capture_names());
            }
            stack.extend(pattern.all.iter());
            stack.extend(pattern.any.iter());
            for role in Role::single_target_roles() {
                if let Some(child) = pattern.single_role_pattern(*role) {
                    stack.push(child);
                }
            }
            for role in Role::list_target_roles() {
                stack.extend(pattern.list_role_patterns(*role));
            }
            stack.extend(pattern.kwargs.iter().map(|(_, pattern)| pattern));
        }
        captures
    }
}

impl Pattern {
    /// The labels every match of this pattern binds: `any` contributes the
    /// intersection of its alternatives, every other child its own guaranteed
    /// labels. This is the set an `each` exports to its enclosing pattern.
    pub fn guaranteed_capture_names(&self) -> std::collections::HashSet<String> {
        let mut stack = vec![(self, false)];
        let mut guaranteed =
            std::collections::HashMap::<*const Pattern, std::collections::HashSet<String>>::new();
        while let Some((pattern, visited)) = stack.pop() {
            let mut children = Vec::new();
            children.extend(pattern.has.iter().map(Box::as_ref));
            children.extend(pattern.each.iter().map(Box::as_ref));
            children.extend(pattern.all.iter());
            children.extend(pattern.any.iter());
            for role in Role::single_target_roles() {
                if let Some(child) = pattern.single_role_pattern(*role) {
                    children.push(child);
                }
            }
            for role in Role::list_target_roles() {
                children.extend(pattern.list_role_patterns(*role));
            }
            children.extend(pattern.kwargs.iter().map(|(_, child)| child));
            if !visited {
                stack.push((pattern, true));
                stack.extend(children.into_iter().map(|child| (child, false)));
                continue;
            }
            let mut bound = std::collections::HashSet::new();
            if let Some(capture) = pattern.capture.as_deref() {
                bound.insert(capture.to_string());
            }
            for child in children {
                if pattern
                    .any
                    .iter()
                    .any(|alternative| std::ptr::eq(child, alternative))
                {
                    continue;
                }
                bound.extend(guaranteed[&(child as *const Pattern)].iter().cloned());
            }
            if let Some(first) = pattern.any.first() {
                let mut common = guaranteed[&(first as *const Pattern)].clone();
                for alternative in pattern.any.iter().skip(1) {
                    common
                        .retain(|name| guaranteed[&(alternative as *const Pattern)].contains(name));
                }
                bound.extend(common);
            }
            guaranteed.insert(pattern as *const Pattern, bound);
        }
        guaranteed
            .remove(&(self as *const Pattern))
            .unwrap_or_default()
    }
}

/// Predicate over a string attribute of a fact (its name or source text).
#[derive(Debug, Clone)]
pub enum StringPredicate {
    Exact(String),
    Regex(Regex),
}

/// Upper bound on the alternation width `exact_alternatives` will expand.
/// Wider alternations stay opaque regexes: each alternative becomes a source
/// anchor and a posting lookup, so unbounded expansion would turn one
/// predicate into arbitrarily many index probes.
const MAX_EXACT_ALTERNATIVES: usize = 16;

impl StringPredicate {
    pub fn matches(&self, value: &str) -> bool {
        match self {
            StringPredicate::Exact(expected) => value == expected,
            StringPredicate::Regex(regex) => regex.is_match(value),
        }
    }

    /// The finite set of values this predicate can match, when that set is
    /// statically evident: an exact name, or a fully anchored literal
    /// alternation such as `^(read|read_to_string)$`. Returns `None` for
    /// every other regex, in which case callers must treat the predicate as
    /// opaque (no pruning, no posting lookup). Alternatives are non-empty,
    /// sorted, and deduplicated.
    pub fn exact_alternatives(&self) -> Option<Vec<String>> {
        let mut alternatives = match self {
            StringPredicate::Exact(expected) => vec![expected.clone()],
            StringPredicate::Regex(regex) => regex_literal_alternatives(regex.as_str())?,
        };
        alternatives.sort_unstable();
        alternatives.dedup();
        Some(alternatives)
    }
}

/// Structural extraction of `^(a|b|...)$` (and the single-literal `^a$`) via
/// the regex HIR. Anything beyond start anchor + literal alternation + end
/// anchor (classes, repetition, case folding, inner anchors) yields `None`.
fn regex_literal_alternatives(pattern: &str) -> Option<Vec<String>> {
    use regex_syntax::hir::{Hir, HirKind, Look};

    fn literal_of(hir: &Hir) -> Option<String> {
        match hir.kind() {
            HirKind::Literal(literal) => String::from_utf8(literal.0.to_vec()).ok(),
            HirKind::Capture(capture) => literal_of(&capture.sub),
            HirKind::Concat(parts) => {
                let mut combined = String::new();
                for part in parts {
                    combined.push_str(&literal_of(part)?);
                }
                Some(combined)
            }
            _ => None,
        }
    }

    fn alternatives_of(hir: &Hir) -> Option<Vec<String>> {
        match hir.kind() {
            HirKind::Alternation(branches) => {
                if branches.len() > MAX_EXACT_ALTERNATIVES {
                    return None;
                }
                branches.iter().map(literal_of).collect()
            }
            HirKind::Capture(capture) => alternatives_of(&capture.sub),
            _ => literal_of(hir).map(|literal| vec![literal]),
        }
    }

    let hir = regex_syntax::Parser::new().parse(pattern).ok()?;
    let HirKind::Concat(parts) = hir.kind() else {
        return None;
    };
    let (first, rest) = parts.split_first()?;
    let (last, middle) = rest.split_last()?;
    if !matches!(first.kind(), HirKind::Look(Look::Start))
        || !matches!(last.kind(), HirKind::Look(Look::End))
    {
        return None;
    }
    let alternatives = match middle {
        [single] => alternatives_of(single)?,
        _ => vec![literal_of(&Hir::concat(middle.to_vec()))?],
    };
    if alternatives.iter().any(String::is_empty) {
        return None;
    }
    Some(alternatives)
}

/// Upper bound on either `:min`/`:max` bound of an arity constraint. Parameter
/// lists are small; the JVM itself caps a method at 255 parameters, so a bound
/// this generous rejects only nonsense while fitting every real callable.
pub const MAX_ARITY: u32 = 1024;

/// Constraint on the number of positional arguments a matched call passes (its
/// `args` count). Both bounds are inclusive; an absent bound is open on that
/// side. A constraint always fixes at least one bound -- an all-open constraint
/// would filter nothing -- and `min <= max` whenever both are present. Both
/// invariants are enforced at the decode boundary, so a constructed
/// `ArityConstraint` is always satisfiable.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ArityConstraint {
    pub min: Option<u32>,
    pub max: Option<u32>,
}

impl ArityConstraint {
    /// Match exactly `count` positional arguments.
    pub fn exact(count: u32) -> Self {
        Self {
            min: Some(count),
            max: Some(count),
        }
    }

    /// Whether `arity` positional arguments satisfy the constraint.
    pub fn matches(&self, arity: usize) -> bool {
        let arity = arity as u64;
        self.min.is_none_or(|min| arity >= u64::from(min))
            && self.max.is_none_or(|max| arity <= u64::from(max))
    }
}

/// One node pattern. All fields optional; the *root* `match` pattern must
/// constrain at least one of kind/name/text (a wildcard root would match
/// every node in the workspace), while nested patterns may be capture-only
/// or empty in role fields (an empty `args` entry means "some argument exists").
/// Entries in `all` and `any`, and boxed containment patterns, must not be empty.
#[derive(Debug, Clone)]
pub struct CountPredicate {
    pub role: Role,
    pub pattern: Box<Pattern>,
    pub min: u32,
    pub max: Option<u32>,
}

impl CountPredicate {
    pub fn new(role: Role, pattern: Pattern, min: u32, max: Option<u32>) -> Self {
        assert!(Role::list_target_roles().contains(&role));
        assert!(max.is_none_or(|max| min <= max));
        Self {
            role,
            pattern: Box::new(pattern),
            min,
            max,
        }
    }
}

/// A canonical nominal identity and constraints on its declared type slots.
/// Trailing slots are unconstrained; lifetimes are not slots.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstantiatedType {
    pub identity: CallIdentity,
    pub arguments: Vec<Self>,
    /// Canonical candidates selected at the loaded-policy boundary. Several
    /// active crate versions can expose the same authored locator.
    pub resolved_identities: Vec<ResolvedCallIdentity>,
}

#[derive(Debug, Clone, Default)]
pub struct Pattern {
    /// JSON `kind`: a union of kinds, each subtype-aware (`literal` matches
    /// `string_literal`; `["function", "method"]` matches either). Empty
    /// means unconstrained. There is deliberately no exact-match variant:
    /// leaf kinds are their own exact match, and "exactly an abstract kind"
    /// would only select facts from adapters too coarse to classify further —
    /// adapter precision is surfaced through diagnostics, not query
    /// semantics.
    pub kinds: Vec<NormalizedKind>,
    /// JSON `not_kind`: subtype-aware exclusion, verifier-only (never used
    /// for candidate pruning). `{"kind": "callable", "not_kind":
    /// ["constructor", "lambda"]}` matches named functions and methods.
    pub not_kinds: Vec<NormalizedKind>,
    pub name: Option<StringPredicate>,
    pub text: Option<StringPredicate>,
    /// Match a comment by applying a regular expression to the maximal
    /// consecutive comment block that contains it.
    pub comment_block_text: Option<StringPredicate>,
    /// Exact language-neutral value of a normalized boolean literal. This is
    /// semantic fact data, not a symbol name or a source-text predicate.
    pub boolean_value: Option<bool>,
    /// AST-backed async modifier of a callable fact. `None` means unconstrained.
    pub is_async: Option<bool>,
    /// Rust call-site unsafe context.
    pub unsafe_context: Option<bool>,
    /// A declaration modifier read from the declaration's structured modifier
    /// nodes. This is a generic source relation, not a language/framework rule.
    pub modifier: Option<DeclarationModifier>,
    /// Source-written class-like declaration form.
    pub type_kind: Option<String>,
    /// Decoded value of a normalized string literal. This is semantic fact
    /// data, not a predicate over the source spelling.
    pub string_value: Option<StringPredicate>,
    /// Language-owned relation selected by the root structural seed. The
    /// shared seed runner dispatches the selected id to its language hook.
    pub language_rule: Option<LanguageRule>,
    /// Structured state of a directly-owned branch or loop block. These
    /// source-backed constraints are evaluated by the structural seed
    /// relation, not by the persisted normalized node row.
    pub body_state: Option<BodyState>,
    pub body_owner: Option<BodyOwner>,
    /// Whether a Python string literal expression is parenthesized.
    pub parenthesized: Option<bool>,
    /// Exact canonical decimal value of a supported nonnegative integer
    /// literal, represented as text to preserve Python's unbounded integers.
    pub integer_value: Option<String>,
    /// Whether a Python dictionary entry repeats an earlier decoded literal
    /// key; absent when its key form is unsupported.
    pub duplicate_key: Option<bool>,
    pub integer_has_any_bits: Option<u32>,
    pub integer_has_all_bits: Option<u32>,
    pub integer_has_no_bits: Option<u32>,
    /// Exact shape of a direct tuple/list assignment when its adapter
    /// publishes the paired target and value sequences.
    pub assignment_target_kind: Option<AssignmentSequenceKind>,
    pub assignment_value_kind: Option<AssignmentSequenceKind>,
    pub assignment_target_unstarred_count: Option<u32>,
    pub assignment_value_unstarred_count: Option<u32>,
    pub assignment_target_starred: Option<bool>,
    pub assignment_value_starred: Option<bool>,
    /// Whether the sides' unstarred element counts differ.
    pub assignment_unstarred_count_mismatch: Option<bool>,
    /// Exact zero-based slot in the ordered parent role list. Valid only on a
    /// child pattern nested in an ordered list role such as `elements`.
    pub index: Option<u32>,
    /// Constraint on the matched fact's positional-child count. `None`
    /// leaves arity unconstrained. Meaningful on `call` facts (`args` role
    /// edges) and `collection_literal` facts (`elements` role edges, #2647);
    /// a fact with neither edge family has arity 0.
    pub arity: Option<ArityConstraint>,
    pub count: Option<CountPredicate>,
    /// Recorded modifier visibility of a callable declaration. Empty means
    /// unconstrained. A fact matches when its adapter-recorded visibility is
    /// one of these labels. `unknown` is a real recorded value, never equal
    /// to `public`.
    pub visibility: Vec<DeclaredVisibility>,
    /// Existential constraint on a callable's recorded parameter-type
    /// spellings. A fact matches when any parameter spelling satisfies the
    /// predicate. The spelling is a discriminator, not a resolved type.
    pub parameter_type: Option<StringPredicate>,
    pub capture: Option<String>,
    pub has: Option<Box<Pattern>>,
    pub each: Option<Box<Pattern>>,
    pub argument_modes: Vec<ArgumentMode>,
    /// Match the exact RHS of a unique direct function-local assignment
    /// guaranteed before this read by unconditional or earlier same-suite
    /// execution. Captures in the nested value pattern
    /// are scoped to that value and do not escape to the enclosing match.
    pub local_value: Option<Box<Pattern>>,
    /// Verifier-only: never used for candidate pruning.
    pub not_has: Option<Box<Pattern>>,
    /// Generic same-node boolean composition. Negative and alternative
    /// branches are verifier constraints and are never used for candidate
    /// pruning.
    pub not: Option<Box<Pattern>>,
    pub all: Vec<Pattern>,
    pub any: Vec<Pattern>,
    // Role sub-patterns. Only valid when `kind` is declared and the role is
    // valid for at least one of its kinds (see `Role::valid_for`).
    pub type_operand: Option<Box<Pattern>>,
    pub operand: Option<Box<Pattern>>,
    pub consequence: Option<Box<Pattern>>,
    pub alternative: Option<Box<Pattern>>,
    pub body: Option<Box<Pattern>>,
    pub label: Option<Box<Pattern>>,
    pub binding: Option<Box<Pattern>>,
    pub initializer_of: Option<Box<Pattern>>,
    pub block: Option<Box<Pattern>>,
    pub indices: Vec<Pattern>,
    pub dimensions: Vec<Pattern>,
    pub parameters: Vec<Pattern>,
    pub members: Vec<Pattern>,
    pub callee: Option<Box<Pattern>>,
    pub receiver: Option<Box<Pattern>>,
    /// Each listed pattern must match some positional argument; matches must
    /// appear in argument order but need not be contiguous.
    pub args: Vec<Pattern>,
    /// Named/keyword arguments: each entry must match the value of the
    /// keyword argument with that name.
    pub kwargs: Vec<(String, Pattern)>,
    pub left: Option<Box<Pattern>>,
    pub right: Option<Box<Pattern>>,
    /// Grammar-backed assignment operator token.
    pub operator: Option<Box<Pattern>>,
    pub module: Option<Box<Pattern>>,
    /// Each listed pattern must match some decorator/annotation.
    pub decorators: Vec<Pattern>,
    pub object: Option<Box<Pattern>>,
    pub field: Option<Box<Pattern>>,
    /// The expression a for-each loop iterates.
    pub iterable: Option<Box<Pattern>>,
    /// Each listed pattern must match some element of a collection literal;
    /// matches must appear in element order but need not be contiguous.
    pub elements: Vec<Pattern>,
    /// The tag expression of a JSX element.
    pub tag: Option<Box<Pattern>>,
    /// Named and spread JSX attributes in source order.
    pub attributes: Vec<Pattern>,
    /// Source children of a JSX element in source order.
    pub children: Vec<Pattern>,
    /// Literal parts of one implicitly concatenated string, in source order.
    pub parts: Vec<Pattern>,
    /// The exact value expression of an attribute or object property.
    pub value: Option<Box<Pattern>>,
    /// The static key of an object property.
    pub key: Option<Box<Pattern>>,
    /// The expression tested by an assertion statement.
    pub test: Option<Box<Pattern>>,
    /// Each listed pattern constrains a written generic type argument on a
    /// call callee, in source order.
    pub type_arguments: Vec<Pattern>,
    /// Canonical alias-expanded static type qualifying an associated call.
    pub qualifying_type: Option<InstantiatedType>,
}

/// A declaration modifier that can be selected without naming a framework or
/// library. The source adapter remains responsible for reading its grammar's
/// modifier nodes; unsupported or unread declarations do not match.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DeclarationModifier {
    Static,
    Abstract,
    Final,
    Volatile,
    Synchronized,
    Transient,
    Native,
    Strictfp,
    Default,
    Sealed,
    NonSealed,
    Public,
    Protected,
    Private,
    Readonly,
    Const,
    Extern,
    Ref,
    Async,
    File,
    Fixed,
    Internal,
    New,
    Override,
    Partial,
    Required,
    Unsafe,
    Virtual,
    In,
    Out,
    Params,
    This,
    Scoped,
    Global,
}

impl DeclarationModifier {
    pub const ALL: [Self; 34] = [
        Self::Static,
        Self::Abstract,
        Self::Final,
        Self::Volatile,
        Self::Synchronized,
        Self::Transient,
        Self::Native,
        Self::Strictfp,
        Self::Default,
        Self::Sealed,
        Self::NonSealed,
        Self::Public,
        Self::Protected,
        Self::Private,
        Self::Readonly,
        Self::Const,
        Self::Extern,
        Self::Ref,
        Self::Async,
        Self::File,
        Self::Fixed,
        Self::Internal,
        Self::New,
        Self::Override,
        Self::Partial,
        Self::Required,
        Self::Unsafe,
        Self::Virtual,
        Self::In,
        Self::Out,
        Self::Params,
        Self::This,
        Self::Scoped,
        Self::Global,
    ];

    pub const fn label(self) -> &'static str {
        match self {
            Self::Static => "static",
            Self::Abstract => "abstract",
            Self::Final => "final",
            Self::Volatile => "volatile",
            Self::Synchronized => "synchronized",
            Self::Transient => "transient",
            Self::Native => "native",
            Self::Strictfp => "strictfp",
            Self::Default => "default",
            Self::Sealed => "sealed",
            Self::NonSealed => "non-sealed",
            Self::Public => "public",
            Self::Protected => "protected",
            Self::Private => "private",
            Self::Readonly => "readonly",
            Self::Const => "const",
            Self::Extern => "extern",
            Self::Ref => "ref",
            Self::Async => "async",
            Self::File => "file",
            Self::Fixed => "fixed",
            Self::Internal => "internal",
            Self::New => "new",
            Self::Override => "override",
            Self::Partial => "partial",
            Self::Required => "required",
            Self::Unsafe => "unsafe",
            Self::Virtual => "virtual",
            Self::In => "in",
            Self::Out => "out",
            Self::Params => "params",
            Self::This => "this",
            Self::Scoped => "scoped",
            Self::Global => "global",
        }
    }

    pub fn from_label(label: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|value| value.label() == label)
    }
}

impl Pattern {
    pub fn is_empty(&self) -> bool {
        self.kinds.is_empty()
            && self.not_kinds.is_empty()
            && self.name.is_none()
            && self.is_async.is_none()
            && self.unsafe_context.is_none()
            && self.modifier.is_none()
            && self.type_kind.is_none()
            && self.string_value.is_none()
            && self.language_rule.is_none()
            && self.body_state.is_none()
            && self.body_owner.is_none()
            && self.text.is_none()
            && self.comment_block_text.is_none()
            && self.boolean_value.is_none()
            && self.parenthesized.is_none()
            && self.integer_value.is_none()
            && self.duplicate_key.is_none()
            && self.integer_has_any_bits.is_none()
            && self.integer_has_all_bits.is_none()
            && self.integer_has_no_bits.is_none()
            && self.assignment_target_kind.is_none()
            && self.assignment_value_kind.is_none()
            && self.assignment_target_unstarred_count.is_none()
            && self.assignment_value_unstarred_count.is_none()
            && self.assignment_target_starred.is_none()
            && self.assignment_value_starred.is_none()
            && self.assignment_unstarred_count_mismatch.is_none()
            && self.index.is_none()
            && self.arity.is_none()
            && self.count.is_none()
            && self.visibility.is_empty()
            && self.parameter_type.is_none()
            && self.capture.is_none()
            && self.has.is_none()
            && self.each.is_none()
            && self.argument_modes.is_empty()
            && self.qualifying_type.is_none()
            && self.local_value.is_none()
            && self.not_has.is_none()
            && self.not.is_none()
            && self.all.is_empty()
            && self.any.is_empty()
            && !self.constrains_roles()
    }

    fn constrains_roles(&self) -> bool {
        Role::single_target_roles()
            .iter()
            .any(|&role| self.single_role_pattern(role).is_some())
            || Role::list_target_roles()
                .iter()
                .any(|&role| !self.list_role_patterns(role).is_empty())
            || !self.kwargs.is_empty()
    }

    pub fn single_role_pattern(&self, role: Role) -> Option<&Pattern> {
        match role {
            Role::Callee => self.callee.as_deref(),
            Role::Receiver => self.receiver.as_deref(),
            Role::Left => self.left.as_deref(),
            Role::Right => self.right.as_deref(),
            Role::Operator => self.operator.as_deref(),
            Role::Module => self.module.as_deref(),
            Role::Object => self.object.as_deref(),
            Role::Field => self.field.as_deref(),
            Role::Iterable => self.iterable.as_deref(),
            Role::Tag => self.tag.as_deref(),
            Role::Value => self.value.as_deref(),
            Role::Key => self.key.as_deref(),
            Role::Test => self.test.as_deref(),
            Role::Type => self.type_operand.as_deref(),
            Role::Operand => self.operand.as_deref(),
            Role::Consequence => self.consequence.as_deref(),
            Role::Alternative => self.alternative.as_deref(),
            Role::Body => self.body.as_deref(),
            Role::Label => self.label.as_deref(),
            Role::Binding => self.binding.as_deref(),
            Role::InitializerOf => self.initializer_of.as_deref(),
            Role::Block => self.block.as_deref(),

            Role::Arg
            | Role::Kwarg
            | Role::Decorator
            | Role::Element
            | Role::Attributes
            | Role::Children
            | Role::Part
            | Role::Indices
            | Role::Dimensions
            | Role::Parameters
            | Role::Members
            | Role::TypeArguments
            | Role::LoopPerIteration
            | Role::LoopOncePerEntry => None,
        }
    }

    pub fn list_role_patterns(&self, role: Role) -> &[Pattern] {
        match role {
            Role::Arg => &self.args,
            Role::Decorator => &self.decorators,
            Role::Element => &self.elements,
            Role::Attributes => &self.attributes,
            Role::Children => &self.children,
            Role::TypeArguments => &self.type_arguments,
            Role::Part => &self.parts,
            Role::Indices => &self.indices,
            Role::Dimensions => &self.dimensions,
            Role::Parameters => &self.parameters,
            Role::Members => &self.members,

            Role::Callee
            | Role::Receiver
            | Role::Kwarg
            | Role::Left
            | Role::Right
            | Role::Operator
            | Role::Module
            | Role::Object
            | Role::Field
            | Role::Iterable
            | Role::Tag
            | Role::Value
            | Role::Key
            | Role::Test
            | Role::Type
            | Role::Operand
            | Role::Consequence
            | Role::Alternative
            | Role::Body
            | Role::Label
            | Role::Binding
            | Role::InitializerOf
            | Role::Block
            | Role::LoopPerIteration
            | Role::LoopOncePerEntry => &[],
        }
    }

    pub fn single_role_pattern_mut(&mut self, role: Role) -> Option<&mut Pattern> {
        match role {
            Role::Callee => self.callee.as_deref_mut(),
            Role::Receiver => self.receiver.as_deref_mut(),
            Role::Left => self.left.as_deref_mut(),
            Role::Right => self.right.as_deref_mut(),
            Role::Operator => self.operator.as_deref_mut(),
            Role::Module => self.module.as_deref_mut(),
            Role::Object => self.object.as_deref_mut(),
            Role::Field => self.field.as_deref_mut(),
            Role::Iterable => self.iterable.as_deref_mut(),
            Role::Tag => self.tag.as_deref_mut(),
            Role::Value => self.value.as_deref_mut(),
            Role::Key => self.key.as_deref_mut(),
            Role::Test => self.test.as_deref_mut(),
            Role::Type => self.type_operand.as_deref_mut(),
            Role::Operand => self.operand.as_deref_mut(),
            Role::Consequence => self.consequence.as_deref_mut(),
            Role::Alternative => self.alternative.as_deref_mut(),
            Role::Body => self.body.as_deref_mut(),
            Role::Label => self.label.as_deref_mut(),
            Role::Binding => self.binding.as_deref_mut(),
            Role::InitializerOf => self.initializer_of.as_deref_mut(),
            Role::Block => self.block.as_deref_mut(),

            Role::Arg
            | Role::Kwarg
            | Role::Decorator
            | Role::Element
            | Role::Attributes
            | Role::Children
            | Role::Part
            | Role::Indices
            | Role::Dimensions
            | Role::Parameters
            | Role::Members
            | Role::TypeArguments
            | Role::LoopPerIteration
            | Role::LoopOncePerEntry => None,
        }
    }

    pub fn list_role_patterns_mut(&mut self, role: Role) -> &mut [Pattern] {
        match role {
            Role::Arg => &mut self.args,
            Role::Decorator => &mut self.decorators,
            Role::Element => &mut self.elements,
            Role::Attributes => &mut self.attributes,
            Role::Children => &mut self.children,
            Role::TypeArguments => &mut self.type_arguments,
            Role::Part => &mut self.parts,
            Role::Indices => &mut self.indices,
            Role::Dimensions => &mut self.dimensions,
            Role::Parameters => &mut self.parameters,
            Role::Members => &mut self.members,

            Role::Callee
            | Role::Receiver
            | Role::Kwarg
            | Role::Left
            | Role::Right
            | Role::Operator
            | Role::Module
            | Role::Object
            | Role::Field
            | Role::Iterable
            | Role::Tag
            | Role::Value
            | Role::Key
            | Role::Test
            | Role::Type
            | Role::Operand
            | Role::Consequence
            | Role::Alternative
            | Role::Body
            | Role::Label
            | Role::Binding
            | Role::InitializerOf
            | Role::Block
            | Role::LoopPerIteration
            | Role::LoopOncePerEntry => &mut [],
        }
    }

    pub fn has_role_constraints(&self) -> bool {
        self.constrains_roles()
    }

    /// Whether this pattern or any nested sub-pattern filters on recorded
    /// callable visibility or parameter-type spellings.
    pub fn constrains_callable_signature(&self) -> bool {
        if !self.visibility.is_empty()
            || self.parameter_type.is_some()
            || self.qualifying_type.is_some()
        {
            return true;
        }
        if self
            .has
            .as_deref()
            .is_some_and(Self::constrains_callable_signature)
            || self
                .not_has
                .as_deref()
                .is_some_and(Self::constrains_callable_signature)
            || self
                .each
                .as_deref()
                .is_some_and(Self::constrains_callable_signature)
            || self
                .local_value
                .as_deref()
                .is_some_and(Self::constrains_callable_signature)
            || self
                .not
                .as_deref()
                .is_some_and(Self::constrains_callable_signature)
            || self.all.iter().any(Self::constrains_callable_signature)
            || self.any.iter().any(Self::constrains_callable_signature)
            || self
                .count
                .as_ref()
                .is_some_and(|count| count.pattern.constrains_callable_signature())
        {
            return true;
        }
        for &role in Role::single_target_roles() {
            if self
                .single_role_pattern(role)
                .is_some_and(Self::constrains_callable_signature)
            {
                return true;
            }
        }
        for &role in Role::list_target_roles() {
            if self
                .list_role_patterns(role)
                .iter()
                .any(Self::constrains_callable_signature)
            {
                return true;
            }
        }
        self.kwargs
            .iter()
            .any(|(_, pattern)| pattern.constrains_callable_signature())
    }

    /// Whether this pattern or any nested sub-pattern filters on the exact
    /// normalized value of a boolean literal.
    pub fn constrains_boolean_value(&self) -> bool {
        if self.boolean_value.is_some() {
            return true;
        }
        if self
            .has
            .as_deref()
            .is_some_and(Self::constrains_boolean_value)
            || self
                .not_has
                .as_deref()
                .is_some_and(Self::constrains_boolean_value)
            || self
                .each
                .as_deref()
                .is_some_and(Self::constrains_boolean_value)
            || self
                .local_value
                .as_deref()
                .is_some_and(Self::constrains_boolean_value)
            || self
                .not
                .as_deref()
                .is_some_and(Self::constrains_boolean_value)
            || self.all.iter().any(Self::constrains_boolean_value)
            || self.any.iter().any(Self::constrains_boolean_value)
            || self
                .count
                .as_ref()
                .is_some_and(|count| count.pattern.constrains_boolean_value())
        {
            return true;
        }
        for &role in Role::single_target_roles() {
            if self
                .single_role_pattern(role)
                .is_some_and(Self::constrains_boolean_value)
            {
                return true;
            }
        }
        for &role in Role::list_target_roles() {
            if self
                .list_role_patterns(role)
                .iter()
                .any(Self::constrains_boolean_value)
            {
                return true;
            }
        }
        self.kwargs
            .iter()
            .any(|(_, pattern)| pattern.constrains_boolean_value())
    }

    /// Immediate compiled-pattern children, including Boolean and negative
    /// positions. Callers analyzing necessary conditions must retain their
    /// context; enumeration alone does not make a child a positive demand.
    /// Visit every qualifying-type constraint at the loaded-policy boundary.
    pub fn visit_qualifying_types_mut<E>(
        &mut self,
        visit: &mut impl FnMut(&mut InstantiatedType) -> Result<(), E>,
    ) -> Result<(), E> {
        self.visit_qualifying_types_mut_with_path("", &mut |ty, _| visit(ty))
    }

    /// The same traversal with canonical JSON paths for source-range attribution.
    pub fn visit_qualifying_types_mut_with_path<E>(
        &mut self,
        path: &str,
        visit: &mut impl FnMut(&mut InstantiatedType, &str) -> Result<(), E>,
    ) -> Result<(), E> {
        use super::schema::PatternField;
        if let Some(ty) = &mut self.qualifying_type {
            visit(
                ty,
                &child_query_path(path, PatternField::QualifyingType.label()),
            )?;
        }
        for (child, field) in [
            (&mut self.has, PatternField::Has),
            (&mut self.each, PatternField::Each),
            (&mut self.not_has, PatternField::NotHas),
            (&mut self.local_value, PatternField::LocalValue),
            (&mut self.not, PatternField::Not),
        ] {
            if let Some(child) = child {
                child.visit_qualifying_types_mut_with_path(
                    &child_query_path(path, field.label()),
                    visit,
                )?;
            }
        }
        for (children, field) in [
            (&mut self.all, PatternField::All),
            (&mut self.any, PatternField::Any),
        ] {
            for (index, child) in children.iter_mut().enumerate() {
                child.visit_qualifying_types_mut_with_path(
                    &format!("{}[{index}]", child_query_path(path, field.label())),
                    visit,
                )?;
            }
        }
        for role in Role::single_target_roles() {
            if let Some(child) = self.single_role_pattern_mut(*role) {
                child.visit_qualifying_types_mut_with_path(
                    &child_query_path(path, role.label()),
                    visit,
                )?;
            }
        }
        for role in Role::list_target_roles() {
            for (index, child) in self.list_role_patterns_mut(*role).iter_mut().enumerate() {
                child.visit_qualifying_types_mut_with_path(
                    &format!("{}[{index}]", child_query_path(path, role.label())),
                    visit,
                )?;
            }
        }
        for (name, child) in &mut self.kwargs {
            child.visit_qualifying_types_mut_with_path(
                &child_query_path(&child_query_path(path, Role::Kwarg.label()), name),
                visit,
            )?;
        }
        if let Some(count) = &mut self.count {
            count.pattern.visit_qualifying_types_mut_with_path(
                &child_query_path(
                    &child_query_path(path, PatternField::Count.label()),
                    "pattern",
                ),
                visit,
            )?;
        }
        Ok(())
    }

    pub fn to_canonical_json(&self) -> serde_json::Value {
        super::json::pattern_to_json(self)
    }

    pub fn nested_patterns(&self) -> impl Iterator<Item = &Pattern> {
        self.has
            .iter()
            .map(Box::as_ref)
            .chain(self.each.iter().map(Box::as_ref))
            .chain(self.not_has.iter().map(Box::as_ref))
            .chain(self.local_value.iter().map(Box::as_ref))
            .chain(self.not.iter().map(Box::as_ref))
            .chain(self.all.iter())
            .chain(self.any.iter())
            .chain(
                Role::single_target_roles()
                    .iter()
                    .filter_map(move |role| self.single_role_pattern(*role)),
            )
            .chain(
                Role::list_target_roles()
                    .iter()
                    .flat_map(move |role| self.list_role_patterns(*role)),
            )
            .chain(self.kwargs.iter().map(|(_, pattern)| pattern))
            // A counted child is evaluated like any nested pattern, so its own
            // dependencies (comment blocks, local values, oracles) must be
            // prepared; it is never a positive demand.
            .chain(self.count.iter().map(|count| count.pattern.as_ref()))
    }

    fn any_nested_pattern(&self, predicate: impl FnMut(&Pattern) -> bool) -> bool {
        self.nested_patterns().any(predicate)
    }

    /// Pure necessary name/text constraints, shared by raw-role matching and
    /// negative candidate proofs. This never evaluates captures or roles.
    pub fn name_text_matches(&self, name: Option<&str>, text: &str) -> bool {
        self.name
            .as_ref()
            .is_none_or(|predicate| name.is_some_and(|name| predicate.matches(name)))
            && self
                .text
                .as_ref()
                .is_none_or(|predicate| predicate.matches(text))
    }

    /// Whether this pattern or a nested pattern names `kind` as a required or
    /// excluded kind.
    pub fn mentions_kind(&self, kind: NormalizedKind) -> bool {
        self.kinds.contains(&kind)
            || self.not_kinds.contains(&kind)
            || self.any_nested_pattern(|pattern| pattern.mentions_kind(kind))
    }

    /// Whether this pattern or a nested pattern constrains call unsafe context.
    pub fn constrains_unsafe_context(&self) -> bool {
        self.unsafe_context.is_some() || self.any_nested_pattern(Self::constrains_unsafe_context)
    }

    /// Whether a pattern constrains AST-backed callable asyncness.
    pub fn constrains_async_callable(&self) -> bool {
        self.is_async.is_some() || self.any_nested_pattern(Self::constrains_async_callable)
    }

    /// Whether this pattern or a nested pattern constrains a decoded string value.
    pub fn constrains_string_value(&self) -> bool {
        self.string_value.is_some() || self.any_nested_pattern(Self::constrains_string_value)
    }

    /// Whether this pattern or a nested pattern reads its comment block.
    pub fn constrains_comment_block_text(&self) -> bool {
        self.comment_block_text.is_some()
            || self.any_nested_pattern(Self::constrains_comment_block_text)
    }

    /// Whether this pattern or any nested pattern selects direct assignment
    /// shape facts.
    pub fn constrains_assignment_shape(&self) -> bool {
        self.assignment_target_kind.is_some()
            || self.assignment_value_kind.is_some()
            || self.assignment_target_unstarred_count.is_some()
            || self.assignment_value_unstarred_count.is_some()
            || self.assignment_target_starred.is_some()
            || self.assignment_value_starred.is_some()
            || self.assignment_unstarred_count_mismatch.is_some()
            || self.any_nested_pattern(Self::constrains_assignment_shape)
    }

    /// Whether this pattern or any nested pattern selects exact integer values.
    pub fn constrains_integer_literal_value(&self) -> bool {
        self.integer_value.is_some()
            || self.integer_has_any_bits.is_some()
            || self.integer_has_all_bits.is_some()
            || self.integer_has_no_bits.is_some()
            || self.any_nested_pattern(Self::constrains_integer_literal_value)
    }

    /// Whether this pattern or any nested pattern asks for dictionary-key
    /// equality facts.
    pub fn constrains_duplicate_dictionary_key(&self) -> bool {
        self.duplicate_key.is_some()
            || self.any_nested_pattern(Self::constrains_duplicate_dictionary_key)
    }

    /// Whether this pattern or any nested pattern traverses a local assignment
    /// value.
    pub fn constrains_qualifying_type(&self) -> bool {
        self.qualifying_type.is_some() || self.any_nested_pattern(Self::constrains_qualifying_type)
    }

    pub fn constrains_language_rule(&self) -> bool {
        self.language_rule.is_some() || self.any_nested_pattern(Self::constrains_language_rule)
    }

    pub(crate) fn constrains_body_state(&self) -> bool {
        self.body_state.is_some()
            || self.body_owner.is_some()
            || self.any_nested_pattern(Self::constrains_body_state)
    }

    pub fn constrains_local_value(&self) -> bool {
        self.local_value.is_some() || self.any_nested_pattern(Self::constrains_local_value)
    }
}

/// A query rejection, carrying the JSON path of the offending field so
/// callers (especially agents) can self-correct.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QueryError {
    pub path: String,
    pub message: String,
}

impl QueryError {
    pub(super) fn new(path: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            path: path.into(),
            message: message.into(),
        }
    }
}

impl fmt::Display for QueryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.path.is_empty() {
            write!(f, "invalid query: {}", self.message)
        } else {
            write!(f, "invalid query at {}: {}", self.path, self.message)
        }
    }
}

impl std::error::Error for QueryError {}

#[cfg(test)]
#[path = "authoring_boundaries.rs"]
mod authoring_boundaries;
