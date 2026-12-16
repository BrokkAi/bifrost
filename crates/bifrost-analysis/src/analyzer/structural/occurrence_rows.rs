//! The per-file occurrence derivation layer (#1473, Milestone 2).
//!
//! Milestone 1 taught the facts arena what each identifier token *is*; this
//! module turns those classifications into complete rows: range, class,
//! namespace, enclosing declaration, spelling, and — for reference-class rows —
//! the semantic target the definition resolver reports.
//!
//! Two properties are load-bearing:
//!
//! - Identity is structural. A row is addressed by `(content_identity, node)`,
//!   the same pair a structural capture can carry, so correlation is an
//!   equijoin on a digest rather than range or text coincidence.
//! - Nothing is guessed. Where the adapter cannot assign a namespace, the row
//!   is dropped and the file result records the role as incomplete; a consumer
//!   that asks about that role learns it cannot trust an empty answer.
//!
//! The rows are derived per request and never persisted (see the ExecPlan's
//! decision log); the facts snapshot underneath them is the cached part.

use super::facts::FileFacts;

use super::kinds::NormalizedKind;

use super::lexical_environment::BindingOfOutcome;
use super::lexical_environment::EnvironmentFileResult;
use super::lexical_environment::binding_of;
use super::lexical_environment::environment_for_file;

use super::occurrences::ALL_OCCURRENCE_ROLES;
use super::occurrences::Namespace;
use super::occurrences::OccurrenceClass;
use super::occurrences::OccurrenceRole;
use super::occurrences::OccurrenceRoleSupport;

use super::resolution::PrecedenceTier;
use super::resolution::RejectionReason;

use super::spec::StructuralSpec;

use crate::analyzer::common::language_for_file;

use crate::analyzer::lexical_definitions::LexicalDefinition;

use crate::analyzer::semantic::ContentIdentity;
use crate::analyzer::semantic::LengthDelimitedDigest;

use crate::analyzer::structural::StructuralFactProvider;

use crate::analyzer::structural_spec_for;

use crate::analyzer::usages::get_definition::DefinitionLookupRequest;
use crate::analyzer::usages::get_definition::DefinitionLookupStatus;
use crate::analyzer::usages::get_definition::ResolutionTraceResult;
use crate::analyzer::usages::get_definition::TraceCandidate;
use crate::analyzer::usages::get_definition::TraceCandidateRef;
use crate::analyzer::usages::get_definition::resolve_occurrence_definition_batch;
use crate::analyzer::usages::get_definition::trace::resolve_occurrence_definition_batch_with_trace;

use crate::analyzer::CodeUnit;
use crate::analyzer::IAnalyzer;
use crate::analyzer::ProjectFile;
use crate::analyzer::Range;

use crate::cancellation::CancellationToken;

use std::collections::HashSet;

use std::sync::Arc;

/// Domain separator for a single occurrence's stable id.
const OCCURRENCE_ID_DOMAIN: &[u8] = b"bifrost.code_query.occurrence.v1";

/// Domain separator for the AST-node id shared by occurrences and captures.
const AST_NODE_ID_DOMAIN: &[u8] = b"bifrost.code_query.ast_node.v1";

/// The content-scoped identity of one facts-arena node.
///
/// Both an occurrence row and a structural capture over the same node mint
/// this string, so equality of the two digests *is* the correlation join.
pub fn ast_id(content_identity: ContentIdentity, node: u32) -> String {
    let mut digest = LengthDelimitedDigest::new(AST_NODE_ID_DOMAIN);
    digest.push(content_identity.as_bytes());
    digest.push(&node.to_le_bytes());
    digest.finish().to_string()
}

/// The content-scoped identity of one occurrence row. A node classified with
/// two roles yields two distinguishable rows.
pub(crate) fn occurrence_id(
    content_identity: ContentIdentity,
    node: u32,
    role: OccurrenceRole,
) -> String {
    let mut digest = LengthDelimitedDigest::new(OCCURRENCE_ID_DOMAIN);
    push_occurrence_id_fields(&mut digest, content_identity, node, role);
    digest.finish().to_string()
}

/// Append the content, AST-node, and role fields shared by stable occurrence
/// and resolution-candidate identifiers. Callers supply their own digest
/// domain and any additional key fields.
#[doc(hidden)]
pub fn push_occurrence_id_fields(
    digest: &mut LengthDelimitedDigest,
    content_identity: ContentIdentity,
    node: u32,
    role: OccurrenceRole,
) {
    digest.push(content_identity.as_bytes());
    digest.push(&node.to_le_bytes());
    digest.push(role.label().as_bytes());
}

/// What a caller wants derived beyond the rows themselves.
///
/// Candidates are opt-in because they cost a second pass over the file's
/// lexical environment and force the definition batch to run with a trace
/// recorder installed. A caller that does not ask pays neither.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OccurrenceDerivationOptions {
    /// Attach the resolution trace to every reference-class row.
    pub candidates: bool,
    /// Resolve every reference-class row to the declarations it names.
    ///
    /// This is the definition batch, and it is by far the most expensive part
    /// of deriving a file's occurrences: one resolution per reference. A
    /// consumer that only needs each row's identity, role and position -- an
    /// assertion joining captures to occurrence rows, for example -- must not
    /// pay for it. Rows derived without it carry
    /// [`OccurrenceTarget::NotDerived`], which says "not attempted" and is
    /// never read as "resolved to nothing".
    pub targets: bool,
}

impl Default for OccurrenceDerivationOptions {
    fn default() -> Self {
        Self::ROWS_ONLY
    }
}

impl OccurrenceDerivationOptions {
    /// Rows with their resolved targets, without the resolution trace.
    pub const ROWS_ONLY: Self = Self {
        candidates: false,
        targets: true,
    };
    pub const WITH_CANDIDATES: Self = Self {
        candidates: true,
        targets: true,
    };
    /// Rows addressed by identity, role and position alone.
    pub const IDENTITY_ONLY: Self = Self {
        candidates: false,
        targets: false,
    };
}

/// Execution classification for an open selection.
#[derive(Debug, Clone, Copy)]
pub struct SelectionIncompleteness {
    pub label: Option<&'static str>,
    pub execution_cause: Option<crate::analyzer::read_ledger::DerivationExecutionCause>,
}

/// One classified identifier position.
#[derive(Debug, Clone)]
pub struct OccurrenceRow {
    pub file: ProjectFile,
    pub content_identity: ContentIdentity,
    /// Facts-arena node id; the AST identity is `(content_identity, node)`.
    pub node: u32,
    pub range: Range,
    pub start_column: usize,
    pub end_column: usize,
    pub role: OccurrenceRole,
    pub class: OccurrenceClass,
    pub namespace: Namespace,
    pub enclosing: Option<CodeUnit>,
    /// Exact source slice of the node, never a re-scanned token boundary.
    pub raw_spelling: String,
    /// Present only when the adapter's decoding changes the spelling.
    pub decoded_spelling: Option<String>,
    /// The status of the definition lookup for a demanded reference row.
    /// `None` means resolution was not attempted, including undemanded rows,
    /// target-disabled derivation, and non-reference rows.
    pub resolution_status: Option<DefinitionLookupStatus>,
    /// A read gap that prevented this occurrence's target from being certified.
    pub resolution_incompleteness: Option<crate::analyzer::QueryReadIncomplete>,
    /// Selection evidence is separate from read and rejection-coverage gaps.
    pub selection_incompleteness: Option<SelectionIncompleteness>,
    pub target: OccurrenceTarget,
    /// Source candidates retained only for unproven forward-edge derivation.
    /// They are not certified occurrence targets and must never be serialized.
    #[doc(hidden)]
    pub forward_candidates: Vec<CodeUnit>,
    /// The candidates the resolver considered for this reference, present only
    /// when the caller asked for them and only on reference-class rows. `None`
    /// means "not derived", never "none considered".
    pub candidates: Option<ResolutionTraceResult>,
}

impl OccurrenceRow {
    pub fn id(&self) -> String {
        occurrence_id(self.content_identity, self.node, self.role)
    }

    pub fn ast_id(&self) -> String {
        ast_id(self.content_identity, self.node)
    }

    /// The spelling a consumer should compare against a declared name.
    pub fn effective_spelling(&self) -> &str {
        self.decoded_spelling
            .as_deref()
            .unwrap_or(&self.raw_spelling)
    }
}

/// What a reference-class occurrence points at.
#[derive(Debug, Clone)]
pub enum OccurrenceTarget {
    /// Non-reference classes, which have nothing to resolve.
    None,
    /// Resolved; more than one unit means the resolution was ambiguous.
    Resolved(Vec<CodeUnit>),
    /// Resolved to a binder local to the file rather than to a declaration.
    Lexical(Box<LexicalDefinition>),
    /// A uniquely resolved declaration supplied by an active semantic model.
    ModeledExternal(Arc<crate::analyzer::semantic_model::SemanticModelSymbol>),
    /// Reference-class row whose resolution failed or stopped at a boundary.
    Unresolved(DefinitionLookupStatus),
    /// Reference-class row the caller did not ask to resolve.
    ///
    /// This is absence of an attempt, not absence of a target: a consumer must
    /// never read it as `Unresolved`. It exists so that skipping the
    /// definition batch stays visible in the row rather than being disguised
    /// as a resolution outcome.
    NotDerived,
}

impl OccurrenceTarget {
    pub fn is_undecided(&self) -> bool {
        match self {
            Self::Unresolved(status) => match status {
                DefinitionLookupStatus::Resolved
                | DefinitionLookupStatus::Incomplete
                | DefinitionLookupStatus::Ambiguous
                | DefinitionLookupStatus::Unavailable
                | DefinitionLookupStatus::Cancelled
                | DefinitionLookupStatus::ExceededBudget(_)
                | DefinitionLookupStatus::UnresolvableImportBoundary
                | DefinitionLookupStatus::UnsupportedLanguage
                | DefinitionLookupStatus::InvalidLocation
                | DefinitionLookupStatus::NotFound => true,
                DefinitionLookupStatus::NoDefinition | DefinitionLookupStatus::NotAReference => {
                    false
                }
            },
            Self::None
            | Self::Resolved(_)
            | Self::Lexical(_)
            | Self::ModeledExternal(_)
            | Self::NotDerived => false,
        }
    }

    /// Whether a source-only projection must withhold completeness for this target.
    pub fn source_projection_incomplete(&self) -> bool {
        match self {
            Self::ModeledExternal(_) | Self::NotDerived => true,
            Self::Unresolved(_) => self.is_undecided(),
            Self::None | Self::Resolved(_) | Self::Lexical(_) => false,
        }
    }
}

/// Why a file's occurrence rows are less than the whole truth.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OccurrenceIncompleteReason {
    /// The adapter declares the role unsupported, so absence of rows for it
    /// says nothing about the file.
    RoleUnsupported(OccurrenceRole),
    /// The adapter classified tokens with this role but cannot say which
    /// namespace they resolve in, so those rows were dropped.
    NamespaceUnknown(OccurrenceRole),
    /// Tokens whose role cannot be decided, grouped by role and source arena.
    AmbiguousRole {
        role: OccurrenceRole,
        content_identity: ContentIdentity,
        nodes: Box<[u32]>,
    },
    /// No structural adapter is registered for the file's language.
    NoStructuralAdapter,
    /// The analyzer holds no structural facts for the file.
    FactsUnavailable,
    /// Rust placement is unavailable for the rows' enclosing declarations.
    PlacementUnpublished(brokk_bifrost_core::analyzer::query_read_incomplete::ProviderProofStop),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OccurrenceCompleteness {
    Complete,
    Incomplete {
        unsupported_roles: Vec<OccurrenceRole>,
        reasons: Vec<OccurrenceIncompleteReason>,
    },
}

impl OccurrenceCompleteness {
    pub fn is_complete(&self) -> bool {
        matches!(self, Self::Complete)
    }

    /// Whether rows for `role` can be trusted to be the complete set.
    pub fn covers(&self, role: OccurrenceRole) -> bool {
        match self {
            Self::Complete => true,
            Self::Incomplete {
                unsupported_roles,
                reasons,
            } => {
                !unsupported_roles.contains(&role)
                    && !reasons.iter().any(|reason| match reason {
                        OccurrenceIncompleteReason::RoleUnsupported(unsupported)
                        | OccurrenceIncompleteReason::NamespaceUnknown(unsupported)
                        | OccurrenceIncompleteReason::AmbiguousRole {
                            role: unsupported, ..
                        } => *unsupported == role,
                        OccurrenceIncompleteReason::NoStructuralAdapter
                        | OccurrenceIncompleteReason::FactsUnavailable
                        | OccurrenceIncompleteReason::PlacementUnpublished(_) => true,
                    })
            }
        }
    }
}

#[derive(Debug, Clone)]
pub struct OccurrenceFileResult {
    pub rows: Vec<OccurrenceRow>,
    pub completeness: OccurrenceCompleteness,
}

/// The request was cancelled before the rows were complete.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OccurrencesCancelled;

/// Every occurrence row of one file, with an explicit account of what is
/// missing.
///
/// The source is taken from the facts snapshot rather than from the caller so
/// the rows, their spellings and their resolution requests are all addressed by
/// the same `ContentIdentity` the ids embed.
pub fn occurrences_for_file(
    analyzer: &dyn IAnalyzer,
    file: &ProjectFile,
    cancellation: &CancellationToken,
) -> Result<OccurrenceFileResult, OccurrencesCancelled> {
    occurrences_for_file_with_options(
        analyzer,
        file,
        OccurrenceDerivationOptions::ROWS_ONLY,
        cancellation,
    )
}

/// [`occurrences_for_file`], with the derivation the caller wants.
///
/// With [`OccurrenceDerivationOptions::WITH_CANDIDATES`] every reference-class
/// row also carries the resolution trace: the candidates the resolver
/// considered, their tiers, their outcomes, and how far the lookup could see.
/// The `OccurrenceTarget` collapse is unchanged -- candidates are additive, and
/// no row's target moves because a caller asked for them.
pub fn occurrences_for_file_with_options(
    analyzer: &dyn IAnalyzer,
    file: &ProjectFile,
    options: OccurrenceDerivationOptions,
    cancellation: &CancellationToken,
) -> Result<OccurrenceFileResult, OccurrencesCancelled> {
    occurrences_for_file_with_options_and_roles(analyzer, file, options, None, cancellation)
}

/// Query-local occurrence derivation restricted to the roles a typed seed can
/// observe.
///
/// The public per-file producer above remains exhaustive. A query with an
/// explicit role or class filter, however, cannot observe rows outside the
/// corresponding role set. Avoiding those rows also avoids their source
/// strings, enclosing-declaration lookups, and target resolutions. The result
/// retains the producer's complete role-support account, so an empty selected
/// role remains trustworthy only when the adapter proves it complete.
pub fn occurrences_for_file_with_options_and_roles(
    analyzer: &dyn IAnalyzer,
    file: &ProjectFile,
    options: OccurrenceDerivationOptions,
    roles: Option<&[OccurrenceRole]>,
    cancellation: &CancellationToken,
) -> Result<OccurrenceFileResult, OccurrencesCancelled> {
    occurrences_for_file_scoped(analyzer, file, options, roles, None, None, cancellation)
}

/// Query-local occurrence derivation restricted to the exact AST identities a
/// correlated consumer will join.
///
/// The facts arena is still inspected to prove which requested identities
/// carry the requested roles, but source strings, enclosing declarations and
/// targets are materialized only for matching nodes. Completeness remains the
/// adapter's role-scoped account, so an absent requested identity is trusted
/// only when every requested role is covered.
#[doc(hidden)]
pub fn occurrences_for_file_with_options_roles_and_ast_ids(
    analyzer: &dyn IAnalyzer,
    file: &ProjectFile,
    options: OccurrenceDerivationOptions,
    roles: &[OccurrenceRole],
    ast_ids: &HashSet<String>,
    cancellation: &CancellationToken,
) -> Result<OccurrenceFileResult, OccurrencesCancelled> {
    occurrences_for_file_scoped(
        analyzer,
        file,
        options,
        Some(roles),
        Some(ast_ids),
        None,
        cancellation,
    )
}

/// Resolve targets for an exact caller-selected set of rows from one file.
///
/// This keeps the same per-file definition batch as normal occurrence
/// derivation while allowing a query to finish its identity, role, name, and
/// structural filters before paying for target resolution. The supplied rows
/// are query-local clones; no target answer is retained by the analyzer.
#[doc(hidden)]
pub fn resolve_occurrence_targets_for_rows(
    analyzer: &dyn IAnalyzer,
    file: &ProjectFile,
    rows: &mut [OccurrenceRow],
    cancellation: &CancellationToken,
) -> Result<(), OccurrencesCancelled> {
    if cancellation.is_cancelled() {
        return Err(OccurrencesCancelled);
    }
    if rows.is_empty() {
        return Ok(());
    }

    let language = language_for_file(file);
    let provider = analyzer
        .structural_fact_providers()
        .into_iter()
        .find(|provider| provider.structural_language() == language)
        .expect("occurrence rows have a structural fact provider");
    let facts = provider
        .structural_facts(file)
        .expect("occurrence rows have structural facts for their file");
    for row in rows.iter() {
        assert_eq!(row.file, *file, "one target batch contains one file");
        assert_eq!(
            row.content_identity,
            facts.source_identity(),
            "query-local occurrence rows and their facts share one content snapshot"
        );
    }

    resolve_reference_targets(
        analyzer,
        TargetSource {
            file,
            facts: &facts,
            prepared: None,
        },
        rows,
        OccurrenceDerivationOptions::ROWS_ONLY,
        None,
        cancellation,
    )
}

#[doc(hidden)]
pub fn resolve_occurrence_targets_for_rows_prepared(
    analyzer: &dyn IAnalyzer,
    file: &ProjectFile,
    rows: &mut [OccurrenceRow],
    facts: &FileFacts,
    prepared: &crate::analyzer::usages::get_definition::PreparedDefinitionSource,
    cancellation: &CancellationToken,
) -> Result<(), OccurrencesCancelled> {
    if cancellation.is_cancelled() {
        return Err(OccurrencesCancelled);
    }
    if rows.is_empty() {
        return Ok(());
    }
    for row in rows.iter() {
        assert_eq!(row.file, *file);
        assert_eq!(row.content_identity, facts.source_identity());
    }
    resolve_reference_targets(
        analyzer,
        TargetSource {
            file,
            facts,
            prepared: Some(prepared),
        },
        rows,
        OccurrenceDerivationOptions::ROWS_ONLY,
        None,
        cancellation,
    )
}

/// [`occurrences_for_file`], resolving targets only for reference rows that
/// start on one of `lines`.
///
/// Rows off those lines keep [`OccurrenceTarget::NotDerived`] ("not
/// attempted"), so a consumer that only probes specific sites -- the
/// usage-graph structural exact fallback reads its table at legacy call-site
/// lines -- pays the definition batch for exactly the rows it will read.
/// Classification, enclosing attachment, and the completeness account stay
/// exhaustive, so row identity is unchanged (issue #2679: resolving every
/// row of every file to serve a handful of site probes was the dominant cost
/// of review-sized diffs).
pub fn occurrences_for_file_at_lines(
    analyzer: &dyn IAnalyzer,
    file: &ProjectFile,
    lines: &std::collections::BTreeSet<usize>,
    cancellation: &CancellationToken,
) -> Result<OccurrenceFileResult, OccurrencesCancelled> {
    occurrences_for_file_scoped(
        analyzer,
        file,
        OccurrenceDerivationOptions::ROWS_ONLY,
        None,
        None,
        Some(lines),
        cancellation,
    )
}

fn occurrences_for_file_scoped(
    analyzer: &dyn IAnalyzer,
    file: &ProjectFile,
    options: OccurrenceDerivationOptions,
    roles: Option<&[OccurrenceRole]>,
    ast_ids: Option<&HashSet<String>>,
    lines: Option<&std::collections::BTreeSet<usize>>,
    cancellation: &CancellationToken,
) -> Result<OccurrenceFileResult, OccurrencesCancelled> {
    if cancellation.is_cancelled() {
        return Err(OccurrencesCancelled);
    }

    let scope =
        crate::analyzer::i_analyzer::AnalyzerQueryScope::capturing_read_incompleteness(analyzer);
    let language = language_for_file(file);
    let Some(spec) = structural_spec_for(language) else {
        return Ok(unavailable(OccurrenceIncompleteReason::NoStructuralAdapter));
    };
    let Some(provider) = analyzer
        .structural_fact_providers()
        .into_iter()
        .find(|provider| provider.structural_language() == language)
    else {
        return Ok(unavailable(OccurrenceIncompleteReason::FactsUnavailable));
    };
    let facts = provider.structural_facts(file);
    let Some(facts) = facts else {
        return Ok(unavailable(OccurrenceIncompleteReason::FactsUnavailable));
    };

    let support = spec.occurrence_role_support();
    let mut reasons: Vec<OccurrenceIncompleteReason> = ALL_OCCURRENCE_ROLES
        .iter()
        .copied()
        .filter(|role| !support.is_supported(*role))
        .map(OccurrenceIncompleteReason::RoleUnsupported)
        .collect();

    let mut rows = classify_rows(spec, file, &facts, roles, ast_ids, &mut reasons);
    if cancellation.is_cancelled() {
        return Err(OccurrencesCancelled);
    }
    attach_enclosing(provider, analyzer, file, &mut rows);
    if cancellation.is_cancelled() {
        return Err(OccurrencesCancelled);
    }
    resolve_reference_targets(
        analyzer,
        TargetSource {
            file,
            facts: &facts,
            prepared: None,
        },
        &mut rows,
        options,
        lines,
        cancellation,
    )?;

    if let Some(stop) = scope.captured_rust_placement_stop() {
        reasons.push(OccurrenceIncompleteReason::PlacementUnpublished(stop));
    }
    Ok(OccurrenceFileResult {
        rows,
        completeness: completeness(support, reasons),
    })
}

fn unavailable(reason: OccurrenceIncompleteReason) -> OccurrenceFileResult {
    OccurrenceFileResult {
        rows: Vec::new(),
        completeness: OccurrenceCompleteness::Incomplete {
            unsupported_roles: ALL_OCCURRENCE_ROLES.to_vec(),
            reasons: vec![reason],
        },
    }
}

fn completeness(
    support: &OccurrenceRoleSupport,
    mut reasons: Vec<OccurrenceIncompleteReason>,
) -> OccurrenceCompleteness {
    if reasons.is_empty() {
        return OccurrenceCompleteness::Complete;
    }
    reasons.dedup();
    let unsupported_roles = ALL_OCCURRENCE_ROLES
        .iter()
        .copied()
        .filter(|role| !support.is_supported(*role))
        .collect();
    OccurrenceCompleteness::Incomplete {
        unsupported_roles,
        reasons,
    }
}

/// Walk the arena once, turning every classified token into a row.
fn classify_rows(
    spec: &dyn StructuralSpec,
    file: &ProjectFile,
    facts: &FileFacts,
    selected_roles: Option<&[OccurrenceRole]>,
    selected_ast_ids: Option<&HashSet<String>>,
    reasons: &mut Vec<OccurrenceIncompleteReason>,
) -> Vec<OccurrenceRow> {
    let content_identity = facts.source_identity();
    let source = facts.source();
    let mut rows = Vec::new();
    let mut emitted = Vec::new();
    let mut ambiguous = std::collections::HashMap::<OccurrenceRole, Vec<u32>>::new();
    for node in 0..facts.nodes().len() {
        let node = u32::try_from(node).expect("facts arena node count fits in u32");
        let roles = facts.occurrence_roles(node);
        if roles.is_empty()
            || selected_roles
                .is_some_and(|selected| !roles.iter().any(|role| selected.contains(role)))
            || selected_ast_ids
                .is_some_and(|selected| !selected.contains(&ast_id(content_identity, node)))
        {
            continue;
        }
        if spec.withholds_ambiguous_occurrence_roles(roles) {
            for &role in roles {
                ambiguous.entry(role).or_default().push(node);
            }
            continue;
        }
        if spec.language() == crate::Language::Rust
            && roles.contains(&OccurrenceRole::Binder)
            && roles.contains(&OccurrenceRole::PatternPosition)
        {
            // Rust emits both possible classes for an unresolved bare
            // pattern. Neither inventory can claim complete absence until
            // the value-namespace selection is known. Reuse the existing
            // per-role gap that query consumers already propagate.
            for role in [OccurrenceRole::Binder, OccurrenceRole::PatternPosition] {
                let reason = OccurrenceIncompleteReason::NamespaceUnknown(role);
                if !reasons.contains(&reason) {
                    reasons.push(reason);
                }
            }
        }
        let normalized = facts.node(node);
        let declared_kind = declared_fact_kind(facts, node);
        let first_row = rows.len();
        for &role in roles {
            if selected_roles.is_some_and(|selected| !selected.contains(&role)) {
                continue;
            }
            let Some(namespace) = spec.occurrence_namespace(role, declared_kind) else {
                let reason = OccurrenceIncompleteReason::NamespaceUnknown(role);
                if !reasons.contains(&reason) {
                    reasons.push(reason);
                }
                continue;
            };
            let raw_spelling =
                source[normalized.range.start_byte..normalized.range.end_byte].to_owned();
            let decoded_spelling = spec
                .decode_spelling(&raw_spelling)
                .filter(|decoded| decoded != &raw_spelling);
            rows.push(OccurrenceRow {
                file: file.clone(),
                content_identity,
                node,
                range: normalized.range,
                start_column: 0,
                end_column: 0,
                role,
                class: role.class(),
                namespace,
                enclosing: None,
                raw_spelling,
                decoded_spelling,
                resolution_status: None,
                resolution_incompleteness: None,
                selection_incompleteness: None,
                target: OccurrenceTarget::None,
                forward_candidates: Vec::new(),
                candidates: None,
            });
        }
        if rows.len() > first_row {
            emitted.push((
                first_row,
                rows.len(),
                normalized.range.start_byte,
                normalized.range.end_byte,
            ));
        }
    }
    let mut cursor =
        brokk_bifrost_core::text_utils::LineColumnCursor::new(source, facts.line_starts());
    let mut previous = 0;
    let ordered = emitted.iter().all(|&(_, _, start, end)| {
        let valid = previous <= start && start <= end;
        previous = end;
        valid
    });
    if ordered {
        for &(first, end_row, start, end) in &emitted {
            let (_, start_column) = cursor.position(start);
            let (_, end_column) = cursor.position(end);
            for row in &mut rows[first..end_row] {
                row.start_column = start_column;
                row.end_column = end_column;
            }
        }
    } else {
        let mut endpoints = Vec::with_capacity(emitted.len().saturating_mul(2));
        for (slot, &(_, _, start, end)) in emitted.iter().enumerate() {
            endpoints.push((start, slot, false));
            endpoints.push((end, slot, true));
        }
        endpoints.sort_unstable_by_key(|&(offset, _, _)| offset);
        for (offset, slot, is_end) in endpoints {
            let (_, column) = cursor.position(offset);
            let (first, end_row, _, _) = emitted[slot];
            for row in &mut rows[first..end_row] {
                if is_end {
                    row.end_column = column;
                } else {
                    row.start_column = column;
                }
            }
        }
    }
    let mut ambiguous: Vec<_> = ambiguous.into_iter().collect();
    ambiguous.sort_unstable_by_key(|(role, _)| *role);
    reasons.extend(ambiguous.into_iter().map(|(role, nodes)| {
        OccurrenceIncompleteReason::AmbiguousRole {
            role,
            content_identity,
            nodes: nodes.into_boxed_slice(),
        }
    }));
    rows
}

/// The normalized kind of the fact this token *declares*, which is what a
/// declaration name inherits its namespace from.
///
/// This is the enclosing fact only when that fact's own recorded name span is
/// this token -- the arena's name pointer, not a range coincidence. The
/// distinction is load-bearing: a Rust struct field's name and a TypeScript
/// interface property's name are both children of a `Class` fact while naming
/// a value, so inheriting the container's kind would report them in the type
/// namespace.
pub(super) fn declared_fact_kind(facts: &FileFacts, node: u32) -> Option<NormalizedKind> {
    let normalized = facts.node(node);
    let parent = facts.node(normalized.parent?);
    (parent.name? == normalized.span()).then_some(parent.kind)
}

fn attach_enclosing(
    provider: &dyn StructuralFactProvider,
    analyzer: &dyn IAnalyzer,
    file: &ProjectFile,
    rows: &mut [OccurrenceRow],
) {
    let ranges = rows.iter().map(|row| row.range).collect::<Vec<_>>();
    if let Some(enclosures) = provider.structural_enclosing_code_units(file, &ranges) {
        assert_eq!(
            enclosures.len(),
            rows.len(),
            "structural enclosure providers must preserve the input cardinality"
        );
        for (row, enclosing) in rows.iter_mut().zip(enclosures) {
            row.enclosing = enclosing;
        }
        return;
    }
    for row in rows.iter_mut() {
        row.enclosing = analyzer.enclosing_code_unit(file, &row.range);
    }
}

/// One definition-resolution batch per file, the shape the LSP semantic-tokens
/// pass already uses, restricted to the rows whose class means "points at
/// something".
struct TargetSource<'a> {
    file: &'a ProjectFile,
    facts: &'a FileFacts,
    prepared: Option<&'a crate::analyzer::usages::get_definition::PreparedDefinitionSource>,
}

fn resolve_reference_targets(
    analyzer: &dyn IAnalyzer,
    source: TargetSource<'_>,
    rows: &mut [OccurrenceRow],
    options: OccurrenceDerivationOptions,
    lines: Option<&std::collections::BTreeSet<usize>>,
    cancellation: &CancellationToken,
) -> Result<(), OccurrencesCancelled> {
    let TargetSource {
        file,
        facts,
        prepared,
    } = source;
    let (reference_indices, undemanded_indices): (Vec<usize>, Vec<usize>) = {
        let mut demanded = Vec::new();
        let mut undemanded = Vec::new();
        for (index, row) in rows.iter().enumerate() {
            if row.class != OccurrenceClass::Reference {
                continue;
            }
            if lines.is_none_or(|lines| lines.contains(&row.range.start_line)) {
                demanded.push(index);
            } else {
                undemanded.push(index);
            }
        }
        (demanded, undemanded)
    };
    // A row outside the caller's demanded lines is "not attempted", exactly
    // like the identity-only derivation below -- not "resolved to nothing".
    for &index in &undemanded_indices {
        rows[index].resolution_status = None;
        rows[index].forward_candidates.clear();
        rows[index].target = OccurrenceTarget::NotDerived;
    }
    if !options.targets {
        // The caller asked for identity, role and position only. Say so in
        // every reference row rather than leaving `None`, which means "this
        // class has nothing to resolve" and would be a different claim.
        for &index in &reference_indices {
            rows[index].resolution_status = None;
            rows[index].forward_candidates.clear();
            rows[index].target = OccurrenceTarget::NotDerived;
        }
        return Ok(());
    }
    if reference_indices.is_empty() {
        return Ok(());
    }

    let requests = reference_indices
        .iter()
        .map(|&index| DefinitionLookupRequest {
            file: file.clone(),
            line: None,
            column: None,
            start_byte: Some(rows[index].range.start_byte),
            end_byte: Some(rows[index].range.end_byte),
        })
        .collect();
    let source: Arc<str> = prepared.map_or_else(
        || Arc::from(facts.source()),
        |prepared| Arc::clone(prepared.source()),
    );
    let results = if options.candidates {
        resolve_occurrence_definition_batch_with_trace(
            analyzer,
            requests,
            file.clone(),
            source,
            cancellation,
        )
        .into_iter()
        .map(|(outcome, trace, gap)| (outcome, Some(trace), gap))
        .collect::<Vec<_>>()
    } else {
        resolve_occurrence_definition_batch(
            analyzer,
            requests,
            file.clone(),
            source,
            prepared,
            cancellation,
        )
        .into_iter()
        .map(|(outcome, gap)| (outcome, None, gap))
        .collect()
    };
    if cancellation.is_cancelled() {
        return Err(OccurrencesCancelled);
    }
    assert_eq!(
        results.len(),
        reference_indices.len(),
        "definition batch returned {} outcomes for {} reference rows",
        results.len(),
        reference_indices.len()
    );

    // One environment per file, never per reference row: deriving it re-parses
    // the source the facts snapshot carries, so a per-row call would re-parse
    // the file once for every reference in it.
    let environment = options
        .candidates
        .then(|| environment_for_file(analyzer, file));

    for (position, &index) in reference_indices.iter().enumerate() {
        let (outcome, trace, gap) = &results[position];
        rows[index].resolution_incompleteness = gap.clone();
        rows[index].target = if let Some(gap) = gap {
            analyzer.record_query_incomplete(gap.clone());
            OccurrenceTarget::Unresolved(DefinitionLookupStatus::Incomplete)
        } else {
            occurrence_target(outcome)
        };
        rows[index].resolution_status = Some(match &rows[index].target {
            OccurrenceTarget::Unresolved(status) => *status,
            _ => outcome.status,
        });
        rows[index].forward_candidates =
            if matches!(rows[index].target, OccurrenceTarget::Unresolved(_)) {
                outcome.definitions.clone()
            } else {
                Vec::new()
            };
        if options.candidates && outcome.status == DefinitionLookupStatus::Incomplete {
            use crate::analyzer::usages::get_definition::incomplete_lookup_execution_cause;
            rows[index].selection_incompleteness = Some(SelectionIncompleteness {
                label: outcome.selection_reason,
                execution_cause: incomplete_lookup_execution_cause(
                    outcome.incomplete_evidence.as_ref(),
                ),
            });
        }
        if let Some(mut trace) = trace.clone() {
            if let Some(gap) = gap {
                trace.read_incompleteness = Some(gap.clone());
            } else if let Some(environment) = environment.as_ref()
                && !append_shadowed_bindings(environment, &rows[index], &mut trace)
            {
                let gap = crate::analyzer::QueryReadIncomplete::SemanticEvidenceUnavailable(
                    "lexical import facts unavailable".into(),
                );
                analyzer.record_query_incomplete(gap.clone());
                trace.read_incompleteness = Some(gap);
            }
            rows[index].candidates = Some(trace);
        }
        #[cfg(any(test, feature = "test-support"))]
        test_support::inject_incomplete_singleton(&mut rows[index]);
    }
    Ok(())
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub mod test_support {
    use super::*;
    use std::sync::Mutex;

    // Lookups may run on worker threads. Scope the injection to one source
    // position and serialize the entire callback, not just the slot update.
    static SERIAL: Mutex<()> = Mutex::new(());
    static FAULT: Mutex<Option<(ProjectFile, usize, usize)>> = Mutex::new(None);

    pub fn with_incomplete_singleton<T>(
        file: &ProjectFile,
        start_byte: usize,
        run: impl FnOnce() -> T,
    ) -> (T, usize) {
        let _guard = SERIAL
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        *FAULT.lock().unwrap() = Some((file.clone(), start_byte, 0));
        struct Reset;
        impl Drop for Reset {
            fn drop(&mut self) {
                drop(FAULT.lock().unwrap().take());
            }
        }
        let reset = Reset;
        let result = run();
        let (_, _, hits) = FAULT.lock().unwrap().take().unwrap();
        drop(reset);
        (result, hits)
    }

    pub(super) fn inject_incomplete_singleton(row: &mut OccurrenceRow) {
        let mut slot = FAULT.lock().unwrap();
        let Some((file, start, hits)) = slot.as_mut() else {
            return;
        };
        if &row.file != file || row.range.start_byte != *start {
            return;
        }
        match &row.target {
            OccurrenceTarget::Resolved(units) if units.len() == 1 => {
                row.forward_candidates = units.clone()
            }
            OccurrenceTarget::Lexical(_) => {}
            _ => return,
        }
        row.target = OccurrenceTarget::Unresolved(DefinitionLookupStatus::Incomplete);
        row.resolution_status = Some(DefinitionLookupStatus::Incomplete);
        *hits += 1;
    }
}

fn occurrence_target(
    outcome: &crate::analyzer::usages::get_definition::DefinitionLookupOutcome,
) -> OccurrenceTarget {
    if outcome.status != DefinitionLookupStatus::Resolved {
        return OccurrenceTarget::Unresolved(outcome.status);
    }
    if !outcome.definitions.is_empty()
        && outcome.modeled_definitions.is_empty()
        && outcome.lexical_definition.is_none()
    {
        return OccurrenceTarget::Resolved(outcome.definitions.clone());
    }
    if outcome.definitions.is_empty()
        && outcome.modeled_definitions.is_empty()
        && let Some(lexical) = outcome.lexical_definition.clone()
    {
        return OccurrenceTarget::Lexical(Box::new(lexical));
    }
    if outcome.definitions.is_empty()
        && outcome.lexical_definition.is_none()
        && let [symbol] = outcome.modeled_definitions.as_slice()
    {
        return OccurrenceTarget::ModeledExternal(Arc::clone(symbol));
    }
    OccurrenceTarget::Unresolved(DefinitionLookupStatus::Incomplete)
}

/// Add the bindings the lexical environment says are shadowed at this position.
///
/// The resolver's own lexical fast path stops at the nearest binder and never
/// enumerates the ones it passed, so the losers come from the binding-of
/// algorithm instead -- the same derivation, asked for the whole answer rather
/// than the winner. This is a producer consulting a producer, not the trace
/// re-deciding anything: the winner it reports must be the binder the resolver
/// already selected, and rows are added only when it is.
fn append_shadowed_bindings(
    environment: &EnvironmentFileResult,
    row: &OccurrenceRow,
    trace: &mut ResolutionTraceResult,
) -> bool {
    let OccurrenceTarget::Lexical(selected) = &row.target else {
        return true;
    };
    // Shadowing evidence for a lexical target needs the import binders too.
    if environment.imports_unavailable() {
        return false;
    }
    let BindingOfOutcome::Shadowed { winner, shadowed } = binding_of(
        environment,
        row.effective_spelling(),
        row.range.start_byte,
        Some(row.namespace),
    ) else {
        return true;
    };
    if environment.bindings[winner].range != selected.name_range {
        return true;
    }
    trace.candidates.extend(shadowed.into_iter().map(|index| {
        let binding = &environment.bindings[index];
        TraceCandidate::rejected(
            TraceCandidateRef::Binding {
                file: binding.file.clone(),
                node: binding.node,
                name: binding.name.clone(),
            },
            Some(PrecedenceTier::LexicalBinding),
            RejectionReason::ShadowedByNearer,
        )
    }));
    true
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
#[path = "occurrence_rows/js_ts_tests_support.rs"]
pub mod js_ts_tests_support;

#[cfg(test)]
mod tests {
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#17902: an incomplete resolver result with one candidate must not become a resolved target"
    )]
    fn incomplete_single_candidate_is_not_a_resolved_occurrence() {
        let temp = tempfile::tempdir().unwrap();
        let file = ProjectFile::new(temp.path(), "fixture.php");
        let unit = CodeUnit::new(file, crate::analyzer::CodeUnitType::Class, "", "Widget");
        let mut outcome = crate::analyzer::usages::get_definition::candidates_outcome(vec![unit]);
        assert_eq!(outcome.status, DefinitionLookupStatus::Resolved);
        outcome.status = DefinitionLookupStatus::Incomplete;
        assert!(matches!(
            occurrence_target(&outcome),
            OccurrenceTarget::Unresolved(DefinitionLookupStatus::Incomplete)
        ));
        outcome.status = DefinitionLookupStatus::Ambiguous;
        assert!(matches!(
            occurrence_target(&outcome),
            OccurrenceTarget::Unresolved(DefinitionLookupStatus::Ambiguous)
        ));
    }

    use super::*;

    #[test]
    fn unresolved_rust_pattern_marks_binder_and_reference_inventories_open() {
        use super::super::extract::extract_file_facts;
        let spec = &brokk_bifrost_rust::structural::RUST_STRUCTURAL_SPEC;
        let facts = extract_file_facts(
            spec,
            &tree_sitter_rust::LANGUAGE.into(),
            "use dep::D; fn f(v: i32) { match v { D => {}, _ => {} } }",
        )
        .unwrap();
        let temp = tempfile::tempdir().unwrap();
        let file = ProjectFile::new(temp.path(), "example.rs");
        let mut reasons = vec![];
        let rows = classify_rows(spec, &file, &facts, None, None, &mut reasons);
        let pattern = rows
            .iter()
            .filter(|row| row.raw_spelling == "D")
            .collect::<Vec<_>>();
        assert!(pattern.iter().any(|row| row.role == OccurrenceRole::Binder));
        assert!(
            pattern
                .iter()
                .any(|row| row.role == OccurrenceRole::PatternPosition)
        );
        for role in [OccurrenceRole::Binder, OccurrenceRole::PatternPosition] {
            assert!(reasons.contains(&OccurrenceIncompleteReason::NamespaceUnknown(role)));
        }
    }

    #[test]
    fn persisted_multi_role_tokens_preserve_the_role_address_relation() {
        use super::super::extract::extract_file_facts;
        use super::super::occurrences::ALL_OCCURRENCE_ROLES;
        use brokk_bifrost_core::analyzer::structural::code::VocabularyCode;
        let spec = &brokk_bifrost_rust::structural::RUST_STRUCTURAL_SPEC;
        let grammar = tree_sitter_rust::LANGUAGE.into();
        let facts = extract_file_facts(spec, &grammar, "fn f() { let a = b; }").unwrap();
        let mut persisted = facts.persisted_rows().unwrap();
        let template = persisted.occurrence_roles[0].clone();
        let roles = ALL_OCCURRENCE_ROLES
            .iter()
            .copied()
            .filter(|role| spec.occurrence_namespace(*role, None).is_some())
            .take(2)
            .collect::<Vec<_>>();
        assert_eq!(roles.len(), 2);
        persisted.occurrence_roles.clear();
        for (id, count) in [(template.node_id, 2), (template.node_id + 1, 1)] {
            for (ordinal, &role) in roles.iter().take(count).enumerate() {
                let mut row = template.clone();
                row.node_id = id;
                row.role = role.code();
                row.ordinal = ordinal as u32;
                persisted.occurrence_roles.push(row);
            }
        }
        let facts = FileFacts::from_persisted_rows(facts.source().into(), persisted).unwrap();
        let temp = tempfile::tempdir().unwrap();
        let file = ProjectFile::new(temp.path(), "example.rs");
        for selected in [None, Some(roles.as_slice()), Some(&roles[..1])] {
            let mut reasons = vec![];
            let rows = classify_rows(spec, &file, &facts, selected, None, &mut reasons);
            let actual = rows
                .iter()
                .map(|row| (row.node, row.role))
                .collect::<Vec<_>>();
            let expected = [
                (template.node_id, roles[0]),
                (template.node_id, roles[1]),
                (template.node_id + 1, roles[0]),
            ]
            .into_iter()
            .filter(|(_, role)| selected.is_none_or(|selected| selected.contains(role)))
            .collect::<Vec<_>>();
            assert_eq!(actual, expected);
            assert!(reasons.is_empty(), "{reasons:?}");
        }
    }

    #[test]
    fn cancelled_target_batches_stop_before_backend_access() {
        use crate::analyzer::TestProject;
        use crate::analyzer::workspace::EmptyAnalyzer;
        use std::sync::Arc;
        let temp = tempfile::tempdir().unwrap();
        let file = ProjectFile::new(temp.path(), "example.rs");
        let analyzer = EmptyAnalyzer::new(Arc::new(TestProject::new(
            temp.path(),
            crate::Language::Rust,
        )));
        let cancellation = CancellationToken::default();
        cancellation.cancel();
        let spec = &brokk_bifrost_rust::structural::RUST_STRUCTURAL_SPEC;
        let facts = super::super::extract::extract_file_facts(
            spec,
            &tree_sitter_rust::LANGUAGE.into(),
            "fn f() { let a = b; }",
        )
        .unwrap();
        let mut reasons = vec![];
        let populated = classify_rows(spec, &file, &facts, None, None, &mut reasons);
        assert!(!populated.is_empty());
        for mut rows in [vec![], populated] {
            let before = format!("{rows:?}");
            assert_eq!(
                resolve_occurrence_targets_for_rows(&analyzer, &file, &mut rows, &cancellation),
                Err(OccurrencesCancelled)
            );
            assert_eq!(format!("{rows:?}"), before);
        }
    }

    #[test]
    fn coverage_reasons_preserve_their_declared_role_scope() {
        use super::super::occurrences::ALL_OCCURRENCE_ROLES;
        for &role in ALL_OCCURRENCE_ROLES {
            assert!(OccurrenceCompleteness::Complete.covers(role));
            for reason in [
                OccurrenceIncompleteReason::FactsUnavailable,
                OccurrenceIncompleteReason::NoStructuralAdapter,
            ] {
                let coverage = OccurrenceCompleteness::Incomplete {
                    unsupported_roles: vec![],
                    reasons: vec![reason],
                };
                assert!(!coverage.covers(role));
            }
            for &unsupported in ALL_OCCURRENCE_ROLES {
                for reason in [
                    OccurrenceIncompleteReason::RoleUnsupported(unsupported),
                    OccurrenceIncompleteReason::NamespaceUnknown(unsupported),
                ] {
                    let coverage = OccurrenceCompleteness::Incomplete {
                        unsupported_roles: vec![],
                        reasons: vec![reason],
                    };
                    assert_eq!(coverage.covers(role), role != unsupported);
                }
            }
        }
    }

    #[test]
    fn published_ids_follow_the_v1_length_delimited_sha256_protocol() {
        use super::super::occurrences::ALL_OCCURRENCE_ROLES;
        use sha2::{Digest, Sha256};
        fn reference(fields: &[&[u8]]) -> String {
            let mut hash = Sha256::new();
            for field in fields {
                hash.update((field.len() as u64).to_le_bytes());
                hash.update(field);
            }
            crate::analyzer::canonical_hash::lower_hex_string(&hash.finalize().into())
        }
        for source in [b"".as_slice(), b"class Widget {}".as_slice()] {
            let content = ContentIdentity::hash_bytes(source);
            for node in [0u32, 3, 0x01020304, u32::MAX] {
                let node_bytes = node.to_le_bytes();
                assert_eq!(
                    ast_id(content, node),
                    reference(&[
                        b"bifrost.code_query.ast_node.v1",
                        content.as_bytes(),
                        &node_bytes
                    ])
                );
                for role in ALL_OCCURRENCE_ROLES {
                    assert_eq!(
                        occurrence_id(content, node, *role),
                        reference(&[
                            b"bifrost.code_query.occurrence.v1",
                            content.as_bytes(),
                            &node_bytes,
                            role.label().as_bytes()
                        ])
                    );
                }
            }
        }
    }
}
