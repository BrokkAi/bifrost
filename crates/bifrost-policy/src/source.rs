//! Strict, bounded source decoding for RQLP policy and endpoint documents.
//!
//! This module owns only authoring-time concerns. It does not read referenced
//! files or directories: file selectors and match-directory references remain
//! typed, unresolved dependencies for the workspace loader.

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::ops::Range;
use std::str::FromStr;

use brokk_bifrost_analysis::analyzer::Language;
use brokk_bifrost_analysis::analyzer::semantic::WorkspaceRelativePath;
use brokk_bifrost_analysis::analyzer::structural::materialization::{
    DeclarationOrigin, GenerationKind,
};
use brokk_bifrost_analysis::analyzer::structural::rewrite_path::RewriteDomainKind;
use brokk_bifrost_analysis::analyzer::structural::{
    OwnerRelation, PrecedenceTier, RouteHopKind, SiteClass,
    occurrences::{Namespace, OccurrenceClass, OccurrenceRole},
};
use brokk_bifrost_analysis::analyzer::usages::UsageHitSurface;
use brokk_bifrost_analysis::schema_version::{SchemaVersionOrigin, SchemaVersionResolution};
use brokk_bifrost_flow_api::dataflow::call_model::UnmodeledCallBehavior;
use brokk_bifrost_rql_api::query::schema::{
    expand_language_labels, reference_kind_from_label, resolve_rql_schema_version,
    usage_kind_from_label,
};
use brokk_bifrost_rql_api::query::sexp::{
    QueryExprErrorOrigin, code_query_from_expr_with_scope, validate_policy_selector_expr,
    validate_policy_selector_plan,
};
use brokk_bifrost_rql_api::query::{MAX_CAPTURE_LENGTH, QueryStep};
use brokk_bifrost_rql_api::sexp::{Expr, ExprKind, SexpParseLimits, parse_sexp_with_limits};

use super::classification::{TextValidationError, validate_single_line_text};
use super::definition::*;
use super::identity::EndpointSetSemanticHash;
use super::schema::{
    AtomDomain, CollectionOrder, CvssBaseMetricSchema, CvssMetricScopeSchema, FieldPlacement,
    PolicyAnalysisKind, PolicyAtomValue, PolicyField, PolicyRecord, PolicyRecordContext,
    PolicyValueShape, RqlpDocumentKind, ValueMultiplicity, applicable_fields_for_record,
    atom_values, decode_policy_schema_version, infer_policy_schema_version,
    lookup_applicable_field, lookup_atom, lookup_cvss_base_metric, lookup_field, positional_field,
    records_from_label, required_fields_for_record, resolve_policy_schema_version,
    variadic_positional_field,
};

pub const MAX_RQLP_SOURCE_BYTES: usize = 256 * 1024;
pub const MAX_RQLP_SEXP_DEPTH: usize = 128;
// Each Expr consumes a distinct first source byte: a container's opening
// delimiter or an atom's first token byte. This also holds for incomplete
// strings and containers. The byte guard therefore makes this finite generic
// parser ceiling non-binding; there is no smaller policy-authoring node limit.
pub const MAX_RQLP_SEXP_NODES: usize = MAX_RQLP_SOURCE_BYTES;
pub const MAX_RQLP_SOURCE_DIAGNOSTICS: usize = 64;
pub use brokk_bifrost_policy_api::MAX_POLICY_SOURCE_IDENTITY_BYTES;

const MAX_HUMAN_NAME_BYTES: usize = 256;
const MAX_DISPLAY_TEXT_BYTES: usize = MAX_POLICY_DISPLAY_TEXT_BYTES;
const MAX_STRING_VECTOR_ENTRIES: usize = MAX_POLICY_SET_ITEMS;
const MAX_PREDICATE_DEPTH: usize = MAX_POLICY_PREDICATE_DEPTH;
const MAX_PREDICATE_NODES: usize = MAX_POLICY_PREDICATE_NODES;

pub use brokk_bifrost_policy_api::{PolicySourceIdentity, PolicySourceIdentityError};

pub(crate) fn validate_policy_source_identity(
    identity: &PolicySourceIdentity,
) -> Result<(), PolicySourceIdentityError> {
    let label = identity.as_str();
    if label.is_empty() {
        return Err(PolicySourceIdentityError::Empty);
    }
    if label.len() > MAX_POLICY_SOURCE_IDENTITY_BYTES {
        return Err(PolicySourceIdentityError::TooLong);
    }
    if label.chars().any(char::is_control) {
        return Err(PolicySourceIdentityError::ControlCharacter);
    }
    Ok(())
}

pub(crate) fn workspace_policy_source_identity(
    path: &WorkspaceRelativePath,
) -> Result<PolicySourceIdentity, PolicySourceIdentityError> {
    let identity = PolicySourceIdentity::new(path.as_str());
    validate_policy_source_identity(&identity)?;
    Ok(identity)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PolicySourceDiagnosticSeverity {
    Error,
    Warning,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicySourceEdit {
    pub range: Range<usize>,
    pub new_text: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicySourceFix {
    pub title: String,
    pub edit: PolicySourceEdit,
}

pub use brokk_bifrost_policy_api::PolicySourceRelatedDiagnostic;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicySourceDiagnostic {
    pub code: &'static str,
    pub severity: PolicySourceDiagnosticSeverity,
    pub message: String,
    pub range: Range<usize>,
    pub fix: Option<Box<PolicySourceFix>>,
    pub related: Vec<PolicySourceRelatedDiagnostic>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicySourceError {
    pub diagnostic: PolicySourceDiagnostic,
}

impl fmt::Display for PolicySourceError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.diagnostic.message)
    }
}

impl std::error::Error for PolicySourceError {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicySourceMapEntry {
    pub path: String,
    pub range: Range<usize>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct UnresolvedPolicySelectorReference {
    pub path: String,
    pub authored_schema_version: Option<u32>,
    pub(crate) context: PolicySelectorContext,
    pub workspace_path: WorkspaceRelativePath,
    pub range: Range<usize>,
}

/// Analysis-wide shared selector scope decoded from one `(analysis ...)` record.
/// Exprs stay spanned so normalization errors can point back at the exact
/// analysis label or glob the author wrote.
#[derive(Debug, Clone, Default, PartialEq)]
pub(crate) struct PolicySelectorContext {
    pub(crate) languages: Vec<Expr>,
    pub(crate) where_globs: Vec<Expr>,
    pub(crate) schema_version: Option<(u32, Range<usize>)>,
}

impl PolicySelectorContext {
    /// Compare inherited selector scope without comparing byte offsets. The
    /// same standalone endpoint-set document may be reached through imports
    /// at different source locations, but those locations do not change its
    /// selector semantics or parser-cache identity.
    pub(crate) fn same_scope(&self, other: &Self) -> bool {
        self.languages
            .iter()
            .map(|expr| &expr.kind)
            .eq(other.languages.iter().map(|expr| &expr.kind))
            && self
                .where_globs
                .iter()
                .map(|expr| &expr.kind)
                .eq(other.where_globs.iter().map(|expr| &expr.kind))
            && self.schema_version.as_ref().map(|(version, _)| *version)
                == other.schema_version.as_ref().map(|(version, _)| *version)
    }
}

#[derive(Debug, Clone)]
pub struct ParsedRqlpDocument {
    identity: PolicySourceIdentity,
    document: RqlpDocument,
    schema_resolution: SchemaVersionResolution,
    source_map: Vec<PolicySourceMapEntry>,
    unresolved_file_selectors: Vec<UnresolvedPolicySelectorReference>,
    selector_context: PolicySelectorContext,
}

impl ParsedRqlpDocument {
    pub fn identity(&self) -> &PolicySourceIdentity {
        &self.identity
    }

    pub fn document(&self) -> &RqlpDocument {
        &self.document
    }

    pub fn schema_resolution(&self) -> SchemaVersionResolution {
        self.schema_resolution
    }

    pub fn source_map(&self) -> &[PolicySourceMapEntry] {
        &self.source_map
    }

    pub fn unresolved_file_selectors(&self) -> &[UnresolvedPolicySelectorReference] {
        &self.unresolved_file_selectors
    }

    pub(crate) fn selector_context(&self) -> &PolicySelectorContext {
        &self.selector_context
    }

    pub fn into_document(self) -> RqlpDocument {
        self.document
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicySourceHelp {
    pub range: Range<usize>,
    pub signature: String,
    pub description: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicySourceCompletion {
    pub range: Range<usize>,
    pub label: &'static str,
    pub new_text: String,
    pub signature: &'static str,
    pub description: String,
}

pub fn parse_rqlp_source(
    source: &str,
    identity: PolicySourceIdentity,
) -> Result<ParsedRqlpDocument, PolicySourceError> {
    let expr = parse_rqlp_expr(source)?;
    Decoder::new(identity).decode_document(&expr)
}

/// Parse a standalone endpoint-set under selector defaults inherited from its
/// importing policy. The source tree remains local to the imported document;
/// only typed selector scope is inherited.
pub(crate) fn parse_rqlp_source_with_context(
    source: &str,
    identity: PolicySourceIdentity,
    context: PolicySelectorContext,
) -> Result<ParsedRqlpDocument, PolicySourceError> {
    let expr = parse_rqlp_expr(source)?;
    Decoder::new(identity).decode_document_with_context(&expr, context)
}

pub(crate) fn parse_rqlp_expr(source: &str) -> Result<Expr, PolicySourceError> {
    if source.len() > MAX_RQLP_SOURCE_BYTES {
        return Err(source_error(
            "source-too-large",
            0..source.len(),
            format!(
                "RQLP source is too large: {} bytes exceeds {}",
                source.len(),
                MAX_RQLP_SOURCE_BYTES
            ),
        ));
    }
    let limits = SexpParseLimits::new(MAX_RQLP_SEXP_DEPTH, MAX_RQLP_SEXP_NODES);
    let parsed = parse_sexp_with_limits(source, limits)
        .map_err(|error| source_error("invalid-s-expression", error.range, error.message))?;
    if let Some(error) = parsed.incomplete {
        return Err(source_error(
            "incomplete-s-expression",
            error.range,
            error.message,
        ));
    }
    let expr = parsed.expr.ok_or_else(|| {
        source_error(
            "missing-document",
            source.len()..source.len(),
            "expected one `(policy ...)`, `(endpoint ...)`, or `(endpoint-set-document ...)` document",
        )
    })?;
    Ok(expr)
}

pub fn validate_rqlp_source(source: &str) -> Vec<PolicySourceDiagnostic> {
    let expr = match parse_rqlp_expr(source) {
        Ok(expr) => expr,
        Err(error) => return vec![error.diagnostic],
    };
    let mut diagnostics = collect_recoverable_schema_diagnostics(&expr);
    if let Err(error) = Decoder::new(PolicySourceIdentity::new("<buffer>")).decode_document(&expr)
        && !diagnostics.iter().any(|diagnostic| {
            diagnostic.code == error.diagnostic.code && diagnostic.range == error.diagnostic.range
        })
    {
        diagnostics.push(error.diagnostic);
    }
    diagnostics.sort_by(|left, right| {
        (left.range.start, left.range.end, left.code, &left.message).cmp(&(
            right.range.start,
            right.range.end,
            right.code,
            &right.message,
        ))
    });
    diagnostics.dedup_by(|left, right| left.code == right.code && left.range == right.range);
    diagnostics.truncate(MAX_RQLP_SOURCE_DIAGNOSTICS);
    diagnostics
}

pub fn rqlp_source_help_at(source: &str, byte_offset: usize) -> Option<PolicySourceHelp> {
    if source.len() > MAX_RQLP_SOURCE_BYTES || byte_offset > source.len() {
        return None;
    }
    // Editor help inspects partial buffers; the document parser rejects
    // recoverable incomplete forms that still have a useful tree.
    let parsed = parse_sexp_with_limits(
        source,
        SexpParseLimits::new(MAX_RQLP_SEXP_DEPTH, MAX_RQLP_SEXP_NODES),
    )
    .ok()?;
    let expr = parsed.expr?;
    help_in_expr(&expr, byte_offset)
}

pub fn rqlp_source_completion_at(
    source: &str,
    byte_offset: usize,
) -> Option<PolicySourceCompletion> {
    if source.len() > MAX_RQLP_SOURCE_BYTES
        || byte_offset > source.len()
        || !source.is_char_boundary(byte_offset)
    {
        return None;
    }
    // Editor completion inspects partial buffers; the document parser rejects
    // recoverable incomplete forms that still have a useful tree.
    let parsed = parse_sexp_with_limits(
        source,
        SexpParseLimits::new(MAX_RQLP_SEXP_DEPTH, MAX_RQLP_SEXP_NODES),
    )
    .ok()?;
    let expr = parsed.expr?;
    completion_in_expr(&expr, byte_offset)
}

pub(crate) fn source_error(
    code: &'static str,
    range: Range<usize>,
    message: impl Into<String>,
) -> PolicySourceError {
    PolicySourceError {
        diagnostic: PolicySourceDiagnostic {
            code,
            severity: PolicySourceDiagnosticSeverity::Error,
            message: message.into(),
            range,
            fix: None,
            related: Vec::new(),
        },
    }
}

#[derive(Clone, Copy)]
struct RecoveryTask<'a> {
    expr: &'a Expr,
    collection_order: Option<CollectionOrder>,
}

/// Recover independent structural schema diagnostics without constructing a
/// partial typed policy. Semantic decoding remains fail-fast; this pass is
/// deliberately limited to registry-owned record fields and set-like scalar
/// collections so it cannot reinterpret nested native RQL.
fn collect_recoverable_schema_diagnostics(expr: &Expr) -> Vec<PolicySourceDiagnostic> {
    let mut diagnostics = Vec::new();
    let mut tasks = vec![RecoveryTask {
        expr,
        collection_order: None,
    }];
    while let Some(task) = tasks.pop() {
        match &task.expr.kind {
            ExprKind::Vector(values) => {
                if task.collection_order == Some(CollectionOrder::Set) {
                    let mut seen = HashSet::new();
                    for value in values {
                        let Some(key) = recovery_scalar_key(value) else {
                            continue;
                        };
                        if !seen.insert(key) {
                            diagnostics.push(
                                source_error(
                                    "duplicate-set-value",
                                    value.range.clone(),
                                    "duplicate scalar value in set-like collection",
                                )
                                .diagnostic,
                            );
                            if diagnostics.len() == MAX_RQLP_SOURCE_DIAGNOSTICS {
                                return diagnostics;
                            }
                        }
                    }
                }
                tasks.extend(values.iter().rev().map(|value| RecoveryTask {
                    expr: value,
                    collection_order: None,
                }));
            }
            ExprKind::List(items) => {
                let Some(head) = items.first().and_then(Expr::as_symbol) else {
                    continue;
                };
                let records = records_from_label(head).collect::<Vec<_>>();
                if records.is_empty() {
                    continue;
                }
                let mut children = Vec::new();
                let mut seen_labels = HashSet::new();
                let mut positional_index = 0_u8;
                let mut index = 1;
                while index < items.len() {
                    if let Some(label) = items[index]
                        .as_symbol()
                        .and_then(|symbol| symbol.strip_prefix(':'))
                    {
                        let keyword = &items[index];
                        let Some(value) = items.get(index + 1) else {
                            diagnostics.push(
                                source_error(
                                    "missing-field-value",
                                    keyword.range.clone(),
                                    format!("field `:{label}` requires a value"),
                                )
                                .diagnostic,
                            );
                            if diagnostics.len() == MAX_RQLP_SOURCE_DIAGNOSTICS {
                                return diagnostics;
                            }
                            break;
                        };
                        let descriptor = records
                            .iter()
                            .find_map(|record| lookup_field(*record, label));
                        if descriptor.is_none() {
                            diagnostics.push(
                                source_error(
                                    "unknown-field",
                                    keyword.range.clone(),
                                    format!(
                                        "unknown field `:{label}` for `{}`",
                                        records[0].label()
                                    ),
                                )
                                .diagnostic,
                            );
                        } else if !seen_labels.insert(label) {
                            diagnostics.push(
                                source_error(
                                    "duplicate-field",
                                    keyword.range.clone(),
                                    format!("duplicate field `:{label}`"),
                                )
                                .diagnostic,
                            );
                        }
                        if diagnostics.len() == MAX_RQLP_SOURCE_DIAGNOSTICS {
                            return diagnostics;
                        }
                        if let Some(descriptor) = descriptor
                            && descriptor.value_shape != PolicyValueShape::RqlQuery
                        {
                            children.push(RecoveryTask {
                                expr: value,
                                collection_order: collection_order(descriptor.multiplicity),
                            });
                        }
                        index += 2;
                    } else {
                        let descriptor = records
                            .iter()
                            .find_map(|record| positional_field(*record, positional_index));
                        if let Some(descriptor) = descriptor
                            && descriptor.value_shape != PolicyValueShape::RqlQuery
                        {
                            children.push(RecoveryTask {
                                expr: &items[index],
                                collection_order: collection_order(descriptor.multiplicity),
                            });
                        }
                        positional_index = positional_index.saturating_add(1);
                        index += 1;
                    }
                }
                tasks.extend(children.into_iter().rev());
            }
            ExprKind::String(_) | ExprKind::Symbol(_) | ExprKind::Number(_) => {}
        }
    }
    diagnostics
}

fn collection_order(multiplicity: ValueMultiplicity) -> Option<CollectionOrder> {
    match multiplicity {
        ValueMultiplicity::Scalar => None,
        ValueMultiplicity::Vector { order, .. } => Some(order),
    }
}

fn recovery_scalar_key(expr: &Expr) -> Option<String> {
    match &expr.kind {
        ExprKind::String(value) => Some(format!("string:{value}")),
        ExprKind::Symbol(value) => Some(format!("string:{value}")),
        ExprKind::Number(value) => Some(format!("number:{value}")),
        ExprKind::List(_) | ExprKind::Vector(_) => None,
    }
}

fn help_in_expr(expr: &Expr, byte_offset: usize) -> Option<PolicySourceHelp> {
    if !(expr.range.start <= byte_offset && byte_offset < expr.range.end) {
        return None;
    }
    // A vector is an ordered collection of values, not a record: it has no
    // head symbol and no keyword fields of its own. Descend into its elements
    // the way `completion_in_expr` does, or every record authored inside one
    // -- every `:asserts` entry, every taint source and sink -- would be
    // invisible to hover (#2647).
    if let ExprKind::Vector(items) = &expr.kind {
        return items
            .iter()
            .find_map(|item| help_in_expr(item, byte_offset));
    }
    let items = expr.as_list()?;
    let head = items.first()?.as_symbol()?;
    let records = records_from_label(head).collect::<Vec<_>>();
    if records.len() == 1 && items[0].range.contains(&byte_offset) {
        let record = records[0];
        return Some(PolicySourceHelp {
            range: items[0].range.clone(),
            signature: record.signature().to_string(),
            description: help_description(record.description(), record, items),
        });
    }
    let mut index = 1;
    let mut positional_index = 0_u8;
    while index < items.len() {
        let item = &items[index];
        let label = item.as_symbol().and_then(|symbol| symbol.strip_prefix(':'));
        if let Some(label) = label {
            if item.range.contains(&byte_offset) {
                let descriptor = records
                    .iter()
                    .find_map(|record| lookup_field(*record, label));
                if let Some(descriptor) = descriptor {
                    let description = if label == "schema-version" && records.len() == 1 {
                        help_description(descriptor.description, records[0], items)
                    } else {
                        descriptor.description.to_string()
                    };
                    return Some(PolicySourceHelp {
                        range: item.range.clone(),
                        signature: descriptor.signature.to_string(),
                        description,
                    });
                }
            }
            if let Some(value) = items.get(index + 1) {
                if value.range.contains(&byte_offset)
                    && let Some(descriptor) = records
                        .iter()
                        .find_map(|record| lookup_field(*record, label))
                    && let Some(help) = help_for_atom_value(value, descriptor)
                {
                    return Some(help);
                }
                if let Some(help) = help_in_expr(value, byte_offset) {
                    return Some(help);
                }
            }
            index += 2;
        } else {
            if item.range.contains(&byte_offset)
                && let Some(descriptor) = records.iter().find_map(|record| {
                    positional_field(*record, positional_index)
                        .or_else(|| variadic_positional_field(*record))
                })
                && let Some(help) = help_for_atom_value(item, descriptor)
            {
                return Some(help);
            }
            positional_index = positional_index.saturating_add(1);
            if let Some(help) = help_in_expr(item, byte_offset) {
                return Some(help);
            }
            index += 1;
        }
    }
    None
}

fn help_for_atom_value(
    value: &Expr,
    descriptor: &super::schema::PolicyFieldDescriptor,
) -> Option<PolicySourceHelp> {
    let domain = descriptor.value_shape.atom_domain()?;
    let spelling = value.as_symbol()?;
    let atom = lookup_atom(domain, spelling)?;
    Some(PolicySourceHelp {
        range: value.range.clone(),
        signature: spelling.to_owned(),
        description: atom.description.to_owned(),
    })
}

fn help_description(base_description: &str, record: PolicyRecord, items: &[Expr]) -> String {
    let Some(status) = schema_status(record, items) else {
        return base_description.to_string();
    };
    format!("{base_description}\n\n{status}")
}

// Complete editor documents use the same typed inference as activation.
// Partial documents retain the ordinary minimum-version suggestion.
fn editor_policy_schema_version(items: &[Expr]) -> Option<SchemaVersionResolution> {
    let expr = Expr {
        kind: ExprKind::List(items.to_vec()),
        range: items.first()?.range.start..items.last()?.range.end,
    };
    Decoder::new(PolicySourceIdentity::new("editor"))
        .decode_document(&expr)
        .ok()
        .map(|document| document.schema_resolution())
        .or_else(|| resolve_policy_schema_version(None).ok())
}

fn schema_status(record: PolicyRecord, items: &[Expr]) -> Option<String> {
    let authored = authored_schema_version(items);
    match record {
        PolicyRecord::Policy | PolicyRecord::Endpoint => {
            let kind = if record == PolicyRecord::Policy {
                "policy"
            } else {
                "endpoint"
            };
            Some(match authored {
                AuthoredSchemaVersion::Omitted => {
                    let resolution = editor_policy_schema_version(items)?;
                    format!(
                        "Policy schema: `:schema-version` is omitted, so this {kind} document resolves to the lowest compatible policy schema admitting its constructs (currently `{}`). Add `:schema-version {}` to pin it exactly.",
                        resolution.version, resolution.version
                    )
                }
                AuthoredSchemaVersion::Explicit(Some(version)) => {
                    if resolve_policy_schema_version(Some(version)).is_ok() {
                        format!(
                            "Policy schema: this {kind} document explicitly pins policy schema version `{version}`."
                        )
                    } else {
                        format!(
                            "Policy schema: this {kind} document explicitly requests unsupported policy schema version `{version}`."
                        )
                    }
                }
                AuthoredSchemaVersion::Explicit(None) => format!(
                    "Policy schema: this {kind} document has an incomplete or invalid explicit schema-version pin."
                ),
            })
        }
        PolicyRecord::Rql => Some(match authored {
            AuthoredSchemaVersion::Omitted => {
                let resolution = resolve_rql_schema_version(None).ok()?;
                format!(
                    "Selector schema: this inline RQL selector omits `:schema-version`, so it resolves to the latest compatible RQL schema version (currently `{}`). Add `:schema-version {}` to pin it exactly.",
                    resolution.version, resolution.version
                )
            }
            AuthoredSchemaVersion::Explicit(Some(version)) => {
                if resolve_rql_schema_version(Some(version)).is_ok() {
                    format!(
                        "Selector schema: this inline RQL selector explicitly pins RQL schema version `{version}`."
                    )
                } else {
                    format!(
                        "Selector schema: this inline RQL selector explicitly requests unsupported RQL schema version `{version}`."
                    )
                }
            }
            AuthoredSchemaVersion::Explicit(None) => {
                "Selector schema: this inline RQL selector has an incomplete or invalid explicit schema-version pin."
                    .to_string()
            }
        }),
        PolicyRecord::RqlFile => Some(match authored {
            AuthoredSchemaVersion::Omitted => {
                let resolution = resolve_rql_schema_version(None).ok()?;
                format!(
                    "Selector schema: this `rql-file` reference is resolved by the workspace loader, not by source-only validation. With no wrapper pin, an explicit version in the referenced `.rql` document wins; otherwise the latest compatible RQL schema version (currently `{}`) is used.",
                    resolution.version
                )
            }
            AuthoredSchemaVersion::Explicit(Some(version)) => {
                let support = if resolve_rql_schema_version(Some(version)).is_ok() {
                    ""
                } else {
                    " unsupported"
                };
                format!(
                    "Selector schema: this `rql-file` wrapper explicitly constrains deferred resolution to{support} RQL schema version `{version}`; a referenced document pin must agree. The source-only editor does not read the referenced file."
                )
            }
            AuthoredSchemaVersion::Explicit(None) => {
                "Selector schema: this `rql-file` wrapper has an incomplete or invalid explicit schema-version constraint. The source-only editor does not read the referenced file."
                    .to_string()
            }
        }),
        _ => None,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AuthoredSchemaVersion {
    Omitted,
    Explicit(Option<u32>),
}

fn authored_schema_version(items: &[Expr]) -> AuthoredSchemaVersion {
    let mut index = 1;
    while index < items.len() {
        if items[index].as_symbol() == Some(":schema-version") {
            let version = items
                .get(index + 1)
                .and_then(Expr::as_number)
                .and_then(|value| u32::try_from(value).ok());
            return AuthoredSchemaVersion::Explicit(version);
        }
        index += if items[index]
            .as_symbol()
            .is_some_and(|symbol| symbol.starts_with(':'))
        {
            2
        } else {
            1
        };
    }
    AuthoredSchemaVersion::Omitted
}

fn completion_in_expr(expr: &Expr, byte_offset: usize) -> Option<PolicySourceCompletion> {
    if byte_offset < expr.range.start || byte_offset > expr.range.end {
        return None;
    }
    match &expr.kind {
        ExprKind::Vector(items) => items
            .iter()
            .find(|item| item.range.start <= byte_offset && byte_offset <= item.range.end)
            .and_then(|item| completion_in_expr(item, byte_offset)),
        ExprKind::List(items) => {
            let head = items.first()?;
            if head.range.start <= byte_offset && byte_offset <= head.range.end {
                return None;
            }
            for item in &items[1..] {
                if item.range.start <= byte_offset && byte_offset <= item.range.end {
                    if matches!(item.kind, ExprKind::List(_) | ExprKind::Vector(_)) {
                        return completion_in_expr(item, byte_offset);
                    }
                    let partial = item.as_symbol()?;
                    if !partial.starts_with(':') {
                        return None;
                    }
                    let record = single_record_for_head(head)?;
                    return keyword_completion(record, items, partial, item.range.clone());
                }
            }
            let record = single_record_for_head(head)?;
            keyword_completion(record, items, ":", byte_offset..byte_offset)
        }
        ExprKind::String(_) | ExprKind::Symbol(_) | ExprKind::Number(_) => None,
    }
}

fn single_record_for_head(head: &Expr) -> Option<PolicyRecord> {
    let mut records = records_from_label(head.as_symbol()?);
    let record = records.next()?;
    records.next().is_none().then_some(record)
}

fn schema_version_completion(
    record: PolicyRecord,
    items: &[Expr],
    range: Range<usize>,
) -> Option<PolicySourceCompletion> {
    if authored_schema_version(items) != AuthoredSchemaVersion::Omitted {
        return None;
    }
    let descriptor = lookup_field(record, "schema-version")?;
    let version = match record {
        PolicyRecord::Policy | PolicyRecord::Endpoint => {
            editor_policy_schema_version(items)?.version
        }
        PolicyRecord::Rql | PolicyRecord::RqlFile => resolve_rql_schema_version(None).ok()?.version,
        _ => return None,
    };
    Some(PolicySourceCompletion {
        range,
        label: ":schema-version",
        new_text: format!(":schema-version {version}"),
        signature: descriptor.signature,
        description: help_description(descriptor.description, record, items),
    })
}

fn keyword_completion(
    record: PolicyRecord,
    items: &[Expr],
    partial: &str,
    range: Range<usize>,
) -> Option<PolicySourceCompletion> {
    let present = |label: &str| items.iter().any(|item| item.as_symbol() == Some(label));
    let matching = super::schema::fields_for_record(record)
        .filter(|field| {
            matches!(
                field.field,
                PolicyField::PolicySchemaVersion
                    | PolicyField::EndpointSchemaVersion
                    | PolicyField::RqlSchemaVersion
                    | PolicyField::RqlFileSchemaVersion
                    | PolicyField::AnalysisLanguages
                    | PolicyField::AnalysisWhereGlobs
                    | PolicyField::AnalysisRqlSchemaVersion
            )
        })
        .filter_map(|field| {
            let keyword = field.signature.split_whitespace().next()?;
            (keyword.starts_with(partial) && !present(keyword)).then_some((keyword, field))
        })
        .collect::<Vec<_>>();
    let [(label, descriptor)] = matching.as_slice() else {
        return None;
    };
    let completion = |label: &'static str, new_text: String, range: Range<usize>| {
        Some(PolicySourceCompletion {
            range,
            label,
            new_text,
            signature: descriptor.signature,
            description: help_description(descriptor.description, record, items),
        })
    };
    match *label {
        ":schema-version" => schema_version_completion(record, items, range),
        ":languages" => completion(":languages", ":languages []".to_string(), range),
        ":where" => completion(":where", ":where []".to_string(), range),
        ":rql-schema-version" => {
            let version = resolve_rql_schema_version(None).ok()?.version;
            completion(
                ":rql-schema-version",
                format!(":rql-schema-version {version}"),
                range,
            )
        }
        _ => None,
    }
}

pub(crate) fn required_policy_schema_for_selector(
    query: &brokk_bifrost_rql_api::query::CodeQuery,
) -> u32 {
    let mut required = if query.uses_row_envelope_path_fields() {
        super::schema::CODE_ROW_PATH_SCHEMA_VERSION
    } else {
        1
    };
    let mut pending = vec![&query.plan];
    while let Some(plan) = pending.pop() {
        // Validation admits no other file-fact rows as the code input.
        if matches!(
            &plan.source,
            brokk_bifrost_rql_api::query::CodeQueryPlanSource::RequireBoth(requirement)
                if requirement.code.source.uses_only_file_facts()
        ) {
            return super::schema::REQUIRE_BOTH_DEPENDENCY_SCHEMA_VERSION;
        }
        if plan.steps.iter().any(|step| {
            matches!(
                step,
                brokk_bifrost_rql_api::query::QueryStep::FileTargetOwnershipOf
            )
        }) {
            required = required.max(super::schema::FILE_TARGET_OWNERSHIP_SCHEMA_VERSION);
        }
        if plan.steps.iter().any(|step| {
            matches!(step, brokk_bifrost_rql_api::query::QueryStep::ResolvedValue(filter) if filter.access.is_some())
        }) {
            required = required.max(5);
        }
        pending.extend(plan.source.child_plans());
    }
    required
}

pub(crate) fn selector_schema_feature(version: u32) -> (&'static str, &'static str) {
    if version >= super::schema::REQUIRE_BOTH_DEPENDENCY_SCHEMA_VERSION {
        (
            "require-both-dependency-schema-version",
            "require-both dependency evidence",
        )
    } else if version >= super::schema::FILE_TARGET_OWNERSHIP_SCHEMA_VERSION {
        (
            "file-target-ownership-schema-version",
            "file target ownership",
        )
    } else if version >= super::schema::CODE_ROW_PATH_SCHEMA_VERSION {
        ("code-row-path-schema-version", "code-row path")
    } else {
        (
            "resolved-value-access-schema-version",
            "resolved-value access",
        )
    }
}

fn relational_uses_code_row_path(plan: &RelationalAssertionPlan) -> bool {
    let is_path = |binding: &RowBindingName, name: &str| {
        plan.bindings
            .iter()
            .find(|item| item.name == *binding)
            .and_then(|item| {
                let RowBindingSource::Query(selector) = &item.source;
                let query = match selector {
                    PolicySelector::Inline { query, .. } => query,
                    PolicySelector::DeclarationSelection(reference) => &reference.shape,
                    PolicySelector::File { .. } => return None,
                };
                query.validate_relational_row_fields().ok()
            })
            .is_some_and(|(_, fields)| {
                fields
                    .iter()
                    .any(|(field_name, field)| field_name == name && field.row_envelope_path)
            })
    };
    let field = |reference: &RowFieldRef| is_path(&reference.binding, &reference.field);
    let predicate = |p: &RowPredicate| {
        field(&p.field) || matches!(&p.operand, RowPredicateOperand::Field(right) if field(right))
    };
    plan.joins.iter().any(|join| {
        join.on
            .iter()
            .any(|on| is_path(&join.left, &on.left_field) || is_path(&join.right, &on.right_field))
    }) || plan.groups.iter().any(|group| {
        group.by.iter().any(&field)
            || group.aggregates.iter().any(|agg| {
                agg.value.as_ref().is_some_and(field)
                    || agg
                        .sets
                        .as_ref()
                        .is_some_and(|(left, right)| field(left) || field(right))
                    || agg.sequences.as_ref().is_some_and(|s| {
                        field(&s.left.position)
                            || field(&s.left.value)
                            || field(&s.right.position)
                            || field(&s.right.value)
                    })
                    || agg.predicate.iter().any(&predicate)
            })
    })
}

fn policy_document_required_schema_version(document: &RqlpDocument) -> u32 {
    fn projected(port: &PolicyPort) -> bool {
        matches!(port, PolicyPort::ReturnValue { path: Some(_) })
    }

    fn taint_has_port(spec: &TaintPolicySpec, predicate: fn(&PolicyPort) -> bool) -> bool {
        let sources = spec
            .sources
            .entries
            .iter()
            .chain(
                spec.without_flow
                    .iter()
                    .flat_map(|filter| &filter.sources.entries),
            )
            .map(|entry| &entry.bind);
        let sanitizers = spec
            .sanitizers
            .entries
            .iter()
            .chain(
                spec.without_flow
                    .iter()
                    .flat_map(|filter| &filter.sanitizers.entries),
            )
            .filter_map(|entry| entry.kind.transfer_ports())
            .flat_map(|(input, output)| [input, output]);
        let transforms = spec
            .transforms
            .entries
            .iter()
            .chain(
                spec.without_flow
                    .iter()
                    .flat_map(|filter| &filter.transforms.entries),
            )
            .flat_map(|entry| [&entry.input, &entry.output]);
        let models = spec
            .external_models
            .entries
            .iter()
            .chain(
                spec.without_flow
                    .iter()
                    .flat_map(|filter| &filter.external_models.entries),
            )
            .flat_map(|entry| &entry.transfers)
            .flat_map(|transfer| [&transfer.from, &transfer.to]);
        let writes = spec.store_writes.iter().flat_map(|entry| {
            std::iter::once(&entry.input)
                .chain(entry.key.iter())
                .chain(entry.instance.iter())
        });
        let reads = spec.store_reads.iter().flat_map(|entry| {
            std::iter::once(&entry.output)
                .chain(entry.key.iter())
                .chain(entry.instance.iter())
        });
        sources
            .chain(
                spec.sinks
                    .entries
                    .iter()
                    .map(|entry| &entry.dangerous_operand),
            )
            .chain(sanitizers)
            .chain(
                spec.entry_points
                    .entries
                    .iter()
                    .filter_map(|entry| match &entry.binding {
                        TaintEntryPointBinding::ExecutionRoot => None,
                        TaintEntryPointBinding::ParameterSource { parameter, .. } => {
                            Some(parameter)
                        }
                    }),
            )
            .chain(transforms)
            .chain(models)
            .chain(writes)
            .chain(reads)
            .any(predicate)
    }

    let sink_has_field = |spec: &TaintPolicySpec| {
        spec.sinks
            .entries
            .iter()
            .any(|sink| matches!(sink.dangerous_operand, PolicyPort::FieldOf { .. }))
    };
    let has_field = match document {
        RqlpDocument::Policy { definition } => definition
            .analysis
            .taint_shaped_spec()
            .is_some_and(sink_has_field),
        RqlpDocument::EndpointSet { definition } => sink_has_field(&definition.spec),
        RqlpDocument::Endpoint { .. } | RqlpDocument::DeclarationSelection { .. } => false,
    };
    let has_projection = match document {
        RqlpDocument::Policy { definition } => definition
            .analysis
            .taint_shaped_spec()
            .is_some_and(|spec| taint_has_port(spec, projected)),
        RqlpDocument::Endpoint { definition } => matches!(
            definition.binding,
            PolicyEndpointBinding::ReturnValue { path: Some(_) }
        ),
        RqlpDocument::EndpointSet { definition } => taint_has_port(&definition.spec, projected),
        RqlpDocument::DeclarationSelection { .. } => false,
    };
    let assumes_guard_operand = |guards: &PolicyGuardConfiguration| {
        guards
            .barriers
            .iter()
            .any(|guard| guard.assume_operand.is_some())
    };
    let taint_assumes_guard_operand = |spec: &TaintPolicySpec| {
        assumes_guard_operand(&spec.guards)
            || spec
                .without_flow
                .iter()
                .any(|filter| assumes_guard_operand(&filter.guards))
    };
    let has_guard_operand_assumption = match document {
        RqlpDocument::Policy { definition } => match &definition.analysis {
            PolicyAnalysis::Match { spec } => assumes_guard_operand(&spec.guards),
            PolicyAnalysis::Taint { spec } | PolicyAnalysis::Flow { spec } => {
                taint_assumes_guard_operand(spec)
            }
            PolicyAnalysis::Typestate { .. } | PolicyAnalysis::Assertion { .. } => false,
        },
        RqlpDocument::EndpointSet { definition } => taint_assumes_guard_operand(&definition.spec),
        RqlpDocument::Endpoint { .. } | RqlpDocument::DeclarationSelection { .. } => false,
    };
    if has_guard_operand_assumption {
        super::schema::GUARD_OPERAND_ASSUMPTION_SCHEMA_VERSION
    } else if matches!(document, RqlpDocument::Policy { definition } if matches!(&definition.analysis, PolicyAnalysis::Assertion { spec } if spec.relational.as_ref().is_some_and(|plan| plan.assertions.iter().any(|assertion| assertion.declared_inconclusive.is_some()))))
    {
        8
    } else if has_field {
        super::schema::FIELD_PORT_SCHEMA_VERSION
    } else if matches!(document, RqlpDocument::Policy { definition } if definition.metadata.certainty_reason.is_some())
    {
        3
    } else if has_projection {
        super::schema::PROJECTED_RETURN_VALUE_SCHEMA_VERSION
    } else {
        1
    }
}

struct Decoder {
    schema_version: u32,
    selector_required_schema: u32,
    identity: PolicySourceIdentity,
    source_map: Vec<PolicySourceMapEntry>,
    unresolved_file_selectors: Vec<UnresolvedPolicySelectorReference>,
    selector_context: PolicySelectorContext,
    local_taint_entry_ids: HashSet<String>,
    classification_combination_refs: Vec<(FindingCombinationId, Range<usize>)>,
    classification_expectation_refs: Vec<(TypestateExpectationId, Range<usize>)>,
    combination_classification_ranges: Vec<Range<usize>>,
    selector_paths: HashSet<String>,
}

/// One decoded `(analysis ...)` record.
///
/// `:on-unknown` is authored inside the analysis record but applies to every
/// analysis kind, so it leaves the analysis decoder beside the kind-specific
/// model rather than being pushed into each kind's own spec.
struct DecodedAnalysis {
    analysis: PolicyAnalysis,
    on_unknown: OnUnknownSpec,
    completion_on_depth_bound_reached: bool,
}

impl Decoder {
    fn new(identity: PolicySourceIdentity) -> Self {
        Self {
            schema_version: super::schema::POLICY_SCHEMA_VERSION,
            selector_required_schema: 1,
            identity,
            source_map: Vec::new(),
            unresolved_file_selectors: Vec::new(),
            selector_context: PolicySelectorContext::default(),
            local_taint_entry_ids: HashSet::new(),
            classification_combination_refs: Vec::new(),
            classification_expectation_refs: Vec::new(),
            combination_classification_ranges: Vec::new(),
            selector_paths: HashSet::new(),
        }
    }

    fn decode_document(self, expr: &Expr) -> Result<ParsedRqlpDocument, PolicySourceError> {
        self.decode_document_with_context(expr, PolicySelectorContext::default())
    }

    fn decode_document_with_context(
        mut self,
        expr: &Expr,
        inherited_context: PolicySelectorContext,
    ) -> Result<ParsedRqlpDocument, PolicySourceError> {
        self.selector_context = inherited_context;
        let (mut document, mut schema_resolution) = match select_record(
            expr,
            &[
                PolicyRecord::Policy,
                PolicyRecord::Endpoint,
                PolicyRecord::EndpointSetDocument,
                PolicyRecord::DeclarationSelectionDocument,
            ],
            "top-level RQLP document",
        )? {
            PolicyRecord::Policy => {
                let definition = self.decode_policy(expr)?;
                let schema = definition.schema_version;
                (
                    RqlpDocument::Policy {
                        definition: Box::new(definition),
                    },
                    schema,
                )
            }
            PolicyRecord::Endpoint => {
                let definition = self.decode_endpoint(expr)?;
                let schema = definition.schema_version;
                (
                    RqlpDocument::Endpoint {
                        definition: Box::new(definition),
                    },
                    schema,
                )
            }
            PolicyRecord::EndpointSetDocument => {
                let definition = self.decode_endpoint_set_document(expr)?;
                let schema = definition.schema_version;
                (
                    RqlpDocument::EndpointSet {
                        definition: Box::new(definition),
                    },
                    schema,
                )
            }
            PolicyRecord::DeclarationSelectionDocument => {
                let definition = self.decode_declaration_selection_document(expr)?;
                let schema = definition.schema_version;
                (
                    RqlpDocument::DeclarationSelection {
                        definition: Box::new(definition),
                    },
                    schema,
                )
            }
            record => unreachable!("document selector returned {record:?}"),
        };
        let relational_path = matches!(&document, RqlpDocument::Policy { definition } if matches!(&definition.analysis, PolicyAnalysis::Assertion { spec } if spec.relational.as_ref().is_some_and(relational_uses_code_row_path)));
        if relational_path {
            let required = super::schema::CODE_ROW_PATH_SCHEMA_VERSION;
            if schema_resolution.origin == SchemaVersionOrigin::Explicit
                && schema_resolution.version < required
            {
                return Err(source_error(
                    "code-row-path-schema-version",
                    expr.range.clone(),
                    format!(
                        "code-row path requires policy schema {required} or newer; document is pinned to {}",
                        schema_resolution.version
                    ),
                ));
            }
            self.selector_required_schema = self.selector_required_schema.max(required);
        }
        let guard_operand_schema = super::schema::GUARD_OPERAND_ASSUMPTION_SCHEMA_VERSION;
        if policy_document_required_schema_version(&document) >= guard_operand_schema
            && schema_resolution.origin == SchemaVersionOrigin::Explicit
            && schema_resolution.version < guard_operand_schema
        {
            return Err(source_error(
                "guard-operand-assumption-schema-version",
                expr.range.clone(),
                format!(
                    "assume-operand requires policy schema {guard_operand_schema} or newer; document is pinned to {}",
                    schema_resolution.version
                ),
            ));
        }
        if policy_document_required_schema_version(&document) >= 8
            && schema_resolution.origin == SchemaVersionOrigin::Explicit
            && schema_resolution.version < 8
        {
            return Err(source_error(
                "on-violation-schema-version",
                expr.range.clone(),
                "on-violation inconclusive requires policy schema 8 or newer",
            ));
        }
        if schema_resolution.origin == SchemaVersionOrigin::ImplicitCompatible {
            // Infer only from decoded constructs, so an additive syntax
            // version cannot rotate identities for untouched policies.
            schema_resolution = infer_policy_schema_version(
                policy_document_required_schema_version(&document)
                    .max(self.selector_required_schema),
            )
            .expect("the decoded policy vocabulary has a compatible schema");
            match &mut document {
                RqlpDocument::Policy { definition } => {
                    definition.schema_version = schema_resolution
                }
                RqlpDocument::Endpoint { definition } => {
                    definition.schema_version = schema_resolution
                }
                RqlpDocument::EndpointSet { definition } => {
                    definition.schema_version = schema_resolution
                }
                RqlpDocument::DeclarationSelection { definition } => {
                    definition.schema_version = schema_resolution
                }
            }
        }
        self.source_map
            .sort_by(|left, right| left.path.cmp(&right.path));
        Ok(ParsedRqlpDocument {
            identity: self.identity,
            document,
            schema_resolution,
            source_map: self.source_map,
            unresolved_file_selectors: self.unresolved_file_selectors,
            selector_context: self.selector_context,
        })
    }

    fn map(&mut self, path: impl Into<String>, expr: &Expr) {
        self.source_map.push(PolicySourceMapEntry {
            path: path.into(),
            range: expr.range.clone(),
        });
    }

    /// Records a declared selector path so evidence references can name it.
    ///
    /// The insert stays outside the assertion: `debug_assert!` does not
    /// evaluate its argument when debug assertions are off (#7404).
    fn declare_selector_path(&mut self, path: &str) {
        let inserted = self.selector_paths.insert(path.to_owned());
        debug_assert!(inserted, "selector path {path} is declared twice");
    }

    fn decode_policy(&mut self, expr: &Expr) -> Result<PolicyDefinition, PolicySourceError> {
        let version_expr = raw_keyword_value(expr, "schema-version")?;
        let authored_version = version_expr
            .map(|value| expect_u32(value, "policy schema version", false))
            .transpose()?;
        let schema_version = decode_policy_schema_version(authored_version).map_err(|error| {
            source_error(
                "unsupported-policy-schema-version",
                version_expr.map_or_else(|| expr.range.clone(), |value| value.range.clone()),
                error.to_string(),
            )
        })?;
        self.schema_version = schema_version.version;
        // Top-level policy fields are common to all variants. A concrete
        // analysis context is still supplied so the applicability registry is
        // exercised consistently by RecordCursor.
        let fields = RecordCursor::parse(
            expr,
            PolicyRecord::Policy,
            DecodeContext::policy(PolicyAnalysisKind::Match),
        )?;
        self.map(
            "/schema_version",
            fields.get("schema-version").unwrap_or(expr),
        );

        let DecodedAnalysis {
            analysis,
            on_unknown,
            completion_on_depth_bound_reached,
        } = self.decode_analysis(fields.required("analysis"), "/analysis")?;
        let analysis_kind = analysis.analysis_type();
        let message = self.decode_message(fields.required("message"), analysis_kind)?;
        let severity = self.decode_severity(fields.required("severity"))?;
        let proven_subset_reason = fields
            .get("coverage")
            .map(|value| {
                if !matches!(
                    analysis,
                    PolicyAnalysis::Match { .. } | PolicyAnalysis::Taint { .. }
                ) {
                    return Err(source_error(
                        "unsupported-policy-coverage",
                        value.range.clone(),
                        "proven-subset coverage is supported only for match and taint analyses",
                    ));
                }
                let coverage = RecordCursor::parse(
                    value,
                    PolicyRecord::ProvenSubset,
                    DecodeContext::policy(PolicyAnalysisKind::Match),
                )?;
                let reason = coverage.required("reason");
                let text = expect_string(reason, "proven-subset reason", MAX_DISPLAY_TEXT_BYTES)?;
                if text.trim().is_empty() {
                    return Err(source_error(
                        "empty-proven-subset-reason",
                        reason.range.clone(),
                        "proven-subset reason must not be empty",
                    ));
                }
                self.map("/coverage/reason", reason);
                Ok(text)
            })
            .transpose()?;
        let certainty_reason = fields
            .get("certainty")
            .map(|value| {
                if self.schema_version < 3 {
                    return Err(source_error(
                        "certainty-schema-version",
                        value.range.clone(),
                        "policy certainty requires schema 3 or newer",
                    ));
                }
                let certainty = RecordCursor::parse(
                    value,
                    PolicyRecord::Possible,
                    DecodeContext::policy(PolicyAnalysisKind::Match),
                )?;
                let reason = certainty.required("reason");
                let text = expect_string(
                    reason,
                    "certainty reason",
                    brokk_bifrost_policy_api::MAX_DECLARED_CERTAINTY_REASON_BYTES,
                )?;
                if text.trim().is_empty() {
                    return Err(source_error(
                        "empty-certainty-reason",
                        reason.range.clone(),
                        "certainty reason must not be blank",
                    ));
                }
                self.map("/certainty/reason", reason);
                Ok(text)
            })
            .transpose()?;
        let metadata = PolicyMetadata {
            id: parse_identifier(fields.required("id"), "policy ID")?,
            name: expect_string(fields.required("name"), "policy name", MAX_HUMAN_NAME_BYTES)?,
            message,
            severity,
            description: fields
                .get("description")
                .map(|value| expect_string(value, "policy description", MAX_DISPLAY_TEXT_BYTES))
                .transpose()?,
            help_uri: fields.get("help-uri").map(decode_help_uri).transpose()?,
            proven_subset_reason,
            certainty_reason,
            tags: fields
                .get("tags")
                .map(|value| decode_string_set(value, "policy tags", 0, MAX_STRING_VECTOR_ENTRIES))
                .transpose()?
                .unwrap_or_default(),
        };
        self.map("/id", fields.required("id"));
        self.map("/name", fields.required("name"));
        self.map("/message", fields.required("message"));
        self.map("/severity", fields.required("severity"));

        let classification = fields
            .get("classification")
            .map(|value| self.decode_classification(value, analysis_kind, "/classification"))
            .transpose()?;
        if classification.is_none()
            && let Some(range) = self.combination_classification_ranges.first()
        {
            return Err(source_error(
                "combination-classification-without-fallback",
                range.clone(),
                "finding-combination add-classifications requires a top-level classification fallback",
            ));
        }
        self.validate_classification_references(&analysis)?;
        let report = fields
            .get("report")
            .map(|value| self.decode_report(value))
            .transpose()?
            .unwrap_or_default();

        if matches!(metadata.severity, PolicySeveritySpec::Cvss { .. })
            && classification
                .as_ref()
                .and_then(|value| value.cvss.as_ref())
                .is_none()
        {
            return Err(source_error(
                "cvss-severity-without-cvss",
                fields.required("severity").range.clone(),
                "cvss-severity requires a classification with a CVSS policy",
            ));
        }
        // CVSS is a vulnerability-severity model whose typed evidence is taint
        // source scenarios. A flow policy has none -- it states a correctness
        // invariant, not a vulnerability -- so authoring CVSS on one is
        // rejected here rather than silently scored from synthetic evidence.
        if matches!(analysis, PolicyAnalysis::Flow { .. })
            && let Some(classification) = classification.as_ref()
            && classification.cvss.is_some()
        {
            return Err(source_error(
                "cvss-not-allowed-for-flow",
                fields.required("analysis").range.clone(),
                "a flow analysis carries no CVSS evidence; remove the classification's :cvss policy",
            ));
        }

        Ok(PolicyDefinition {
            schema_version,
            metadata,
            analysis,
            on_unknown,
            completion_on_depth_bound_reached,
            classification,
            report,
        })
    }

    fn register_local_taint_entry<T: AsRef<str>>(
        &mut self,
        id: &T,
        id_expr: &Expr,
    ) -> Result<(), PolicySourceError> {
        if !self.local_taint_entry_ids.insert(id.as_ref().to_string()) {
            return Err(source_error(
                "duplicate-entry-id",
                id_expr.range.clone(),
                format!(
                    "duplicate policy-local taint entry ID `{}`; IDs are shared across source, sink, sanitizer, barrier, entry-point, transform, external-model, and store sets",
                    id.as_ref()
                ),
            ));
        }
        Ok(())
    }

    fn validate_classification_references(
        &self,
        analysis: &PolicyAnalysis,
    ) -> Result<(), PolicySourceError> {
        if let PolicyAnalysis::Taint { spec } = analysis {
            let known = spec
                .finding_combinations
                .iter()
                .map(|combination| combination.id.as_str())
                .collect::<HashSet<_>>();
            if let Some((id, range)) = self
                .classification_combination_refs
                .iter()
                .find(|(id, _)| !known.contains(id.as_str()))
            {
                return Err(source_error(
                    "unknown-finding-combination",
                    range.clone(),
                    format!("classification references undeclared finding combination `{id}`"),
                ));
            }
        }
        if let PolicyAnalysis::Typestate { spec } = analysis {
            let known = spec
                .automaton
                .terminal_expectations
                .iter()
                .map(|expectation| expectation.id.as_str())
                .collect::<HashSet<_>>();
            if let Some((id, range)) = self
                .classification_expectation_refs
                .iter()
                .find(|(id, _)| !known.contains(id.as_str()))
            {
                return Err(source_error(
                    "unknown-typestate-expectation",
                    range.clone(),
                    format!("classification references undeclared terminal expectation `{id}`"),
                ));
            }
        }
        Ok(())
    }

    fn decode_endpoint(
        &mut self,
        expr: &Expr,
    ) -> Result<MatchEndpointDefinition, PolicySourceError> {
        let version_expr = raw_keyword_value(expr, "schema-version")?;
        let authored_version = version_expr
            .map(|value| expect_u32(value, "endpoint schema version", false))
            .transpose()?;
        let schema_version = decode_policy_schema_version(authored_version).map_err(|error| {
            source_error(
                "unsupported-policy-schema-version",
                version_expr.map_or_else(|| expr.range.clone(), |value| value.range.clone()),
                error.to_string(),
            )
        })?;
        self.schema_version = schema_version.version;
        let fields = RecordCursor::parse(expr, PolicyRecord::Endpoint, DecodeContext::ENDPOINT)?;
        let role = decode_endpoint_role(fields.required("role"))?;
        let taint = fields
            .get("taint")
            .map(|value| self.decode_endpoint_taint(value, role))
            .transpose()?;
        let selector = self.decode_selector(
            fields.required("selector"),
            DecodeContext::ENDPOINT,
            "/endpoint/selector",
        )?;
        let id: EndpointId = parse_identifier(fields.required("id"), "endpoint ID")?;
        let supersedes = fields
            .get("supersedes")
            .map(|value| {
                decode_spanned_id_set::<EndpointId>(value, "superseded endpoint IDs", 0, 64)
            })
            .transpose()?
            .unwrap_or_default();
        if let Some(candidate) = supersedes.iter().find(|candidate| candidate.value == id) {
            return Err(source_error(
                "self-supersedes",
                candidate.range.clone(),
                format!("endpoint `{id}` cannot supersede itself"),
            ));
        }
        let definition = MatchEndpointDefinition {
            schema_version,
            id,
            name: expect_string(
                fields.required("name"),
                "endpoint name",
                MAX_HUMAN_NAME_BYTES,
            )?,
            display_name: expect_string(
                fields.required("display-name"),
                "endpoint display name",
                MAX_DISPLAY_TEXT_BYTES,
            )?,
            description: fields
                .get("description")
                .map(|value| expect_string(value, "endpoint description", MAX_DISPLAY_TEXT_BYTES))
                .transpose()?,
            help_uri: fields.get("help-uri").map(decode_help_uri).transpose()?,
            role,
            categories: decode_id_set(fields.required("categories"), "endpoint categories", 1, 64)?,
            selector,
            binding: self.decode_endpoint_binding(fields.required("binding"))?,
            taint,
            supersedes: supersedes
                .into_iter()
                .map(|candidate| candidate.value)
                .collect(),
        };
        self.map(
            "/schema_version",
            fields.get("schema-version").unwrap_or(expr),
        );
        self.map("/id", fields.required("id"));
        self.map("/endpoint/selector", fields.required("selector"));
        Ok(definition)
    }

    fn decode_endpoint_set_document(
        &mut self,
        expr: &Expr,
    ) -> Result<EndpointSetDocument, PolicySourceError> {
        let fields = RecordCursor::parse(
            expr,
            PolicyRecord::EndpointSetDocument,
            DecodeContext::ENDPOINT_SET,
        )?;
        let version_expr = fields.get("schema-version");
        let authored_version = version_expr
            .map(|value| expect_u32(value, "endpoint-set document schema version", false))
            .transpose()?;
        let schema_version = decode_policy_schema_version(authored_version).map_err(|error| {
            source_error(
                "unsupported-policy-schema-version",
                version_expr.map_or_else(|| expr.range.clone(), |value| value.range.clone()),
                error.to_string(),
            )
        })?;
        self.schema_version = schema_version.version;
        let kind = decode_endpoint_set_kind(fields.required("kind"))?;

        // Standalone documents inherit selector defaults from the importing
        // policy. Explicit document defaults replace the inherited value for
        // selectors authored in this document and its nested imports.
        let mut selector_context = self.selector_context.clone();
        if let Some(language) = fields.get("language") {
            let language = expect_token(language, "endpoint-set language")?;
            expand_language_labels(&[language]).map_err(|error| {
                source_error(
                    "invalid-language-label",
                    fields
                        .get("language")
                        .expect("language is present")
                        .range
                        .clone(),
                    format!("unknown analyzer language `{language}`: {error}"),
                )
            })?;
            selector_context.languages =
                vec![fields.get("language").expect("language is present").clone()];
        }
        if let Some(version) = fields.get("rql-schema-version") {
            let version = expect_u32(version, "RQL schema version", false)?;
            let version_range = fields
                .get("rql-schema-version")
                .expect("rql-schema-version is present")
                .range
                .clone();
            resolve_rql_schema_version(Some(version)).map_err(|error| {
                source_error(
                    "unsupported-rql-schema-version",
                    version_range.clone(),
                    error.to_string(),
                )
            })?;
            selector_context.schema_version = Some((version, version_range));
        }
        self.selector_context = selector_context;
        let path = "/set";
        let set = fields.required("set");
        let spec = match kind {
            EndpointSetKind::Sources => TaintPolicySpec {
                mode: MayMode::May,
                call_modeling: CallModelingSpec::default(),
                sources: self.decode_source_set(set, path)?,
                ..empty_taint_policy_spec()
            },
            EndpointSetKind::Sinks => TaintPolicySpec {
                mode: MayMode::May,
                call_modeling: CallModelingSpec::default(),
                sinks: self.decode_sink_set(set, path)?,
                ..empty_taint_policy_spec()
            },
            EndpointSetKind::Barriers => TaintPolicySpec {
                barriers: self.decode_barrier_set(set, path)?,
                ..empty_taint_policy_spec()
            },
            EndpointSetKind::Sanitizers => TaintPolicySpec {
                mode: MayMode::May,
                call_modeling: CallModelingSpec::default(),
                sanitizers: self.decode_sanitizer_set(set, path)?,
                ..empty_taint_policy_spec()
            },
            EndpointSetKind::EntryPoints => TaintPolicySpec {
                mode: MayMode::May,
                call_modeling: CallModelingSpec::default(),
                entry_points: self.decode_entry_point_set(set, path)?,
                ..empty_taint_policy_spec()
            },
            EndpointSetKind::Transforms => TaintPolicySpec {
                mode: MayMode::May,
                call_modeling: CallModelingSpec::default(),
                transforms: self.decode_transform_set(set, path)?,
                ..empty_taint_policy_spec()
            },
            EndpointSetKind::FlowTransforms => TaintPolicySpec {
                mode: MayMode::May,
                call_modeling: CallModelingSpec::default(),
                transforms: self.decode_flow_transform_set(set, path)?,
                ..empty_taint_policy_spec()
            },
            EndpointSetKind::ExternalModels => TaintPolicySpec {
                mode: MayMode::May,
                call_modeling: CallModelingSpec::default(),
                external_models: self.decode_external_model_set(set, path)?,
                ..empty_taint_policy_spec()
            },
            EndpointSetKind::Stores => {
                let stores = self.decode_store_set(set, path)?;
                TaintPolicySpec {
                    mode: MayMode::May,
                    call_modeling: CallModelingSpec::default(),
                    store_writes: stores.writes,
                    store_reads: stores.reads,
                    store_include_files: stores.include_files,
                    ..empty_taint_policy_spec()
                }
            }
            EndpointSetKind::Origins => TaintPolicySpec {
                mode: MayMode::May,
                call_modeling: CallModelingSpec::default(),
                sources: self.decode_flow_origin_set(set, path)?,
                ..empty_taint_policy_spec()
            },
            EndpointSetKind::Observations => TaintPolicySpec {
                mode: MayMode::May,
                call_modeling: CallModelingSpec::default(),
                sinks: self.decode_flow_observation_set(set, path)?,
                ..empty_taint_policy_spec()
            },
            EndpointSetKind::Kills => TaintPolicySpec {
                mode: MayMode::May,
                call_modeling: CallModelingSpec::default(),
                sanitizers: self.decode_flow_kill_set(set, path)?,
                ..empty_taint_policy_spec()
            },
        };
        self.map("/schema_version", version_expr.unwrap_or(expr));
        self.map("/kind", fields.required("kind"));
        self.map("/set", set);
        Ok(EndpointSetDocument {
            schema_version,
            kind,
            spec,
        })
    }

    /// Decode `(declaration-selection-document ...)` (#5931).
    ///
    /// The document is reviewed host configuration that a released policy
    /// imports, so it admits only exact declaration selectors: inline
    /// `enclosing-decl` over one function, method, or class with an exact
    /// name, optionally inside one exactly named owner. Nothing is inferred
    /// from a file, a comment, a name pattern, or an annotation, and a nested
    /// file reference would resolve against the scanned checkout, so it is
    /// rejected rather than followed.
    fn decode_declaration_selection_document(
        &mut self,
        expr: &Expr,
    ) -> Result<DeclarationSelectionDocument, PolicySourceError> {
        let context = DecodeContext::DECLARATION_SELECTION;
        let fields =
            RecordCursor::parse(expr, PolicyRecord::DeclarationSelectionDocument, context)?;
        let version_expr = fields.get("schema-version");
        let authored_version = version_expr
            .map(|value| {
                expect_u32(
                    value,
                    "declaration-selection document schema version",
                    false,
                )
            })
            .transpose()?;
        let schema_version = decode_policy_schema_version(authored_version).map_err(|error| {
            source_error(
                "unsupported-policy-schema-version",
                version_expr.map_or_else(|| expr.range.clone(), |value| value.range.clone()),
                error.to_string(),
            )
        })?;
        self.schema_version = schema_version.version;
        let language_expr = fields.required("language");
        let language = decode_declaration_selection_language(language_expr)?;
        let mut selector_context = PolicySelectorContext {
            languages: vec![language_expr.clone()],
            ..PolicySelectorContext::default()
        };
        if let Some(version_expr) = fields.get("rql-schema-version") {
            let version = expect_u32(version_expr, "RQL schema version", false)?;
            resolve_rql_schema_version(Some(version)).map_err(|error| {
                source_error(
                    "unsupported-rql-schema-version",
                    version_expr.range.clone(),
                    error.to_string(),
                )
            })?;
            selector_context.schema_version = Some((version, version_expr.range.clone()));
        }
        self.selector_context = selector_context;
        let entries_expr = fields.required("declarations");
        let entries = expect_vector(
            entries_expr,
            "declaration selectors",
            0,
            brokk_bifrost_rql_api::query::MAX_QUERY_BRANCHES,
        )?;
        if entries.is_empty() {
            return Err(source_error(
                "declaration-selection-empty",
                entries_expr.range.clone(),
                "no protected declarations configured: the declaration selection is empty",
            ));
        }
        let mut declarations = Vec::with_capacity(entries.len());
        for (index, entry) in entries.iter().enumerate() {
            if records_from_label(list_head(entry)?).any(|record| {
                matches!(
                    record,
                    PolicyRecord::RqlFile
                        | PolicyRecord::DeclarationSelectionFile
                        | PolicyRecord::EndpointSetFile
                )
            }) {
                return Err(source_error(
                    "declaration-selection-nested-import",
                    entry.range.clone(),
                    "a declaration selection holds inline selectors only; a nested file reference would resolve against the scanned checkout",
                ));
            }
            let PolicySelector::Inline { schema, query, .. } =
                self.decode_selector(entry, context, &format!("/declarations/{index}"))?
            else {
                unreachable!("nested file references were rejected above");
            };
            validate_exact_declaration_selector(&query, language)
                .map_err(|(code, message)| source_error(code, entry.range.clone(), message))?;
            declarations.push((schema, query));
        }
        declarations
            .sort_by_cached_key(|(_, query)| query.to_canonical_query_plan_json().to_string());
        declarations.dedup_by(|(_, left), (_, right)| {
            left.to_canonical_query_plan_json() == right.to_canonical_query_plan_json()
        });
        self.map("/schema_version", version_expr.unwrap_or(expr));
        self.map("/language", language_expr);
        self.map("/declarations", entries_expr);
        Ok(DeclarationSelectionDocument {
            schema_version,
            language,
            declarations,
        })
    }

    /// Decode `(declaration-selection-file :path P :language L)` as a row
    /// binding source. The document is read at activation; the binding is
    /// typed now from the document contract's shape.
    fn decode_declaration_selection_file(
        &mut self,
        expr: &Expr,
        path: &str,
    ) -> Result<PolicySelector, PolicySourceError> {
        let fields = RecordCursor::parse(
            expr,
            PolicyRecord::DeclarationSelectionFile,
            DecodeContext::policy(PolicyAnalysisKind::Assertion),
        )?;
        if let Some(scope) = self
            .selector_context
            .languages
            .first()
            .or(self.selector_context.where_globs.first())
        {
            let mut diagnostic = source_error(
                "declaration-selection-scope-conflict",
                expr.range.clone(),
                "an imported declaration selection is scoped by its own :language; analysis :languages and :where do not apply to it",
            )
            .diagnostic;
            diagnostic.related.push(PolicySourceRelatedDiagnostic {
                source: self.identity.clone(),
                range: scope.range.clone(),
                message: "analysis selector scope".to_string(),
            });
            return Err(PolicySourceError { diagnostic });
        }
        let path_expr = fields.required("path");
        let raw_path = expect_string(
            path_expr,
            "declaration-selection document path",
            MAX_DISPLAY_TEXT_BYTES,
        )?;
        let workspace_path = WorkspaceRelativePath::new(&raw_path).map_err(|error| {
            source_error(
                "invalid-workspace-path",
                path_expr.range.clone(),
                error.to_string(),
            )
        })?;
        if !workspace_path.as_str().ends_with(".rqlp") {
            return Err(source_error(
                "invalid-declaration-selection-file-extension",
                path_expr.range.clone(),
                "declaration-selection-file path must end in `.rqlp`",
            ));
        }
        let language_expr = fields.required("language");
        let language = decode_declaration_selection_language(language_expr)?;
        let schema = match &self.selector_context.schema_version {
            Some((version, _)) => SchemaVersionResolution {
                version: *version,
                origin: SchemaVersionOrigin::Explicit,
            },
            None => resolve_rql_schema_version(None)
                .expect("the compiled-in RQL schema lineage has a compatible head"),
        };
        let shape_expr =
            parse_sexp_with_limits(DECLARATION_SELECTION_SHAPE, SexpParseLimits::default())
                .ok()
                .and_then(|parsed| parsed.expr)
                .expect("the declaration-selection shape parses");
        let shape = code_query_from_expr_with_scope(
            &shape_expr,
            schema,
            std::slice::from_ref(language_expr),
            &[],
        )
        .expect("the declaration-selection shape is a valid query in every language");
        self.map(format!("{path}/path"), path_expr);
        self.map(format!("{path}/language"), language_expr);
        self.declare_selector_path(path);
        Ok(PolicySelector::DeclarationSelection(
            DeclarationSelectionReference {
                path: workspace_path,
                language,
                output: DeclarationSelectionOutput::Declarations,
                shape,
                range: expr.range.clone(),
            },
        ))
    }

    /// Decode `(procedure-effects-of :binding NAME)`: the procedure effects
    /// of exactly the declarations an earlier binding selects. Deriving the
    /// effect input from that binding, rather than restating its selection,
    /// is what keeps the two from drifting apart.
    fn decode_procedure_effects_of(
        &mut self,
        expr: &Expr,
        earlier: &[RowBinding],
        path: &str,
    ) -> Result<PolicySelector, PolicySourceError> {
        let fields = RecordCursor::parse(
            expr,
            PolicyRecord::ProcedureEffectsOf,
            DecodeContext::policy(PolicyAnalysisKind::Assertion),
        )?;
        let binding_expr = fields.required("binding");
        let name: RowBindingName = parse_identifier(binding_expr, "row binding name")?;
        let binding = earlier
            .iter()
            .find(|binding| binding.name == name)
            .ok_or_else(|| {
                source_error(
                    "unknown-row-binding",
                    binding_expr.range.clone(),
                    format!(
                        "procedure-effects-of names `{name}`, which is not an earlier row binding"
                    ),
                )
            })?;
        let RowBindingSource::Query(selector) = &binding.source;
        let derived = match selector {
            PolicySelector::Inline {
                schema,
                query,
                resolved_locators,
            } => {
                let mut query = query.clone();
                query.plan.steps.push(QueryStep::ProcedureEffects);
                query.validate_row_fields().map_err(|error| {
                    source_error(
                        "invalid-procedure-effects-input",
                        binding_expr.range.clone(),
                        format!("binding `{name}` cannot feed procedure-effects: {error}"),
                    )
                })?;
                PolicySelector::Inline {
                    schema: *schema,
                    query,
                    resolved_locators: resolved_locators.clone(),
                }
            }
            PolicySelector::DeclarationSelection(reference)
                if reference.output == DeclarationSelectionOutput::Declarations =>
            {
                let mut reference = reference.clone();
                reference.output = DeclarationSelectionOutput::ProcedureEffects;
                reference.shape.plan.steps.push(QueryStep::ProcedureEffects);
                PolicySelector::DeclarationSelection(reference)
            }
            PolicySelector::DeclarationSelection(_) | PolicySelector::File { .. } => {
                return Err(source_error(
                    "invalid-procedure-effects-input",
                    binding_expr.range.clone(),
                    format!(
                        "procedure-effects-of needs a binding over an inline rql query or a declaration-selection-file; `{name}` is neither"
                    ),
                ));
            }
        };
        self.map(format!("{path}/binding"), binding_expr);
        self.declare_selector_path(path);
        Ok(derived)
    }

    fn decode_analysis(
        &mut self,
        expr: &Expr,
        path: &str,
    ) -> Result<DecodedAnalysis, PolicySourceError> {
        expect_record_head(expr, PolicyRecord::Analysis)?;
        let type_expr = raw_keyword_value(expr, "type")?.ok_or_else(|| {
            source_error(
                "missing-required-field",
                expr.range.clone(),
                "`analysis` is missing required field :type match|taint|typestate|assertion",
            )
        })?;
        let kind = schema_analysis_kind(decode_analysis_type(type_expr)?);
        let fields =
            RecordCursor::parse(expr, PolicyRecord::Analysis, DecodeContext::policy(kind))?;
        self.map(format!("{path}/type"), fields.required("type"));
        let context = decode_selector_context(&fields)?;
        if let Some(field) = fields.get("languages") {
            self.map(format!("{path}/languages"), field);
        }
        if let Some(field) = fields.get("where") {
            self.map(format!("{path}/where"), field);
        }
        if let Some(field) = fields.get("rql-schema-version") {
            self.map(format!("{path}/rql_schema_version"), field);
        }
        self.selector_context = context;
        // Every analysis kind may declare it, so it is decoded once here
        // rather than in each kind's own decoder.
        let on_unknown = fields
            .get("on-unknown")
            .map(|value| self.decode_on_unknown(value, kind))
            .transpose()?
            .unwrap_or_default();
        let completion_on_depth_bound_reached = fields
            .get("completion")
            .map(|value| self.decode_completion(value, kind))
            .transpose()?
            .unwrap_or(false);
        let guards = self.decode_guard_configuration(&fields, path, kind)?;
        let analysis = match kind {
            PolicyAnalysisKind::Match => PolicyAnalysis::Match {
                spec: MatchPolicySpec {
                    guards,
                    barrier_out_at_sinks: fields
                        .get("barrier-out-at-sinks")
                        .map(|value| decode_boolean(value, "barrier-out-at-sinks"))
                        .transpose()?
                        .unwrap_or(false),
                    selector: self.decode_selector(
                        fields.required("selector"),
                        DecodeContext::policy(kind),
                        &format!("{path}/selector"),
                    )?,
                },
            },
            PolicyAnalysisKind::Taint => PolicyAnalysis::Taint {
                spec: self.decode_taint_analysis(&fields, path, guards)?,
            },
            PolicyAnalysisKind::Typestate => PolicyAnalysis::Typestate {
                spec: self.decode_typestate_analysis(&fields, path)?,
            },
            PolicyAnalysisKind::Assertion => PolicyAnalysis::Assertion {
                spec: self.decode_assertion_analysis(&fields, path)?,
            },
            PolicyAnalysisKind::Flow => PolicyAnalysis::Flow {
                spec: self.decode_flow_analysis(&fields, path)?,
            },
        };
        Ok(DecodedAnalysis {
            analysis,
            on_unknown,
            completion_on_depth_bound_reached,
        })
    }

    fn decode_assertion_analysis(
        &mut self,
        fields: &RecordCursor<'_>,
        path: &str,
    ) -> Result<AssertionPolicySpec, PolicySourceError> {
        if !fields.variadic().is_empty() {
            if fields.get("subject").is_some() || fields.get("asserts").is_some() {
                return Err(source_error(
                    "mixed-assertion-forms",
                    fields.variadic()[0].range.clone(),
                    "relational assertion plan records cannot be combined with :subject or :asserts",
                ));
            }
            return self.decode_relational_assertion_analysis(fields, path);
        }
        let subject_expr = fields.get("subject").ok_or_else(|| {
            source_error(
                "missing-required-field",
                fields.required("type").range.clone(),
                "specialized assertion analysis requires :subject",
            )
        })?;
        let asserts_expr = fields.get("asserts").ok_or_else(|| {
            source_error(
                "missing-required-field",
                fields.required("type").range.clone(),
                "specialized assertion analysis requires :asserts",
            )
        })?;
        let subject = self.decode_selector(
            subject_expr,
            DecodeContext::policy(PolicyAnalysisKind::Assertion),
            &format!("{path}/subject"),
        )?;
        let entries = expect_vector(asserts_expr, "assertion records", 1, MAX_POLICY_SET_ITEMS)?;
        let mut asserts = Vec::with_capacity(entries.len());
        let mut ids = HashSet::with_capacity(entries.len());
        for entry in entries {
            let value = decode_policy_assert(entry)?;
            if !ids.insert(value.id().as_str().to_string()) {
                return Err(source_error(
                    "duplicate-entry-id",
                    entry.range.clone(),
                    format!("duplicate assert ID `{}`", value.id()),
                ));
            }
            asserts.push(value);
        }
        Ok(AssertionPolicySpec {
            subject,
            asserts,
            relational: None,
        })
    }

    fn decode_relational_assertion_analysis(
        &mut self,
        fields: &RecordCursor<'_>,
        _path: &str,
    ) -> Result<AssertionPolicySpec, PolicySourceError> {
        let mut bindings = Vec::new();
        let mut joins = Vec::new();
        let mut sugar_joins = Vec::new();
        let mut groups = Vec::new();
        let mut assertions = Vec::new();
        for entry in fields.variadic() {
            match select_record(
                entry,
                &[
                    PolicyRecord::Bind,
                    PolicyRecord::Join,
                    PolicyRecord::Group,
                    PolicyRecord::RowAssert,
                    PolicyRecord::RowAssertSelectedInWinningTier,
                ],
                "relational assertion plan entry",
            )? {
                PolicyRecord::Bind => {
                    let binding = self.decode_row_binding(entry, &bindings)?;
                    bindings.push(binding);
                }
                PolicyRecord::Join => joins.push(decode_row_join(entry)?),
                PolicyRecord::Group => groups.push(decode_row_group(entry)?),
                PolicyRecord::RowAssert => assertions.push(decode_row_assertion(entry)?),
                PolicyRecord::RowAssertSelectedInWinningTier => {
                    lower_selected_in_winning_tier(
                        entry,
                        &mut sugar_joins,
                        &mut groups,
                        &mut assertions,
                    )?;
                }
                other => unreachable!("relational plan registry returned {other:?}"),
            }
        }
        // Every sugar-declared join is appended after the authored joins, so
        // the sugar can only extend a tuple set the author already connected.
        joins.extend(sugar_joins);
        let subject = bindings
            .first()
            .map(|binding| match &binding.source {
                RowBindingSource::Query(selector) => selector.clone(),
            })
            .ok_or_else(|| {
                source_error(
                    "missing-query-binding",
                    fields.required("type").range.clone(),
                    "relational assertion analysis requires at least one :query binding",
                )
            })?;
        let plan = RelationalAssertionPlan {
            bindings,
            joins,
            groups,
            assertions,
            limits: RelationalAssertionLimits::default(),
        };
        crate::assertion_policy::validate_relational_assertion_plan(&plan).map_err(|error| {
            let range = relational_error_range(&plan, &error)
                .unwrap_or_else(|| fields.required("type").range.clone());
            relational_plan_source_error(error, range)
        })?;
        Ok(AssertionPolicySpec {
            subject,
            asserts: Vec::new(),
            relational: Some(plan),
        })
    }

    fn decode_row_binding(
        &mut self,
        expr: &Expr,
        earlier: &[RowBinding],
    ) -> Result<RowBinding, PolicySourceError> {
        let context = DecodeContext::policy(PolicyAnalysisKind::Assertion);
        let fields = RecordCursor::parse(expr, PolicyRecord::Bind, context)?;
        let name: RowBindingName = parse_identifier(fields.required("name"), "row binding name")?;
        if earlier.iter().any(|binding| binding.name == name) {
            return Err(relational_plan_source_error(
                crate::relational::RelationalAssertionPlanError::DuplicateBinding {
                    name: name.as_str().to_owned(),
                },
                expr.range.clone(),
            ));
        }
        let selector_path = relational_binding_selector_path(&name);
        let query = fields.required("query");
        let selector = match select_record(
            query,
            PolicyValueShape::RowBindingQuery.accepted_records(),
            "row binding query",
        )? {
            PolicyRecord::DeclarationSelectionFile => {
                self.decode_declaration_selection_file(query, &selector_path)?
            }
            PolicyRecord::ProcedureEffectsOf => {
                self.decode_procedure_effects_of(query, earlier, &selector_path)?
            }
            _ => self.decode_selector(query, context, &selector_path)?,
        };
        let source = RowBindingSource::Query(selector);
        Ok(RowBinding {
            name,
            source,
            source_range: Some(expr.range.clone()),
        })
    }

    /// Decode `(analysis :type flow ...)` into the shared taint-shaped model.
    ///
    /// Flow authoring has no label, category, tag, impact or evidence
    /// vocabulary: a flow policy tracks one thing, whether the value an origin
    /// establishes reaches an observation. The decoder therefore closes every
    /// entry over the two internal constants -- one label and one category --
    /// so the composed model is a well-formed member of the same typed system
    /// taint uses and runs through the same production pipeline (#2436).
    fn decode_flow_analysis(
        &mut self,
        fields: &RecordCursor<'_>,
        path: &str,
    ) -> Result<TaintPolicySpec, PolicySourceError> {
        match expect_atom(fields.required("mode"), AtomDomain::TaintMode, "flow mode")? {
            PolicyAtomValue::ModeMay => {}
            value => unreachable!("TaintMode registry returned {value:?}"),
        }
        let origins = self.decode_flow_origin_set(
            fields.required("origins"),
            &format!("{path}/{}", FLOW_SET_SEGMENTS.sources),
        )?;
        let observations = self.decode_flow_observation_set(
            fields.required("observations"),
            &format!("{path}/{}", FLOW_SET_SEGMENTS.sinks),
        )?;
        let kills = fields
            .get("kills")
            .map(|value| {
                self.decode_flow_kill_set(
                    value,
                    &format!("{path}/{}", FLOW_SET_SEGMENTS.sanitizers),
                )
            })
            .transpose()?
            .unwrap_or_default();
        let transforms = fields
            .get("transforms")
            .map(|value| self.decode_flow_transform_set(value, &format!("{path}/transforms")))
            .transpose()?
            .unwrap_or_default();
        Ok(TaintPolicySpec {
            mode: MayMode::May,
            call_modeling: fields
                .get("call-modeling")
                .map(|value| self.decode_call_modeling(value, PolicyAnalysisKind::Flow))
                .transpose()?
                .unwrap_or_default(),
            threat_models: Vec::new(),
            sources: origins,
            sinks: observations,
            sanitizers: kills,
            barriers: TaintEndpointSet::default(),
            guards: PolicyGuardConfiguration::default(),
            entry_points: TaintEndpointSet::default(),
            transforms,
            external_models: TaintEndpointSet::default(),
            store_writes: Vec::new(),
            store_reads: Vec::new(),
            store_include_files: Vec::new(),
            finding_combinations: Vec::new(),
            without_flow: None,
        })
    }

    fn decode_flow_origin_set(
        &mut self,
        expr: &Expr,
        path: &str,
    ) -> Result<TaintEndpointSet<TaintSourceSpec>, PolicySourceError> {
        let parts = self.decode_taint_set_parts(
            expr,
            PolicyAnalysisKind::Flow,
            PolicyRecordContext::FlowOrigins,
            false,
            path,
        )?;
        self.decode_taint_endpoint_set(
            parts,
            path,
            Self::decode_flow_origin,
            |value: &TaintSourceSpec| value.id.as_str(),
            |value| format!("duplicate origin ID `{}`", value.id),
        )
    }

    fn decode_flow_observation_set(
        &mut self,
        expr: &Expr,
        path: &str,
    ) -> Result<TaintEndpointSet<TaintSinkSpec>, PolicySourceError> {
        let parts = self.decode_taint_set_parts(
            expr,
            PolicyAnalysisKind::Flow,
            PolicyRecordContext::FlowObservations,
            false,
            path,
        )?;
        self.decode_taint_endpoint_set(
            parts,
            path,
            Self::decode_flow_observation,
            |value: &TaintSinkSpec| value.id.as_str(),
            |value| format!("duplicate observation ID `{}`", value.id),
        )
    }

    fn decode_flow_kill_set(
        &mut self,
        expr: &Expr,
        path: &str,
    ) -> Result<TaintEndpointSet<TaintSanitizerSpec>, PolicySourceError> {
        let parts = self.decode_taint_set_parts(
            expr,
            PolicyAnalysisKind::Flow,
            PolicyRecordContext::FlowKills,
            false,
            path,
        )?;
        self.decode_taint_endpoint_set(
            parts,
            path,
            Self::decode_flow_kill,
            |value: &TaintSanitizerSpec| value.id.as_str(),
            |value| format!("duplicate kill ID `{}`", value.id),
        )
    }

    fn decode_flow_transform_set(
        &mut self,
        expr: &Expr,
        path: &str,
    ) -> Result<TaintEndpointSet<TaintTransformSpec>, PolicySourceError> {
        let parts = self.decode_taint_set_parts(
            expr,
            PolicyAnalysisKind::Flow,
            PolicyRecordContext::Transforms,
            false,
            path,
        )?;
        self.decode_taint_endpoint_set(
            parts,
            path,
            Self::decode_flow_transform,
            |value: &TaintTransformSpec| value.id.as_str(),
            |value| format!("duplicate transform ID `{}`", value.id),
        )
    }

    fn decode_flow_origin(
        &mut self,
        expr: &Expr,
        path: &str,
    ) -> Result<TaintSourceSpec, PolicySourceError> {
        let context = DecodeContext::policy(PolicyAnalysisKind::Flow);
        let fields = RecordCursor::parse(expr, PolicyRecord::Origin, context)?;
        let (id, selector_path) = self.decode_local_taint_entry(&fields, path, "origin ID")?;
        let display_name = expect_string(
            fields.required("display-name"),
            "origin display name",
            MAX_DISPLAY_TEXT_BYTES,
        )?;
        let categories = vec![flow_internal_category()];
        let (selector, bind) =
            self.decode_selector_and_port(&fields, context, &selector_path, "bind")?;
        Ok(TaintSourceSpec {
            id,
            display_name,
            categories,
            selector,
            bind,
            labels: vec![flow_internal_label()],
            threat_model: None,
            evidence: None,
        })
    }

    fn decode_flow_observation(
        &mut self,
        expr: &Expr,
        path: &str,
    ) -> Result<TaintSinkSpec, PolicySourceError> {
        let context = DecodeContext::policy(PolicyAnalysisKind::Flow);
        let fields = RecordCursor::parse(expr, PolicyRecord::Observation, context)?;
        let (id, selector_path) = self.decode_local_taint_entry(&fields, path, "observation ID")?;
        let display_name = expect_string(
            fields.required("display-name"),
            "observation display name",
            MAX_DISPLAY_TEXT_BYTES,
        )?;
        let categories = vec![flow_internal_category()];
        let (selector, dangerous_operand) =
            self.decode_selector_and_port(&fields, context, &selector_path, "observed-operand")?;
        Ok(TaintSinkSpec {
            id,
            display_name,
            categories,
            selector,
            dangerous_operand,
            accepts: vec![flow_internal_label()],
            tags: Vec::new(),
            impacts: Vec::new(),
        })
    }

    fn decode_flow_kill(
        &mut self,
        expr: &Expr,
        path: &str,
    ) -> Result<TaintSanitizerSpec, PolicySourceError> {
        let context = DecodeContext::policy(PolicyAnalysisKind::Flow);
        let fields = RecordCursor::parse(expr, PolicyRecord::Kill, context)?;
        let (id, selector_path) = self.decode_local_taint_entry(&fields, path, "kill ID")?;
        let selector =
            self.decode_selector(fields.required("selector"), context, &selector_path)?;
        let kind = self.decode_sanitizer_kind(expr, &fields, context, &selector_path)?;
        validate_sanitizer_arity(&selector, &kind)
            .map_err(|message| source_error("sanitizer-arity", expr.range.clone(), message))?;
        Ok(TaintSanitizerSpec {
            categories: Vec::new(),
            id,
            selector,
            kind,
            removes: vec![flow_internal_label()],
        })
    }

    fn decode_flow_transform(
        &mut self,
        expr: &Expr,
        path: &str,
    ) -> Result<TaintTransformSpec, PolicySourceError> {
        let context = DecodeContext::policy(PolicyAnalysisKind::Flow);
        let fields = RecordCursor::parse(expr, PolicyRecord::TransformEntry, context)?;
        let (id, selector_path) = self.decode_local_taint_entry(&fields, path, "transform ID")?;
        let (selector, input, output) =
            self.decode_selector_input_output(&fields, context, &selector_path)?;
        Ok(TaintTransformSpec {
            categories: decode_optional_categories(&fields)?,
            id,
            selector,
            input,
            output,
            removes: Vec::new(),
            adds: Vec::new(),
        })
    }

    fn decode_local_taint_entry(
        &mut self,
        fields: &RecordCursor<'_>,
        path: &str,
        id_description: &str,
    ) -> Result<(TaintEntryId, String), PolicySourceError> {
        let id: TaintEntryId = parse_identifier(fields.required("id"), id_description)?;
        self.register_local_taint_entry(&id, fields.required("id"))?;
        let selector_path = format!(
            "{path}/entries/{}/selector",
            json_pointer_segment(id.as_str())
        );
        Ok((id, selector_path))
    }

    fn decode_selector_and_port(
        &mut self,
        fields: &RecordCursor<'_>,
        context: DecodeContext,
        selector_path: &str,
        port_field: &str,
    ) -> Result<(PolicySelector, PolicyPort), PolicySourceError> {
        let selector = self.decode_selector(fields.required("selector"), context, selector_path)?;
        let port = decode_policy_port(self.schema_version, fields.required(port_field), context)?;
        Ok((selector, port))
    }

    fn decode_selector_input_output(
        &mut self,
        fields: &RecordCursor<'_>,
        context: DecodeContext,
        selector_path: &str,
    ) -> Result<(PolicySelector, PolicyPort, PolicyPort), PolicySourceError> {
        let (selector, input) =
            self.decode_selector_and_port(fields, context, selector_path, "input")?;
        let output = decode_policy_port(self.schema_version, fields.required("output"), context)?;
        Ok((selector, input, output))
    }

    fn decode_taint_analysis(
        &mut self,
        fields: &RecordCursor<'_>,
        path: &str,
        guards: PolicyGuardConfiguration,
    ) -> Result<TaintPolicySpec, PolicySourceError> {
        match expect_atom(fields.required("mode"), AtomDomain::TaintMode, "taint mode")? {
            PolicyAtomValue::ModeMay => {}
            value => unreachable!("TaintMode registry returned {value:?}"),
        }
        let sources =
            self.decode_source_set(fields.required("sources"), &format!("{path}/sources"))?;
        let sinks = self.decode_sink_set(fields.required("sinks"), &format!("{path}/sinks"))?;
        let sanitizers = fields
            .get("sanitizers")
            .map(|value| self.decode_sanitizer_set(value, &format!("{path}/sanitizers")))
            .transpose()?
            .unwrap_or_default();
        let barriers = fields
            .get("barriers")
            .map(|value| self.decode_barrier_set(value, &format!("{path}/barriers")))
            .transpose()?
            .unwrap_or_default();
        let entry_points = fields
            .get("entry-points")
            .map(|value| self.decode_entry_point_set(value, &format!("{path}/entry_points")))
            .transpose()?
            .unwrap_or_default();
        let transforms = fields
            .get("transforms")
            .map(|value| self.decode_transform_set(value, &format!("{path}/transforms")))
            .transpose()?
            .unwrap_or_default();
        let external_models = fields
            .get("external-models")
            .map(|value| self.decode_external_model_set(value, &format!("{path}/external_models")))
            .transpose()?
            .unwrap_or_default();
        let stores = fields
            .get("stores")
            .map(|value| self.decode_store_set(value, &format!("{path}/stores")))
            .transpose()?
            .unwrap_or_default();
        let without_flow = fields
            .get("without-flow")
            .map(|value| self.decode_without_flow(value, &format!("{path}/without_flow")))
            .transpose()?
            .map(Box::new);
        let finding_combinations = fields
            .get("finding-combinations")
            .map(|value| {
                self.decode_finding_combinations(value, &format!("{path}/finding_combinations"))
            })
            .transpose()?
            .unwrap_or_default();
        let threat_models = fields
            .get("threat-models")
            .map(|value| {
                decode_unique_values(value, "threat models", 1, 6, decode_threat_model, |model| {
                    model.label().to_owned()
                })
            })
            .transpose()?
            .unwrap_or_else(|| vec![TaintThreatModel::Remote]);
        Ok(TaintPolicySpec {
            mode: MayMode::May,
            call_modeling: fields
                .get("call-modeling")
                .map(|value| self.decode_call_modeling(value, PolicyAnalysisKind::Taint))
                .transpose()?
                .unwrap_or_default(),
            threat_models,
            sources,
            sinks,
            sanitizers,
            barriers,
            guards,
            entry_points,
            transforms,
            external_models,
            store_writes: stores.writes,
            store_reads: stores.reads,
            store_include_files: stores.include_files,
            finding_combinations,
            without_flow,
        })
    }

    fn decode_without_flow(
        &mut self,
        expr: &Expr,
        path: &str,
    ) -> Result<TaintWithoutFlowSpec, PolicySourceError> {
        let fields = RecordCursor::parse(
            expr,
            PolicyRecord::WithoutFlow,
            DecodeContext::policy(PolicyAnalysisKind::Taint),
        )?;
        let clause = TaintWithoutFlowSpec {
            guards: self.decode_guard_configuration(&fields, path, PolicyAnalysisKind::Taint)?,
            sources: self
                .decode_source_set(fields.required("sources"), &format!("{path}/sources"))?,
            sanitizers: fields
                .get("sanitizers")
                .map(|value| self.decode_sanitizer_set(value, &format!("{path}/sanitizers")))
                .transpose()?
                .unwrap_or_default(),
            barriers: fields
                .get("barriers")
                .map(|value| self.decode_barrier_set(value, &format!("{path}/barriers")))
                .transpose()?
                .unwrap_or_default(),
            transforms: fields
                .get("transforms")
                .map(|value| self.decode_transform_set(value, &format!("{path}/transforms")))
                .transpose()?
                .unwrap_or_default(),
            external_models: fields
                .get("external-models")
                .map(|value| {
                    self.decode_external_model_set(value, &format!("{path}/external_models"))
                })
                .transpose()?
                .unwrap_or_default(),
        };
        reject_without_flow_imports(&clause.sources, fields.required("sources"))?;
        if clause.sources.entries.is_empty() {
            return Err(source_error(
                "without-flow-empty-sources",
                fields.required("sources").range.clone(),
                "`without-flow` requires at least one local source entry",
            ));
        }
        if let Some(value) = fields.get("sanitizers") {
            reject_without_flow_imports(&clause.sanitizers, value)?;
        }
        if let Some(value) = fields.get("barriers") {
            reject_without_flow_imports(&clause.barriers, value)?;
        }
        if let Some(value) = fields.get("transforms") {
            reject_without_flow_imports(&clause.transforms, value)?;
        }
        if let Some(value) = fields.get("external-models") {
            reject_without_flow_imports(&clause.external_models, value)?;
        }
        Ok(clause)
    }

    fn decode_source_set(
        &mut self,
        expr: &Expr,
        path: &str,
    ) -> Result<TaintEndpointSet<TaintSourceSpec>, PolicySourceError> {
        let parts = self.decode_taint_set_parts(
            expr,
            PolicyAnalysisKind::Taint,
            PolicyRecordContext::TaintSources,
            true,
            path,
        )?;
        self.decode_taint_endpoint_set(
            parts,
            path,
            Self::decode_taint_source,
            |value: &TaintSourceSpec| value.id.as_str(),
            |value| format!("duplicate source ID `{}`", value.id),
        )
    }

    fn decode_sink_set(
        &mut self,
        expr: &Expr,
        path: &str,
    ) -> Result<TaintEndpointSet<TaintSinkSpec>, PolicySourceError> {
        let parts = self.decode_taint_set_parts(
            expr,
            PolicyAnalysisKind::Taint,
            PolicyRecordContext::TaintSinks,
            true,
            path,
        )?;
        self.decode_taint_endpoint_set(
            parts,
            path,
            Self::decode_taint_sink,
            |value: &TaintSinkSpec| value.id.as_str(),
            |value| format!("duplicate sink ID `{}`", value.id),
        )
    }

    fn decode_guard_configuration(
        &mut self,
        fields: &RecordCursor<'_>,
        path: &str,
        kind: PolicyAnalysisKind,
    ) -> Result<PolicyGuardConfiguration, PolicySourceError> {
        Ok(PolicyGuardConfiguration {
            barriers: fields
                .get("guard-barriers")
                .map(|value| {
                    self.decode_guard_barriers(value, &format!("{path}/guard_barriers"), kind)
                })
                .transpose()?
                .unwrap_or_default(),
        })
    }

    fn decode_guard_barriers(
        &mut self,
        expr: &Expr,
        path: &str,
        kind: PolicyAnalysisKind,
    ) -> Result<Vec<TaintGuardBarrierSpec>, PolicySourceError> {
        let context = DecodeContext::policy(kind);
        let mut guards = Vec::new();
        for entry in expect_vector(expr, "guard barriers", 0, 256)? {
            let fields = RecordCursor::parse(entry, PolicyRecord::GuardBarrier, context)?;
            let id: TaintEntryId = parse_identifier(fields.required("id"), "guard barrier ID")?;
            self.register_local_taint_entry(&id, fields.required("id"))?;
            let selector_path = format!(
                "{path}/{}/predicate/selector",
                json_pointer_segment(id.as_str())
            );
            let expr = fields.required("predicate");
            let record = select_record(
                expr,
                &[PolicyRecord::CallGuard, PolicyRecord::ComparisonGuard],
                "guard predicate",
            )?;
            let predicate = RecordCursor::parse(expr, record, context)?;
            let predicate = match record {
                PolicyRecord::CallGuard => TaintGuardPredicate::Call {
                    selector: self.decode_selector(
                        predicate.required("selector"),
                        context,
                        &selector_path,
                    )?,
                    operand: decode_sanitizer_operand(
                        self.schema_version,
                        predicate.required("operand"),
                        context,
                    )?,
                    requires: self.decode_guard_requirements(
                        predicate.get("requires"),
                        context,
                        &selector_path,
                    )?,
                },
                PolicyRecord::ComparisonGuard => {
                    let relation = match expect_atom(
                        predicate.required("relation"),
                        AtomDomain::GuardRelation,
                        "comparison relation",
                    )? {
                        PolicyAtomValue::GuardEquality => TaintGuardRelation::Equality,
                        PolicyAtomValue::GuardInequality => TaintGuardRelation::Inequality,
                        PolicyAtomValue::GuardOrdering => TaintGuardRelation::Ordering,
                        value => unreachable!("GuardRelation registry returned {value:?}"),
                    };
                    let operand = match expect_atom(
                        predicate.required("operand"),
                        AtomDomain::GuardOperand,
                        "comparison operand",
                    )? {
                        PolicyAtomValue::GuardEither => TaintGuardOperand::Either,
                        PolicyAtomValue::GuardLesser => TaintGuardOperand::Lesser,
                        PolicyAtomValue::GuardGreater => TaintGuardOperand::Greater,
                        value => unreachable!("GuardOperand registry returned {value:?}"),
                    };
                    if (relation == TaintGuardRelation::Ordering)
                        == (operand == TaintGuardOperand::Either)
                    {
                        return Err(source_error(
                            "invalid-guard-operand",
                            expr.range.clone(),
                            "ordering selects lesser or greater; equality and inequality select either",
                        ));
                    }
                    TaintGuardPredicate::Comparison(TaintComparisonGuardSpec { relation, operand })
                }
                _ => unreachable!("selected a registered guard predicate"),
            };
            guards.push(TaintGuardBarrierSpec {
                id,
                predicate,
                assume_operand: fields
                    .get("assume-operand")
                    .map(|value| {
                        match expect_atom(
                            value,
                            AtomDomain::GuardOperandAssumption,
                            "guard operand assumption",
                        )? {
                            PolicyAtomValue::GuardOperandText => {
                                Ok(TaintGuardOperandAssumption::Text)
                            }
                            value => {
                                unreachable!("GuardOperandAssumption registry returned {value:?}")
                            }
                        }
                    })
                    .transpose()?,
                clean_when: decode_boolean(
                    fields.required("clean-when"),
                    "accepting guard Boolean",
                )?,
                removes: decode_id_set(fields.required("removes"), "removed guard labels", 1, 64)?,
            });
        }
        guards.sort_by(|left, right| left.id.cmp(&right.id));
        Ok(guards)
    }

    fn decode_barrier_set(
        &mut self,
        expr: &Expr,
        path: &str,
    ) -> Result<TaintEndpointSet<TaintBarrierSpec>, PolicySourceError> {
        let parts = self.decode_taint_set_parts(
            expr,
            PolicyAnalysisKind::Taint,
            PolicyRecordContext::TaintBarriers,
            false,
            path,
        )?;
        self.decode_taint_endpoint_set(
            parts,
            path,
            Self::decode_barrier,
            |entry| entry.id.as_str(),
            |entry| format!("duplicate barrier ID `{}`", entry.id),
        )
    }

    fn decode_barrier(
        &mut self,
        expr: &Expr,
        path: &str,
    ) -> Result<TaintBarrierSpec, PolicySourceError> {
        let context = DecodeContext::policy(PolicyAnalysisKind::Taint);
        let fields = RecordCursor::parse(expr, PolicyRecord::Barrier, context)?;
        let id: TaintEntryId = parse_identifier(fields.required("id"), "barrier ID")?;
        self.register_local_taint_entry(&id, fields.required("id"))?;
        let predicate = fields.required("value-type");
        let record = select_record(
            predicate,
            &[
                PolicyRecord::IntrinsicValueType,
                PolicyRecord::FieldlessEnumValueType,
            ],
            "value-type predicate",
        )?;
        let typed = RecordCursor::parse(predicate, record, context)?;
        let value_type = match record {
            PolicyRecord::IntrinsicValueType => {
                match expect_atom(
                    typed
                        .positional(0)
                        .expect("intrinsic predicate has a required type"),
                    AtomDomain::IntrinsicValueType,
                    "intrinsic value type",
                )? {
                    PolicyAtomValue::IntrinsicBool => ValueTypePredicate::IntrinsicBool,
                    PolicyAtomValue::IntrinsicNumeric => ValueTypePredicate::IntrinsicNumeric,
                    value => unreachable!("IntrinsicValueType registry returned {value:?}"),
                }
            }
            PolicyRecord::FieldlessEnumValueType => {
                match expect_atom(
                    typed.required("fieldless"),
                    AtomDomain::FieldlessRequirement,
                    "fieldless requirement",
                )? {
                    PolicyAtomValue::FieldlessTrue => ValueTypePredicate::FieldlessEnum,
                    value => unreachable!("FieldlessRequirement registry returned {value:?}"),
                }
            }
            _ => unreachable!("selected one registered value-type predicate"),
        };
        self.map(
            format!(
                "{path}/entries/{}/value_type",
                json_pointer_segment(id.as_str())
            ),
            predicate,
        );
        Ok(TaintBarrierSpec { id, value_type })
    }

    fn decode_sanitizer_set(
        &mut self,
        expr: &Expr,
        path: &str,
    ) -> Result<TaintEndpointSet<TaintSanitizerSpec>, PolicySourceError> {
        let parts = self.decode_taint_set_parts(
            expr,
            PolicyAnalysisKind::Taint,
            PolicyRecordContext::TaintSanitizers,
            false,
            path,
        )?;
        self.decode_taint_endpoint_set(
            parts,
            path,
            Self::decode_sanitizer,
            |value: &TaintSanitizerSpec| value.id.as_str(),
            |_| "duplicate sanitizer ID".to_owned(),
        )
    }

    fn decode_entry_point_set(
        &mut self,
        expr: &Expr,
        path: &str,
    ) -> Result<TaintEndpointSet<TaintEntryPointSpec>, PolicySourceError> {
        let parts = self.decode_taint_set_parts(
            expr,
            PolicyAnalysisKind::Taint,
            PolicyRecordContext::TaintEntryPoints,
            false,
            path,
        )?;
        self.decode_taint_endpoint_set(
            parts,
            path,
            Self::decode_entry_point,
            |value: &TaintEntryPointSpec| value.id.as_str(),
            |_| "duplicate entry-point ID".to_owned(),
        )
    }

    fn decode_transform_set(
        &mut self,
        expr: &Expr,
        path: &str,
    ) -> Result<TaintEndpointSet<TaintTransformSpec>, PolicySourceError> {
        let parts = self.decode_taint_set_parts(
            expr,
            PolicyAnalysisKind::Taint,
            PolicyRecordContext::Transforms,
            false,
            path,
        )?;
        self.decode_taint_endpoint_set(
            parts,
            path,
            Self::decode_transform,
            |value: &TaintTransformSpec| value.id.as_str(),
            |_| "duplicate transform ID".to_owned(),
        )
    }

    fn decode_external_model_set(
        &mut self,
        expr: &Expr,
        path: &str,
    ) -> Result<TaintEndpointSet<TaintExternalModelSpec>, PolicySourceError> {
        let parts = self.decode_taint_set_parts(
            expr,
            PolicyAnalysisKind::Taint,
            PolicyRecordContext::TaintExternalModels,
            false,
            path,
        )?;
        self.decode_taint_endpoint_set(
            parts,
            path,
            Self::decode_external_model,
            |value: &TaintExternalModelSpec| value.id.as_str(),
            |_| "duplicate external-model ID".to_owned(),
        )
    }

    fn decode_taint_endpoint_set<T>(
        &mut self,
        parts: DecodedTaintSetParts<'_>,
        path: &str,
        mut decode: impl FnMut(&mut Self, &Expr, &str) -> Result<T, PolicySourceError>,
        id: impl for<'a> Fn(&'a T) -> &'a str,
        duplicate_message: impl Fn(&T) -> String,
    ) -> Result<TaintEndpointSet<T>, PolicySourceError> {
        let mut entries = Vec::with_capacity(parts.entries.len());
        let mut ids = HashSet::with_capacity(parts.entries.len());
        for entry in &parts.entries {
            let value = decode(self, entry, path)?;
            if !ids.insert(id(&value).to_owned()) {
                return Err(source_error(
                    "duplicate-entry-id",
                    entry.range.clone(),
                    duplicate_message(&value),
                ));
            }
            entries.push(value);
        }
        entries.sort_by(|left, right| id(left).cmp(id(right)));
        Ok(TaintEndpointSet {
            include_sets: parts.include_sets,
            include_matches: parts.include_matches,
            include_files: parts.include_files,
            entries,
        })
    }

    /// Decode `:stores (endpoint-set :entries [(store-write ...)|(store-read
    /// ...])` into the two entry vectors and typed file imports. Stores do not
    /// accept catalog or match composition, but nested endpoint-set files are
    /// retained beside the solver-facing write/read vectors.
    fn decode_store_set(
        &mut self,
        expr: &Expr,
        path: &str,
    ) -> Result<DecodedStoreSet, PolicySourceError> {
        let parts = self.decode_taint_set_parts(
            expr,
            PolicyAnalysisKind::Taint,
            PolicyRecordContext::TaintStores,
            false,
            path,
        )?;
        assert!(
            parts.include_sets.is_empty() && parts.include_matches.is_empty(),
            "the schema registry rejects store-set composition fields before decoding"
        );
        let mut writes = Vec::new();
        let mut reads = Vec::new();
        for entry in &parts.entries {
            match select_record(
                entry,
                &[PolicyRecord::StoreWrite, PolicyRecord::StoreRead],
                "persistence store entry",
            )? {
                PolicyRecord::StoreWrite => writes.push(self.decode_store_write(entry, path)?),
                PolicyRecord::StoreRead => reads.push(self.decode_store_read(entry, path)?),
                record => unreachable!("store entry selector returned {record:?}"),
            }
        }
        writes.sort_by(|left, right| left.id.as_str().cmp(right.id.as_str()));
        reads.sort_by(|left, right| left.id.as_str().cmp(right.id.as_str()));
        Ok(DecodedStoreSet {
            writes,
            reads,
            include_files: parts.include_files,
        })
    }

    fn decode_store_write(
        &mut self,
        expr: &Expr,
        path: &str,
    ) -> Result<TaintStoreWriteSpec, PolicySourceError> {
        let context = DecodeContext::policy(PolicyAnalysisKind::Taint);
        let fields = RecordCursor::parse(expr, PolicyRecord::StoreWrite, context)?;
        let (id, selector_path) = self.decode_local_taint_entry(&fields, path, "store-write ID")?;
        let DecodedStoreEntryFields {
            selector,
            store,
            key,
            instance,
        } = self.decode_store_entry_fields(&fields, context, &selector_path)?;
        Ok(TaintStoreWriteSpec {
            id,
            selector,
            store,
            key,
            instance,
            input: decode_policy_port(self.schema_version, fields.required("input"), context)?,
        })
    }

    fn decode_store_read(
        &mut self,
        expr: &Expr,
        path: &str,
    ) -> Result<TaintStoreReadSpec, PolicySourceError> {
        let context = DecodeContext::policy(PolicyAnalysisKind::Taint);
        let fields = RecordCursor::parse(expr, PolicyRecord::StoreRead, context)?;
        let (id, selector_path) = self.decode_local_taint_entry(&fields, path, "store-read ID")?;
        let DecodedStoreEntryFields {
            selector,
            store,
            key,
            instance,
        } = self.decode_store_entry_fields(&fields, context, &selector_path)?;
        Ok(TaintStoreReadSpec {
            id,
            selector,
            store,
            key,
            instance,
            output: decode_policy_port(self.schema_version, fields.required("output"), context)?,
        })
    }

    fn decode_store_entry_fields(
        &mut self,
        fields: &RecordCursor<'_>,
        context: DecodeContext,
        selector_path: &str,
    ) -> Result<DecodedStoreEntryFields, PolicySourceError> {
        Ok(DecodedStoreEntryFields {
            selector: self.decode_selector(fields.required("selector"), context, selector_path)?,
            store: parse_identifier(fields.required("store"), "store name")?,
            key: fields
                .get("key")
                .map(|value| decode_policy_port(self.schema_version, value, context))
                .transpose()?,
            instance: fields
                .get("instance")
                .map(|value| decode_policy_port(self.schema_version, value, context))
                .transpose()?,
        })
    }

    fn decode_taint_set_parts<'a>(
        &mut self,
        expr: &'a Expr,
        analysis: PolicyAnalysisKind,
        record_context: PolicyRecordContext,
        allow_match_endpoints: bool,
        path: &str,
    ) -> Result<DecodedTaintSetParts<'a>, PolicySourceError> {
        let context = DecodeContext::policy(analysis).with_record(record_context);
        let fields = RecordCursor::parse(expr, PolicyRecord::EndpointSet, context)?;
        let include_sets = fields
            .get("include-sets")
            .map(|value| {
                decode_unique_values(
                    value,
                    "catalog references",
                    0,
                    64,
                    |item| self.decode_catalog(item, context),
                    catalog_key,
                )
            })
            .transpose()?
            .unwrap_or_default();
        let include_matches = if let Some(value) = fields.get("include-matches") {
            if !allow_match_endpoints {
                return Err(source_error(
                    "match-composition-not-allowed",
                    value.range.clone(),
                    "match endpoint composition is allowed only in taint source and sink sets",
                ));
            }
            decode_unique_values(
                value,
                "match endpoint sets",
                0,
                64,
                |item| {
                    let parsed = self.decode_match_endpoint_set(item, context)?;
                    debug_assert!(parsed.role.is_none() && parsed.phase.is_none());
                    Ok(parsed.set)
                },
                match_set_key,
            )?
        } else {
            Vec::new()
        };
        let include_files = fields
            .get("include-files")
            .map(decode_endpoint_set_file_refs)
            .transpose()?
            .unwrap_or_default();
        let entries = fields
            .get("entries")
            .map(|value| {
                expect_vector(value, "endpoint entries", 0, 256)
                    .map(|values| values.iter().collect::<Vec<_>>())
            })
            .transpose()?
            .unwrap_or_default();
        self.map(path, expr);
        Ok(DecodedTaintSetParts {
            include_sets,
            include_matches,
            include_files,
            entries,
        })
    }

    fn decode_catalog(
        &mut self,
        expr: &Expr,
        context: DecodeContext,
    ) -> Result<CatalogRef, PolicySourceError> {
        let fields = RecordCursor::parse(expr, PolicyRecord::Catalog, context)?;
        if let Some(any) = fields.get("any-registered") {
            if !decode_boolean(any, "any-registered")?
                || fields.get("name").is_some()
                || fields.get("version").is_some()
                || fields.get("sha256").is_some()
            {
                return Err(source_error(
                    "invalid-catalog-reference",
                    expr.range.clone(),
                    "wildcard catalog requires :any-registered true and excludes :name, :version and :sha256",
                ));
            }
            let categories = fields.get("categories").ok_or_else(|| {
                source_error(
                    "invalid-catalog-reference",
                    expr.range.clone(),
                    "wildcard catalog requires :categories",
                )
            })?;
            return Ok(CatalogRef::AnyRegistered {
                predicate: self.decode_category_predicate(categories, context)?,
            });
        }
        if fields.get("categories").is_some()
            || fields.get("name").is_none()
            || fields.get("version").is_none()
        {
            return Err(source_error(
                "invalid-catalog-reference",
                expr.range.clone(),
                "named catalog requires :name and :version; :categories requires :any-registered true",
            ));
        }
        let name = parse_identifier(fields.required("name"), "catalog name")?;
        let version = expect_u32(fields.required("version"), "catalog version", false)?;
        let sha256 = fields
            .get("sha256")
            .map(|value| {
                let token = expect_string(value, "catalog SHA-256", 64)?;
                TaintCatalogHash::from_lower_hex(&token).map_err(|error| {
                    source_error("invalid-sha256", value.range.clone(), error.to_string())
                })
            })
            .transpose()?;
        CatalogRef::new(name, version, sha256).map_err(|error| {
            source_error(
                "invalid-catalog-reference",
                expr.range.clone(),
                error.to_string(),
            )
        })
    }

    fn decode_match_endpoint_set(
        &mut self,
        expr: &Expr,
        context: DecodeContext,
    ) -> Result<DecodedMatchEndpointSet, PolicySourceError> {
        match select_record(
            expr,
            &[PolicyRecord::MatchDirectory, PolicyRecord::MatchEndpoints],
            "match endpoint set",
        )? {
            PolicyRecord::MatchDirectory => {
                let fields = RecordCursor::parse(expr, PolicyRecord::MatchDirectory, context)?;
                let path_expr = fields.required("path");
                let raw_path =
                    expect_string(path_expr, "match directory path", MAX_DISPLAY_TEXT_BYTES)?;
                let path = WorkspaceRelativePath::new(raw_path).map_err(|error| {
                    source_error(
                        "invalid-workspace-path",
                        path_expr.range.clone(),
                        error.to_string(),
                    )
                })?;
                let manifest_sha256 = fields
                    .get("manifest-sha256")
                    .map(|value| {
                        let token = expect_string(value, "match manifest SHA-256", 64)?;
                        MatchSetManifestHash::from_lower_hex(&token).map_err(|error| {
                            source_error("invalid-sha256", value.range.clone(), error.to_string())
                        })
                    })
                    .transpose()?;
                Ok(DecodedMatchEndpointSet {
                    set: MatchEndpointSetRef::Directory {
                        reference: MatchDirectoryRef {
                            path,
                            scope: decode_directory_scope(fields.required("scope"))?,
                            categories: self.decode_category_predicate(
                                fields.required("categories"),
                                context,
                            )?,
                            manifest_sha256,
                        },
                    },
                    role: fields.get("role").map(decode_endpoint_role).transpose()?,
                    phase: fields
                        .get("phase")
                        .map(decode_observation_phase)
                        .transpose()?,
                })
            }
            PolicyRecord::MatchEndpoints => {
                let fields = RecordCursor::parse(expr, PolicyRecord::MatchEndpoints, context)?;
                Ok(DecodedMatchEndpointSet {
                    set: MatchEndpointSetRef::Exact {
                        endpoint_ids: decode_id_set(
                            fields.required("ids"),
                            "match endpoint IDs",
                            1,
                            64,
                        )?,
                    },
                    role: fields.get("role").map(decode_endpoint_role).transpose()?,
                    phase: fields
                        .get("phase")
                        .map(decode_observation_phase)
                        .transpose()?,
                })
            }
            record => unreachable!("match endpoint selector returned {record:?}"),
        }
    }

    fn decode_category_predicate(
        &mut self,
        expr: &Expr,
        context: DecodeContext,
    ) -> Result<CategoryPredicate, PolicySourceError> {
        match select_record(
            expr,
            &[PolicyRecord::CategoryAny, PolicyRecord::CategoryAll],
            "category predicate",
        )? {
            PolicyRecord::CategoryAny => {
                let fields = RecordCursor::parse(expr, PolicyRecord::CategoryAny, context)?;
                Ok(CategoryPredicate::Any {
                    categories: decode_id_set(
                        fields.positional(0).expect("required category vector"),
                        "categories",
                        1,
                        64,
                    )?,
                })
            }
            PolicyRecord::CategoryAll => {
                let fields = RecordCursor::parse(expr, PolicyRecord::CategoryAll, context)?;
                Ok(CategoryPredicate::All {
                    categories: decode_id_set(
                        fields.positional(0).expect("required category vector"),
                        "categories",
                        1,
                        64,
                    )?,
                })
            }
            record => unreachable!("category predicate selector returned {record:?}"),
        }
    }

    fn decode_endpoint_predicate(
        &mut self,
        expr: &Expr,
        context: DecodeContext,
    ) -> Result<EndpointPredicate, PolicySourceError> {
        match select_record(
            expr,
            &[
                PolicyRecord::CategoriesPredicate,
                PolicyRecord::EndpointsPredicate,
            ],
            "endpoint predicate",
        )? {
            PolicyRecord::CategoriesPredicate => {
                let fields = RecordCursor::parse(expr, PolicyRecord::CategoriesPredicate, context)?;
                match (fields.get("any"), fields.get("all")) {
                    (Some(value), None) => Ok(EndpointPredicate::Categories {
                        predicate: CategoryPredicate::Any {
                            categories: decode_id_set(value, "categories", 1, 64)?,
                        },
                    }),
                    (None, Some(value)) => Ok(EndpointPredicate::Categories {
                        predicate: CategoryPredicate::All {
                            categories: decode_id_set(value, "categories", 1, 64)?,
                        },
                    }),
                    (None, None) => Err(source_error(
                        "missing-predicate-variant",
                        expr.range.clone(),
                        "categories predicate requires exactly one of :any or :all",
                    )),
                    (Some(_), Some(value)) => Err(source_error(
                        "conflicting-predicate-variant",
                        value.range.clone(),
                        "categories :any and :all are mutually exclusive",
                    )),
                }
            }
            PolicyRecord::EndpointsPredicate => {
                let fields = RecordCursor::parse(expr, PolicyRecord::EndpointsPredicate, context)?;
                let endpoints = decode_unique_values(
                    fields.positional(0).expect("required endpoint vector"),
                    "endpoint references",
                    1,
                    64,
                    |value| self.decode_endpoint_ref(value, context),
                    endpoint_ref_key,
                )?;
                Ok(EndpointPredicate::Exact { endpoints })
            }
            record => unreachable!("endpoint predicate selector returned {record:?}"),
        }
    }

    fn decode_endpoint_ref(
        &mut self,
        expr: &Expr,
        context: DecodeContext,
    ) -> Result<EndpointRef, PolicySourceError> {
        let fields = RecordCursor::parse(expr, PolicyRecord::EndpointRef, context)?;
        match (
            fields.get("local"),
            fields.get("catalog"),
            fields.get("entry"),
            fields.get("match-endpoint"),
        ) {
            (Some(local), None, None, None) => Ok(EndpointRef::Local {
                entry_id: parse_identifier(local, "local endpoint ID")?,
            }),
            (None, Some(catalog), Some(entry), None) => {
                let reference = self.decode_catalog(catalog, context)?;
                if matches!(reference, CatalogRef::AnyRegistered { .. }) {
                    return Err(source_error(
                        "invalid-endpoint-reference",
                        catalog.range.clone(),
                        "an exact endpoint-ref requires a named catalog, not :any-registered",
                    ));
                }
                Ok(EndpointRef::Catalog {
                    catalog: reference,
                    entry_id: parse_identifier(entry, "catalog endpoint ID")?,
                })
            }
            (None, None, None, Some(endpoint)) => Ok(EndpointRef::MatchEndpoint {
                endpoint_id: parse_identifier(endpoint, "match endpoint ID")?,
            }),
            _ => Err(source_error(
                "invalid-endpoint-reference",
                expr.range.clone(),
                "endpoint-ref requires exactly :local, :catalog with :entry, or :match-endpoint",
            )),
        }
    }

    fn decode_taint_source(
        &mut self,
        expr: &Expr,
        path: &str,
    ) -> Result<TaintSourceSpec, PolicySourceError> {
        let context = DecodeContext::policy(PolicyAnalysisKind::Taint);
        let fields = RecordCursor::parse(expr, PolicyRecord::Source, context)?;
        let (id, selector_path) = self.decode_local_taint_entry(&fields, path, "source ID")?;
        let display_name = expect_string(
            fields.required("display-name"),
            "source display name",
            MAX_DISPLAY_TEXT_BYTES,
        )?;
        let categories = decode_id_set(fields.required("categories"), "source categories", 1, 64)?;
        let (selector, bind) =
            self.decode_selector_and_port(&fields, context, &selector_path, "bind")?;
        Ok(TaintSourceSpec {
            id,
            display_name,
            categories,
            selector,
            bind,
            labels: decode_id_set(fields.required("labels"), "source labels", 1, 64)?,
            threat_model: fields
                .get("threat-model")
                .map(decode_threat_model)
                .transpose()?,
            evidence: fields
                .get("evidence")
                .map(|value| self.decode_source_evidence(value, context))
                .transpose()?,
        })
    }

    fn decode_taint_sink(
        &mut self,
        expr: &Expr,
        path: &str,
    ) -> Result<TaintSinkSpec, PolicySourceError> {
        let context = DecodeContext::policy(PolicyAnalysisKind::Taint);
        let fields = RecordCursor::parse(expr, PolicyRecord::Sink, context)?;
        let (id, selector_path) = self.decode_local_taint_entry(&fields, path, "sink ID")?;
        let display_name = expect_string(
            fields.required("display-name"),
            "sink display name",
            MAX_DISPLAY_TEXT_BYTES,
        )?;
        let categories = decode_id_set(fields.required("categories"), "sink categories", 1, 64)?;
        let selector =
            self.decode_selector(fields.required("selector"), context, &selector_path)?;
        let dangerous_operand = decode_binding(
            self.schema_version,
            fields.required("dangerous-operand"),
            context,
            PolicyValueShape::SinkPolicyPort,
        )
        .map(decoded_binding_to_port)?;
        if let PolicyPort::FieldOf { base, .. } = &dangerous_operand
            && !matches!(
                base.as_ref(),
                PolicyPort::ArgumentIndex { .. } | PolicyPort::ArgumentName { .. }
            )
        {
            return Err(source_error(
                "binding-not-allowed",
                fields.required("dangerous-operand").range.clone(),
                "a sink field must be of an argument",
            ));
        }
        Ok(TaintSinkSpec {
            id,
            display_name,
            categories,
            selector,
            dangerous_operand,
            accepts: decode_id_set(fields.required("accepts"), "accepted labels", 1, 64)?,
            tags: fields
                .get("tags")
                .map(|value| decode_id_set(value, "sink tags", 0, 64))
                .transpose()?
                .unwrap_or_default(),
            impacts: fields
                .get("impacts")
                .map(|value| decode_id_set(value, "sink impacts", 0, 64))
                .transpose()?
                .unwrap_or_default(),
        })
    }

    fn decode_sanitizer(
        &mut self,
        expr: &Expr,
        path: &str,
    ) -> Result<TaintSanitizerSpec, PolicySourceError> {
        let context = DecodeContext::policy(PolicyAnalysisKind::Taint);
        let fields = RecordCursor::parse(expr, PolicyRecord::Sanitizer, context)?;
        let (id, selector_path) = self.decode_local_taint_entry(&fields, path, "sanitizer ID")?;
        let selector =
            self.decode_selector(fields.required("selector"), context, &selector_path)?;
        let kind = self.decode_sanitizer_kind(expr, &fields, context, &selector_path)?;
        validate_sanitizer_arity(&selector, &kind)
            .map_err(|message| source_error("sanitizer-arity", expr.range.clone(), message))?;
        Ok(TaintSanitizerSpec {
            categories: decode_optional_categories(&fields)?,
            id,
            selector,
            kind,
            removes: decode_id_set(fields.required("removes"), "removed labels", 1, 64)?,
        })
    }

    fn decode_sanitizer_kind(
        &mut self,
        expr: &Expr,
        fields: &RecordCursor<'_>,
        context: DecodeContext,
        path: &str,
    ) -> Result<TaintSanitizerKind, PolicySourceError> {
        match (
            fields.get("input"),
            fields.get("output"),
            fields.get("when"),
            fields.get("sanitizes"),
            fields.get("requires"),
        ) {
            (Some(input), Some(output), None, None, None) => Ok(TaintSanitizerKind::Transfer {
                input: decode_policy_port(self.schema_version, input, context)?,
                output: decode_policy_port(self.schema_version, output, context)?,
            }),
            (None, None, Some(when), Some(sanitizes), requires) => {
                let result = RecordCursor::parse(when, PolicyRecord::Result, context)?;
                let value = result.positional(0).ok_or_else(|| {
                    source_error(
                        "missing-field",
                        when.range.clone(),
                        "a conditional result requires true, false, nil or non-nil",
                    )
                })?;
                let result_value =
                    match expect_atom(value, AtomDomain::SanitizerResult, "sanitizer result")? {
                        PolicyAtomValue::SanitizerTrue => TaintSanitizerResult::True,
                        PolicyAtomValue::SanitizerFalse => TaintSanitizerResult::False,
                        PolicyAtomValue::SanitizerNil => TaintSanitizerResult::Nil,
                        PolicyAtomValue::SanitizerNonNil => TaintSanitizerResult::NonNil,
                        value => unreachable!("sanitizer result registry returned {value:?}"),
                    };
                let when = TaintSanitizerWhen {
                    result: result_value,
                    index: result
                        .get("index")
                        .map(|value| expect_u32(value, "result index", true))
                        .transpose()?,
                };
                let sanitizes = decode_sanitizer_operand(self.schema_version, sanitizes, context)?;
                let decoded_requires = self.decode_guard_requirements(requires, context, path)?;
                Ok(TaintSanitizerKind::Conditional {
                    when,
                    sanitizes,
                    requires: decoded_requires,
                })
            }
            _ => Err(source_error(
                "sanitizer-shape",
                expr.range.clone(),
                "use exactly one sanitizer shape: :input and :output, or :when and :sanitizes with optional :requires",
            )),
        }
    }

    fn decode_guard_requirements(
        &mut self,
        requires: Option<&Expr>,
        context: DecodeContext,
        path: &str,
    ) -> Result<Vec<TaintSanitizerRequirement>, PolicySourceError> {
        let mut decoded_requires = Vec::new();
        if let Some(requires) = requires {
            for (index, requirement) in expect_vector(requires, "sanitizer requirements", 1, 64)?
                .iter()
                .enumerate()
            {
                let record = select_record(
                    requirement,
                    &[PolicyRecord::ReceiverRequirement, PolicyRecord::Argument],
                    "sanitizer requirement",
                )?;
                let item = RecordCursor::parse(requirement, record, context)?;
                let operand = if record == PolicyRecord::ReceiverRequirement {
                    TaintSanitizerOperand::Receiver
                } else {
                    if item.get("name").is_some() {
                        return Err(source_error(
                            "binding-not-allowed",
                            requirement.range.clone(),
                            "sanitizer arguments require an index",
                        ));
                    }
                    TaintSanitizerOperand::Argument {
                        index: expect_u32(
                            item.get("index").ok_or_else(|| {
                                source_error(
                                    "missing-field",
                                    requirement.range.clone(),
                                    "argument requires :index",
                                )
                            })?,
                            "argument index",
                            true,
                        )?,
                    }
                };
                let condition = match (
                    item.get("constant"),
                    item.get("equals"),
                    item.get("result-of"),
                ) {
                    (Some(value), None, None) => {
                        if !decode_boolean(value, "constant requirement")? {
                            return Err(source_error(
                                "invalid-requirement",
                                value.range.clone(),
                                ":constant requires true",
                            ));
                        }
                        TaintSanitizerCondition::Constant
                    }
                    (None, Some(value), None) => {
                        TaintSanitizerCondition::Equals(decode_sanitizer_literal(value)?)
                    }
                    (None, None, Some(value)) => {
                        TaintSanitizerCondition::ResultOf(self.decode_selector(
                            value,
                            context,
                            &format!("{path}/requires/{index}/result_of"),
                        )?)
                    }
                    _ => {
                        return Err(source_error(
                            "invalid-requirement",
                            requirement.range.clone(),
                            "requires items need exactly one of :constant, :equals or :result-of",
                        ));
                    }
                };
                let decoded = TaintSanitizerRequirement { operand, condition };
                let key = crate::canonical::sanitizer_requirement_to_json(&decoded);
                if decoded_requires.iter().any(|previous| {
                    crate::canonical::sanitizer_requirement_to_json(previous) == key
                }) {
                    return Err(source_error(
                        "duplicate-requirement",
                        requirement.range.clone(),
                        "duplicate sanitizer requirement",
                    ));
                }
                decoded_requires.push(decoded);
            }
        }
        Ok(decoded_requires)
    }

    fn decode_entry_point(
        &mut self,
        expr: &Expr,
        path: &str,
    ) -> Result<TaintEntryPointSpec, PolicySourceError> {
        let context = DecodeContext::policy(PolicyAnalysisKind::Taint);
        let fields = RecordCursor::parse(expr, PolicyRecord::EntryPoint, context)?;
        let (id, selector_path) = self.decode_local_taint_entry(&fields, path, "entry-point ID")?;
        let binding = match (fields.get("parameter"), fields.get("labels")) {
            (None, None) => TaintEntryPointBinding::ExecutionRoot,
            (Some(parameter), Some(labels)) => TaintEntryPointBinding::ParameterSource {
                parameter: decode_entry_point_parameter(parameter, context)?,
                labels: decode_id_set(labels, "entry-point labels", 1, 64)?,
            },
            _ => {
                return Err(source_error(
                    "incomplete-entry-point-binding",
                    expr.range.clone(),
                    "entry-point requires both :parameter and non-empty :labels, or neither",
                ));
            }
        };
        Ok(TaintEntryPointSpec {
            id,
            selector: self.decode_selector(fields.required("selector"), context, &selector_path)?,
            binding,
        })
    }

    fn decode_transform(
        &mut self,
        expr: &Expr,
        path: &str,
    ) -> Result<TaintTransformSpec, PolicySourceError> {
        let context = DecodeContext::policy(PolicyAnalysisKind::Taint);
        let fields = RecordCursor::parse(expr, PolicyRecord::TransformEntry, context)?;
        let (id, selector_path) = self.decode_local_taint_entry(&fields, path, "transform ID")?;
        let removes = fields
            .get("removes")
            .map(|value| decode_id_set(value, "removed labels", 0, 64))
            .transpose()?
            .unwrap_or_default();
        let adds = fields
            .get("adds")
            .map(|value| decode_id_set(value, "added labels", 0, 64))
            .transpose()?
            .unwrap_or_default();
        if removes.is_empty() && adds.is_empty() {
            return Err(source_error(
                "empty-transform",
                expr.range.clone(),
                "transform requires at least one removed or added label",
            ));
        }
        let (selector, input, output) =
            self.decode_selector_input_output(&fields, context, &selector_path)?;
        Ok(TaintTransformSpec {
            categories: decode_optional_categories(&fields)?,
            selector,
            id,
            input,
            output,
            removes,
            adds,
        })
    }

    fn decode_external_model(
        &mut self,
        expr: &Expr,
        path: &str,
    ) -> Result<TaintExternalModelSpec, PolicySourceError> {
        let context = DecodeContext::policy(PolicyAnalysisKind::Taint);
        let fields = RecordCursor::parse(expr, PolicyRecord::ExternalModel, context)?;
        let id: TaintEntryId = parse_identifier(fields.required("id"), "external-model ID")?;
        self.register_local_taint_entry(&id, fields.required("id"))?;
        let transfer_values = expect_vector(
            fields.required("transfers"),
            "external-model transfers",
            1,
            256,
        )?;
        let mut transfers = Vec::with_capacity(transfer_values.len());
        for value in transfer_values {
            let transfer = self.decode_transfer(value, context)?;
            if transfers.contains(&transfer) {
                return Err(source_error(
                    "duplicate-set-value",
                    value.range.clone(),
                    "duplicate external-model transfer",
                ));
            }
            transfers.push(transfer);
        }
        Ok(TaintExternalModelSpec {
            categories: decode_optional_categories(&fields)?,
            selector: self.decode_selector(
                fields.required("selector"),
                context,
                &format!(
                    "{path}/entries/{}/selector",
                    json_pointer_segment(id.as_str())
                ),
            )?,
            id,
            transfers,
        })
    }

    fn decode_transfer(
        &mut self,
        expr: &Expr,
        context: DecodeContext,
    ) -> Result<TaintTransferSpec, PolicySourceError> {
        let fields = RecordCursor::parse(expr, PolicyRecord::Transfer, context)?;
        Ok(TaintTransferSpec {
            from: decoded_binding_to_port(decode_binding(
                self.schema_version,
                fields.required("from"),
                context,
                PolicyValueShape::ExternalModelPort,
            )?),
            to: decoded_binding_to_port(decode_binding(
                self.schema_version,
                fields.required("to"),
                context,
                PolicyValueShape::ExternalModelWritePort,
            )?),
            labels: decode_id_set(fields.required("labels"), "transfer labels", 1, 64)?,
            effect: self.decode_transfer_effect(fields.required("effect"), context)?,
        })
    }

    fn decode_transfer_effect(
        &mut self,
        expr: &Expr,
        context: DecodeContext,
    ) -> Result<TaintTransferEffect, PolicySourceError> {
        if expr.as_symbol().is_some() {
            return match expect_atom(expr, AtomDomain::TransferEffect, "transfer effect")? {
                PolicyAtomValue::EffectPropagate => Ok(TaintTransferEffect::Propagate),
                value => unreachable!("TransferEffect registry returned {value:?}"),
            };
        }
        match select_record(
            expr,
            &[PolicyRecord::SanitizeEffect, PolicyRecord::TransformEffect],
            "structured transfer effect",
        )? {
            PolicyRecord::SanitizeEffect => {
                let fields = RecordCursor::parse(expr, PolicyRecord::SanitizeEffect, context)?;
                Ok(TaintTransferEffect::Sanitize {
                    removes: decode_id_set(fields.required("removes"), "removed labels", 1, 64)?,
                })
            }
            PolicyRecord::TransformEffect => {
                let fields = RecordCursor::parse(expr, PolicyRecord::TransformEffect, context)?;
                let removes = fields
                    .get("removes")
                    .map(|value| decode_id_set(value, "removed labels", 0, 64))
                    .transpose()?
                    .unwrap_or_default();
                let adds = fields
                    .get("adds")
                    .map(|value| decode_id_set(value, "added labels", 0, 64))
                    .transpose()?
                    .unwrap_or_default();
                if removes.is_empty() && adds.is_empty() {
                    return Err(source_error(
                        "empty-transform",
                        expr.range.clone(),
                        "transform effect requires at least one removed or added label",
                    ));
                }
                Ok(TaintTransferEffect::Transform { removes, adds })
            }
            record => unreachable!("transfer effect selector returned {record:?}"),
        }
    }

    fn decode_finding_combinations(
        &mut self,
        expr: &Expr,
        path: &str,
    ) -> Result<Vec<FindingCombinationSpec>, PolicySourceError> {
        let context = DecodeContext::policy(PolicyAnalysisKind::Taint);
        let values = expect_vector(expr, "finding combinations", 0, 256)?;
        let mut result = Vec::with_capacity(values.len());
        let mut ids = HashSet::with_capacity(values.len());
        let mut graph = Vec::with_capacity(values.len());
        for value in values {
            let fields = RecordCursor::parse(value, PolicyRecord::FindingCombination, context)?;
            let id: FindingCombinationId =
                parse_identifier(fields.required("id"), "finding combination ID")?;
            if !ids.insert(id.as_str().to_string()) {
                return Err(source_error(
                    "duplicate-combination-id",
                    fields.required("id").range.clone(),
                    format!("duplicate finding-combination ID `{id}`"),
                ));
            }
            let supersedes = fields
                .get("supersedes")
                .map(|item| {
                    decode_spanned_id_set::<FindingCombinationId>(
                        item,
                        "superseded combinations",
                        0,
                        64,
                    )
                })
                .transpose()?
                .unwrap_or_default();
            graph.push(NamedGraphNode {
                id: id.as_str().to_string(),
                edges: supersedes
                    .iter()
                    .map(|target| NamedGraphEdge {
                        target: target.value.as_str().to_string(),
                        range: target.range.clone(),
                    })
                    .collect(),
            });
            let dependency_path = format!("{path}/{}", json_pointer_segment(id.as_str()));
            if let Some(item) = fields.get("add-classifications") {
                self.combination_classification_ranges
                    .push(item.range.clone());
            }
            result.push(FindingCombinationSpec {
                id,
                source: self.decode_endpoint_predicate(fields.required("source"), context)?,
                sink: self.decode_endpoint_predicate(fields.required("sink"), context)?,
                message: expect_string(
                    fields.required("message"),
                    "combination message",
                    MAX_DISPLAY_TEXT_BYTES,
                )?,
                severity: fields
                    .get("severity")
                    .map(|item| self.decode_severity(item))
                    .transpose()?,
                add_classifications: fields
                    .get("add-classifications")
                    .map(|item| {
                        decode_unique_values(
                            item,
                            "added classifications",
                            0,
                            64,
                            |entry| self.decode_taxonomy_classification(entry, context),
                            taxonomy_key,
                        )
                    })
                    .transpose()?
                    .unwrap_or_default(),
                supersedes: supersedes.into_iter().map(|target| target.value).collect(),
            });
            self.map(dependency_path, value);
        }
        validate_named_graph(&graph, "finding-combination")?;
        result.sort_by(|left, right| left.id.as_str().cmp(right.id.as_str()));
        Ok(result)
    }

    fn decode_typestate_analysis(
        &mut self,
        fields: &RecordCursor<'_>,
        path: &str,
    ) -> Result<TypestatePolicySpec, PolicySourceError> {
        match expect_atom(
            fields.required("mode"),
            AtomDomain::TaintMode,
            "typestate mode",
        )? {
            PolicyAtomValue::ModeMay => {}
            value => unreachable!("TaintMode registry returned {value:?}"),
        }
        Ok(TypestatePolicySpec {
            mode: MayMode::May,
            call_modeling: fields
                .get("call-modeling")
                .map(|value| self.decode_call_modeling(value, PolicyAnalysisKind::Typestate))
                .transpose()?
                .unwrap_or_default(),
            subjects: self
                .decode_subject_set(fields.required("subjects"), &format!("{path}/subjects"))?,
            uncertainty: self.decode_uncertainty(fields.required("uncertainty"))?,
            automaton: self
                .decode_automaton(fields.required("automaton"), &format!("{path}/automaton"))?,
        })
    }

    fn decode_subject_set(
        &mut self,
        expr: &Expr,
        path: &str,
    ) -> Result<TypestateSubjectSet, PolicySourceError> {
        let context = DecodeContext::policy(PolicyAnalysisKind::Typestate);
        let fields = RecordCursor::parse(expr, PolicyRecord::SubjectSet, context)?;
        let include_matches = fields
            .get("include-matches")
            .map(|value| {
                decode_unique_values(
                    value,
                    "typestate subject match sets",
                    0,
                    64,
                    |item| {
                        let parsed = self.decode_match_endpoint_set(item, context)?;
                        debug_assert!(parsed.role.is_none() && parsed.phase.is_none());
                        Ok(parsed.set)
                    },
                    match_set_key,
                )
            })
            .transpose()?
            .unwrap_or_default();
        let values = fields
            .get("entries")
            .map(|value| expect_vector(value, "typestate subjects", 0, 256))
            .transpose()?
            .unwrap_or_default();
        let mut entries = Vec::with_capacity(values.len());
        let mut ids = HashSet::with_capacity(values.len());
        for value in values {
            let record = RecordCursor::parse(value, PolicyRecord::Subject, context)?;
            let id: TaintEntryId = parse_identifier(record.required("id"), "subject ID")?;
            if !ids.insert(id.as_str().to_string()) {
                return Err(source_error(
                    "duplicate-subject-id",
                    record.required("id").range.clone(),
                    format!("duplicate subject ID `{id}`"),
                ));
            }
            let selector_path = format!(
                "{path}/entries/{}/selector",
                json_pointer_segment(id.as_str())
            );
            let selector =
                self.decode_selector(record.required("selector"), context, &selector_path)?;
            let subject = decoded_binding_to_seed(decode_binding(
                self.schema_version,
                record.required("subject"),
                context,
                PolicyValueShape::TypestateBinding,
            )?);
            entries.push(TypestateSubjectSpec {
                id,
                selector,
                subject,
            });
        }
        entries.sort_by(|left, right| left.id.as_str().cmp(right.id.as_str()));
        Ok(TypestateSubjectSet {
            include_matches,
            entries,
        })
    }

    fn decode_uncertainty(
        &mut self,
        expr: &Expr,
    ) -> Result<TypestateUncertaintySpec, PolicySourceError> {
        let context = DecodeContext::policy(PolicyAnalysisKind::Typestate);
        let fields = RecordCursor::parse(expr, PolicyRecord::Uncertainty, context)?;
        match expect_atom(
            fields.required("escape"),
            AtomDomain::Uncertainty,
            "uncertainty policy",
        )? {
            PolicyAtomValue::UncertaintyInconclusive => {}
            atom => unreachable!("Uncertainty registry returned {atom:?}"),
        }
        Ok(TypestateUncertaintySpec {
            escape: InconclusivePolicy::Inconclusive,
        })
    }

    fn decode_call_modeling(
        &mut self,
        expr: &Expr,
        analysis: PolicyAnalysisKind,
    ) -> Result<CallModelingSpec, PolicySourceError> {
        let context = DecodeContext::policy(analysis);
        let fields = RecordCursor::parse(expr, PolicyRecord::CallModeling, context)?;
        let unmodeled = match expect_atom(
            fields.required("unmodeled"),
            AtomDomain::UnmodeledCallBehavior,
            "unmodeled call behavior",
        )? {
            PolicyAtomValue::UnmodeledCallParanoid => UnmodeledCallBehavior::Paranoid,
            PolicyAtomValue::UnmodeledCallOptimistic => UnmodeledCallBehavior::Optimistic,
            PolicyAtomValue::UnmodeledCallRequireModel => UnmodeledCallBehavior::RequireModel,
            atom => unreachable!("UnmodeledCallBehavior registry returned {atom:?}"),
        };
        Ok(CallModelingSpec { unmodeled })
    }

    fn decode_on_unknown(
        &mut self,
        expr: &Expr,
        analysis: PolicyAnalysisKind,
    ) -> Result<OnUnknownSpec, PolicySourceError> {
        let context = DecodeContext::policy(analysis);
        let fields = RecordCursor::parse(expr, PolicyRecord::OnUnknown, context)?;
        let verdict = match expect_atom(
            fields.required("verdict"),
            AtomDomain::UnknownVerdict,
            "unknown-result verdict",
        )? {
            PolicyAtomValue::UnknownVerdictAbstain => UnknownVerdict::Abstain,
            PolicyAtomValue::UnknownVerdictWarnUnreliable => UnknownVerdict::WarnUnreliable,
            PolicyAtomValue::UnknownVerdictFailClosed => UnknownVerdict::FailClosed,
            PolicyAtomValue::UnknownVerdictTreatMayAsFinding => UnknownVerdict::TreatMayAsFinding,
            atom => unreachable!("UnknownVerdict registry returned {atom:?}"),
        };
        Ok(OnUnknownSpec { verdict })
    }

    fn decode_completion(
        &mut self,
        expr: &Expr,
        analysis: PolicyAnalysisKind,
    ) -> Result<bool, PolicySourceError> {
        let fields = RecordCursor::parse(
            expr,
            PolicyRecord::InconclusiveOn,
            DecodeContext::policy(analysis),
        )?;
        let markers = expect_vector(
            fields.positional(0).expect("required completion markers"),
            "completion markers",
            1,
            1,
        )?;
        let marker = expect_atom(
            &markers[0],
            AtomDomain::CompletionMarker,
            "completion marker",
        )?;
        Ok(matches!(
            marker,
            PolicyAtomValue::CompletionMarkerDepthBoundReached
        ))
    }

    fn decode_automaton(
        &mut self,
        expr: &Expr,
        path: &str,
    ) -> Result<TypestateAutomatonSpec, PolicySourceError> {
        let context = DecodeContext::policy(PolicyAnalysisKind::Typestate);
        let fields = RecordCursor::parse(expr, PolicyRecord::Automaton, context)?;
        let states: Vec<TypestateStateId> =
            decode_id_set(fields.required("states"), "typestate states", 1, 256)?;
        let state_names = states
            .iter()
            .map(|value| value.as_str().to_string())
            .collect::<HashSet<_>>();
        let initial: TypestateStateId =
            parse_identifier(fields.required("initial"), "initial state")?;
        if !state_names.contains(initial.as_str()) {
            return Err(source_error(
                "unknown-typestate-state",
                fields.required("initial").range.clone(),
                format!("initial state `{initial}` is not declared in :states"),
            ));
        }
        let accepting_states_with_ranges = decode_spanned_id_set::<TypestateStateId>(
            fields.required("accepting-states"),
            "accepting states",
            1,
            256,
        )?;
        let error_states_with_ranges = decode_spanned_id_set::<TypestateStateId>(
            fields.required("error-states"),
            "error states",
            1,
            256,
        )?;
        for (kind, values) in [
            ("accepting", &accepting_states_with_ranges),
            ("error", &error_states_with_ranges),
        ] {
            for value in values {
                if !state_names.contains(value.value.as_str()) {
                    return Err(source_error(
                        "unknown-typestate-state",
                        value.range.clone(),
                        format!("{kind} state `{}` is not declared in :states", value.value),
                    ));
                }
            }
        }
        let accepting_names = accepting_states_with_ranges
            .iter()
            .map(|value| value.value.as_str())
            .collect::<HashSet<_>>();
        if let Some(overlap) = error_states_with_ranges
            .iter()
            .find(|value| accepting_names.contains(value.value.as_str()))
        {
            return Err(source_error(
                "conflicting-state-classification",
                overlap.range.clone(),
                format!(
                    "state `{}` cannot be both accepting and error",
                    overlap.value
                ),
            ));
        }
        let accepting_states = accepting_states_with_ranges
            .iter()
            .map(|value| value.value.clone())
            .collect::<Vec<_>>();
        let error_states = error_states_with_ranges
            .iter()
            .map(|value| value.value.clone())
            .collect::<Vec<_>>();

        let event_values = expect_vector(fields.required("events"), "typestate events", 1, 256)?;
        let mut events = Vec::with_capacity(event_values.len());
        let mut event_names = HashSet::with_capacity(event_values.len());
        let mut event_graph = Vec::with_capacity(event_values.len());
        for value in event_values {
            let (event, graph_node) = self.decode_typestate_event(value, path, &mut event_names)?;
            events.push(event);
            event_graph.push(graph_node);
        }
        validate_named_graph(&event_graph, "typestate event")?;
        let event_set = fields
            .get("event-set")
            .map(|value| {
                let set = RecordCursor::parse(value, PolicyRecord::EventSet, context)?;
                let name = namespaced_effect_id(set.required("name"), "event-set name")?;
                let version = expect_u32(set.required("version"), "event-set version", false)?;
                let effects =
                    decode_string_set(set.required("effects"), "event-set effects", 1, 256)?;
                for effect in &effects {
                    validate_namespaced_effect_id(
                        effect,
                        set.required("effects"),
                        "event-set effect",
                    )?;
                }
                Ok::<_, PolicySourceError>(TypestateEventSetSpec {
                    name,
                    version,
                    effects,
                })
            })
            .transpose()?;
        if let Some(set) = &event_set {
            if !events.iter().any(|event| event.semantic_effect.is_some()) {
                return Err(source_error(
                    "event-set-without-mapped-event",
                    fields.required("event-set").range.clone(),
                    "event set has no mapped event",
                ));
            }
            for event in &events {
                if let Some(effect) = &event.semantic_effect
                    && !set.effects.contains(effect)
                {
                    return Err(source_error(
                        "semantic-effect-outside-event-set",
                        fields.required("event-set").range.clone(),
                        format!(
                            "event `{}` maps effect `{effect}` outside the event set",
                            event.id
                        ),
                    ));
                }
            }
        } else if events.iter().any(|event| event.semantic_effect.is_some()) {
            return Err(source_error(
                "missing-event-set",
                expr.range.clone(),
                "mapped typestate events require an event set",
            ));
        }

        let transition_values = expect_vector(
            fields.required("transitions"),
            "typestate transitions",
            1,
            4_096,
        )?;
        let mut transitions = Vec::with_capacity(transition_values.len());
        let mut transition_keys = HashMap::<(String, String), String>::new();
        for value in transition_values {
            let record = RecordCursor::parse(value, PolicyRecord::Transition, context)?;
            let from: TypestateStateId =
                parse_identifier(record.required("from"), "transition source state")?;
            let on: TypestateEventId = parse_identifier(record.required("on"), "transition event")?;
            let to: TypestateStateId =
                parse_identifier(record.required("to"), "transition destination state")?;
            if !state_names.contains(from.as_str()) {
                return Err(source_error(
                    "unknown-typestate-state",
                    record.required("from").range.clone(),
                    format!("transition references undeclared state `{from}`"),
                ));
            }
            if !state_names.contains(to.as_str()) {
                return Err(source_error(
                    "unknown-typestate-state",
                    record.required("to").range.clone(),
                    format!("transition references undeclared state `{to}`"),
                ));
            }
            if !event_names.contains(on.as_str()) {
                return Err(source_error(
                    "unknown-typestate-event",
                    record.required("on").range.clone(),
                    format!("transition references undeclared event `{on}`"),
                ));
            }
            let key = (from.as_str().to_string(), on.as_str().to_string());
            if let Some(previous) = transition_keys.insert(key, to.as_str().to_string()) {
                let message = if previous == to.as_str() {
                    "duplicate transition for the same state and event".to_string()
                } else {
                    format!("non-deterministic transition for state `{from}` and event `{on}`")
                };
                return Err(source_error(
                    "non-deterministic-transition",
                    record.required("on").range.clone(),
                    message,
                ));
            }
            transitions.push(TypestateTransitionSpec { from, on, to });
        }

        let expectation_values = fields
            .get("terminal-expectations")
            .map(|value| expect_vector(value, "terminal expectations", 0, 256))
            .transpose()?
            .unwrap_or_default();
        let mut terminal_expectations = Vec::with_capacity(expectation_values.len());
        let mut expectation_names = HashSet::with_capacity(expectation_values.len());
        let mut expectation_graph = Vec::with_capacity(expectation_values.len());
        for value in expectation_values {
            let (expectation, graph_node) =
                self.decode_terminal_expectation(value, &accepting_names, path)?;
            if !expectation_names.insert(expectation.id.as_str().to_string()) {
                return Err(source_error(
                    "duplicate-expectation-id",
                    raw_keyword_value(value, "id")?
                        .expect("decoded terminal expectation has an ID")
                        .range
                        .clone(),
                    format!("duplicate terminal expectation ID `{}`", expectation.id),
                ));
            }
            terminal_expectations.push(expectation);
            expectation_graph.push(graph_node);
        }
        validate_named_graph(&expectation_graph, "terminal expectation")?;
        events.sort_by(|left, right| left.id.as_str().cmp(right.id.as_str()));
        transitions.sort_by(|left, right| {
            (left.from.as_str(), left.on.as_str(), left.to.as_str()).cmp(&(
                right.from.as_str(),
                right.on.as_str(),
                right.to.as_str(),
            ))
        });
        terminal_expectations.sort_by(|left, right| left.id.as_str().cmp(right.id.as_str()));
        // Older engines reject :transfers as unknown-field in RecordCursor::parse
        // (source.rs:5795-5799 before this addition); no capability gate is needed.
        let mut transfers = Vec::new();
        let mut transfer_ids = HashSet::new();
        if let Some(value) = fields.get("transfers") {
            for value in expect_vector(value, "typestate transfers", 0, 256)? {
                let record = RecordCursor::parse(value, PolicyRecord::TypestateTransfer, context)?;
                let id: TypestateEventId = parse_identifier(record.required("id"), "transfer ID")?;
                if !transfer_ids.insert(id.clone()) {
                    return Err(source_error(
                        "duplicate-transfer-id",
                        value.range.clone(),
                        "duplicate transfer ID",
                    ));
                }
                let calls = RecordCursor::parse(
                    record.required("calls"),
                    PolicyRecord::TypestateTransferCalls,
                    context,
                )?;
                let from_expr = calls.required("from");
                let from = decoded_binding_to_call(
                    decode_binding(
                        self.schema_version,
                        from_expr,
                        context,
                        PolicyValueShape::TypestateCallBinding,
                    )?,
                    from_expr.range.clone(),
                )?;
                if !matches!(
                    from,
                    TypestateCallBinding::Receiver | TypestateCallBinding::ArgumentIndex { .. }
                ) {
                    return Err(source_error(
                        "invalid-transfer-source",
                        from_expr.range.clone(),
                        "transfer source must be receiver or an indexed argument",
                    ));
                }
                if calls.required("to").as_symbol() != Some("return-value") {
                    return Err(source_error(
                        "invalid-transfer-destination",
                        calls.required("to").range.clone(),
                        "transfer destination must be return-value",
                    ));
                }
                let selector_path = typestate_transfer_selector_path(&id);
                let selector =
                    self.decode_selector(calls.required("selector"), context, &selector_path)?;
                transfers.push(TypestateTransferSpec { id, selector, from });
            }
        }
        transfers.sort_by(|left, right| left.id.cmp(&right.id));
        Ok(TypestateAutomatonSpec {
            transfers,
            event_set,
            states,
            initial,
            accepting_states,
            error_states,
            events,
            transitions,
            terminal_expectations,
        })
    }

    fn decode_typestate_event(
        &mut self,
        expr: &Expr,
        path: &str,
        event_names: &mut HashSet<String>,
    ) -> Result<(TypestateEventSpec, NamedGraphNode), PolicySourceError> {
        let context = DecodeContext::policy(PolicyAnalysisKind::Typestate);
        let fields = RecordCursor::parse(expr, PolicyRecord::Event, context)?;
        let id: TypestateEventId = parse_identifier(fields.required("id"), "typestate event ID")?;
        if !event_names.insert(id.as_str().to_owned()) {
            return Err(source_error(
                "duplicate-event-id",
                fields.required("id").range.clone(),
                format!("duplicate typestate event ID `{id}`"),
            ));
        }
        let event_path = format!("{path}/events/{}", json_pointer_segment(id.as_str()));
        self.map(event_path.clone(), expr);
        let trigger = match (fields.get("calls"), fields.get("matches"), fields.get("on")) {
            (Some(value), None, None) => self.decode_calls_trigger(value, &id)?,
            (None, Some(value), None) => {
                let parsed = self.decode_match_endpoint_set(
                    value,
                    context.with_record(PolicyRecordContext::TypestateTrigger),
                )?;
                let role = parsed.role.ok_or_else(|| {
                    source_error(
                        "missing-trigger-role",
                        value.range.clone(),
                        "typestate match trigger requires :role source|sink",
                    )
                })?;
                let phase = parsed.phase.ok_or_else(|| {
                    source_error(
                        "missing-trigger-phase",
                        value.range.clone(),
                        "typestate match trigger requires :phase",
                    )
                })?;
                TypestateEventTrigger::MatchEndpoints {
                    set: parsed.set,
                    role,
                    phase,
                }
            }
            (None, None, Some(value)) => TypestateEventTrigger::SemanticEvent {
                event: self.decode_semantic_event(value)?,
            },
            _ => {
                return Err(source_error(
                    "invalid-event-trigger",
                    expr.range.clone(),
                    "event requires exactly one of :calls, :matches, or :on",
                ));
            }
        };
        let semantic_effect = fields
            .get("semantic-effect")
            .map(|value| namespaced_effect_id(value, "semantic effect"))
            .transpose()?;
        if semantic_effect.is_some()
            && matches!(
                &trigger,
                TypestateEventTrigger::Calls {
                    argument_condition: Some(_),
                    ..
                }
            )
        {
            return Err(source_error(
                "conditional-semantic-effect",
                fields.required("semantic-effect").range.clone(),
                "a mapped semantic effect cannot have a call-argument condition",
            ));
        }
        let supersedes = fields
            .get("supersedes")
            .map(|value| {
                decode_spanned_id_set::<TypestateEventId>(value, "superseded events", 0, 64)
            })
            .transpose()?
            .unwrap_or_default();
        let graph = NamedGraphNode {
            id: id.as_str().to_string(),
            edges: supersedes
                .iter()
                .map(|target| NamedGraphEdge {
                    target: target.value.as_str().to_string(),
                    range: target.range.clone(),
                })
                .collect(),
        };
        Ok((
            TypestateEventSpec {
                id,
                semantic_effect,
                trigger,
                applies_to_subjects: fields
                    .get("applies-to-subjects")
                    .map(|value| self.decode_endpoint_predicate(value, context))
                    .transpose()?,
                supersedes: supersedes.into_iter().map(|target| target.value).collect(),
            },
            graph,
        ))
    }

    fn decode_calls_trigger(
        &mut self,
        expr: &Expr,
        id: &TypestateEventId,
    ) -> Result<TypestateEventTrigger, PolicySourceError> {
        let context = DecodeContext::policy(PolicyAnalysisKind::Typestate);
        let fields = RecordCursor::parse(expr, PolicyRecord::Calls, context)?;
        let subject_expr = fields.required("subject");
        let subject = decoded_binding_to_call(
            decode_binding(
                self.schema_version,
                subject_expr,
                context,
                PolicyValueShape::TypestateCallBinding,
            )?,
            subject_expr.range.clone(),
        )?;
        let phase = decode_observation_phase(fields.required("phase"))?;
        let argument_condition = fields
            .get("condition")
            .map(|value| self.decode_argument_condition(value))
            .transpose()?;
        if matches!(
            subject,
            TypestateCallBinding::ReturnValue | TypestateCallBinding::ResultIndex { .. }
        ) && matches!(
            phase,
            EndpointObservationPhase::BeforeCall | EndpointObservationPhase::AfterExceptionalReturn
        ) {
            return Err(source_error(
                "invalid-call-binding-phase",
                fields.required("phase").range.clone(),
                "normal results can be observed only after a normal return",
            ));
        }
        if phase == EndpointObservationPhase::AtMatch {
            return Err(source_error(
                "invalid-call-binding-phase",
                fields.required("phase").range.clone(),
                "calls triggers cannot use at-match phase",
            ));
        }
        Ok(TypestateEventTrigger::Calls {
            selector: self.decode_selector(
                fields.required("selector"),
                context,
                &typestate_event_selector_path(id),
            )?,
            subject,
            phase,
            argument_condition,
        })
    }

    fn decode_argument_condition(
        &mut self,
        expr: &Expr,
    ) -> Result<TypestateArgumentCondition, PolicySourceError> {
        let context = DecodeContext::policy(PolicyAnalysisKind::Typestate);
        let fields = RecordCursor::parse(expr, PolicyRecord::ArgumentCondition, context)?;
        let argument_expr = fields.required("argument");
        let argument = decode_binding(
            self.schema_version,
            argument_expr,
            context,
            PolicyValueShape::TypestateCallBinding,
        )?;
        let index = match argument {
            DecodedBinding::ArgumentIndex(index) => index,
            DecodedBinding::ArgumentName(_) => {
                return Err(source_error(
                    "invalid-argument-condition-binding",
                    argument_expr.range.clone(),
                    "argument conditions require a positional argument index",
                ));
            }
            DecodedBinding::Receiver
            | DecodedBinding::ReturnValue(_)
            | DecodedBinding::ResultIndex(_)
            | DecodedBinding::MatchedValue
            | DecodedBinding::FieldOf { .. } => {
                return Err(source_error(
                    "invalid-argument-condition-binding",
                    argument_expr.range.clone(),
                    "argument conditions require an argument binding",
                ));
            }
        };
        let equals = decode_boolean(fields.required("equals"), "argument condition Boolean")?;
        Ok(TypestateArgumentCondition { index, equals })
    }

    fn decode_terminal_expectation(
        &mut self,
        expr: &Expr,
        accepting_states: &HashSet<&str>,
        path: &str,
    ) -> Result<(TypestateTerminalExpectationSpec, NamedGraphNode), PolicySourceError> {
        let context = DecodeContext::policy(PolicyAnalysisKind::Typestate);
        let fields = RecordCursor::parse(expr, PolicyRecord::TerminalExpectation, context)?;
        let trigger = match (fields.get("matches"), fields.get("on")) {
            (Some(value), None) => {
                let parsed = self.decode_match_endpoint_set(
                    value,
                    context.with_record(PolicyRecordContext::TypestateTrigger),
                )?;
                let role = parsed.role.ok_or_else(|| {
                    source_error(
                        "missing-trigger-role",
                        value.range.clone(),
                        "terminal match trigger requires :role source|sink",
                    )
                })?;
                let phase = parsed.phase.ok_or_else(|| {
                    source_error(
                        "missing-trigger-phase",
                        value.range.clone(),
                        "terminal match trigger requires :phase",
                    )
                })?;
                TypestateTerminalTrigger::MatchEndpoints {
                    set: parsed.set,
                    role,
                    phase,
                }
            }
            (None, Some(value)) => TypestateTerminalTrigger::SemanticEvent {
                event: self.decode_semantic_event(value)?,
            },
            _ => {
                return Err(source_error(
                    "invalid-terminal-trigger",
                    expr.range.clone(),
                    "terminal-expectation requires exactly one of :matches or :on",
                ));
            }
        };
        let expected_states = decode_spanned_id_set::<TypestateStateId>(
            fields.required("expected-states"),
            "expected states",
            1,
            256,
        )?;
        if let Some(unknown) = expected_states
            .iter()
            .find(|state| !accepting_states.contains(state.value.as_str()))
        {
            return Err(source_error(
                "non-accepting-expected-state",
                unknown.range.clone(),
                format!(
                    "terminal expected state `{}` is not accepting",
                    unknown.value
                ),
            ));
        }
        let id: TypestateExpectationId =
            parse_identifier(fields.required("id"), "terminal expectation ID")?;
        self.map(
            format!(
                "{path}/terminal_expectations/{}",
                json_pointer_segment(id.as_str())
            ),
            expr,
        );
        let supersedes = fields
            .get("supersedes")
            .map(|value| {
                decode_spanned_id_set::<TypestateExpectationId>(
                    value,
                    "superseded expectations",
                    0,
                    64,
                )
            })
            .transpose()?
            .unwrap_or_default();
        let graph = NamedGraphNode {
            id: id.as_str().to_string(),
            edges: supersedes
                .iter()
                .map(|target| NamedGraphEdge {
                    target: target.value.as_str().to_string(),
                    range: target.range.clone(),
                })
                .collect(),
        };
        Ok((
            TypestateTerminalExpectationSpec {
                id,
                trigger,
                applies_to_subjects: fields
                    .get("applies-to-subjects")
                    .map(|value| self.decode_endpoint_predicate(value, context))
                    .transpose()?,
                expected_states: expected_states
                    .into_iter()
                    .map(|state| state.value)
                    .collect(),
                supersedes: supersedes.into_iter().map(|target| target.value).collect(),
            },
            graph,
        ))
    }

    fn decode_semantic_event(
        &mut self,
        expr: &Expr,
    ) -> Result<PolicySemanticEvent, PolicySourceError> {
        let context = DecodeContext::policy(PolicyAnalysisKind::Typestate);
        let record = select_record(
            expr,
            &[
                PolicyRecord::NormalProcedureExit,
                PolicyRecord::ExceptionalProcedureExit,
                PolicyRecord::SuspensionBoundary,
            ],
            "semantic event",
        )?;
        let fields = RecordCursor::parse(expr, record, context)?;
        match expect_atom(
            fields.required("scope"),
            AtomDomain::ExitScope,
            "exit scope",
        )? {
            PolicyAtomValue::ExitAnalysisRoot => {}
            value => unreachable!("ExitScope registry returned {value:?}"),
        }
        Ok(match record {
            PolicyRecord::NormalProcedureExit => PolicySemanticEvent::NormalProcedureExit {
                scope: TypestateExitScope::AnalysisRoot,
            },
            PolicyRecord::ExceptionalProcedureExit => {
                PolicySemanticEvent::ExceptionalProcedureExit {
                    scope: TypestateExitScope::AnalysisRoot,
                }
            }
            PolicyRecord::SuspensionBoundary => PolicySemanticEvent::SuspensionBoundary {
                scope: TypestateExitScope::AnalysisRoot,
            },
            record => unreachable!("semantic event selector returned {record:?}"),
        })
    }

    fn decode_classification(
        &mut self,
        expr: &Expr,
        analysis: PolicyAnalysisType,
        path: &str,
    ) -> Result<PolicyClassificationSpec, PolicySourceError> {
        let analysis_kind = schema_analysis_kind(analysis);
        let context = DecodeContext::policy(analysis_kind);
        let fields = RecordCursor::parse(expr, PolicyRecord::Classification, context)?;
        let refinement_values = fields
            .get("refinements")
            .map(|value| expect_vector(value, "classification refinements", 0, 128))
            .transpose()?
            .unwrap_or_default();
        let mut refinements = Vec::with_capacity(refinement_values.len());
        for (index, value) in refinement_values.iter().enumerate() {
            let record = RecordCursor::parse(value, PolicyRecord::Refinement, context)?;
            let mut budget = PredicateBudget::default();
            let when = self.decode_classification_predicate(
                record.required("when"),
                context,
                0,
                &mut budget,
            )?;
            let add = decode_unique_values(
                record.required("add"),
                "refinement classifications",
                1,
                64,
                |item| self.decode_taxonomy_classification(item, context),
                taxonomy_key,
            )?;
            refinements.push(ClassificationRefinementSpec { when, add });
            self.map(format!("{path}/refinements/{index}"), value);
        }
        Ok(PolicyClassificationSpec {
            fallback: self.decode_taxonomy_classification(fields.required("fallback"), context)?,
            refinements,
            cvss: fields
                .get("cvss")
                .map(|value| self.decode_cvss(value, context, &format!("{path}/cvss")))
                .transpose()?,
        })
    }

    fn decode_taxonomy_classification(
        &mut self,
        expr: &Expr,
        context: DecodeContext,
    ) -> Result<TaxonomyClassificationSpec, PolicySourceError> {
        let fields = RecordCursor::parse(expr, PolicyRecord::ClassificationId, context)?;
        Ok(TaxonomyClassificationSpec {
            taxonomy: expect_string(
                fields.required("taxonomy"),
                "taxonomy name",
                MAX_HUMAN_NAME_BYTES,
            )?,
            identifier: expect_string(
                fields.required("id"),
                "taxonomy identifier",
                MAX_HUMAN_NAME_BYTES,
            )?,
            name: fields
                .get("name")
                .map(|value| expect_string(value, "classification name", MAX_HUMAN_NAME_BYTES))
                .transpose()?,
        })
    }

    fn decode_classification_predicate(
        &mut self,
        expr: &Expr,
        context: DecodeContext,
        depth: usize,
        budget: &mut PredicateBudget,
    ) -> Result<ClassificationPredicate, PolicySourceError> {
        budget.enter(expr, depth)?;
        match select_record(
            expr,
            &[
                PolicyRecord::CvssPredicateAll,
                PolicyRecord::CvssPredicateAny,
                PolicyRecord::AnalysisTypePredicate,
                PolicyRecord::SourceCategoriesPredicate,
                PolicyRecord::SinkCategoriesPredicate,
                PolicyRecord::SourceLabelsPredicate,
                PolicyRecord::SinkTagsPredicate,
                PolicyRecord::SinkImpactsPredicate,
                PolicyRecord::FindingCombinationPredicate,
                PolicyRecord::TypestateExpectationPredicate,
            ],
            "classification predicate",
        )? {
            record @ (PolicyRecord::CvssPredicateAll | PolicyRecord::CvssPredicateAny) => {
                let any = record == PolicyRecord::CvssPredicateAny;
                let fields = RecordCursor::parse(expr, record, context)?;
                let values = expect_vector(
                    fields.positional(0).expect("required predicate vector"),
                    "classification predicates",
                    1,
                    256,
                )?;
                let predicates = decode_nested_predicates(
                    values,
                    "duplicate classification predicate",
                    |value| self.decode_classification_predicate(value, context, depth + 1, budget),
                )?;
                if any {
                    Ok(ClassificationPredicate::Any { predicates })
                } else {
                    Ok(ClassificationPredicate::All { predicates })
                }
            }
            PolicyRecord::AnalysisTypePredicate => {
                let fields =
                    RecordCursor::parse(expr, PolicyRecord::AnalysisTypePredicate, context)?;
                Ok(ClassificationPredicate::AnalysisType {
                    analysis_type: decode_analysis_type(fields.required("is"))?,
                })
            }
            PolicyRecord::SourceCategoriesPredicate => {
                let (quantifier, values) = self.decode_quantified_values(
                    expr,
                    PolicyRecord::SourceCategoriesPredicate,
                    context,
                    "source categories",
                )?;
                Ok(ClassificationPredicate::SourceCategories { quantifier, values })
            }
            PolicyRecord::SinkCategoriesPredicate => {
                let (quantifier, values) = self.decode_quantified_values(
                    expr,
                    PolicyRecord::SinkCategoriesPredicate,
                    context,
                    "sink categories",
                )?;
                Ok(ClassificationPredicate::SinkCategories { quantifier, values })
            }
            PolicyRecord::SourceLabelsPredicate => {
                let (quantifier, values) = self.decode_quantified_values(
                    expr,
                    PolicyRecord::SourceLabelsPredicate,
                    context,
                    "source labels",
                )?;
                Ok(ClassificationPredicate::SourceLabels { quantifier, values })
            }
            PolicyRecord::SinkTagsPredicate => {
                let (quantifier, values) = self.decode_quantified_values(
                    expr,
                    PolicyRecord::SinkTagsPredicate,
                    context,
                    "sink tags",
                )?;
                Ok(ClassificationPredicate::SinkTags { quantifier, values })
            }
            PolicyRecord::SinkImpactsPredicate => {
                let (quantifier, values) = self.decode_quantified_values(
                    expr,
                    PolicyRecord::SinkImpactsPredicate,
                    context,
                    "sink impacts",
                )?;
                Ok(ClassificationPredicate::SinkImpacts { quantifier, values })
            }
            PolicyRecord::FindingCombinationPredicate => {
                let fields =
                    RecordCursor::parse(expr, PolicyRecord::FindingCombinationPredicate, context)?;
                let id_expr = fields.required("id");
                let id: FindingCombinationId = parse_identifier(id_expr, "finding-combination ID")?;
                self.classification_combination_refs
                    .push((id.clone(), id_expr.range.clone()));
                Ok(ClassificationPredicate::FindingCombination { id })
            }
            PolicyRecord::TypestateExpectationPredicate => {
                let fields = RecordCursor::parse(
                    expr,
                    PolicyRecord::TypestateExpectationPredicate,
                    context,
                )?;
                let id_expr = fields.required("id");
                let id: TypestateExpectationId =
                    parse_identifier(id_expr, "typestate expectation ID")?;
                self.classification_expectation_refs
                    .push((id.clone(), id_expr.range.clone()));
                Ok(ClassificationPredicate::TypestateExpectation { id })
            }
            record => unreachable!("classification predicate selector returned {record:?}"),
        }
    }

    fn decode_quantified_values<T>(
        &mut self,
        expr: &Expr,
        record: PolicyRecord,
        context: DecodeContext,
        what: &str,
    ) -> Result<(AnyOrAll, Vec<T>), PolicySourceError>
    where
        T: FromStr + AsRef<str>,
        T::Err: fmt::Display,
    {
        let fields = RecordCursor::parse(expr, record, context)?;
        match (fields.get("any"), fields.get("all")) {
            (Some(value), None) => Ok((
                AnyOrAll::Any,
                decode_id_set(value, what, 1, MAX_STRING_VECTOR_ENTRIES)?,
            )),
            (None, Some(value)) => Ok((
                AnyOrAll::All,
                decode_id_set(value, what, 1, MAX_STRING_VECTOR_ENTRIES)?,
            )),
            (None, None) => Err(source_error(
                "missing-predicate-variant",
                expr.range.clone(),
                format!("{what} predicate requires exactly one of :any or :all"),
            )),
            (Some(_), Some(value)) => Err(source_error(
                "conflicting-predicate-variant",
                value.range.clone(),
                format!("{what} predicate :any and :all are mutually exclusive"),
            )),
        }
    }

    fn decode_cvss(
        &mut self,
        expr: &Expr,
        context: DecodeContext,
        path: &str,
    ) -> Result<CvssPolicySpec, PolicySourceError> {
        let fields = RecordCursor::parse(expr, PolicyRecord::Cvss, context)?;
        match expect_atom(
            fields.required("version"),
            AtomDomain::CvssVersion,
            "CVSS version",
        )? {
            PolicyAtomValue::CvssV4 => {}
            value => unreachable!("CvssVersion registry returned {value:?}"),
        }
        match expect_atom(
            fields.required("emit"),
            AtomDomain::CvssEmit,
            "CVSS emit policy",
        )? {
            PolicyAtomValue::CvssWhenComplete => {}
            value => unreachable!("CvssEmit registry returned {value:?}"),
        }
        let values = expect_vector(fields.required("metric-rules"), "CVSS metric rules", 1, 256)?;
        let mut metric_rules = Vec::with_capacity(values.len());
        for (index, value) in values.iter().enumerate() {
            let rule = self.decode_cvss_metric_rule(
                value,
                context,
                &format!("{path}/metric_rules/{index}"),
            )?;
            if metric_rules.contains(&rule) {
                return Err(source_error(
                    "duplicate-set-value",
                    value.range.clone(),
                    "duplicate CVSS metric rule",
                ));
            }
            metric_rules.push(rule);
        }
        Ok(CvssPolicySpec {
            version: CvssVersion::V4_0,
            emit: CvssEmitPolicy::WhenBaseComplete,
            metric_rules,
        })
    }

    fn decode_cvss_metric_rule(
        &mut self,
        expr: &Expr,
        context: DecodeContext,
        path: &str,
    ) -> Result<CvssMetricRule, PolicySourceError> {
        let fields = RecordCursor::parse(expr, PolicyRecord::Metric, context)?;
        let metric_token = expect_token(fields.required("name"), "CVSS Base metric")?;
        let descriptor = lookup_cvss_base_metric(metric_token).ok_or_else(|| {
            source_error(
                "invalid-cvss-base-metric",
                fields.required("name").range.clone(),
                format!("`{metric_token}` is not an authorable CVSS v4.0 Base metric"),
            )
        })?;
        let metric = cvss_metric_from_schema(descriptor.metric);
        let value_token = expect_token(fields.required("value"), "CVSS metric value")?;
        let Some(token) = descriptor
            .legal_values
            .iter()
            .copied()
            .find(|token| token.first_label() == value_token)
        else {
            return Err(source_error(
                "invalid-cvss-metric-value",
                fields.required("value").range.clone(),
                format!("CVSS value `{value_token}` is not legal for metric `{metric_token}`"),
            ));
        };
        let value =
            CvssMetricValue::try_new(CvssMetric::Base { metric }, token).map_err(|error| {
                source_error(
                    "invalid-cvss-metric-value",
                    fields.required("value").range.clone(),
                    error.to_string(),
                )
            })?;
        let scope = decode_cvss_scope(fields.required("scope"))?;
        let expected_scope = match descriptor.scope {
            CvssMetricScopeSchema::VulnerableSystem => CvssEvidenceScope::System {
                system: CvssSystemScope::VulnerableSystem,
            },
            CvssMetricScopeSchema::SubsequentSystem => CvssEvidenceScope::System {
                system: CvssSystemScope::SubsequentSystem,
            },
        };
        if scope != expected_scope {
            return Err(source_error(
                "invalid-cvss-metric-scope",
                fields.required("scope").range.clone(),
                format!("scope does not agree with CVSS Base metric `{metric_token}`"),
            ));
        }
        match expect_atom(
            fields.required("basis"),
            AtomDomain::CvssBasis,
            "CVSS basis",
        )? {
            PolicyAtomValue::CvssPolicyAssertion => {}
            atom => unreachable!("CvssBasis registry returned {atom:?}"),
        }
        let mut budget = PredicateBudget::default();
        let when = self.decode_cvss_predicate(fields.required("when"), context, 0, &mut budget)?;
        let evidence_refs = decode_unique_values(
            fields.required("evidence-refs"),
            "CVSS evidence references",
            1,
            64,
            |item| self.decode_evidence_ref(item, context),
            evidence_ref_key,
        )?;
        let rationale = expect_string(
            fields.required("rationale"),
            "CVSS rationale",
            MAX_DISPLAY_TEXT_BYTES,
        )?;
        let assumptions = fields
            .get("assumptions")
            .map(|value| decode_string_set(value, "CVSS assumptions", 0, 64))
            .transpose()?
            .unwrap_or_default();
        self.map(path, expr);
        CvssMetricRule::try_new(
            metric,
            value,
            when,
            PolicyCvssBasis::PolicyAssertion,
            scope,
            evidence_refs,
            rationale,
            assumptions,
        )
        .map_err(|error| {
            source_error(
                "invalid-cvss-metric-rule",
                expr.range.clone(),
                error.to_string(),
            )
        })
    }

    fn decode_cvss_predicate(
        &mut self,
        expr: &Expr,
        context: DecodeContext,
        depth: usize,
        budget: &mut PredicateBudget,
    ) -> Result<CvssEvidencePredicate, PolicySourceError> {
        budget.enter(expr, depth)?;
        match select_record(
            expr,
            &[
                PolicyRecord::PredicateAll,
                PolicyRecord::PredicateAny,
                PolicyRecord::AnalysisTypePredicate,
                PolicyRecord::SourceEvidence,
                PolicyRecord::SourceCategoriesPredicate,
                PolicyRecord::SinkCategoriesPredicate,
                PolicyRecord::SourceLabelsPredicate,
                PolicyRecord::SinkTagsPredicate,
                PolicyRecord::SinkImpactsPredicate,
            ],
            "CVSS evidence predicate",
        )? {
            record @ (PolicyRecord::PredicateAll | PolicyRecord::PredicateAny) => {
                let any = record == PolicyRecord::PredicateAny;
                let fields = RecordCursor::parse(expr, record, context)?;
                let values = expect_vector(
                    fields.positional(0).expect("required predicate vector"),
                    "CVSS predicates",
                    1,
                    256,
                )?;
                let predicates = decode_nested_predicates(
                    values,
                    "duplicate CVSS evidence predicate",
                    |value| self.decode_cvss_predicate(value, context, depth + 1, budget),
                )?;
                if any {
                    Ok(CvssEvidencePredicate::Any { predicates })
                } else {
                    Ok(CvssEvidencePredicate::All { predicates })
                }
            }
            PolicyRecord::AnalysisTypePredicate => {
                let fields =
                    RecordCursor::parse(expr, PolicyRecord::AnalysisTypePredicate, context)?;
                Ok(CvssEvidencePredicate::AnalysisType {
                    analysis_type: decode_analysis_type(fields.required("is"))?,
                })
            }
            PolicyRecord::SourceEvidence => Ok(CvssEvidencePredicate::SourceEvidence {
                evidence: self.decode_source_evidence(expr, context)?,
            }),
            PolicyRecord::SourceCategoriesPredicate => {
                let (quantifier, values) = self.decode_quantified_values(
                    expr,
                    PolicyRecord::SourceCategoriesPredicate,
                    context,
                    "source categories",
                )?;
                Ok(CvssEvidencePredicate::SourceCategories { quantifier, values })
            }
            PolicyRecord::SinkCategoriesPredicate => {
                let (quantifier, values) = self.decode_quantified_values(
                    expr,
                    PolicyRecord::SinkCategoriesPredicate,
                    context,
                    "sink categories",
                )?;
                Ok(CvssEvidencePredicate::SinkCategories { quantifier, values })
            }
            PolicyRecord::SourceLabelsPredicate => {
                let (quantifier, values) = self.decode_quantified_values(
                    expr,
                    PolicyRecord::SourceLabelsPredicate,
                    context,
                    "source labels",
                )?;
                Ok(CvssEvidencePredicate::SourceLabels { quantifier, values })
            }
            PolicyRecord::SinkTagsPredicate => {
                let (quantifier, values) = self.decode_quantified_values(
                    expr,
                    PolicyRecord::SinkTagsPredicate,
                    context,
                    "sink tags",
                )?;
                Ok(CvssEvidencePredicate::SinkTags { quantifier, values })
            }
            PolicyRecord::SinkImpactsPredicate => {
                let (quantifier, values) = self.decode_quantified_values(
                    expr,
                    PolicyRecord::SinkImpactsPredicate,
                    context,
                    "sink impacts",
                )?;
                Ok(CvssEvidencePredicate::SinkImpacts { quantifier, values })
            }
            record => unreachable!("CVSS predicate selector returned {record:?}"),
        }
    }

    fn decode_evidence_ref(
        &mut self,
        expr: &Expr,
        context: DecodeContext,
    ) -> Result<PolicyEvidenceRef, PolicySourceError> {
        if let Some(token) = expr.as_symbol().or_else(|| expr.as_string()) {
            if let Some(descriptor) = lookup_atom(AtomDomain::EvidenceRef, token) {
                return match descriptor.value {
                    PolicyAtomValue::EvidencePolicySelf => Ok(PolicyEvidenceRef::PolicySelf),
                    PolicyAtomValue::EvidenceSelector => {
                        let path = descriptor
                            .matched_suffix(token)
                            .expect("the selector evidence descriptor is prefix-matched");
                        let path = PolicySelectorPath::new(path).map_err(|error| {
                            source_error(
                                "invalid-selector-evidence-reference",
                                expr.range.clone(),
                                error.to_string(),
                            )
                        })?;
                        if !self.selector_paths.contains(path.as_str()) {
                            return Err(source_error(
                                "unknown-selector-evidence-reference",
                                expr.range.clone(),
                                format!("selector evidence reference `{path}` is not declared"),
                            ));
                        }
                        Ok(PolicyEvidenceRef::Selector { path })
                    }
                    value => unreachable!("EvidenceRef registry returned {value:?}"),
                };
            }
            return Err(source_error(
                "invalid-evidence-reference",
                expr.range.clone(),
                "evidence reference must be policy:self, selector:/path, or endpoint-ref",
            ));
        }
        Ok(PolicyEvidenceRef::Endpoint {
            endpoint: self.decode_endpoint_ref(expr, context)?,
        })
    }

    fn decode_message(
        &mut self,
        expr: &Expr,
        analysis: PolicyAnalysisType,
    ) -> Result<PolicyMessageSpec, PolicySourceError> {
        if expr.as_string().is_some() {
            return Ok(PolicyMessageSpec::Static {
                text: expect_string(expr, "policy message", MAX_DISPLAY_TEXT_BYTES)?,
            });
        }
        if analysis != PolicyAnalysisType::Taint {
            return Err(source_error(
                "message-not-allowed",
                expr.range.clone(),
                "generated-message is allowed only for taint policies",
            ));
        }
        let fields = RecordCursor::parse(
            expr,
            PolicyRecord::GeneratedMessage,
            DecodeContext::policy(PolicyAnalysisKind::Taint),
        )?;
        match expect_atom(
            fields.required("relation"),
            AtomDomain::GeneratedRelation,
            "generated message relation",
        )? {
            PolicyAtomValue::RelationCanReach => {}
            value => unreachable!("GeneratedRelation registry returned {value:?}"),
        }
        Ok(PolicyMessageSpec::Generated {
            relation: GeneratedRelation::CanReach,
        })
    }

    fn decode_severity(&mut self, expr: &Expr) -> Result<PolicySeveritySpec, PolicySourceError> {
        if let Some(token) = expr.as_symbol() {
            return match lookup_atom(AtomDomain::Severity, token).map(|value| value.value) {
                Some(PolicyAtomValue::SeverityNote) => Ok(PolicySeveritySpec::Fixed {
                    level: PolicyLevel::Note,
                }),
                Some(PolicyAtomValue::SeverityWarning) => Ok(PolicySeveritySpec::Fixed {
                    level: PolicyLevel::Warning,
                }),
                Some(PolicyAtomValue::SeverityError) => Ok(PolicySeveritySpec::Fixed {
                    level: PolicyLevel::Error,
                }),
                Some(PolicyAtomValue::SeverityUnrated) => Ok(PolicySeveritySpec::Unrated),
                Some(value) => unreachable!("Severity registry returned {value:?}"),
                None => Err(source_error(
                    "invalid-enum-value",
                    expr.range.clone(),
                    "severity must be note, warning, error, unrated, or cvss-severity",
                )),
            };
        }
        let fields = RecordCursor::parse(
            expr,
            PolicyRecord::CvssSeverity,
            DecodeContext::policy(PolicyAnalysisKind::Match),
        )?;
        Ok(PolicySeveritySpec::Cvss {
            when_unscored: decode_finding_severity(fields.required("when-unscored"))?,
        })
    }

    fn decode_selector(
        &mut self,
        expr: &Expr,
        context: DecodeContext,
        path: &str,
    ) -> Result<PolicySelector, PolicySourceError> {
        match select_record(
            expr,
            &[PolicyRecord::Rql, PolicyRecord::RqlFile],
            "policy selector",
        )? {
            PolicyRecord::Rql => {
                let fields = RecordCursor::parse(expr, PolicyRecord::Rql, context)?;
                let authored_version = fields
                    .get("schema-version")
                    .map(|value| {
                        expect_u32(value, "RQL schema version", false)
                            .map(|version| (version, value.range.clone()))
                    })
                    .transpose()?;
                let analysis_pin = self.selector_context.schema_version.clone();
                if let (Some((authored, authored_range)), Some((analysis_version, analysis_range))) =
                    (&authored_version, &analysis_pin)
                    && authored != analysis_version
                {
                    let mut diagnostic = source_error(
                            "conflicting-rql-schema-version",
                            authored_range.clone(),
                            format!(
                                "inline selector pins RQL schema version `{authored}`, but the analysis pins `{analysis_version}`"
                            ),
                        )
                        .diagnostic;
                    diagnostic.related.push(PolicySourceRelatedDiagnostic {
                        source: self.identity.clone(),
                        range: analysis_range.clone(),
                        message: format!("analysis pins RQL schema version `{analysis_version}`"),
                    });
                    return Err(PolicySourceError { diagnostic });
                }
                let (schema, schema_version_range) = match (&authored_version, &analysis_pin) {
                    (Some((authored, authored_range)), _) => (
                        resolve_rql_schema_version(Some(*authored)).map_err(|error| {
                            source_error(
                                "unsupported-rql-schema-version",
                                authored_range.clone(),
                                error.to_string(),
                            )
                        })?,
                        authored_range.clone(),
                    ),
                    (None, Some((analysis_version, analysis_range))) => (
                        SchemaVersionResolution {
                            version: *analysis_version,
                            origin: SchemaVersionOrigin::Explicit,
                        },
                        analysis_range.clone(),
                    ),
                    (None, None) => (
                        resolve_rql_schema_version(None).map_err(|error| {
                            source_error(
                                "unsupported-rql-schema-version",
                                expr.range.clone(),
                                error.to_string(),
                            )
                        })?,
                        expr.range.clone(),
                    ),
                };
                let query_expr = fields.positional(0).expect("required positional RQL query");
                validate_policy_selector_expr(query_expr).map_err(|error| {
                    source_error(
                        "query-output-control-not-allowed",
                        error.range,
                        error.message,
                    )
                })?;
                let query = code_query_from_expr_with_scope(
                    query_expr,
                    schema,
                    &self.selector_context.languages,
                    &self.selector_context.where_globs,
                )
                .map_err(|error| {
                    let message = error.to_string();
                    match shared_scope_error_target(&self.selector_context, &error) {
                        Some((field, field_range)) => {
                            let mut diagnostic =
                                source_error("invalid-shared-selector-scope", field_range, message)
                                    .diagnostic;
                            diagnostic.related.push(PolicySourceRelatedDiagnostic {
                                source: self.identity.clone(),
                                range: expr.range.clone(),
                                message: format!("inline selector scoped by analysis {field}"),
                            });
                            PolicySourceError { diagnostic }
                        }
                        None => source_error("invalid-inline-rql", error.range, message),
                    }
                })?;
                let required_schema = required_policy_schema_for_selector(&query);
                if self.schema_version < required_schema {
                    let (code, feature) = selector_schema_feature(required_schema);
                    return Err(source_error(
                        code,
                        query_expr.range.clone(),
                        format!(
                            "{feature} requires policy schema {required_schema} or newer; document is pinned to {}",
                            self.schema_version
                        ),
                    ));
                }
                self.selector_required_schema = self.selector_required_schema.max(required_schema);
                validate_policy_selector_plan(&query, query_expr).map_err(|error| {
                    source_error("join-not-supported-in-policy", error.range, error.message)
                })?;
                self.map(
                    format!("{path}/schema_version"),
                    fields.get("schema-version").unwrap_or(&Expr {
                        kind: ExprKind::Number(schema.version as u64),
                        range: schema_version_range,
                    }),
                );
                self.map(format!("{path}/query"), query_expr);
                self.declare_selector_path(path);
                Ok(PolicySelector::Inline {
                    schema,
                    query,
                    resolved_locators: Vec::new(),
                })
            }
            PolicyRecord::RqlFile => {
                let fields = RecordCursor::parse(expr, PolicyRecord::RqlFile, context)?;
                let authored_schema_version = fields
                    .get("schema-version")
                    .map(|value| expect_u32(value, "RQL schema version", false))
                    .transpose()?;
                if let (Some(wrapper), Some((analysis, analysis_range))) = (
                    authored_schema_version,
                    self.selector_context.schema_version.as_ref(),
                ) && wrapper != *analysis
                {
                    let mut diagnostic = source_error(
                        "conflicting-rql-schema-version",
                        fields.required("schema-version").range.clone(),
                        format!("rql-file wrapper pins RQL schema version `{wrapper}`, but the analysis pins `{analysis}`"),
                    ).diagnostic;
                    diagnostic.related.push(PolicySourceRelatedDiagnostic {
                        source: self.identity.clone(),
                        range: analysis_range.clone(),
                        message: format!("analysis pins RQL schema version `{analysis}`"),
                    });
                    return Err(PolicySourceError { diagnostic });
                }
                if let Some(version) = authored_schema_version {
                    resolve_rql_schema_version(Some(version)).map_err(|error| {
                        source_error(
                            "unsupported-rql-schema-version",
                            fields.required("schema-version").range.clone(),
                            error.to_string(),
                        )
                    })?;
                }
                let path_expr = fields.required("path");
                let raw_path = expect_string(path_expr, "RQL file path", MAX_DISPLAY_TEXT_BYTES)?;
                let workspace_path = WorkspaceRelativePath::new(&raw_path).map_err(|error| {
                    source_error(
                        "invalid-workspace-path",
                        path_expr.range.clone(),
                        error.to_string(),
                    )
                })?;
                if !workspace_path.as_str().ends_with(".rql") {
                    return Err(source_error(
                        "invalid-rql-file-extension",
                        path_expr.range.clone(),
                        "rql-file path must end in `.rql`",
                    ));
                }
                self.unresolved_file_selectors
                    .push(UnresolvedPolicySelectorReference {
                        path: path.to_string(),
                        authored_schema_version,
                        context: self.selector_context.clone(),
                        workspace_path: workspace_path.clone(),
                        range: expr.range.clone(),
                    });
                self.map(format!("{path}/path"), path_expr);
                self.declare_selector_path(path);
                Ok(PolicySelector::File {
                    authored_schema_version,
                    analysis_schema_version: self
                        .selector_context
                        .schema_version
                        .as_ref()
                        .map(|(version, _)| *version),
                    path: workspace_path,
                })
            }
            record => unreachable!("selector returned {record:?}"),
        }
    }

    fn decode_endpoint_binding(
        &mut self,
        expr: &Expr,
    ) -> Result<PolicyEndpointBinding, PolicySourceError> {
        match decode_binding(
            self.schema_version,
            expr,
            DecodeContext::ENDPOINT,
            PolicyValueShape::EndpointBinding,
        )? {
            DecodedBinding::MatchedValue => Ok(PolicyEndpointBinding::MatchedValue),
            DecodedBinding::Receiver => Ok(PolicyEndpointBinding::Receiver),
            DecodedBinding::ReturnValue(path) => Ok(PolicyEndpointBinding::ReturnValue { path }),
            DecodedBinding::ResultIndex(index) => Ok(PolicyEndpointBinding::ResultIndex { index }),
            DecodedBinding::ArgumentIndex(index) => {
                Ok(PolicyEndpointBinding::ArgumentIndex { index })
            }
            DecodedBinding::ArgumentName(name) => Ok(PolicyEndpointBinding::ArgumentName { name }),
            DecodedBinding::FieldOf { .. } => unreachable!(
                "field ports are only decoded for external-model transfer destinations"
            ),
        }
    }

    fn decode_endpoint_taint(
        &mut self,
        expr: &Expr,
        role: EndpointRole,
    ) -> Result<EndpointTaintSemantics, PolicySourceError> {
        let record = select_record(
            expr,
            &[PolicyRecord::SourceSemantics, PolicyRecord::SinkSemantics],
            "endpoint taint semantics",
        )?;
        match (role, record) {
            (EndpointRole::Source, PolicyRecord::SourceSemantics) => {
                let fields = RecordCursor::parse(
                    expr,
                    PolicyRecord::SourceSemantics,
                    DecodeContext::ENDPOINT,
                )?;
                Ok(EndpointTaintSemantics::Source {
                    labels: decode_id_set(fields.required("labels"), "source labels", 1, 64)?,
                    threat_model: None,
                    evidence: fields
                        .get("evidence")
                        .map(|value| self.decode_source_evidence(value, DecodeContext::ENDPOINT))
                        .transpose()?,
                })
            }
            (EndpointRole::Sink, PolicyRecord::SinkSemantics) => {
                let fields = RecordCursor::parse(
                    expr,
                    PolicyRecord::SinkSemantics,
                    DecodeContext::ENDPOINT,
                )?;
                Ok(EndpointTaintSemantics::Sink {
                    accepts: decode_id_set(fields.required("accepts"), "accepted labels", 1, 64)?,
                    tags: fields
                        .get("tags")
                        .map(|value| decode_id_set(value, "sink tags", 0, 64))
                        .transpose()?
                        .unwrap_or_default(),
                    impacts: fields
                        .get("impacts")
                        .map(|value| decode_id_set(value, "sink impacts", 0, 64))
                        .transpose()?
                        .unwrap_or_default(),
                })
            }
            (EndpointRole::Source, _) => Err(source_error(
                "endpoint-taint-role-mismatch",
                expr.range.clone(),
                "source endpoint taint semantics must use source-semantics",
            )),
            (EndpointRole::Sink, _) => Err(source_error(
                "endpoint-taint-role-mismatch",
                expr.range.clone(),
                "sink endpoint taint semantics must use sink-semantics",
            )),
        }
    }

    fn decode_source_evidence(
        &mut self,
        expr: &Expr,
        context: DecodeContext,
    ) -> Result<TaintSourceEvidence, PolicySourceError> {
        let record = select_record(
            expr,
            &[PolicyRecord::Evidence, PolicyRecord::SourceEvidence],
            "source evidence",
        )?;
        let fields = RecordCursor::parse(expr, record, context)?;
        let trust_boundary = fields
            .get("trust-boundary")
            .map(decode_trust_boundary)
            .transpose()?;
        let system_entry = fields
            .get("system-entry")
            .map(decode_system_entry)
            .transpose()?;
        if trust_boundary.is_none() && system_entry.is_none() {
            return Err(source_error(
                "empty-source-evidence",
                expr.range.clone(),
                "source evidence requires trust-boundary, system-entry, or both",
            ));
        }
        Ok(TaintSourceEvidence {
            trust_boundary,
            system_entry,
        })
    }

    fn decode_report(&mut self, expr: &Expr) -> Result<PolicyReportOptions, PolicySourceError> {
        let fields = RecordCursor::parse(
            expr,
            PolicyRecord::Report,
            DecodeContext::policy(PolicyAnalysisKind::Match),
        )?;
        Ok(PolicyReportOptions {
            witness: fields
                .get("witness")
                .map(|value| self.decode_witness(value))
                .transpose()?
                .unwrap_or_default(),
            witnesses_per_finding: fields
                .get("witnesses-per-finding")
                .map(|value| {
                    expect_usize_bounded(
                        value,
                        "witnesses per finding",
                        0,
                        MAX_WITNESSES_PER_FINDING,
                    )
                })
                .transpose()?
                .unwrap_or(DEFAULT_WITNESSES_PER_FINDING),
            origins_per_finding: fields
                .get("origins-per-finding")
                .map(|value| {
                    expect_usize_bounded(value, "origins per finding", 0, MAX_ORIGINS_PER_FINDING)
                })
                .transpose()?
                .unwrap_or(DEFAULT_ORIGINS_PER_FINDING),
        })
    }

    fn decode_witness(&mut self, expr: &Expr) -> Result<WitnessOptions, PolicySourceError> {
        let fields = RecordCursor::parse(
            expr,
            PolicyRecord::Witness,
            DecodeContext::policy(PolicyAnalysisKind::Match),
        )?;
        Ok(WitnessOptions {
            max_steps: fields
                .get("max-steps")
                .map(|value| expect_usize_bounded(value, "witness max steps", 0, MAX_WITNESS_STEPS))
                .transpose()?
                .unwrap_or(DEFAULT_WITNESS_MAX_STEPS),
            max_bytes: fields
                .get("max-bytes")
                .map(|value| expect_usize_bounded(value, "witness max bytes", 0, MAX_WITNESS_BYTES))
                .transpose()?
                .unwrap_or(DEFAULT_WITNESS_MAX_BYTES),
        })
    }
}

fn relational_plan_source_error(
    error: crate::relational::RelationalAssertionPlanError,
    range: Range<usize>,
) -> PolicySourceError {
    source_error(
        "invalid-relational-assertion-plan",
        range,
        error.to_string(),
    )
}

/// Select the authored expression that owns one structured relational
/// lowering failure.
///
/// The validator reports typed binding, group, aggregate, and field names.
/// Decoding retains the exact parser ranges beside those same typed values, so
/// this projection never inspects diagnostic prose or reparses policy text.
fn relational_error_range(
    plan: &RelationalAssertionPlan,
    error: &crate::relational::RelationalAssertionPlanError,
) -> Option<Range<usize>> {
    use crate::relational::RelationalAssertionPlanError as Error;

    let binding_definition = |name: &str| {
        plan.bindings
            .iter()
            .rev()
            .find(|binding| binding.name.as_str() == name)
            .and_then(|binding| binding.source_range.clone())
    };
    let group_definition = |name: &str| {
        plan.groups
            .iter()
            .rev()
            .find(|group| group.name.as_str() == name)
            .and_then(|group| group.source_range.clone())
    };
    let aggregate_definition = |group_name: &str, aggregate_name: &str| {
        plan.groups
            .iter()
            .rev()
            .filter(|group| group.name.as_str() == group_name)
            .flat_map(|group| group.aggregates.iter().rev())
            .find(|aggregate| aggregate.name.as_str() == aggregate_name)
            .and_then(|aggregate| aggregate.source_range.clone())
    };
    let assertion = |id: Option<&str>, group_name: Option<&str>, aggregate_name: Option<&str>| {
        plan.assertions
            .iter()
            .rev()
            .find(|assertion| {
                id.is_none_or(|id| assertion.id.as_str() == id)
                    && group_name.is_none_or(|group| assertion.group.as_str() == group)
                    && aggregate_name
                        .is_none_or(|aggregate| assertion.aggregate.as_str() == aggregate)
            })
            .and_then(|assertion| assertion.source_range.clone())
    };
    let qualified = |field: &RowFieldRef| format!("{}.{}", field.binding, field.field);
    let mut authored_fields = Vec::new();
    let mut authored_predicates = Vec::new();
    for group in &plan.groups {
        authored_fields.extend(&group.by);
        for aggregate in &group.aggregates {
            authored_fields.extend(aggregate.value.iter());
            if let Some((left, right)) = &aggregate.sets {
                authored_fields.extend([left, right]);
            }
            if let Some(sequences) = &aggregate.sequences {
                authored_fields.extend([
                    &sequences.left.position,
                    &sequences.left.value,
                    &sequences.right.position,
                    &sequences.right.value,
                ]);
            }
            for predicate in &aggregate.predicate {
                authored_predicates.push(predicate);
                authored_fields.push(&predicate.field);
                if let RowPredicateOperand::Field(field) = &predicate.operand {
                    authored_fields.push(field);
                }
            }
        }
    }
    let binding_reference = |name: &str| {
        authored_fields
            .iter()
            .rev()
            .find(|field| field.binding.as_str() == name)
            .and_then(|field| field.source_range.clone())
            .or_else(|| {
                plan.joins
                    .iter()
                    .rev()
                    .find(|join| join.left.as_str() == name || join.right.as_str() == name)
                    .and_then(|join| join.source_range.clone())
            })
    };
    let predicate = |rendered_field: &str| {
        authored_predicates
            .iter()
            .rev()
            .find(|predicate| {
                qualified(&predicate.field) == rendered_field
                    || matches!(
                        &predicate.operand,
                        RowPredicateOperand::Field(field) if qualified(field) == rendered_field
                    )
            })
            .and_then(|predicate| predicate.source_range.clone())
    };
    let field = |rendered: &str| {
        authored_fields
            .iter()
            .rev()
            .find(|candidate| qualified(candidate) == rendered)
            .and_then(|field| field.source_range.clone())
    };

    match error {
        Error::DuplicateBinding { name }
        | Error::DeferredSelectorDomain { binding: name }
        | Error::InvalidQuery { binding: name, .. }
        | Error::DisconnectedBinding { binding: name } => binding_definition(name),
        Error::UnknownBinding { name } => {
            binding_reference(name).or_else(|| binding_definition(name))
        }
        Error::DuplicateGroup { name } | Error::EmptyGroupKey { group: name } => {
            group_definition(name)
        }
        Error::DuplicateAggregate { group, name }
        | Error::AggregateValueRequired {
            group,
            aggregate: name,
        }
        | Error::AggregateValueForbidden {
            group,
            aggregate: name,
        }
        | Error::InvalidMinType {
            group,
            aggregate: name,
            ..
        }
        | Error::InvalidAggregateValueType {
            group,
            aggregate: name,
            ..
        }
        | Error::InvalidSetOperands {
            group,
            aggregate: name,
            ..
        }
        | Error::OrderedSequencesRequired {
            group,
            aggregate: name,
        }
        | Error::OrderedSequencesForbidden {
            group,
            aggregate: name,
        }
        | Error::OrderedValueTypeMismatch {
            group,
            aggregate: name,
            ..
        } => aggregate_definition(group, name),
        Error::InvalidOrderedPositionType { field: name, .. } => field(name),
        Error::DuplicateAssertion { id } => assertion(Some(id), None, None),
        Error::UnknownGroup { name } => assertion(None, Some(name), None),
        Error::UnknownAggregate { group, name } => assertion(None, Some(group), Some(name)),
        Error::UnknownField {
            binding,
            field: name,
            ..
        } => field(&format!("{binding}.{name}")),
        Error::JoinTypeMismatch { left, right, .. } => plan.joins.iter().rev().find_map(|join| {
            join.on.iter().rev().find_map(|condition| {
                (format!("{}.{}", join.left, condition.left_field) == *left
                    && format!("{}.{}", join.right, condition.right_field) == *right)
                    .then(|| condition.source_range.clone())
                    .flatten()
            })
        }),
        Error::EmptyJoin { left, right } | Error::CrossDomainJoin { left, right } => plan
            .joins
            .iter()
            .rev()
            .find(|join| join.left.as_str() == left && join.right.as_str() == right)
            .and_then(|join| join.source_range.clone()),
        Error::PredicateTypeMismatch { field: name, .. }
        | Error::ComparisonTypeMismatch { left: name, .. }
        | Error::UnorderedComparison { field: name, .. }
        | Error::NullTestOnRequiredField { field: name }
        | Error::UnknownEnumLabel { field: name, .. }
        | Error::InvalidSetMembership { field: name, .. }
        | Error::MalformedPredicate { field: name, .. } => predicate(name),
        Error::DuplicateProjectionColumn { relation, .. } => binding_definition(relation),
        Error::RepeatedJoinBinding { binding } => plan
            .joins
            .iter()
            .rev()
            .find(|join| join.right.as_str() == binding)
            .and_then(|join| join.source_range.clone()),
        Error::RelationCycle { relation } => binding_definition(relation),
        Error::ZeroLimit { .. } | Error::EmptyPlan => None,
    }
}

#[derive(Clone, Copy)]
struct DecodeContext {
    document: RqlpDocumentKind,
    analysis: Option<PolicyAnalysisKind>,
    record: PolicyRecordContext,
}

struct DecodedTaintSetParts<'a> {
    include_sets: Vec<CatalogRef>,
    include_matches: Vec<MatchEndpointSetRef>,
    include_files: Vec<EndpointSetFileRef>,
    entries: Vec<&'a Expr>,
}

#[derive(Default)]
struct DecodedStoreSet {
    writes: Vec<TaintStoreWriteSpec>,
    reads: Vec<TaintStoreReadSpec>,
    include_files: Vec<EndpointSetFileRef>,
}

struct DecodedStoreEntryFields {
    selector: PolicySelector,
    store: TaintStoreName,
    key: Option<PolicyPort>,
    instance: Option<PolicyPort>,
}

fn reject_without_flow_imports<T>(
    set: &TaintEndpointSet<T>,
    expr: &Expr,
) -> Result<(), PolicySourceError> {
    if !set.include_files.is_empty()
        || !set.include_sets.is_empty()
        || !set.include_matches.is_empty()
    {
        return Err(source_error(
            "without-flow-imports-unsupported",
            expr.range.clone(),
            "`without-flow` accepts local :entries only; include-files, include-sets and include-matches are not supported there yet",
        ));
    }
    Ok(())
}

struct DecodedMatchEndpointSet {
    set: MatchEndpointSetRef,
    role: Option<EndpointRole>,
    phase: Option<EndpointObservationPhase>,
}

fn empty_taint_policy_spec() -> TaintPolicySpec {
    TaintPolicySpec {
        mode: MayMode::May,
        call_modeling: CallModelingSpec::default(),
        threat_models: Vec::new(),
        sources: TaintEndpointSet::default(),
        sinks: TaintEndpointSet::default(),
        sanitizers: TaintEndpointSet::default(),
        barriers: TaintEndpointSet::default(),
        guards: PolicyGuardConfiguration::default(),
        entry_points: TaintEndpointSet::default(),
        transforms: TaintEndpointSet::default(),
        external_models: TaintEndpointSet::default(),
        store_writes: Vec::new(),
        store_reads: Vec::new(),
        store_include_files: Vec::new(),
        finding_combinations: Vec::new(),
        without_flow: None,
    }
}

struct SpannedValue<T> {
    value: T,
    range: Range<usize>,
}

struct NamedGraphEdge {
    target: String,
    range: Range<usize>,
}

struct NamedGraphNode {
    id: String,
    edges: Vec<NamedGraphEdge>,
}

struct ResolvedGraphEdge {
    destination: usize,
    range: Range<usize>,
}

#[derive(Default)]
struct PredicateBudget {
    nodes: usize,
}

impl PredicateBudget {
    fn enter(&mut self, expr: &Expr, depth: usize) -> Result<(), PolicySourceError> {
        if depth > MAX_PREDICATE_DEPTH {
            return Err(source_error(
                "predicate-depth-limit",
                expr.range.clone(),
                format!("predicate nesting depth exceeds {MAX_PREDICATE_DEPTH}"),
            ));
        }
        self.nodes += 1;
        if self.nodes > MAX_PREDICATE_NODES {
            return Err(source_error(
                "predicate-node-limit",
                expr.range.clone(),
                format!("predicate node count exceeds {MAX_PREDICATE_NODES}"),
            ));
        }
        Ok(())
    }
}

impl DecodeContext {
    const ENDPOINT: Self = Self {
        document: RqlpDocumentKind::Endpoint,
        analysis: None,
        record: PolicyRecordContext::Ordinary,
    };

    const ENDPOINT_SET: Self = Self {
        document: RqlpDocumentKind::EndpointSet,
        analysis: None,
        record: PolicyRecordContext::Ordinary,
    };

    const DECLARATION_SELECTION: Self = Self {
        document: RqlpDocumentKind::DeclarationSelection,
        analysis: None,
        record: PolicyRecordContext::Ordinary,
    };

    const fn policy(analysis: PolicyAnalysisKind) -> Self {
        Self {
            document: RqlpDocumentKind::Policy,
            analysis: Some(analysis),
            record: PolicyRecordContext::Ordinary,
        }
    }

    const fn with_record(self, record: PolicyRecordContext) -> Self {
        Self { record, ..self }
    }
}

struct RecordCursor<'a> {
    record: PolicyRecord,
    values: HashMap<PolicyField, &'a Expr>,
    positions: HashMap<u8, &'a Expr>,
    variadic: Vec<&'a Expr>,
}

impl<'a> RecordCursor<'a> {
    fn parse(
        expr: &'a Expr,
        record: PolicyRecord,
        context: DecodeContext,
    ) -> Result<Self, PolicySourceError> {
        let items = expect_record_head(expr, record)?;
        let mut values = HashMap::new();
        let mut positions = HashMap::new();
        let mut variadic = Vec::new();
        let mut next_position = 0_u8;
        let mut index = 1;
        while index < items.len() {
            if let Some(label) = items[index]
                .as_symbol()
                .and_then(|symbol| symbol.strip_prefix(':'))
            {
                let keyword = &items[index];
                let value = items.get(index + 1).ok_or_else(|| {
                    source_error(
                        "missing-field-value",
                        keyword.range.clone(),
                        format!("field `:{label}` requires a value"),
                    )
                })?;
                let descriptor = lookup_field(record, label).ok_or_else(|| {
                    source_error(
                        "unknown-field",
                        keyword.range.clone(),
                        format!("unknown field `:{label}` for `{}`", record.label()),
                    )
                })?;
                if descriptor.placement != FieldPlacement::Keyword {
                    return Err(source_error(
                        "invalid-field-placement",
                        keyword.range.clone(),
                        format!("`:{label}` is not a keyword field of `{}`", record.label()),
                    ));
                }
                if lookup_applicable_field(
                    record,
                    label,
                    context.document,
                    context.analysis,
                    context.record,
                )
                .is_none()
                {
                    return Err(source_error(
                        "field-not-allowed",
                        keyword.range.clone(),
                        format!(
                            "field `:{label}` is not allowed for this `{}` variant",
                            record.label()
                        ),
                    ));
                }
                if values.insert(descriptor.field, value).is_some() {
                    return Err(source_error(
                        "duplicate-field",
                        keyword.range.clone(),
                        format!("duplicate field `:{label}`"),
                    ));
                }
                index += 2;
            } else {
                let descriptor = positional_field(record, next_position)
                    .or_else(|| variadic_positional_field(record))
                    .ok_or_else(|| {
                        source_error(
                            "unexpected-positional-value",
                            items[index].range.clone(),
                            format!("unexpected positional value in `{}`", record.label()),
                        )
                    })?;
                if !applicable_fields_for_record(
                    record,
                    context.document,
                    context.analysis,
                    context.record,
                )
                .any(|candidate| candidate.field == descriptor.field)
                {
                    return Err(source_error(
                        "field-not-allowed",
                        items[index].range.clone(),
                        format!(
                            "positional value is not allowed for this `{}` variant",
                            record.label()
                        ),
                    ));
                }
                match descriptor.placement {
                    FieldPlacement::Positional { .. } => {
                        positions.insert(next_position, &items[index]);
                        next_position += 1;
                    }
                    FieldPlacement::VariadicPositional => variadic.push(&items[index]),
                    FieldPlacement::Keyword => {
                        unreachable!("positional lookup returned a keyword field")
                    }
                }
                index += 1;
            }
        }

        if let Some(descriptor) = variadic_positional_field(record)
            && !variadic.is_empty()
            && let ValueMultiplicity::Vector {
                minimum, maximum, ..
            } = descriptor.multiplicity
            && !(minimum..=maximum).contains(&variadic.len())
        {
            return Err(source_error(
                "collection-size",
                expr.range.clone(),
                format!(
                    "`{}` positional tail must contain from {minimum} through {maximum} values",
                    record.label()
                ),
            ));
        }

        for descriptor in
            required_fields_for_record(record, context.document, context.analysis, context.record)
        {
            let present = match descriptor.placement {
                FieldPlacement::Keyword => values.contains_key(&descriptor.field),
                FieldPlacement::Positional { index } => positions.contains_key(&index),
                FieldPlacement::VariadicPositional => !variadic.is_empty(),
            };
            if !present {
                return Err(source_error(
                    "missing-required-field",
                    expr.range.clone(),
                    format!(
                        "`{}` is missing required field {}",
                        record.label(),
                        descriptor.signature
                    ),
                ));
            }
        }
        Ok(Self {
            record,
            values,
            positions,
            variadic,
        })
    }

    fn get(&self, label: &str) -> Option<&'a Expr> {
        lookup_field(self.record, label)
            .and_then(|descriptor| self.values.get(&descriptor.field).copied())
    }

    fn required(&self, label: &str) -> &'a Expr {
        self.get(label)
            .expect("RecordCursor checked the schema-required field")
    }

    fn positional(&self, index: u8) -> Option<&'a Expr> {
        self.positions.get(&index).copied()
    }

    fn variadic(&self) -> &[&'a Expr] {
        &self.variadic
    }
}

fn list_head(expr: &Expr) -> Result<&str, PolicySourceError> {
    let items = expr.as_list().ok_or_else(|| {
        source_error(
            "expected-record",
            expr.range.clone(),
            "expected an S-expression record",
        )
    })?;
    let head = items.first().ok_or_else(|| {
        source_error(
            "empty-record",
            expr.range.clone(),
            "record must have a head",
        )
    })?;
    head.as_symbol().ok_or_else(|| {
        source_error(
            "invalid-record-head",
            head.range.clone(),
            "record head must be a symbol",
        )
    })
}

fn head_range(expr: &Expr) -> Range<usize> {
    expr.as_list()
        .and_then(|items| items.first())
        .map_or_else(|| expr.range.clone(), |head| head.range.clone())
}

fn expect_record_head(expr: &Expr, record: PolicyRecord) -> Result<&[Expr], PolicySourceError> {
    let head = list_head(expr)?;
    if !record.labels().contains(&head) {
        return Err(source_error(
            "wrong-record-kind",
            head_range(expr),
            format!("expected `{}`, found `{head}`", record.label()),
        ));
    }
    Ok(expr.as_list().expect("list_head proved this is a list"))
}

/// A query of the declaration-selection document contract's exact form. It
/// types a binding before activation and is never executed.
const DECLARATION_SELECTION_SHAPE: &str =
    r#"(enclosing-decl (function :name "declaration-selection"))"#;

fn decode_declaration_selection_language(expr: &Expr) -> Result<Language, PolicySourceError> {
    let label = expect_token(expr, "declaration-selection language")?;
    let languages = expand_language_labels(&[label]).map_err(|error| {
        source_error(
            "invalid-language-label",
            expr.range.clone(),
            format!("unknown analyzer language `{label}`: {error}"),
        )
    })?;
    let [language] = languages.as_slice() else {
        return Err(source_error(
            "declaration-selection-language",
            expr.range.clone(),
            format!(
                "a declaration selection names one concrete language, not the family `{label}`"
            ),
        ));
    };
    Ok(*language)
}

/// Accept exactly `(enclosing-decl DECLARATION)` or `(enclosing-decl
/// (inside-decl OWNER DECLARATION))`, where each pattern is a function,
/// method, or class with an exact name and nothing else, scoped to the
/// document's one language.
///
/// The check reads the canonical query projection, so every constraint a
/// future RQL pattern field adds is rejected until it is admitted here.
fn validate_exact_declaration_selector(
    query: &brokk_bifrost_rql_api::query::CodeQuery,
    language: Language,
) -> Result<(), (&'static str, String)> {
    const NOT_EXACT: &str = "declaration-selection-not-exact";
    let not_exact = |detail: &str| {
        Err((
            NOT_EXACT,
            format!(
                "a declaration selector must be `(enclosing-decl DECLARATION)` or `(enclosing-decl (inside-decl OWNER DECLARATION))` over a function, method, or class with an exact :name; {detail}"
            ),
        ))
    };
    let plan = query.to_canonical_query_plan_json();
    let serde_json::Value::Object(plan) = plan else {
        unreachable!("canonical query plans are JSON objects");
    };
    if plan.get("languages") != Some(&serde_json::json!([language.config_label()])) {
        return Err((
            "declaration-selection-wrong-language",
            format!(
                "a declaration selector must select only `{}` declarations",
                language.config_label()
            ),
        ));
    }
    if !matches!(query.plan.steps.as_slice(), [QueryStep::EnclosingDecl]) {
        return not_exact("this selector is not one enclosing-decl step");
    }
    for key in plan.keys() {
        if !matches!(
            key.as_str(),
            "languages" | "match" | "inside_decl" | "steps" | "schema_version"
        ) {
            return not_exact(&format!("`{key}` is not an exact declaration constraint"));
        }
    }
    let exact_pattern = |pattern: Option<&serde_json::Value>| {
        let Some(serde_json::Value::Object(pattern)) = pattern else {
            return false;
        };
        pattern.len() == 2
            && matches!(
                pattern.get("kind").and_then(serde_json::Value::as_str),
                Some("function" | "method" | "class")
            )
            && pattern
                .get("name")
                .is_some_and(serde_json::Value::is_string)
    };
    if !exact_pattern(plan.get("match")) {
        return not_exact("the declaration pattern carries another constraint or no exact name");
    }
    if plan.contains_key("inside_decl") && !exact_pattern(plan.get("inside_decl")) {
        return not_exact("the owner pattern carries another constraint or no exact name");
    }
    Ok(())
}

fn select_record(
    expr: &Expr,
    candidates: &[PolicyRecord],
    what: &str,
) -> Result<PolicyRecord, PolicySourceError> {
    let head = list_head(expr)?;
    candidates
        .iter()
        .copied()
        .find(|record| record.labels().contains(&head))
        .ok_or_else(|| {
            source_error(
                "wrong-record-kind",
                head_range(expr),
                format!(
                    "{what} must use one of the registered forms: {}",
                    candidates
                        .iter()
                        .map(|record| record.label())
                        .collect::<Vec<_>>()
                        .join(", ")
                ),
            )
        })
}

fn validate_namespaced_effect_id(
    value: &str,
    expr: &Expr,
    what: &str,
) -> Result<(), PolicySourceError> {
    if value.len() > 256 || !value.contains('.') || !is_valid_namespaced_identifier(value) {
        return Err(source_error(
            "invalid-semantic-effect-id",
            expr.range.clone(),
            format!("{what} must be a namespaced stable identifier"),
        ));
    }
    Ok(())
}

fn namespaced_effect_id(expr: &Expr, what: &str) -> Result<String, PolicySourceError> {
    let value = expect_string(expr, what, 256)?;
    validate_namespaced_effect_id(&value, expr, what)?;
    Ok(value)
}

fn expect_string(expr: &Expr, what: &str, max_bytes: usize) -> Result<String, PolicySourceError> {
    let value = expr.as_string().ok_or_else(|| {
        source_error(
            "invalid-value-shape",
            expr.range.clone(),
            format!("{what} must be a string"),
        )
    })?;
    validate_text(value, max_bytes).map_err(|message| {
        source_error(
            "invalid-string",
            expr.range.clone(),
            format!("{what} {message}"),
        )
    })?;
    Ok(value.to_string())
}

fn validate_text(value: &str, max_bytes: usize) -> Result<(), String> {
    validate_single_line_text(value, max_bytes).map_err(|error| match error {
        TextValidationError::TooLong { max_bytes } => {
            format!("must be at most {max_bytes} bytes")
        }
        TextValidationError::UnsafeCharacter => {
            "must not contain control or bidirectional-control characters".to_string()
        }
        TextValidationError::Empty | TextValidationError::InvalidIdentifier => {
            unreachable!("single-line text validation cannot return {error}")
        }
    })
}

fn expect_token<'a>(expr: &'a Expr, what: &str) -> Result<&'a str, PolicySourceError> {
    expr.as_symbol()
        .or_else(|| expr.as_string())
        .ok_or_else(|| {
            source_error(
                "invalid-value-shape",
                expr.range.clone(),
                format!("{what} must be a symbol or string"),
            )
        })
}

fn expect_atom(
    expr: &Expr,
    domain: AtomDomain,
    what: &str,
) -> Result<PolicyAtomValue, PolicySourceError> {
    let token = expect_token(expr, what)?;
    lookup_atom(domain, token)
        .map(|descriptor| descriptor.value)
        .ok_or_else(|| {
            // The registry already holds the closed domain, so the message
            // lists every accepted spelling rather than leaving the author to
            // guess which ones exist.
            let accepted = atom_values(domain)
                .flat_map(|descriptor| descriptor.spellings.iter().copied())
                .collect::<Vec<_>>()
                .join(", ");
            source_error(
                "invalid-enum-value",
                expr.range.clone(),
                format!("invalid {what} `{token}`; accepted values are {accepted}"),
            )
        })
}

fn expect_u32(expr: &Expr, what: &str, allow_zero: bool) -> Result<u32, PolicySourceError> {
    let value = expr.as_number().ok_or_else(|| {
        source_error(
            "invalid-value-shape",
            expr.range.clone(),
            format!("{what} must be an integer"),
        )
    })?;
    let value = u32::try_from(value).map_err(|_| {
        source_error(
            "integer-out-of-range",
            expr.range.clone(),
            format!("{what} must be at most {}", u32::MAX),
        )
    })?;
    if !allow_zero && value == 0 {
        return Err(source_error(
            "integer-out-of-range",
            expr.range.clone(),
            format!("{what} must be at least 1"),
        ));
    }
    Ok(value)
}

fn expect_usize_bounded(
    expr: &Expr,
    what: &str,
    minimum: usize,
    maximum: usize,
) -> Result<usize, PolicySourceError> {
    let value = expr.as_number().ok_or_else(|| {
        source_error(
            "invalid-value-shape",
            expr.range.clone(),
            format!("{what} must be an integer"),
        )
    })?;
    let value = usize::try_from(value).map_err(|_| {
        source_error(
            "integer-out-of-range",
            expr.range.clone(),
            format!("{what} is too large"),
        )
    })?;
    if !(minimum..=maximum).contains(&value) {
        return Err(source_error(
            "integer-out-of-range",
            expr.range.clone(),
            format!("{what} must be from {minimum} through {maximum}"),
        ));
    }
    Ok(value)
}

fn expect_vector<'a>(
    expr: &'a Expr,
    what: &str,
    min: usize,
    max: usize,
) -> Result<&'a [Expr], PolicySourceError> {
    let ExprKind::Vector(values) = &expr.kind else {
        return Err(source_error(
            "invalid-value-shape",
            expr.range.clone(),
            format!("{what} must be a vector"),
        ));
    };
    if !(min..=max).contains(&values.len()) {
        return Err(source_error(
            "collection-size",
            expr.range.clone(),
            format!("{what} must contain from {min} through {max} values"),
        ));
    }
    Ok(values)
}

fn decode_unique_values<T, F, K, Key>(
    expr: &Expr,
    what: &str,
    min: usize,
    max: usize,
    mut decode: F,
    mut key: K,
) -> Result<Vec<T>, PolicySourceError>
where
    F: FnMut(&Expr) -> Result<T, PolicySourceError>,
    K: FnMut(&T) -> Key,
    Key: Eq + std::hash::Hash + Ord,
{
    let values = expect_vector(expr, what, min, max)?;
    let mut decoded = Vec::with_capacity(values.len());
    let mut seen = HashSet::with_capacity(values.len());
    for value in values {
        let item = decode(value)?;
        if !seen.insert(key(&item)) {
            return Err(source_error(
                "duplicate-set-value",
                value.range.clone(),
                format!("duplicate value in {what}"),
            ));
        }
        decoded.push(item);
    }
    decoded.sort_by_key(|item| key(item));
    Ok(decoded)
}

fn decode_nested_predicates<T>(
    values: &[Expr],
    duplicate_message: &'static str,
    mut decode: impl FnMut(&Expr) -> Result<T, PolicySourceError>,
) -> Result<Vec<T>, PolicySourceError>
where
    T: PartialEq,
{
    let mut predicates = Vec::with_capacity(values.len());
    for value in values {
        let predicate = decode(value)?;
        if predicates.contains(&predicate) {
            return Err(source_error(
                "duplicate-set-value",
                value.range.clone(),
                duplicate_message,
            ));
        }
        predicates.push(predicate);
    }
    Ok(predicates)
}

fn parse_identifier<T>(expr: &Expr, what: &str) -> Result<T, PolicySourceError>
where
    T: FromStr,
    T::Err: fmt::Display,
{
    let token = expect_token(expr, what)?;
    token.parse().map_err(|error| {
        source_error(
            "invalid-identifier",
            expr.range.clone(),
            format!("invalid {what}: {error}"),
        )
    })
}

fn decode_help_uri(expr: &Expr) -> Result<String, PolicySourceError> {
    let uri = expect_string(expr, "help URI", MAX_DISPLAY_TEXT_BYTES)?;
    let authority = uri
        .strip_prefix("https://")
        .or_else(|| uri.strip_prefix("http://"));
    let syntax_violation = std::cell::Cell::new(false);
    let record_violation = |_| syntax_violation.set(true);
    let parsed = url::Url::options()
        .syntax_violation_callback(Some(&record_violation))
        .parse(&uri);
    if !matches!(authority.and_then(|value| value.chars().next()), Some(ch) if ch != '/' && ch != '\\')
        || uri.chars().any(char::is_whitespace)
        || syntax_violation.get()
        || !matches!(parsed.as_ref().map(url::Url::scheme), Ok("http" | "https"))
        || !matches!(parsed.as_ref().map(url::Url::host), Ok(Some(_)))
    {
        return Err(source_error(
            "invalid-help-uri",
            expr.range.clone(),
            "help URI must be an absolute HTTP or HTTPS URI",
        ));
    }
    Ok(uri)
}

fn raw_keyword_value<'a>(
    expr: &'a Expr,
    wanted: &str,
) -> Result<Option<&'a Expr>, PolicySourceError> {
    let items = expr
        .as_list()
        .ok_or_else(|| source_error("expected-record", expr.range.clone(), "expected a record"))?;
    let mut found = None;
    let mut index = 1;
    while index < items.len() {
        let Some(label) = items[index]
            .as_symbol()
            .and_then(|symbol| symbol.strip_prefix(':'))
        else {
            index += 1;
            continue;
        };
        let value = items.get(index + 1).ok_or_else(|| {
            source_error(
                "missing-field-value",
                items[index].range.clone(),
                format!("field `:{label}` requires a value"),
            )
        })?;
        if label == wanted && found.replace(value).is_some() {
            return Err(source_error(
                "duplicate-field",
                items[index].range.clone(),
                format!("duplicate field `:{wanted}`"),
            ));
        }
        index += 2;
    }
    Ok(found)
}

fn decode_string_set(
    expr: &Expr,
    what: &str,
    min: usize,
    max: usize,
) -> Result<Vec<String>, PolicySourceError> {
    decode_unique_values(
        expr,
        what,
        min,
        max,
        |value| expect_string(value, what, MAX_DISPLAY_TEXT_BYTES),
        Clone::clone,
    )
}

fn decode_id_set<T>(
    expr: &Expr,
    what: &str,
    min: usize,
    max: usize,
) -> Result<Vec<T>, PolicySourceError>
where
    T: FromStr + AsRef<str>,
    T::Err: fmt::Display,
{
    decode_unique_values(
        expr,
        what,
        min,
        max,
        |value| parse_identifier(value, what),
        |value: &T| value.as_ref().to_string(),
    )
}

fn decode_spanned_id_set<T>(
    expr: &Expr,
    what: &str,
    min: usize,
    max: usize,
) -> Result<Vec<SpannedValue<T>>, PolicySourceError>
where
    T: FromStr + AsRef<str>,
    T::Err: fmt::Display,
{
    decode_unique_values(
        expr,
        what,
        min,
        max,
        |value_expr| {
            Ok(SpannedValue {
                value: parse_identifier(value_expr, what)?,
                range: value_expr.range.clone(),
            })
        },
        |value: &SpannedValue<T>| value.value.as_ref().to_string(),
    )
}

fn decode_endpoint_role(expr: &Expr) -> Result<EndpointRole, PolicySourceError> {
    match expect_atom(expr, AtomDomain::EndpointRole, "endpoint role")? {
        PolicyAtomValue::EndpointSource => Ok(EndpointRole::Source),
        PolicyAtomValue::EndpointSink => Ok(EndpointRole::Sink),
        value => unreachable!("EndpointRole registry returned {value:?}"),
    }
}

fn decode_endpoint_set_kind(expr: &Expr) -> Result<EndpointSetKind, PolicySourceError> {
    match expect_atom(expr, AtomDomain::EndpointSetKind, "endpoint-set kind")? {
        PolicyAtomValue::EndpointSetSources => Ok(EndpointSetKind::Sources),
        PolicyAtomValue::EndpointSetSinks => Ok(EndpointSetKind::Sinks),
        PolicyAtomValue::EndpointSetSanitizers => Ok(EndpointSetKind::Sanitizers),
        PolicyAtomValue::EndpointSetBarriers => Ok(EndpointSetKind::Barriers),
        PolicyAtomValue::EndpointSetEntryPoints => Ok(EndpointSetKind::EntryPoints),
        PolicyAtomValue::EndpointSetTransforms => Ok(EndpointSetKind::Transforms),
        PolicyAtomValue::EndpointSetExternalModels => Ok(EndpointSetKind::ExternalModels),
        PolicyAtomValue::EndpointSetStores => Ok(EndpointSetKind::Stores),
        PolicyAtomValue::EndpointSetOrigins => Ok(EndpointSetKind::Origins),
        PolicyAtomValue::EndpointSetObservations => Ok(EndpointSetKind::Observations),
        PolicyAtomValue::EndpointSetKills => Ok(EndpointSetKind::Kills),
        PolicyAtomValue::EndpointSetFlowTransforms => Ok(EndpointSetKind::FlowTransforms),
        value => unreachable!("EndpointSetKind registry returned {value:?}"),
    }
}

fn decode_endpoint_set_file_refs(
    expr: &Expr,
) -> Result<Vec<EndpointSetFileRef>, PolicySourceError> {
    let values = expect_vector(expr, "endpoint-set file references", 0, 64)?;
    let mut references = Vec::with_capacity(values.len());
    for item in values {
        let fields = RecordCursor::parse(
            item,
            PolicyRecord::EndpointSetFile,
            DecodeContext::policy(PolicyAnalysisKind::Taint),
        )?;
        let path_expr = fields.required("path");
        let raw_path = expect_string(path_expr, "endpoint-set file path", MAX_DISPLAY_TEXT_BYTES)?;
        let path = WorkspaceRelativePath::new(raw_path).map_err(|error| {
            source_error(
                "invalid-workspace-path",
                path_expr.range.clone(),
                error.to_string(),
            )
        })?;
        let sha256 = fields
            .get("sha256")
            .map(|value| {
                let token = expect_string(value, "endpoint-set semantic SHA-256", 64)?;
                EndpointSetSemanticHash::from_lower_hex(&token).map_err(|error| {
                    source_error("invalid-sha256", value.range.clone(), error.to_string())
                })
            })
            .transpose()?;
        references.push(EndpointSetFileRef {
            path,
            sha256,
            range: item.range.clone(),
        });
    }
    references.sort_by(|left, right| {
        left.path
            .cmp(&right.path)
            .then_with(|| left.sha256.cmp(&right.sha256))
    });
    Ok(references)
}

fn decode_finding_severity(expr: &Expr) -> Result<FindingSeverity, PolicySourceError> {
    match expect_atom(expr, AtomDomain::Severity, "unscored severity")? {
        PolicyAtomValue::SeverityUnrated => Ok(FindingSeverity::Unrated),
        PolicyAtomValue::SeverityNote => Ok(FindingSeverity::Note),
        PolicyAtomValue::SeverityWarning => Ok(FindingSeverity::Warning),
        PolicyAtomValue::SeverityError => Ok(FindingSeverity::Error),
        value => unreachable!("Severity registry returned {value:?}"),
    }
}

fn decode_threat_model(expr: &Expr) -> Result<TaintThreatModel, PolicySourceError> {
    match expect_atom(expr, AtomDomain::ThreatModel, "threat model")? {
        PolicyAtomValue::ThreatRemote => Ok(TaintThreatModel::Remote),
        PolicyAtomValue::ThreatCommandArgs => Ok(TaintThreatModel::CommandArgs),
        PolicyAtomValue::ThreatEnvironment => Ok(TaintThreatModel::Environment),
        PolicyAtomValue::ThreatStdin => Ok(TaintThreatModel::Stdin),
        PolicyAtomValue::ThreatFile => Ok(TaintThreatModel::File),
        PolicyAtomValue::ThreatDatabase => Ok(TaintThreatModel::Database),
        value => unreachable!("ThreatModel registry returned {value:?}"),
    }
}

fn decode_trust_boundary(expr: &Expr) -> Result<TaintTrustBoundary, PolicySourceError> {
    match expect_atom(expr, AtomDomain::TrustBoundary, "trust boundary")? {
        PolicyAtomValue::TrustExternal => Ok(TaintTrustBoundary::External),
        PolicyAtomValue::TrustInternal => Ok(TaintTrustBoundary::Internal),
        PolicyAtomValue::TrustSameZone => Ok(TaintTrustBoundary::SameTrustZone),
        value => unreachable!("TrustBoundary registry returned {value:?}"),
    }
}

fn decode_system_entry(expr: &Expr) -> Result<TaintSystemEntry, PolicySourceError> {
    match expect_atom(expr, AtomDomain::SystemEntry, "system entry")? {
        PolicyAtomValue::EntryNetworkStack => Ok(TaintSystemEntry::VulnerableSystemNetworkStack),
        PolicyAtomValue::EntryDownloadedArtifact => Ok(TaintSystemEntry::DownloadedArtifact),
        PolicyAtomValue::EntryLocalInput => Ok(TaintSystemEntry::LocalInput),
        PolicyAtomValue::EntryAdjacentNetwork => Ok(TaintSystemEntry::AdjacentNetwork),
        PolicyAtomValue::EntryPhysical => Ok(TaintSystemEntry::Physical),
        value => unreachable!("SystemEntry registry returned {value:?}"),
    }
}

fn decode_directory_scope(expr: &Expr) -> Result<DirectoryScope, PolicySourceError> {
    match expect_atom(expr, AtomDomain::DirectoryScope, "directory scope")? {
        PolicyAtomValue::ScopeDirect => Ok(DirectoryScope::Direct),
        PolicyAtomValue::ScopeRecursive => Ok(DirectoryScope::Recursive),
        value => unreachable!("DirectoryScope registry returned {value:?}"),
    }
}

fn decode_observation_phase(expr: &Expr) -> Result<EndpointObservationPhase, PolicySourceError> {
    match expect_atom(expr, AtomDomain::ObservationPhase, "observation phase")? {
        PolicyAtomValue::PhaseAtMatch => Ok(EndpointObservationPhase::AtMatch),
        PolicyAtomValue::PhaseBeforeCall => Ok(EndpointObservationPhase::BeforeCall),
        PolicyAtomValue::PhaseAfterNormal => Ok(EndpointObservationPhase::AfterNormalReturn),
        PolicyAtomValue::PhaseAfterExceptional => {
            Ok(EndpointObservationPhase::AfterExceptionalReturn)
        }
        value => unreachable!("ObservationPhase registry returned {value:?}"),
    }
}

enum DecodedBinding {
    MatchedValue,
    Receiver,
    ReturnValue(Option<brokk_bifrost_analysis::analyzer::semantic_model::SummaryEndpointPath>),
    ResultIndex(u32),
    ArgumentIndex(u32),
    ArgumentName(String),
    /// Only produced under the `ExternalModelWritePort` shape, so it can never
    /// reach the seed or call-binding conversions.
    FieldOf {
        base: Box<DecodedBinding>,
        name: String,
    },
}

fn decode_binding(
    schema_version: u32,
    expr: &Expr,
    context: DecodeContext,
    value_shape: PolicyValueShape,
) -> Result<DecodedBinding, PolicySourceError> {
    let atom_domain = value_shape
        .atom_domain()
        .expect("binding value shapes have a registered atom domain");
    let allow_matched_value = atom_domain == AtomDomain::Port;
    if expr.as_symbol().is_some() {
        if atom_domain == AtomDomain::CallPort {
            let token = expect_token(expr, "binding")?;
            if matches!(
                lookup_atom(AtomDomain::Port, token).map(|descriptor| descriptor.value),
                Some(PolicyAtomValue::PortMatchedValue)
            ) {
                return Err(source_error(
                    "binding-not-allowed",
                    expr.range.clone(),
                    "matched-value is not allowed in this call-signature binding",
                ));
            }
        }
        return match expect_atom(expr, atom_domain, "binding")? {
            PolicyAtomValue::PortMatchedValue if allow_matched_value => {
                Ok(DecodedBinding::MatchedValue)
            }
            PolicyAtomValue::PortMatchedValue => Err(source_error(
                "binding-not-allowed",
                expr.range.clone(),
                "matched-value is not allowed in this call-signature binding",
            )),
            PolicyAtomValue::PortReceiver => Ok(DecodedBinding::Receiver),
            PolicyAtomValue::PortReturnValue => Ok(DecodedBinding::ReturnValue(None)),
            PolicyAtomValue::CallPortReceiver => Ok(DecodedBinding::Receiver),
            PolicyAtomValue::CallPortReturnValue => Ok(DecodedBinding::ReturnValue(None)),
            value => unreachable!("binding registry returned {value:?}"),
        };
    }
    let record = select_record(expr, value_shape.accepted_records(), "binding")?;
    let fields = RecordCursor::parse(expr, record, context)?;
    if ["constant", "equals", "result-of"]
        .iter()
        .any(|field| fields.get(field).is_some())
        || (record == PolicyRecord::Result && fields.positional(0).is_some())
    {
        return Err(source_error(
            "binding-not-allowed",
            expr.range.clone(),
            "conditional sanitizer requirements are not ordinary ports",
        ));
    }
    if record == PolicyRecord::Field {
        if value_shape == PolicyValueShape::SinkPolicyPort
            && schema_version < super::schema::FIELD_PORT_SCHEMA_VERSION
        {
            return Err(source_error(
                "field-port-schema-version",
                expr.range.clone(),
                format!(
                    "field sink ports require policy schema {} or newer; document is pinned to {schema_version}",
                    super::schema::FIELD_PORT_SCHEMA_VERSION
                ),
            ));
        }
        let name = expect_string(fields.required("name"), "field name", MAX_HUMAN_NAME_BYTES)?;
        let of = fields.required("of");
        let base = decode_binding(
            schema_version,
            of,
            context,
            PolicyValueShape::ExternalModelPort,
        )?;
        return match base {
            DecodedBinding::Receiver
            | DecodedBinding::ArgumentIndex(_)
            | DecodedBinding::ArgumentName(_) => Ok(DecodedBinding::FieldOf {
                base: Box::new(base),
                name,
            }),
            _ => Err(source_error(
                "binding-not-allowed",
                of.range.clone(),
                "a field base must be an argument or the receiver",
            )),
        };
    }
    if record == PolicyRecord::ReturnValue {
        if schema_version < super::schema::PROJECTED_RETURN_VALUE_SCHEMA_VERSION {
            return Err(source_error(
                "projected-return-schema-version",
                expr.range.clone(),
                format!(
                    "projected returns require policy schema {} or newer; document is pinned to {schema_version}",
                    super::schema::PROJECTED_RETURN_VALUE_SCHEMA_VERSION
                ),
            ));
        }
        if !matches!(
            value_shape,
            PolicyValueShape::PolicyPort
                | PolicyValueShape::SinkPolicyPort
                | PolicyValueShape::EndpointBinding
        ) {
            return Err(source_error(
                "binding-not-allowed",
                expr.range.clone(),
                "projected return values are only supported for policy endpoints",
            ));
        }
        use brokk_bifrost_analysis::analyzer::semantic::PatternProjectionStep;
        let values = expect_vector(fields.required("path"), "return projection steps", 1, 64)?;
        let mut path = Vec::with_capacity(values.len());
        for value in values {
            let step = select_record(
                value,
                PolicyValueShape::ProjectionPath.accepted_records(),
                "projection step",
            )?;
            let fields = RecordCursor::parse(value, step, context)?;
            path.push(match step {
                PolicyRecord::ProjectionElement => PatternProjectionStep::Element,
                PolicyRecord::ProjectionTuple => PatternProjectionStep::Tuple(expect_u32(
                    fields.required("index"),
                    "tuple index",
                    true,
                )?),
                PolicyRecord::ProjectionNamed => PatternProjectionStep::Named(
                    expect_string(fields.required("name"), "field name", MAX_HUMAN_NAME_BYTES)?
                        .into(),
                ),
                PolicyRecord::ProjectionVariant => PatternProjectionStep::Variant {
                    declaration: expect_string(
                        fields.required("declaration"),
                        "variant declaration ID",
                        MAX_HUMAN_NAME_BYTES,
                    )?
                    .into(),
                },
                _ => unreachable!("projection path registry admits only typed steps"),
            });
        }
        return Ok(DecodedBinding::ReturnValue(Some(path.into_boxed_slice())));
    }
    if record == PolicyRecord::Result {
        return Ok(DecodedBinding::ResultIndex(expect_u32(
            fields.get("index").ok_or_else(|| {
                source_error(
                    "missing-field",
                    expr.range.clone(),
                    "result port requires :index",
                )
            })?,
            "result index",
            true,
        )?));
    }
    match (fields.get("index"), fields.get("name")) {
        (Some(index), None) => Ok(DecodedBinding::ArgumentIndex(expect_u32(
            index,
            "argument index",
            true,
        )?)),
        (None, Some(name)) => Ok(DecodedBinding::ArgumentName(expect_string(
            name,
            "argument name",
            MAX_HUMAN_NAME_BYTES,
        )?)),
        (None, None) => Err(source_error(
            "missing-binding-variant",
            expr.range.clone(),
            "argument requires exactly one of :index or :name",
        )),
        (Some(_), Some(name)) => Err(source_error(
            "conflicting-binding-variant",
            name.range.clone(),
            "argument :index and :name are mutually exclusive",
        )),
    }
}

/// An entry-point `:parameter` names a formal of the selected declaration, so
/// only an `(argument :index N)` or `(argument :name "NAME")` record is
/// meaningful; there is no call whose receiver, result, or matched value could
/// be bound.
fn decode_entry_point_parameter(
    expr: &Expr,
    context: DecodeContext,
) -> Result<PolicyPort, PolicySourceError> {
    let record = select_record(expr, &[PolicyRecord::Argument], "entry-point parameter")?;
    let fields = RecordCursor::parse(expr, record, context)?;
    match (fields.get("index"), fields.get("name")) {
        (Some(index), None) => Ok(PolicyPort::ArgumentIndex {
            index: expect_u32(index, "argument index", true)?,
        }),
        (None, Some(name)) => Ok(PolicyPort::ArgumentName {
            name: expect_string(name, "argument name", MAX_HUMAN_NAME_BYTES)?,
        }),
        (None, None) => Err(source_error(
            "missing-binding-variant",
            expr.range.clone(),
            "argument requires exactly one of :index or :name",
        )),
        (Some(_), Some(name)) => Err(source_error(
            "conflicting-binding-variant",
            name.range.clone(),
            "argument :index and :name are mutually exclusive",
        )),
    }
}

fn decoded_binding_to_port(binding: DecodedBinding) -> PolicyPort {
    match binding {
        DecodedBinding::MatchedValue => PolicyPort::MatchedValue,
        DecodedBinding::Receiver => PolicyPort::Receiver,
        DecodedBinding::ReturnValue(path) => PolicyPort::ReturnValue { path },
        DecodedBinding::ResultIndex(index) => PolicyPort::ResultIndex { index },
        DecodedBinding::ArgumentIndex(index) => PolicyPort::ArgumentIndex { index },
        DecodedBinding::ArgumentName(name) => PolicyPort::ArgumentName { name },
        DecodedBinding::FieldOf { base, name } => PolicyPort::FieldOf {
            base: Box::new(decoded_binding_to_port(*base)),
            name,
        },
    }
}

fn decode_sanitizer_literal(expr: &Expr) -> Result<serde_json::Value, PolicySourceError> {
    Ok(match &expr.kind {
        ExprKind::String(value) => serde_json::Value::String(value.clone()),
        ExprKind::Number(value) => serde_json::json!(value),
        ExprKind::Symbol(value) if value == "true" || value == "false" => {
            serde_json::json!(value == "true")
        }
        // The S-expression lexer represents signed and fractional literals as atoms.
        ExprKind::Symbol(value) => value
            .parse::<serde_json::Number>()
            .map(serde_json::Value::Number)
            .map_err(|_| {
                source_error(
                    "invalid-literal",
                    expr.range.clone(),
                    ":equals requires a string, number or Boolean literal",
                )
            })?,
        _ => {
            return Err(source_error(
                "invalid-literal",
                expr.range.clone(),
                ":equals requires a string, number or Boolean literal",
            ));
        }
    })
}

fn decode_sanitizer_operand(
    schema_version: u32,
    expr: &Expr,
    context: DecodeContext,
) -> Result<TaintSanitizerOperand, PolicySourceError> {
    match decode_policy_port(schema_version, expr, context)? {
        PolicyPort::Receiver => Ok(TaintSanitizerOperand::Receiver),
        PolicyPort::ArgumentIndex { index } => Ok(TaintSanitizerOperand::Argument { index }),
        _ => Err(source_error(
            "binding-not-allowed",
            expr.range.clone(),
            "a sanitized operand must be receiver or an indexed argument",
        )),
    }
}

fn decode_policy_port(
    schema_version: u32,
    expr: &Expr,
    context: DecodeContext,
) -> Result<PolicyPort, PolicySourceError> {
    decode_binding(schema_version, expr, context, PolicyValueShape::PolicyPort)
        .map(decoded_binding_to_port)
}

fn decoded_binding_to_seed(binding: DecodedBinding) -> TypestateSeedBinding {
    match binding {
        DecodedBinding::MatchedValue => TypestateSeedBinding::MatchedValue,
        DecodedBinding::Receiver => TypestateSeedBinding::Receiver,
        DecodedBinding::ReturnValue(_) => TypestateSeedBinding::ReturnValue,
        DecodedBinding::ResultIndex(index) => TypestateSeedBinding::ResultIndex { index },
        DecodedBinding::ArgumentIndex(index) => TypestateSeedBinding::ArgumentIndex { index },
        DecodedBinding::ArgumentName(name) => TypestateSeedBinding::ArgumentName { name },
        DecodedBinding::FieldOf { .. } => {
            unreachable!("field ports are only decoded for external-model transfer destinations")
        }
    }
}

fn decoded_binding_to_call(
    binding: DecodedBinding,
    range: Range<usize>,
) -> Result<TypestateCallBinding, PolicySourceError> {
    match binding {
        DecodedBinding::MatchedValue => Err(source_error(
            "binding-not-allowed",
            range,
            "matched-value is not a valid call binding",
        )),
        DecodedBinding::Receiver => Ok(TypestateCallBinding::Receiver),
        DecodedBinding::ReturnValue(_) => Ok(TypestateCallBinding::ReturnValue),
        DecodedBinding::ResultIndex(index) => Ok(TypestateCallBinding::ResultIndex { index }),
        DecodedBinding::ArgumentIndex(index) => Ok(TypestateCallBinding::ArgumentIndex { index }),
        DecodedBinding::ArgumentName(name) => Ok(TypestateCallBinding::ArgumentName { name }),
        DecodedBinding::FieldOf { .. } => {
            unreachable!("field ports are only decoded for external-model transfer destinations")
        }
    }
}

/// The one internal label every flow policy is closed over.
fn flow_internal_label() -> TaintLabel {
    TaintLabel::new(FLOW_INTERNAL_LABEL).expect("the internal flow label is a valid identifier")
}

/// The one internal category minted for flow origins and observations.
fn flow_internal_category() -> PolicyCategoryId {
    PolicyCategoryId::new(FLOW_INTERNAL_CATEGORY)
        .expect("the internal flow category is a valid identifier")
}

fn schema_analysis_kind(analysis: PolicyAnalysisType) -> PolicyAnalysisKind {
    match analysis {
        PolicyAnalysisType::Match => PolicyAnalysisKind::Match,
        PolicyAnalysisType::Taint => PolicyAnalysisKind::Taint,
        PolicyAnalysisType::Typestate => PolicyAnalysisKind::Typestate,
        PolicyAnalysisType::Assertion => PolicyAnalysisKind::Assertion,
        PolicyAnalysisType::Flow => PolicyAnalysisKind::Flow,
    }
}

fn decode_selector_context(
    fields: &RecordCursor<'_>,
) -> Result<PolicySelectorContext, PolicySourceError> {
    let languages = match fields.get("languages") {
        Some(field) => decode_selector_language_atoms(field)?,
        None => Vec::new(),
    };
    let where_globs = match fields.get("where") {
        Some(field) => decode_selector_where_atoms(field)?,
        None => Vec::new(),
    };
    let schema_version = match fields.get("rql-schema-version") {
        Some(field) => {
            let version = expect_u32(field, "RQL schema version", false)?;
            resolve_rql_schema_version(Some(version)).map_err(|error| {
                source_error(
                    "unsupported-rql-schema-version",
                    field.range.clone(),
                    error.to_string(),
                )
            })?;
            Some((version, field.range.clone()))
        }
        None => None,
    };
    Ok(PolicySelectorContext {
        languages,
        where_globs,
        schema_version,
    })
}

fn decode_selector_language_atoms(field: &Expr) -> Result<Vec<Expr>, PolicySourceError> {
    let entries = expect_vector(field, "analysis languages", 1, MAX_STRING_VECTOR_ENTRIES)?;
    let mut labels = Vec::with_capacity(entries.len());
    for atom in entries {
        let label = atom
            .as_symbol()
            .or_else(|| atom.as_string())
            .ok_or_else(|| {
                source_error(
                    "invalid-value-shape",
                    atom.range.clone(),
                    "language label must be a bare label or string",
                )
            })?;
        validate_text(label, MAX_HUMAN_NAME_BYTES).map_err(|message| {
            source_error(
                "invalid-string",
                atom.range.clone(),
                format!("language label {message}"),
            )
        })?;
        expand_language_labels(&[label]).map_err(|error| {
            source_error(
                "invalid-language-label",
                atom.range.clone(),
                format!("unknown analyzer language `{label}`: {error}"),
            )
        })?;
        labels.push(atom.clone());
    }
    Ok(labels)
}

fn decode_selector_where_atoms(field: &Expr) -> Result<Vec<Expr>, PolicySourceError> {
    let entries = expect_vector(field, "analysis where globs", 1, MAX_STRING_VECTOR_ENTRIES)?;
    let mut globs = Vec::with_capacity(entries.len());
    for atom in entries {
        let text = expect_string(atom, "where glob", MAX_DISPLAY_TEXT_BYTES)?;
        brokk_bifrost_rql_api::query::compile_path_entry(&text).map_err(|message| {
            source_error("invalid-shared-selector-scope", atom.range.clone(), message)
        })?;
        globs.push(atom.clone());
    }
    Ok(globs)
}

/// Attribute a normalization error that points outside the selector text to
/// the shared analysis scope field that caused it. Shared-scope errors carry
/// an explicit origin and field path; local errors stay ordinary inline-query
/// errors.
fn shared_scope_error_target(
    context: &PolicySelectorContext,
    error: &brokk_bifrost_rql_api::query::sexp::QueryExprError,
) -> Option<(&'static str, Range<usize>)> {
    if error.origin != QueryExprErrorOrigin::SharedScope {
        return None;
    }
    let group_span = |atoms: &[Expr]| -> Option<Range<usize>> {
        let first = atoms.first()?;
        let last = atoms.last()?;
        Some(first.range.start..last.range.end)
    };
    let field = if error.path.ends_with("languages") || error.path.starts_with("languages[") {
        "languages"
    } else if error.path.ends_with("where") || error.path.starts_with("where[") {
        "where"
    } else {
        return None;
    };
    match field {
        "languages" => group_span(&context.languages).map(|range| ("languages", range)),
        _ => group_span(&context.where_globs).map(|range| ("where", range)),
    }
}

fn decode_analysis_type(expr: &Expr) -> Result<PolicyAnalysisType, PolicySourceError> {
    match expect_atom(expr, AtomDomain::AnalysisType, "analysis type")? {
        PolicyAtomValue::AnalysisMatch => Ok(PolicyAnalysisType::Match),
        PolicyAtomValue::AnalysisTaint => Ok(PolicyAnalysisType::Taint),
        PolicyAtomValue::AnalysisTypestate => Ok(PolicyAnalysisType::Typestate),
        PolicyAtomValue::AnalysisAssertion => Ok(PolicyAnalysisType::Assertion),
        PolicyAtomValue::AnalysisFlow => Ok(PolicyAnalysisType::Flow),
        value => unreachable!("AnalysisType registry returned {value:?}"),
    }
}

fn decode_occurrence_role(expr: &Expr) -> Result<OccurrenceRole, PolicySourceError> {
    let token = expect_token(expr, "occurrence role")?;
    // The registry gate keeps the accepted spellings and the analyzer's role
    // vocabulary the same list; the label lookup is what turns one into the
    // other without a second private table.
    expect_atom(expr, AtomDomain::OccurrenceRole, "occurrence role")?;
    Ok(OccurrenceRole::from_label(token)
        .expect("the RQLP occurrence-role atoms mirror the analyzer registry labels"))
}

fn decode_occurrence_namespace(expr: &Expr) -> Result<Namespace, PolicySourceError> {
    let token = expect_token(expr, "occurrence namespace")?;
    expect_atom(
        expr,
        AtomDomain::OccurrenceNamespace,
        "occurrence namespace",
    )?;
    Ok(Namespace::from_label(token)
        .expect("the RQLP namespace atoms mirror the analyzer registry labels"))
}

fn decode_expected_occurrence(expr: &Expr) -> Result<ExpectedOccurrence, PolicySourceError> {
    match expect_atom(expr, AtomDomain::ExpectedOccurrence, "expected occurrence")? {
        PolicyAtomValue::ExpectDeclaration => Ok(ExpectedOccurrence::Declaration),
        PolicyAtomValue::ExpectReference => Ok(ExpectedOccurrence::Reference),
        PolicyAtomValue::ExpectBinding => Ok(ExpectedOccurrence::Binding),
        PolicyAtomValue::ExpectNone => Ok(ExpectedOccurrence::None),
        value => unreachable!("ExpectedOccurrence registry returned {value:?}"),
    }
}

fn decode_boolean(expr: &Expr, what: &str) -> Result<bool, PolicySourceError> {
    match expect_atom(expr, AtomDomain::Boolean, what)? {
        PolicyAtomValue::BooleanTrue => Ok(true),
        PolicyAtomValue::BooleanFalse => Ok(false),
        value => unreachable!("Boolean registry returned {value:?}"),
    }
}

fn decode_row_join(expr: &Expr) -> Result<RowJoin, PolicySourceError> {
    let fields = RecordCursor::parse(
        expr,
        PolicyRecord::Join,
        DecodeContext::policy(PolicyAnalysisKind::Assertion),
    )?;
    let left = parse_identifier(fields.required("left"), "left row binding name")?;
    let right = parse_identifier(fields.required("right"), "right row binding name")?;
    let kind = match fields.get("kind") {
        None => RowJoinKind::Inner,
        Some(value) => match expect_atom(value, AtomDomain::RowJoinKind, "row join kind")? {
            PolicyAtomValue::RowJoinInner => RowJoinKind::Inner,
            PolicyAtomValue::RowJoinLeft => RowJoinKind::Left,
            PolicyAtomValue::RowJoinSemi => RowJoinKind::Semi,
            PolicyAtomValue::RowJoinAnti => RowJoinKind::Anti,
            value => unreachable!("RowJoinKind registry returned {value:?}"),
        },
    };
    let pairs = expect_sequence(fields.required("on"), "row join conditions", 1, 16)?;
    let mut on = Vec::with_capacity(pairs.len());
    for pair in pairs {
        let values = expect_sequence(pair, "row join condition", 2, 2)?;
        on.push(RowJoinCondition {
            left_field: decode_row_field_name(&values[0], "left join field")?,
            right_field: decode_row_field_name(&values[1], "right join field")?,
            source_range: Some(pair.range.clone()),
        });
    }
    Ok(RowJoin {
        left,
        right,
        kind,
        on,
        source_range: Some(expr.range.clone()),
    })
}

fn decode_row_group(expr: &Expr) -> Result<RowGroup, PolicySourceError> {
    let fields = RecordCursor::parse(
        expr,
        PolicyRecord::Group,
        DecodeContext::policy(PolicyAnalysisKind::Assertion),
    )?;
    let name = parse_identifier(fields.required("name"), "row group name")?;
    let by = expect_sequence(fields.required("by"), "row group fields", 1, 16)?
        .iter()
        .map(|value| decode_row_field_ref(value, "row group field"))
        .collect::<Result<Vec<_>, _>>()?;
    let aggregates = fields
        .variadic()
        .iter()
        .map(|value| decode_row_aggregate(value))
        .collect::<Result<Vec<_>, _>>()?;
    Ok(RowGroup {
        name,
        by,
        aggregates,
        source_range: Some(expr.range.clone()),
    })
}

fn decode_row_aggregate(expr: &Expr) -> Result<RowAggregate, PolicySourceError> {
    let fields = RecordCursor::parse(
        expr,
        PolicyRecord::Aggregate,
        DecodeContext::policy(PolicyAnalysisKind::Assertion),
    )?;
    let name = parse_identifier(fields.required("name"), "row aggregate name")?;
    let op = match expect_atom(
        fields.required("op"),
        AtomDomain::RowAggregateOp,
        "row aggregate operation",
    )? {
        PolicyAtomValue::RowAggregateMin => RowAggregateOp::Min,
        PolicyAtomValue::RowAggregateMax => RowAggregateOp::Max,
        PolicyAtomValue::RowAggregateCount => RowAggregateOp::Count,
        PolicyAtomValue::RowAggregateCountDistinct => RowAggregateOp::CountDistinct,
        PolicyAtomValue::RowAggregateAny => RowAggregateOp::Any,
        PolicyAtomValue::RowAggregateAll => RowAggregateOp::All,
        PolicyAtomValue::RowAggregateOrderedEqual => RowAggregateOp::OrderedEqual,
        PolicyAtomValue::RowAggregateSetEqual => RowAggregateOp::SetEqual,
        PolicyAtomValue::RowAggregateSubset => RowAggregateOp::Subset,
        value => unreachable!("RowAggregateOp registry returned {value:?}"),
    };
    let value = fields
        .get("value")
        .map(|value| decode_row_field_ref(value, "row aggregate value"))
        .transpose()?;
    // `:left` and `:right` are one unit: an ordered comparison needs both
    // sequences, and half a comparison has no meaning to report.
    let is_set = matches!(op, RowAggregateOp::SetEqual | RowAggregateOp::Subset);
    let sets = if is_set {
        Some((
            decode_row_field_ref(
                fields.get("left").ok_or_else(|| {
                    source_error(
                        "missing-set-column",
                        expr.range.clone(),
                        "a set aggregate requires :left",
                    )
                })?,
                "left set column",
            )?,
            decode_row_field_ref(
                fields.get("right").ok_or_else(|| {
                    source_error(
                        "missing-set-column",
                        expr.range.clone(),
                        "a set aggregate requires :right",
                    )
                })?,
                "right set column",
            )?,
        ))
    } else {
        None
    };
    let sequences = if is_set {
        None
    } else {
        match (fields.get("left"), fields.get("right")) {
            (None, None) => None,
            (Some(left), Some(right)) => Some(RowOrderedSequencePair {
                left: decode_row_ordered_sequence(left, "left ordered sequence")?,
                right: decode_row_ordered_sequence(right, "right ordered sequence")?,
            }),
            (left, _) => {
                return Err(source_error(
                    "incomplete-ordered-sequence-pair",
                    left.unwrap_or(expr).range.clone(),
                    "an ordered aggregate requires both :left and :right",
                ));
            }
        }
    };
    let predicate = fields
        .get("where")
        .map(decode_row_predicates)
        .transpose()?
        .unwrap_or_default();
    Ok(RowAggregate {
        name,
        op,
        value,
        sequences,
        sets,
        predicate,
        source_range: Some(expr.range.clone()),
    })
}

/// Decode one `(BINDING.POSITION BINDING.VALUE)` ordered sequence reference.
fn decode_row_ordered_sequence(
    expr: &Expr,
    what: &str,
) -> Result<RowOrderedSequence, PolicySourceError> {
    let values = expect_sequence(expr, what, 2, 2)?;
    Ok(RowOrderedSequence {
        position: decode_row_field_ref(&values[0], "ordered sequence position field")?,
        value: decode_row_field_ref(&values[1], "ordered sequence value field")?,
    })
}

/// Decode one bounded conjunction of row tests.
///
/// Three shapes are admitted, and the operator alone decides which:
/// `(BINDING.FIELD OP VALUE-OR-FIELD)` for the six comparisons,
/// `(BINDING.FIELD is-null|is-not-null)` for the two null tests, and
/// `(BINDING.FIELD in (VALUE...))` for a bounded membership test.
fn decode_row_predicates(expr: &Expr) -> Result<Vec<RowPredicate>, PolicySourceError> {
    let entries = expect_sequence(expr, "row predicates", 0, 16)?;
    let mut predicates = Vec::with_capacity(entries.len());
    for entry in entries {
        let values = expect_sequence(entry, "row predicate", 2, 3)?;
        let field = decode_row_field_ref(&values[0], "row predicate field")?;
        let operator_token = expect_token(&values[1], "row predicate operator")?;
        let Some(op) = RowPredicateOp::from_label(operator_token) else {
            return Err(source_error(
                "unknown-row-predicate-operator",
                values[1].range.clone(),
                format!(
                    "row predicate operator must be one of {}",
                    RowPredicateOp::ALL
                        .iter()
                        .map(|op| op.label())
                        .collect::<Vec<_>>()
                        .join(", ")
                ),
            ));
        };
        let operand = match op {
            RowPredicateOp::IsNull | RowPredicateOp::IsNotNull => {
                if values.len() != 2 {
                    return Err(source_error(
                        "invalid-row-predicate-operand",
                        values[2].range.clone(),
                        format!("`{}` takes no value", op.label()),
                    ));
                }
                RowPredicateOperand::None
            }
            RowPredicateOp::In => {
                let Some(value) = values.get(2) else {
                    return Err(source_error(
                        "invalid-row-predicate-operand",
                        entry.range.clone(),
                        "`in` requires a bounded literal set",
                    ));
                };
                let members = expect_sequence(
                    value,
                    "row membership set",
                    1,
                    MAX_ROW_PREDICATE_SET_MEMBERS,
                )?;
                RowPredicateOperand::Set(
                    members
                        .iter()
                        .map(decode_row_literal)
                        .collect::<Result<Vec<_>, _>>()?,
                )
            }
            _ => {
                let Some(value) = values.get(2) else {
                    return Err(source_error(
                        "invalid-row-predicate-operand",
                        entry.range.clone(),
                        format!("`{}` requires a value or a second field", op.label()),
                    ));
                };
                // A symbol carrying a `.` is a `BINDING.FIELD` reference, and
                // nothing else: no registry-constrained row value spells a
                // dot, so the two readings never collide.
                match &value.kind {
                    ExprKind::Symbol(symbol) if symbol.contains('.') => RowPredicateOperand::Field(
                        decode_row_field_ref(value, "row predicate comparison field")?,
                    ),
                    _ => RowPredicateOperand::Literal(decode_row_literal(value)?),
                }
            }
        };
        predicates.push(RowPredicate {
            field,
            op,
            operand,
            source_range: Some(entry.range.clone()),
        });
    }
    Ok(predicates)
}

fn decode_row_literal(expr: &Expr) -> Result<RowLiteral, PolicySourceError> {
    Ok(match &expr.kind {
        ExprKind::String(value) => RowLiteral::String(value.clone()),
        ExprKind::List(values) | ExprKind::Vector(values) => {
            let integer_values = values
                .iter()
                .map(|value| match &value.kind {
                    ExprKind::Number(number) => Some(*number),
                    _ => None,
                })
                .collect::<Option<Vec<_>>>();
            if let Some(integer_values) = integer_values.filter(|_| !values.is_empty()) {
                RowLiteral::IntegerList(integer_values)
            } else {
                let values = values
                    .iter()
                    .map(|value| {
                        value.as_string().map(str::to_owned).ok_or_else(|| {
                            source_error(
                                "invalid-row-literal",
                                value.range.clone(),
                                "row list literals contain only strings or only integers",
                            )
                        })
                    })
                    .collect::<Result<Vec<_>, _>>()?;
                RowLiteral::StringList(values)
            }
        }
        ExprKind::Number(value) => RowLiteral::Integer(*value),
        ExprKind::Symbol(value) if value == "true" => RowLiteral::Boolean(true),
        ExprKind::Symbol(value) if value == "false" => RowLiteral::Boolean(false),
        ExprKind::Symbol(value) => RowLiteral::ConstrainedEnum(value.clone()),
    })
}

fn decode_row_assertion(expr: &Expr) -> Result<RowAssertion, PolicySourceError> {
    let fields = RecordCursor::parse(
        expr,
        PolicyRecord::RowAssert,
        DecodeContext::policy(PolicyAnalysisKind::Assertion),
    )?;
    let group: RowGroupName = parse_identifier(fields.required("group"), "row group name")?;
    let aggregate: RowAggregateName =
        parse_identifier(fields.required("value"), "row aggregate name")?;
    let id = match fields.get("id") {
        Some(value) => parse_identifier(value, "row assertion ID")?,
        None => PolicyAssertId::new(format!("{}-{}", group.as_str(), aggregate.as_str())).map_err(
            |error| {
                source_error(
                    "invalid-derived-assert-id",
                    expr.range.clone(),
                    format!("derived row assertion ID is invalid: {error}"),
                )
            },
        )?,
    };
    let declared_inconclusive = fields.get("on-violation").map(|value| {
        let record = RecordCursor::parse(value, PolicyRecord::DeclaredInconclusive,
            DecodeContext::policy(PolicyAnalysisKind::Assertion))?;
        let reason = record.required("reason");
        let text = expect_string(reason, "inconclusive reason", brokk_bifrost_policy_api::MAX_DECLARED_CERTAINTY_REASON_BYTES)?;
        if !brokk_bifrost_policy_api::valid_declared_certainty_reason(&text) {
            return Err(source_error("invalid-inconclusive-reason", reason.range.clone(),
                "inconclusive reason must be nonblank, single-line, and contain no control or bidi characters"));
        }
        Ok(text)
    }).transpose()?;
    Ok(RowAssertion {
        declared_inconclusive,
        id,
        group,
        aggregate,
        cardinality: decode_assert_cardinality(fields.required("cardinality"))?,
        source_range: Some(expr.range.clone()),
    })
}

/// Lower `(assert-selected-in-winning-tier ...)` into the relational
/// operations that already exist.
///
/// The winning tier of a call site is the set of candidates the resolver's own
/// applicability check accepted, which is exactly the `applicable` verdict the
/// `callable_applicability` rows carry. The assertion therefore counts, per
/// site, the candidates that are both `selected` and `applicable`, and bounds
/// that count. Nothing here is a new evaluation rule: the emitted join, group,
/// aggregate and assertion are the same records an author could write by hand,
/// which is why a violated sugar reports through the ordinary relational
/// finding path with the ordinary evidence and representative rows.
///
/// The zero/one/many outcomes stay assertable rather than being normalized
/// away. `(exactly 1)`, the default, is the uniquely resolved site;
/// `(exactly 0)` is the unresolved site, where the resolver accepted nothing;
/// `(at-least 2)` is the site that bound more than one accepted candidate.
fn lower_selected_in_winning_tier(
    expr: &Expr,
    joins: &mut Vec<RowJoin>,
    groups: &mut Vec<RowGroup>,
    assertions: &mut Vec<RowAssertion>,
) -> Result<(), PolicySourceError> {
    let fields = RecordCursor::parse(
        expr,
        PolicyRecord::RowAssertSelectedInWinningTier,
        DecodeContext::policy(PolicyAnalysisKind::Assertion),
    )?;
    let id: PolicyAssertId = parse_identifier(fields.required("id"), "row assertion ID")?;
    let site: RowBindingName = parse_identifier(fields.required("site"), "site row binding name")?;
    let candidates: RowBindingName =
        parse_identifier(fields.required("candidates"), "candidate row binding name")?;
    // The group and the aggregate this sugar declares are named after the
    // assertion, so a hand-written record of the same name collides and is
    // reported as a duplicate instead of silently sharing a group.
    let group = RowGroupName::new(id.as_str()).map_err(|error| {
        source_error(
            "invalid-derived-group-name",
            expr.range.clone(),
            format!("derived row group name is invalid: {error}"),
        )
    })?;
    let aggregate = RowAggregateName::new("selected-applicable")
        .expect("the derived aggregate name is a valid identifier");
    let cardinality = fields
        .get("cardinality")
        .map(decode_assert_cardinality)
        .transpose()?
        .unwrap_or(AssertCardinality::Exactly(1));

    joins.push(RowJoin {
        left: site.clone(),
        right: candidates.clone(),
        kind: RowJoinKind::Left,
        on: vec![RowJoinCondition {
            left_field: "site_ast_id".to_string(),
            right_field: "site_ast_id".to_string(),
            source_range: Some(expr.range.clone()),
        }],
        source_range: Some(expr.range.clone()),
    });
    groups.push(RowGroup {
        name: group.clone(),
        by: vec![RowFieldRef {
            binding: site,
            field: "site_ast_id".to_string(),
            source_range: Some(expr.range.clone()),
        }],
        aggregates: vec![RowAggregate {
            name: aggregate.clone(),
            op: RowAggregateOp::Count,
            value: None,
            sequences: None,
            sets: None,
            predicate: vec![
                RowPredicate {
                    field: RowFieldRef {
                        binding: candidates.clone(),
                        field: "selected".to_string(),
                        source_range: Some(expr.range.clone()),
                    },
                    op: RowPredicateOp::Eq,
                    operand: RowPredicateOperand::Literal(RowLiteral::Boolean(true)),
                    source_range: Some(expr.range.clone()),
                },
                RowPredicate {
                    field: RowFieldRef {
                        binding: candidates,
                        field: "verdict".to_string(),
                        source_range: Some(expr.range.clone()),
                    },
                    op: RowPredicateOp::Eq,
                    operand: RowPredicateOperand::Literal(RowLiteral::ConstrainedEnum(
                        "applicable".to_string(),
                    )),
                    source_range: Some(expr.range.clone()),
                },
            ],
            source_range: Some(expr.range.clone()),
        }],
        source_range: Some(expr.range.clone()),
    });
    assertions.push(RowAssertion {
        declared_inconclusive: None,
        id,
        group,
        aggregate,
        cardinality,
        source_range: Some(expr.range.clone()),
    });
    Ok(())
}

fn decode_row_field_ref(expr: &Expr, what: &str) -> Result<RowFieldRef, PolicySourceError> {
    let token = expect_token(expr, what)?;
    let (binding, field) = token.rsplit_once('.').ok_or_else(|| {
        source_error(
            "invalid-row-field-reference",
            expr.range.clone(),
            format!("{what} must use BINDING.FIELD syntax"),
        )
    })?;
    if field.is_empty() || field.len() > 128 {
        return Err(source_error(
            "invalid-row-field-name",
            expr.range.clone(),
            format!("{what} field name must be from 1 through 128 bytes"),
        ));
    }
    let binding = RowBindingName::new(binding).map_err(|error| {
        source_error(
            "invalid-row-binding-name",
            expr.range.clone(),
            format!("invalid binding in {what}: {error}"),
        )
    })?;
    Ok(RowFieldRef {
        binding,
        field: field.to_string(),
        source_range: Some(expr.range.clone()),
    })
}

fn decode_row_field_name(expr: &Expr, what: &str) -> Result<String, PolicySourceError> {
    let field = expect_token(expr, what)?;
    if field.is_empty() || field.len() > 128 || field.contains('.') {
        return Err(source_error(
            "invalid-row-field-name",
            expr.range.clone(),
            format!("{what} must be an unqualified field name from 1 through 128 bytes"),
        ));
    }
    Ok(field.to_string())
}

fn expect_sequence<'a>(
    expr: &'a Expr,
    what: &str,
    min: usize,
    max: usize,
) -> Result<&'a [Expr], PolicySourceError> {
    let values = expr.as_sequence().ok_or_else(|| {
        source_error(
            "invalid-value-shape",
            expr.range.clone(),
            format!("{what} must be a list or vector"),
        )
    })?;
    if !(min..=max).contains(&values.len()) {
        return Err(source_error(
            "collection-size",
            expr.range.clone(),
            format!("{what} must contain from {min} through {max} values"),
        ));
    }
    Ok(values)
}

/// The four assert families share one authored sequence, so the record head is
/// what selects the family. A head that is not one of them is rejected by
/// `select_record` with the accepted spellings named.
fn decode_policy_assert(expr: &Expr) -> Result<PolicyAssert, PolicySourceError> {
    let record = select_record(
        expr,
        &[
            PolicyRecord::Assert,
            PolicyRecord::AssertResolution,
            PolicyRecord::AssertBindingScope,
            PolicyRecord::AssertValueOrigin,
            PolicyRecord::AssertOriginShape,
            PolicyRecord::AssertBoundary,
            PolicyRecord::AssertGeneration,
            PolicyRecord::AssertDeclarationState,
            PolicyRecord::AssertEdgeParity,
            PolicyRecord::AssertEdgeClass,
            PolicyRecord::AssertCanonical,
            PolicyRecord::AssertRoute,
            PolicyRecord::AssertRoundTrip,
            PolicyRecord::AssertFlowEstablishment,
            PolicyRecord::AssertRewriteTermination,
        ],
        "assert record",
    )?;
    match record {
        PolicyRecord::Assert => Ok(PolicyAssert::Occurrence(decode_occurrence_assert(expr)?)),
        PolicyRecord::AssertResolution => {
            Ok(PolicyAssert::Resolution(decode_resolution_assert(expr)?))
        }
        PolicyRecord::AssertBindingScope => Ok(PolicyAssert::BindingScope(
            decode_binding_scope_assert(expr)?,
        )),
        PolicyRecord::AssertValueOrigin => {
            Ok(PolicyAssert::ValueOrigin(decode_value_origin_assert(expr)?))
        }
        PolicyRecord::AssertOriginShape => {
            Ok(PolicyAssert::OriginShape(decode_origin_shape_assert(expr)?))
        }
        PolicyRecord::AssertBoundary => Ok(PolicyAssert::Boundary(decode_boundary_assert(expr)?)),
        PolicyRecord::AssertGeneration => {
            Ok(PolicyAssert::Generation(decode_generation_assert(expr)?))
        }
        PolicyRecord::AssertDeclarationState => Ok(PolicyAssert::DeclarationState(
            decode_declaration_state_assert(expr)?,
        )),
        PolicyRecord::AssertEdgeParity => {
            Ok(PolicyAssert::EdgeParity(decode_edge_parity_assert(expr)?))
        }
        PolicyRecord::AssertEdgeClass => {
            Ok(PolicyAssert::EdgeClass(decode_edge_class_assert(expr)?))
        }
        PolicyRecord::AssertCanonical => {
            Ok(PolicyAssert::Canonical(decode_canonical_assert(expr)?))
        }
        PolicyRecord::AssertRoute => Ok(PolicyAssert::Route(decode_route_assert(expr)?)),
        PolicyRecord::AssertRoundTrip => {
            Ok(PolicyAssert::RoundTrip(decode_round_trip_assert(expr)?))
        }
        PolicyRecord::AssertFlowEstablishment => Ok(PolicyAssert::FlowEstablishment(
            decode_flow_establishment_assert(expr)?,
        )),
        PolicyRecord::AssertRewriteTermination => Ok(PolicyAssert::RewriteTermination(
            decode_rewrite_termination_assert(expr)?,
        )),
        other => unreachable!("select_record returned {other:?}"),
    }
}

fn decode_generation_kind(expr: &Expr) -> Result<GenerationKind, PolicySourceError> {
    let token = expect_token(expr, "generation kind")?;
    expect_atom(expr, AtomDomain::GenerationKind, "generation kind")?;
    Ok(GenerationKind::from_label(token)
        .expect("the RQLP generation-kind atoms mirror the analyzer registry labels"))
}

fn decode_declaration_origin(expr: &Expr) -> Result<DeclarationOrigin, PolicySourceError> {
    let token = expect_token(expr, "declaration origin")?;
    expect_atom(expr, AtomDomain::DeclarationOrigin, "declaration origin")?;
    Ok(DeclarationOrigin::from_label(token)
        .expect("the RQLP declaration-origin atoms mirror the analyzer registry labels"))
}

fn decode_generation_assert(expr: &Expr) -> Result<GenerationAssert, PolicySourceError> {
    let fields = RecordCursor::parse(
        expr,
        PolicyRecord::AssertGeneration,
        DecodeContext::policy(PolicyAnalysisKind::Assertion),
    )?;
    let id: PolicyAssertId = parse_identifier(fields.required("id"), "assert ID")?;
    let at = decode_assert_capture(fields.required("at"), "assert capture name")?;
    let kind = fields.get("kind").map(decode_generation_kind).transpose()?;
    let cardinality = fields
        .get("cardinality")
        .map(decode_assert_cardinality)
        .transpose()?;
    let forbid_dynamic = fields
        .get("forbid-dynamic")
        .map(|value| decode_boolean(value, "assert forbid-dynamic flag"))
        .transpose()?
        .unwrap_or(false);
    // An assert with neither a cardinality nor the dynamic prohibition can
    // never fire; its verdict was fixed before any row was read.
    if cardinality.is_none() && !forbid_dynamic {
        return Err(source_error(
            "assert-without-expectation",
            expr.range.clone(),
            "assert-generation requires :cardinality, :forbid-dynamic true, or both",
        ));
    }
    Ok(GenerationAssert {
        id,
        at,
        kind,
        cardinality,
        forbid_dynamic,
    })
}

fn decode_declaration_state_assert(
    expr: &Expr,
) -> Result<DeclarationStateAssert, PolicySourceError> {
    let fields = RecordCursor::parse(
        expr,
        PolicyRecord::AssertDeclarationState,
        DecodeContext::policy(PolicyAnalysisKind::Assertion),
    )?;
    let id: PolicyAssertId = parse_identifier(fields.required("id"), "assert ID")?;
    let at = decode_assert_capture(fields.required("at"), "assert capture name")?;
    let expect_origin = fields
        .get("origin")
        .map(decode_declaration_origin)
        .transpose()?;
    let declaration_only = fields
        .get("declaration-only")
        .map(|value| decode_boolean(value, "assert declaration-only flag"))
        .transpose()?;
    let config_gated = fields
        .get("config-gated")
        .map(|value| decode_boolean(value, "assert config-gated flag"))
        .transpose()?;
    if expect_origin.is_none() && declaration_only.is_none() && config_gated.is_none() {
        return Err(source_error(
            "assert-without-expectation",
            expr.range.clone(),
            "assert-declaration-state requires at least one of :origin, :declaration-only, or :config-gated",
        ));
    }
    Ok(DeclarationStateAssert {
        id,
        at,
        expect_origin,
        declaration_only,
        config_gated,
    })
}

/// The capture name shared by every assert family, bounded once.
fn decode_assert_capture(expr: &Expr, what: &str) -> Result<String, PolicySourceError> {
    let name = expect_token(expr, what)?.to_string();
    if name.is_empty() || name.len() > MAX_CAPTURE_LENGTH {
        return Err(source_error(
            "invalid-capture-name",
            expr.range.clone(),
            format!(
                "assert capture name must be from 1 through {MAX_CAPTURE_LENGTH} bytes, found {}",
                name.len()
            ),
        ));
    }
    Ok(name)
}

/// A resolution candidate exists only for a reference, so an assert about one
/// at a role that is never a reference can never hold and is rejected here
/// rather than evaluated to a fixed verdict.
fn decode_reference_role(expr: &Expr, what: &str) -> Result<OccurrenceRole, PolicySourceError> {
    let role = decode_occurrence_role(expr)?;
    if role.class() != OccurrenceClass::Reference {
        return Err(source_error(
            "assert-role-class-mismatch",
            expr.range.clone(),
            format!(
                "{what} is about how a reference resolves, but occurrence role `{}` is always class `{}`",
                role.label(),
                role.class().label()
            ),
        ));
    }
    Ok(role)
}

fn decode_precedence_tier(expr: &Expr) -> Result<PrecedenceTier, PolicySourceError> {
    let token = expect_token(expr, "precedence tier")?;
    expect_atom(expr, AtomDomain::PrecedenceTier, "precedence tier")?;
    Ok(PrecedenceTier::from_label(token)
        .expect("the RQLP precedence-tier atoms mirror the analyzer registry labels"))
}

fn decode_resolution_assert(expr: &Expr) -> Result<ResolutionAssert, PolicySourceError> {
    let fields = RecordCursor::parse(
        expr,
        PolicyRecord::AssertResolution,
        DecodeContext::policy(PolicyAnalysisKind::Assertion),
    )?;
    let id: PolicyAssertId = parse_identifier(fields.required("id"), "assert ID")?;
    let at = decode_assert_capture(fields.required("at"), "assert capture name")?;
    let role = decode_reference_role(fields.required("role"), "`assert-resolution`")?;
    let expect_tier_expr = fields.required("expect-tier");
    let expect_tier = decode_precedence_tier(expect_tier_expr)?;
    let at_least = fields
        .get("at-least")
        .map(|value| decode_boolean(value, "assert at-least flag"))
        .transpose()?
        .unwrap_or(false);
    let forbid_tier_expr = fields.get("forbid-tier");
    let forbid_tier = forbid_tier_expr.map(decode_precedence_tier).transpose()?;
    let require_unique = fields
        .get("require-unique")
        .map(|value| decode_boolean(value, "assert require-unique flag"))
        .transpose()?
        .unwrap_or(false);
    let assertion = ResolutionAssert {
        id,
        at,
        role,
        expect_tier,
        at_least,
        forbid_tier,
        require_unique,
    };
    // An assert no tier can satisfy is an authoring error, not a rule that
    // always fires: its verdict was fixed before any row was read.
    if !assertion.is_satisfiable() {
        return Err(source_error(
            "contradictory-assert-tier",
            forbid_tier_expr.unwrap_or(expect_tier_expr).range.clone(),
            format!(
                "no precedence tier satisfies `{}`, so the assert can never hold",
                assertion.expectation()
            ),
        ));
    }
    Ok(assertion)
}

fn reject_self_containment_assert(
    at: &str,
    relative_to: &str,
    relative_to_expr: &Expr,
) -> Result<(), PolicySourceError> {
    if relative_to == at {
        return Err(source_error(
            "contradictory-assert-containment",
            relative_to_expr.range.clone(),
            format!(
                "`:relative-to` names the same capture as `:at` (`{at}`), whose containment is fixed"
            ),
        ));
    }
    Ok(())
}

fn decode_binding_scope_assert(expr: &Expr) -> Result<BindingScopeAssert, PolicySourceError> {
    let fields = RecordCursor::parse(
        expr,
        PolicyRecord::AssertBindingScope,
        DecodeContext::policy(PolicyAnalysisKind::Assertion),
    )?;
    let id: PolicyAssertId = parse_identifier(fields.required("id"), "assert ID")?;
    let at = decode_assert_capture(fields.required("at"), "assert capture name")?;
    let role = decode_reference_role(fields.required("role"), "`assert-binding-scope`")?;
    let containment = match expect_atom(
        fields.required("declared"),
        AtomDomain::DeclaredContainment,
        "declared containment",
    )? {
        PolicyAtomValue::DeclaredInside => DeclaredContainment::Inside,
        PolicyAtomValue::DeclaredOutside => DeclaredContainment::Outside,
        value => unreachable!("DeclaredContainment registry returned {value:?}"),
    };
    let relative_to_expr = fields.required("relative-to");
    let relative_to = decode_assert_capture(relative_to_expr, "assert related capture name")?;
    // A node is trivially inside itself and never outside itself, so comparing
    // a capture against itself states a verdict rather than a rule.
    reject_self_containment_assert(&at, &relative_to, relative_to_expr)?;
    Ok(BindingScopeAssert {
        id,
        at,
        role,
        containment,
        relative_to,
    })
}

fn decode_value_origin_assert(expr: &Expr) -> Result<ValueOriginAssert, PolicySourceError> {
    let fields = RecordCursor::parse(
        expr,
        PolicyRecord::AssertValueOrigin,
        DecodeContext::policy(PolicyAnalysisKind::Assertion),
    )?;
    let id: PolicyAssertId = parse_identifier(fields.required("id"), "assert ID")?;
    let at = decode_assert_capture(fields.required("at"), "assert capture name")?;
    let role = decode_reference_role(fields.required("role"), "`assert-value-origin`")?;
    let containment = match expect_atom(
        fields.required("established"),
        AtomDomain::DeclaredContainment,
        "established containment",
    )? {
        PolicyAtomValue::DeclaredInside => DeclaredContainment::Inside,
        PolicyAtomValue::DeclaredOutside => DeclaredContainment::Outside,
        value => unreachable!("DeclaredContainment registry returned {value:?}"),
    };
    let relative_to_expr = fields.required("relative-to");
    let relative_to = decode_assert_capture(relative_to_expr, "assert related capture name")?;
    // A node is trivially inside itself and never outside itself, so comparing
    // a capture against itself states a verdict rather than a rule.
    reject_self_containment_assert(&at, &relative_to, relative_to_expr)?;
    Ok(ValueOriginAssert {
        id,
        at,
        role,
        containment,
        relative_to,
    })
}

fn decode_origin_shape_assert(expr: &Expr) -> Result<OriginShapeAssert, PolicySourceError> {
    let fields = RecordCursor::parse(
        expr,
        PolicyRecord::AssertOriginShape,
        DecodeContext::policy(PolicyAnalysisKind::Assertion),
    )?;
    let id: PolicyAssertId = parse_identifier(fields.required("id"), "assert ID")?;
    let at = decode_assert_capture(fields.required("at"), "assert capture name")?;
    let anchor = decode_assert_capture(fields.required("anchor"), "assert anchor capture name")?;
    let role = decode_reference_role(fields.required("role"), "`assert-origin-shape`")?;
    let shape = match expect_atom(
        fields.required("shape"),
        AtomDomain::OriginShape,
        "origin shape",
    )? {
        PolicyAtomValue::OriginShapeCollectionLiteral => OriginShape::CollectionLiteral,
        value => unreachable!("OriginShape registry returned {value:?}"),
    };
    let max_elements = expect_u32(fields.required("max-elements"), "element bound", false)?;
    // The anchor is the finding identity and `at` is what the assert
    // resolves; the same capture for both would make every co-anchored match
    // one finding, which is the collapse the anchor exists to prevent.
    let anchor_expr = fields.required("anchor");
    if anchor == at {
        return Err(source_error(
            "contradictory-assert-anchor",
            anchor_expr.range.clone(),
            format!(
                "`:anchor` names the same capture as `:at` (`{at}`); the anchor must be the reported node, not the resolved value"
            ),
        ));
    }
    Ok(OriginShapeAssert {
        id,
        at,
        anchor,
        role,
        shape,
        max_elements,
    })
}

fn decode_boundary_assert(expr: &Expr) -> Result<BoundaryAssert, PolicySourceError> {
    let fields = RecordCursor::parse(
        expr,
        PolicyRecord::AssertBoundary,
        DecodeContext::policy(PolicyAnalysisKind::Assertion),
    )?;
    let id: PolicyAssertId = parse_identifier(fields.required("id"), "assert ID")?;
    let at = decode_assert_capture(fields.required("at"), "assert capture name")?;
    let role = decode_reference_role(fields.required("role"), "`assert-boundary`")?;
    let forbid_fallback_past = match expect_atom(
        fields.required("forbid-fallback-past"),
        AtomDomain::BoundaryStrength,
        "boundary strength",
    )? {
        PolicyAtomValue::BoundaryDeclaredUnindexed => BoundaryStrength::ExternalDeclaredUnindexed,
        PolicyAtomValue::BoundaryUnknown => BoundaryStrength::ExternalUnknown,
        value => unreachable!("BoundaryStrength registry returned {value:?}"),
    };
    Ok(BoundaryAssert {
        id,
        at,
        role,
        forbid_fallback_past,
    })
}

/// The role vocabulary the edge assert families accept: any reference-class
/// role (the forward direction), or `declaration_name` (the inverse
/// direction). Other declaration/binding roles have no edge projection to
/// compare, so accepting them would author an assert with a fixed verdict.
fn decode_edge_role(expr: &Expr, what: &str) -> Result<OccurrenceRole, PolicySourceError> {
    let role = decode_occurrence_role(expr)?;
    if role.class() != OccurrenceClass::Reference && role != OccurrenceRole::DeclarationName {
        return Err(source_error(
            "assert-role-class-mismatch",
            expr.range.clone(),
            format!(
                "{what} compares reference edges, which exist for reference-class roles and declaration_name; role `{}` is class `{}`",
                role.label(),
                role.class().label()
            ),
        ));
    }
    Ok(role)
}

fn decode_edge_surface(
    fields: &RecordCursor<'_>,
) -> Result<Option<UsageHitSurface>, PolicySourceError> {
    fields
        .get("surface")
        .map(|value| {
            Ok(
                match expect_atom(value, AtomDomain::UsageSurface, "usage surface")? {
                    PolicyAtomValue::SurfaceExternalUsages => UsageHitSurface::ExternalUsages,
                    PolicyAtomValue::SurfaceLspReferences => UsageHitSurface::LspReferences,
                    value => unreachable!("UsageSurface registry returned {value:?}"),
                },
            )
        })
        .transpose()
}

fn decode_edge_assert_header(
    fields: &RecordCursor<'_>,
    role_what: &str,
) -> Result<(PolicyAssertId, String, OccurrenceRole), PolicySourceError> {
    Ok((
        parse_identifier(fields.required("id"), "assert ID")?,
        decode_assert_capture(fields.required("at"), "assert capture name")?,
        decode_edge_role(fields.required("role"), role_what)?,
    ))
}

fn decode_edge_parity_assert(expr: &Expr) -> Result<EdgeParityAssert, PolicySourceError> {
    let fields = RecordCursor::parse(
        expr,
        PolicyRecord::AssertEdgeParity,
        DecodeContext::policy(PolicyAnalysisKind::Assertion),
    )?;
    let (id, at, role) = decode_edge_assert_header(&fields, "`assert-edge-parity`")?;
    let surface = decode_edge_surface(&fields)?;
    Ok(EdgeParityAssert {
        id,
        at,
        role,
        surface,
    })
}

/// One vector of classification labels, validated against the axis's own
/// vocabulary so a value can never be accepted for the wrong axis.
fn decode_edge_class_values<T: Copy>(
    expr: &Expr,
    noun: &str,
    from_label: impl Fn(&str) -> Option<T>,
) -> Result<Vec<T>, PolicySourceError> {
    let ExprKind::Vector(items) = &expr.kind else {
        return Err(source_error(
            "wrong-value-shape",
            expr.range.clone(),
            format!("expected a non-empty vector of {noun} labels"),
        ));
    };
    if items.is_empty() {
        return Err(source_error(
            "wrong-value-shape",
            expr.range.clone(),
            format!("expected a non-empty vector of {noun} labels"),
        ));
    }
    let mut values = Vec::with_capacity(items.len());
    for item in items {
        let token = expect_token(item, noun)?;
        let canonical = token.replace('-', "_");
        let Some(value) = from_label(&canonical) else {
            return Err(source_error(
                "invalid-edge-class-value",
                item.range.clone(),
                format!("unknown {noun} `{token}`"),
            ));
        };
        values.push(value);
    }
    Ok(values)
}

fn decode_edge_class_assert(expr: &Expr) -> Result<EdgeClassAssert, PolicySourceError> {
    let fields = RecordCursor::parse(
        expr,
        PolicyRecord::AssertEdgeClass,
        DecodeContext::policy(PolicyAnalysisKind::Assertion),
    )?;
    let (id, at, role) = decode_edge_assert_header(&fields, "`assert-edge-class`")?;
    let axis_expr = fields.required("axis");
    let axis = expect_atom(axis_expr, AtomDomain::EdgeClassAxis, "edge class axis")?;
    let require_expr = fields.get("require");
    let forbid_expr = fields.get("forbid");
    let constraint = match axis {
        PolicyAtomValue::EdgeAxisRelation => EdgeClassConstraint::Relation {
            require: require_expr
                .map(|value| {
                    decode_edge_class_values(value, "owner relation", OwnerRelation::from_label)
                })
                .transpose()?
                .unwrap_or_default(),
            forbid: forbid_expr
                .map(|value| {
                    decode_edge_class_values(value, "owner relation", OwnerRelation::from_label)
                })
                .transpose()?
                .unwrap_or_default(),
        },
        PolicyAtomValue::EdgeAxisUsage => EdgeClassConstraint::Usage {
            require: require_expr
                .map(|value| decode_edge_class_values(value, "usage kind", usage_kind_from_label))
                .transpose()?
                .unwrap_or_default(),
            forbid: forbid_expr
                .map(|value| decode_edge_class_values(value, "usage kind", usage_kind_from_label))
                .transpose()?
                .unwrap_or_default(),
        },
        PolicyAtomValue::EdgeAxisSiteClass => EdgeClassConstraint::SiteClass {
            require: require_expr
                .map(|value| decode_edge_class_values(value, "site class", SiteClass::from_label))
                .transpose()?
                .unwrap_or_default(),
            forbid: forbid_expr
                .map(|value| decode_edge_class_values(value, "site class", SiteClass::from_label))
                .transpose()?
                .unwrap_or_default(),
        },
        PolicyAtomValue::EdgeAxisKind => EdgeClassConstraint::Kind {
            require: require_expr
                .map(|value| {
                    decode_edge_class_values(value, "reference kind", reference_kind_from_label)
                })
                .transpose()?
                .unwrap_or_default(),
            forbid: forbid_expr
                .map(|value| {
                    decode_edge_class_values(value, "reference kind", reference_kind_from_label)
                })
                .transpose()?
                .unwrap_or_default(),
        },
        value => unreachable!("EdgeClassAxis registry returned {value:?}"),
    };
    // A constraint that names no value has a fixed verdict; reject it at
    // authoring time exactly as the unsatisfiable tier assert is rejected.
    if constraint.is_empty() {
        return Err(source_error(
            "empty-edge-class-constraint",
            axis_expr.range.clone(),
            "assert-edge-class requires at least one :require or :forbid value",
        ));
    }
    let surface = decode_edge_surface(&fields)?;
    Ok(EdgeClassAssert {
        id,
        at,
        role,
        constraint,
        surface,
    })
}

fn decode_route_hop(expr: &Expr) -> Result<RouteHopKind, PolicySourceError> {
    let token = expect_token(expr, "route hop kind")?;
    expect_atom(expr, AtomDomain::RouteHop, "route hop kind")?;
    Ok(RouteHopKind::from_label(token)
        .expect("the RQLP route-hop atoms mirror the analyzer registry labels"))
}

fn decode_canonical_assert(expr: &Expr) -> Result<CanonicalAssert, PolicySourceError> {
    let fields = RecordCursor::parse(
        expr,
        PolicyRecord::AssertCanonical,
        DecodeContext::policy(PolicyAnalysisKind::Assertion),
    )?;
    let id: PolicyAssertId = parse_identifier(fields.required("id"), "assert ID")?;
    let at = decode_assert_capture(fields.required("at"), "assert capture name")?;
    let role = decode_reference_role(fields.required("role"), "`assert-canonical`")?;
    let equals_expr = fields.required("equals");
    let equals = decode_assert_capture(equals_expr, "assert compared capture name")?;
    let equals_role = decode_reference_role(fields.required("equals-role"), "`assert-canonical`")?;
    let distinct = fields
        .get("distinct")
        .map(|value| decode_boolean(value, "assert distinct flag"))
        .transpose()?
        .unwrap_or(false);
    // A selection trivially shares every identity with itself and never none,
    // so comparing a capture against itself states a verdict, not a rule.
    if equals == at {
        return Err(source_error(
            "contradictory-assert-identity",
            equals_expr.range.clone(),
            format!(
                "`:equals` names the same capture as `:at` (`{at}`), whose identity comparison is fixed"
            ),
        ));
    }
    Ok(CanonicalAssert {
        id,
        at,
        role,
        equals,
        equals_role,
        distinct,
    })
}

fn decode_route_assert(expr: &Expr) -> Result<RouteAssert, PolicySourceError> {
    let fields = RecordCursor::parse(
        expr,
        PolicyRecord::AssertRoute,
        DecodeContext::policy(PolicyAnalysisKind::Assertion),
    )?;
    let id: PolicyAssertId = parse_identifier(fields.required("id"), "assert ID")?;
    let at = decode_assert_capture(fields.required("at"), "assert capture name")?;
    let role = decode_reference_role(fields.required("role"), "`assert-route`")?;
    let to = decode_assert_capture(fields.required("to"), "assert target capture name")?;
    let to_role = decode_reference_role(fields.required("to-role"), "`assert-route`")?;
    let via = fields.get("via").map(decode_route_hop).transpose()?;
    let forbid_expr = fields.get("forbid");
    let forbid = forbid_expr.map(decode_route_hop).transpose()?;
    // A hop kind both required and forbidden fixes the verdict before any row
    // is read.
    if let Some(required) = via
        && Some(required) == forbid
    {
        return Err(source_error(
            "contradictory-assert-route",
            forbid_expr.expect("forbid was decoded").range.clone(),
            format!(
                "`:via` and `:forbid` both name `{}`, so the assert can never hold",
                required.label()
            ),
        ));
    }
    Ok(RouteAssert {
        id,
        at,
        role,
        to,
        to_role,
        via,
        forbid,
    })
}

fn decode_round_trip_assert(expr: &Expr) -> Result<RoundTripAssert, PolicySourceError> {
    let fields = RecordCursor::parse(
        expr,
        PolicyRecord::AssertRoundTrip,
        DecodeContext::policy(PolicyAnalysisKind::Assertion),
    )?;
    let id: PolicyAssertId = parse_identifier(fields.required("id"), "assert ID")?;
    let at = decode_assert_capture(fields.required("at"), "assert capture name")?;
    let role = decode_reference_role(fields.required("role"), "`assert-round-trip`")?;
    Ok(RoundTripAssert { id, at, role })
}

/// The temporal assert reads a *read* of a value, so its role must be one the
/// resolver can spell a read at. Reference-class roles are exactly those; a
/// declaration name is not a read of anything.
fn decode_flow_establishment_assert(
    expr: &Expr,
) -> Result<FlowEstablishmentAssert, PolicySourceError> {
    let fields = RecordCursor::parse(
        expr,
        PolicyRecord::AssertFlowEstablishment,
        DecodeContext::policy(PolicyAnalysisKind::Assertion),
    )?;
    let id: PolicyAssertId = parse_identifier(fields.required("id"), "assert ID")?;
    let at = decode_assert_capture(fields.required("at"), "assert capture name")?;
    let role = decode_reference_role(fields.required("role"), "`assert-flow-establishment`")?;
    let require = match fields.get("require") {
        None => EstablishmentRequirement::Reached,
        Some(value) => match expect_atom(
            value,
            AtomDomain::EstablishmentRequirement,
            "establishment requirement",
        )? {
            PolicyAtomValue::RequireReached => EstablishmentRequirement::Reached,
            PolicyAtomValue::RequireDominated => EstablishmentRequirement::Dominated,
            value => unreachable!("EstablishmentRequirement registry returned {value:?}"),
        },
    };
    let forbid_same_evaluation = fields
        .get("forbid-same-evaluation")
        .map(|value| decode_boolean(value, "forbid-same-evaluation flag"))
        .transpose()?
        .unwrap_or(false);
    Ok(FlowEstablishmentAssert {
        id,
        at,
        role,
        require,
        forbid_same_evaluation,
    })
}

fn decode_rewrite_termination_assert(
    expr: &Expr,
) -> Result<RewriteTerminationAssert, PolicySourceError> {
    let fields = RecordCursor::parse(
        expr,
        PolicyRecord::AssertRewriteTermination,
        DecodeContext::policy(PolicyAnalysisKind::Assertion),
    )?;
    let id: PolicyAssertId = parse_identifier(fields.required("id"), "assert ID")?;
    let domain_expr = fields.required("domain");
    let token = expect_token(domain_expr, "rewrite domain")?;
    expect_atom(domain_expr, AtomDomain::RewriteDomain, "rewrite domain")?;
    let domain = RewriteDomainKind::from_label(&token.replace('-', "_"))
        .expect("the RQLP rewrite-domain atoms mirror the analyzer registry labels");
    let scope = fields
        .get("scope")
        .map(|value| decode_assert_capture(value, "assert capture name"))
        .transpose()?;
    Ok(RewriteTerminationAssert { id, domain, scope })
}

fn decode_occurrence_assert(expr: &Expr) -> Result<OccurrenceAssert, PolicySourceError> {
    let fields = RecordCursor::parse(
        expr,
        PolicyRecord::Assert,
        DecodeContext::policy(PolicyAnalysisKind::Assertion),
    )?;
    let id: PolicyAssertId = parse_identifier(fields.required("id"), "assert ID")?;
    let at = decode_assert_capture(fields.required("at"), "assert capture name")?;
    let role = decode_occurrence_role(fields.required("role"))?;
    let expect_expr = fields.required("expect");
    let expect = decode_expected_occurrence(expect_expr)?;
    let cardinality_expr = fields.get("cardinality");
    let cardinality = match cardinality_expr {
        Some(value) => decode_assert_cardinality(value)?,
        None => match expect {
            // A forbid is exactly zero rows; saying it twice is the same claim.
            ExpectedOccurrence::None => AssertCardinality::Exactly(0),
            _ => AssertCardinality::DEFAULT,
        },
    };
    if expect == ExpectedOccurrence::None && cardinality != AssertCardinality::Exactly(0) {
        return Err(source_error(
            "contradictory-assert-cardinality",
            cardinality_expr.unwrap_or(expect_expr).range.clone(),
            format!(
                "`:expect none` forbids every occurrence, so its only coherent cardinality is (exactly 0), found {cardinality}"
            ),
        ));
    }
    if expect != ExpectedOccurrence::None && cardinality == AssertCardinality::Exactly(0) {
        return Err(source_error(
            "contradictory-assert-cardinality",
            cardinality_expr.unwrap_or(expect_expr).range.clone(),
            format!(
                "(exactly 0) forbids every occurrence, so it requires `:expect none`, found `:expect {}`",
                expect.label()
            ),
        ));
    }
    if expect != ExpectedOccurrence::None
        && expect.required_class() != Some(role.class())
        && let Some(class) = expect.required_class()
    {
        return Err(source_error(
            "assert-role-class-mismatch",
            expect_expr.range.clone(),
            format!(
                "occurrence role `{}` is always class `{}`, so `:expect {}` can never hold",
                role.label(),
                role.class().label(),
                class.label()
            ),
        ));
    }
    Ok(OccurrenceAssert {
        id,
        at,
        role,
        expect,
        cardinality,
        namespace: fields
            .get("namespace")
            .map(decode_occurrence_namespace)
            .transpose()?,
        require_target: fields
            .get("require-target")
            .map(|value| decode_boolean(value, "assert require-target flag"))
            .transpose()?
            .unwrap_or(false),
    })
}

fn decode_assert_cardinality(expr: &Expr) -> Result<AssertCardinality, PolicySourceError> {
    let record = select_record(
        expr,
        &[
            PolicyRecord::CardinalityExactly,
            PolicyRecord::CardinalityAtLeast,
            PolicyRecord::CardinalityAtMost,
        ],
        "assertion cardinality",
    )?;
    let fields = RecordCursor::parse(
        expr,
        record,
        DecodeContext::policy(PolicyAnalysisKind::Assertion),
    )?;
    let value = fields
        .positional(0)
        .expect("RecordCursor checked the required positional value");
    let count = expect_u32(value, "assertion cardinality bound", true)?;
    Ok(match record {
        PolicyRecord::CardinalityExactly => AssertCardinality::Exactly(count),
        PolicyRecord::CardinalityAtLeast => AssertCardinality::AtLeast(count),
        PolicyRecord::CardinalityAtMost => AssertCardinality::AtMost(count),
        other => unreachable!("select_record returned {other:?}"),
    })
}

fn decode_cvss_scope(expr: &Expr) -> Result<CvssEvidenceScope, PolicySourceError> {
    match expect_atom(expr, AtomDomain::CvssScope, "CVSS evidence scope")? {
        PolicyAtomValue::CvssVulnerableSystem => Ok(CvssEvidenceScope::System {
            system: CvssSystemScope::VulnerableSystem,
        }),
        PolicyAtomValue::CvssSubsequentSystem => Ok(CvssEvidenceScope::System {
            system: CvssSystemScope::SubsequentSystem,
        }),
        PolicyAtomValue::CvssGlobal => Ok(CvssEvidenceScope::Global),
        value => unreachable!("CvssScope registry returned {value:?}"),
    }
}

fn cvss_metric_from_schema(metric: CvssBaseMetricSchema) -> CvssBaseMetric {
    match metric {
        CvssBaseMetricSchema::Av => CvssBaseMetric::Av,
        CvssBaseMetricSchema::Ac => CvssBaseMetric::Ac,
        CvssBaseMetricSchema::At => CvssBaseMetric::At,
        CvssBaseMetricSchema::Pr => CvssBaseMetric::Pr,
        CvssBaseMetricSchema::Ui => CvssBaseMetric::Ui,
        CvssBaseMetricSchema::Vc => CvssBaseMetric::Vc,
        CvssBaseMetricSchema::Vi => CvssBaseMetric::Vi,
        CvssBaseMetricSchema::Va => CvssBaseMetric::Va,
        CvssBaseMetricSchema::Sc => CvssBaseMetric::Sc,
        CvssBaseMetricSchema::Si => CvssBaseMetric::Si,
        CvssBaseMetricSchema::Sa => CvssBaseMetric::Sa,
    }
}

fn catalog_key(reference: &CatalogRef) -> String {
    match reference {
        CatalogRef::Named { name, version, .. } => format!("{name}:{version}"),
        CatalogRef::AnyRegistered { predicate } => format!(
            "any-registered:{}",
            super::canonical::category_predicate_to_json(predicate)
        ),
    }
}

fn match_set_key(reference: &MatchEndpointSetRef) -> String {
    match reference {
        MatchEndpointSetRef::Directory { reference } => format!(
            "directory:{}:{:?}:{:?}:{}",
            reference.path,
            reference.scope,
            reference.categories,
            reference
                .manifest_sha256
                .as_ref()
                .map(ToString::to_string)
                .unwrap_or_default()
        ),
        MatchEndpointSetRef::Exact { endpoint_ids } => format!(
            "exact:{}",
            endpoint_ids
                .iter()
                .map(AsRef::as_ref)
                .collect::<Vec<_>>()
                .join(",")
        ),
    }
}

fn endpoint_ref_key(reference: &EndpointRef) -> String {
    match reference {
        EndpointRef::Local { entry_id } => format!("local:{entry_id}"),
        EndpointRef::Catalog { catalog, entry_id } => {
            format!("catalog:{}:{entry_id}", catalog_key(catalog))
        }
        EndpointRef::MatchEndpoint { endpoint_id } => format!("match:{endpoint_id}"),
    }
}

fn taxonomy_key(classification: &TaxonomyClassificationSpec) -> (String, String) {
    (
        classification.taxonomy.to_string(),
        classification.identifier.to_string(),
    )
}

fn evidence_ref_key(reference: &PolicyEvidenceRef) -> String {
    match reference {
        PolicyEvidenceRef::PolicySelf => "policy:self".to_string(),
        PolicyEvidenceRef::Endpoint { endpoint } => {
            format!("endpoint:{}", endpoint_ref_key(endpoint))
        }
        PolicyEvidenceRef::Selector { path } => format!("selector:{path}"),
    }
}

fn validate_named_graph(values: &[NamedGraphNode], what: &str) -> Result<(), PolicySourceError> {
    let indices = values
        .iter()
        .enumerate()
        .map(|(index, value)| (value.id.clone(), index))
        .collect::<HashMap<_, _>>();
    let mut edges = (0..values.len()).map(|_| Vec::new()).collect::<Vec<_>>();
    for (source, value) in values.iter().enumerate() {
        for target in &value.edges {
            let Some(&destination) = indices.get(&target.target) else {
                return Err(source_error(
                    "unknown-supersedes-target",
                    target.range.clone(),
                    format!(
                        "{what} `{}` supersedes unknown ID `{}`",
                        value.id, target.target
                    ),
                ));
            };
            if source == destination {
                return Err(source_error(
                    "self-supersedes",
                    target.range.clone(),
                    format!("{what} `{}` cannot supersede itself", value.id),
                ));
            }
            edges[source].push(ResolvedGraphEdge {
                destination,
                range: target.range.clone(),
            });
        }
    }

    let mut colors = vec![0_u8; values.len()];
    for root in 0..values.len() {
        if colors[root] != 0 {
            continue;
        }
        colors[root] = 1;
        let mut stack = vec![(root, 0_usize)];
        while let Some((source, next_edge)) = stack.last_mut() {
            if *next_edge == edges[*source].len() {
                colors[*source] = 2;
                stack.pop();
                continue;
            }
            let edge = &edges[*source][*next_edge];
            *next_edge += 1;
            match colors[edge.destination] {
                0 => {
                    colors[edge.destination] = 1;
                    stack.push((edge.destination, 0));
                }
                1 => {
                    return Err(source_error(
                        "supersedes-cycle",
                        edge.range.clone(),
                        format!(
                            "{what} supersedes graph contains a cycle through `{}`",
                            values[edge.destination].id
                        ),
                    ));
                }
                _ => {}
            }
        }
    }
    Ok(())
}

fn decode_optional_categories(
    fields: &RecordCursor<'_>,
) -> Result<Vec<PolicyCategoryId>, PolicySourceError> {
    fields
        .get("categories")
        .map(|value| decode_id_set(value, "categories", 0, 64))
        .transpose()
        .map(Option::unwrap_or_default)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::error_at as assert_error_token;
    use brokk_bifrost_analysis::schema_version::SchemaVersionOrigin;
    use brokk_bifrost_rql_api::query::QueryStep;
    use brokk_bifrost_test_macros::hardwon;

    fn parse(source: &str) -> Result<ParsedRqlpDocument, PolicySourceError> {
        parse_rqlp_source(source, PolicySourceIdentity::new("test.rqlp"))
    }

    #[test]
    fn require_both_dependency_evidence_requires_schema_ten() {
        let policy = |code: &str| {
            format!(
                r#"(policy :id "test.require-both" :name "Both" :message "M" :severity warning
          :analysis (analysis :type assertion
            (bind :name both :query (rql (require-both :code {code}
              :configuration (configuration-facts :format xml))))))"#
            )
        };
        assert_eq!(
            parse(&policy("(language java (call))"))
                .unwrap()
                .schema_resolution()
                .version,
            1
        );
        let source = policy("(dependency-evidence :ecosystem maven :kinds [locked])");
        assert_eq!(parse(&source).unwrap().schema_resolution().version, 10);
        let pinned =
            |version| source.replacen("(policy", &format!("(policy :schema-version {version}"), 1);
        assert_eq!(
            parse(&pinned(9)).unwrap_err().diagnostic.code,
            "require-both-dependency-schema-version"
        );
        assert_eq!(parse(&pinned(10)).unwrap().schema_resolution().version, 10);
    }

    #[test]
    fn guard_operand_assumption_requires_its_schema() {
        let base = r#"(policy :id "test.text" :name "Test" :message "M" :severity warning
          :analysis (analysis :type match
            :selector (rql (language python (call :callee (name "open"))))
            :guard-barriers [(guard-barrier :id eq
              :predicate (comparison-guard :relation equality :operand either)
              ASSUME :clean-when true :removes [unguarded])]))"#;
        let assumed = base.replace("ASSUME", ":assume-operand text");
        assert_eq!(parse(&assumed).unwrap().schema_resolution().version, 9);
        assert_eq!(
            parse(&base.replace("ASSUME", ""))
                .unwrap()
                .schema_resolution()
                .version,
            1
        );
        let pinned = assumed.replacen("(policy", "(policy :schema-version 8", 1);
        assert_eq!(
            parse(&pinned).unwrap_err().diagnostic.code,
            "guard-operand-assumption-schema-version"
        );
    }

    #[test]
    fn declared_inconclusive_row_assertion_validation() {
        let base = r#"(policy :id "test.inconclusive" :name "Test" :message "M" :severity warning
          :analysis (analysis :type assertion
            (bind :name read :query (rql (occurrences :role [value_reference])))
            (group :name g :by (read.ast_id) (aggregate :name n :op count))
            (assert :group g :value n :cardinality (exactly 0) REPLACE)))"#;
        let declared = base.replace(
            "REPLACE",
            r#":on-violation (inconclusive :reason "reason")"#,
        );
        assert_eq!(parse(&declared).unwrap().schema_resolution().version, 8);
        assert_eq!(
            parse(&base.replace("REPLACE", ""))
                .unwrap()
                .schema_resolution()
                .version,
            1
        );
        let pinned = declared.replacen("(policy", "(policy :schema-version 7", 1);
        assert_eq!(
            parse(&pinned).unwrap_err().diagnostic.code,
            "on-violation-schema-version"
        );
        for invalid in [
            ":on-violation (inconclusive)",
            r#":on-violation (inconclusive :reason "")"#,
            r#":on-violation (inconclusive :reason "   ")"#,
            r#":on-violation (inconclusive :reason "line\nnext")"#,
            ":on-violation (inconclusive :reason 1)",
            r#":on-violation inconclusive :reason "reason""#,
            r#":on-violation (inconclusive :reason "a" :reason "b")"#,
            ":on-violation (inconclusive :reason \"control\u{0007}character\")",
        ] {
            assert!(
                parse(&base.replace("REPLACE", invalid)).is_err(),
                "accepted {invalid:?}"
            );
        }
        let too_long = format!(
            r#":on-violation (inconclusive :reason "{}")"#,
            "a".repeat(513)
        );
        assert!(parse(&base.replace("REPLACE", &too_long)).is_err());
    }

    #[test]
    fn policy_certainty_schema_and_reason_validation() {
        let base = r#"(policy :id "test.certainty" :name "Test" :message "M" :severity warning :analysis (analysis :type match :selector (rql (call))))"#;
        let declared = base.replace(
            ":analysis",
            ":certainty (possible :reason \"review the match\") :analysis",
        );
        assert_eq!(parse(&declared).unwrap().schema_resolution().version, 3);
        assert_eq!(parse(base).unwrap().schema_resolution().version, 1);
        for pin in [1, 2] {
            let pinned = declared.replacen("(policy", &format!("(policy :schema-version {pin}"), 1);
            assert_eq!(
                parse(&pinned).unwrap_err().diagnostic.code,
                "certainty-schema-version"
            );
        }
        for invalid in ["", "   ", "line\\nnext", &"a".repeat(513)] {
            let text = declared.replace("review the match", invalid);
            assert!(parse(&text).is_err(), "accepted {invalid:?}");
        }
        assert!(parse(&declared.replace("(possible :reason", "(definite :reason")).is_err());
    }

    #[test]
    #[hardwon("#21011: file target ownership requires policy schema seven")]
    fn file_target_ownership_requires_schema_seven() {
        let query = "(rql (file-target-ownership-of (file-of (language python (call)))))";
        let source = format!(
            r#"(policy :id "test.ownership" :name "Ownership" :message "m" :severity warning :analysis (analysis :type assertion (bind :name owners :query {query})))"#
        );
        assert_eq!(parse(&source).unwrap().schema_resolution().version, 7);
        for version in 1..=6 {
            let old = source.replacen("(policy", &format!("(policy :schema-version {version}"), 1);
            assert_eq!(
                parse(&old).unwrap_err().diagnostic.code,
                "file-target-ownership-schema-version"
            );
        }
        let new = source.replacen("(policy", "(policy :schema-version 7", 1);
        assert_eq!(parse(&new).unwrap().schema_resolution().version, 7);
    }

    #[test]
    #[hardwon("#21011: code row path requires policy schema six")]
    fn code_row_path_requires_schema_six() {
        let query = r#"(rql (filter :where ((path eq "app.py")) (language python (call))))"#;
        let source = format!(
            r#"(policy :id "test.path" :name "Path" :message "m" :severity warning :analysis (analysis :type match :selector {query}))"#
        );
        assert_eq!(parse(&source).unwrap().schema_resolution().version, 6);
        for version in [1, 5] {
            let old = source.replacen("(policy", &format!("(policy :schema-version {version}"), 1);
            assert_eq!(
                parse(&old).unwrap_err().diagnostic.code,
                "code-row-path-schema-version"
            );
        }
        let new = source.replacen("(policy", "(policy :schema-version 6", 1);
        assert_eq!(parse(&new).unwrap().schema_resolution().version, 6);
        let file = source.replace(
            "(language python (call))",
            "(file-of (language python (call)))",
        );
        assert_eq!(parse(&file).unwrap().schema_resolution().version, 1);
        let file_old = file.replacen("(policy", "(policy :schema-version 1", 1);
        assert_eq!(parse(&file_old).unwrap().schema_resolution().version, 1);
    }

    #[test]
    #[hardwon("#21011: relational path joins require policy schema six")]
    fn relational_code_row_path_requires_schema_six() {
        let fixture = r#"(policy :id "test.code-row-path" :name "Code row path"
  :message "Call and declaration share a file" :severity warning
  :analysis (analysis :type assertion
    (bind :name calls :query (rql :schema-version 1
      (call-shape (language python (call :callee (name "target"))))))
    (bind :name declarations :query (rql :schema-version 1
      (enclosing-decl (language python (function :name "target")))))
    (join :left calls :right declarations :on ((path path)))
    (group :name by-call :by (calls.id) (aggregate :name matched :op count))
    (assert :group by-call :value matched :cardinality (exactly 0))))"#;
        assert_eq!(parse(fixture).unwrap().schema_resolution().version, 6);
        for version in [1, 5] {
            let old = fixture.replacen("(policy", &format!("(policy :schema-version {version}"), 1);
            assert_eq!(
                parse(&old).unwrap_err().diagnostic.code,
                "code-row-path-schema-version"
            );
        }
        let new = fixture.replacen("(policy", "(policy :schema-version 6", 1);
        assert_eq!(parse(&new).unwrap().schema_resolution().version, 6);
    }

    #[test]
    fn resolved_value_access_requires_policy_schema_five() {
        let query = "(rql (resolved-value :resolves-to target :proof exact :access read (language python (decorator))))";
        let documents = [
            (
                "policy",
                format!(
                    r#"(policy :id "test.access" :name "Access" :message "m" :severity warning :analysis (analysis :type match :selector {query}))"#
                ),
            ),
            (
                "policy",
                format!(
                    r#"(policy :id "test.access" :name "Access" :message "m" :severity warning :analysis (analysis :type assertion (bind :name candidate :query {query})))"#
                ),
            ),
            (
                "endpoint",
                format!(
                    r#"(endpoint :id "test.access" :name "Access" :display-name "Access" :role source :categories [test] :selector {query} :binding matched-value :supersedes [])"#
                ),
            ),
        ];
        for (head, source) in documents {
            assert_eq!(parse(&source).unwrap().schema_resolution().version, 5);
            let pinned = source.replacen(
                &format!("({head}"),
                &format!("({head} :schema-version 4"),
                1,
            );
            assert_eq!(
                parse(&pinned).unwrap_err().diagnostic.code,
                "resolved-value-access-schema-version"
            );
            let current = source.replacen(
                &format!("({head}"),
                &format!("({head} :schema-version 5"),
                1,
            );
            assert_eq!(parse(&current).unwrap().schema_resolution().version, 5);
            let bare = source.replace(" :access read", "");
            assert_eq!(parse(&bare).unwrap().schema_resolution().version, 1);
        }
    }

    #[test]
    #[hardwon("70e5fa666ddc: schema-one pins admitted projected return syntax")]
    fn projected_returns_require_the_declared_schema_in_every_document_kind() {
        for projection in [
            "(return-value :path [(tuple :index 0)])",
            "(return-value :path [(element)])",
        ] {
            let entry = format!(
                r#"(source :id input :display-name "Input" :categories [input.user]
            :selector (rql :schema-version 1 (call)) :bind {projection} :labels [untrusted])"#
            );
            let introducing_version = super::super::schema::PROJECTED_RETURN_VALUE_SCHEMA_VERSION;
            for version in [Some(1), Some(introducing_version), None] {
                let version_field = version
                    .map(|version| format!(" :schema-version {version}"))
                    .unwrap_or_default();
                let documents = [
                    format!(
                        r#"(policy{version_field} :id "test.pin" :name "Pin" :message "M" :severity warning
                    :analysis (analysis :type taint :mode may :sources (endpoint-set :entries [{entry}]) :sinks (endpoint-set)))"#
                    ),
                    format!(
                        r#"(endpoint{version_field} :id "test.pin" :name "Pin" :display-name "Pin" :role source
                    :categories [input.user] :selector (rql :schema-version 1 (call)) :binding {projection}
                    :taint (source-semantics :labels [untrusted]) :supersedes [])"#
                    ),
                    format!(
                        "(endpoint-set-document{version_field} :kind sources :set (endpoint-set :entries [{entry}]))"
                    ),
                ];
                for document in documents {
                    let whole = document.replace(projection, "return-value");
                    let whole = parse(&whole).expect("whole return syntax stays readable");
                    assert_eq!(whole.schema_resolution().version, version.unwrap_or(1));
                    if version == Some(1) {
                        let error = parse(&document).unwrap_err();
                        assert_eq!(
                            error.diagnostic.code, "projected-return-schema-version",
                            "{document}"
                        );
                    } else {
                        let projected =
                            parse(&document).expect("the introducing schema admits the typed path");
                        assert_eq!(projected.schema_resolution().version, introducing_version);
                        assert_eq!(
                            projected.schema_resolution().origin,
                            if version.is_some() {
                                SchemaVersionOrigin::Explicit
                            } else {
                                SchemaVersionOrigin::ImplicitCompatible
                            }
                        );
                        if version.is_none() {
                            let expr = parse_rqlp_expr(&document).unwrap();
                            let items = expr.as_list().unwrap();
                            assert_eq!(
                                editor_policy_schema_version(items).unwrap().version,
                                introducing_version
                            );
                        }
                    }
                }
            }
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#11547: a 40 KiB cookie policy exceeded the unrelated 4096-node authoring limit"
    )]
    fn dense_rqlp_sources_at_byte_limit_parse_without_a_smaller_node_limit() {
        // Stress the syntax stage before record validation. Adjacent atoms and
        // empty lists, or single-atom lists, need only three bytes for two
        // nodes. The second input has a policy head; neither payload relies
        // on semantic decoding to limit parser allocation.
        for (pattern, head, head_atoms) in [("a()", "", 0), ("(a)", "policy ", 1)] {
            let count = (MAX_RQLP_SOURCE_BYTES - head.len() - 2) / pattern.len();
            let padding = MAX_RQLP_SOURCE_BYTES - head.len() - 2 - count * pattern.len();
            let source = format!("({head}{}{})", pattern.repeat(count), " ".repeat(padding));
            assert_eq!(source.len(), MAX_RQLP_SOURCE_BYTES);
            let resident_kib = || {
                std::fs::read_to_string("/proc/self/status")
                    .ok()?
                    .lines()
                    .find_map(|line| {
                        line.strip_prefix("VmRSS:")?
                            .split_whitespace()
                            .next()?
                            .parse::<usize>()
                            .ok()
                    })
            };
            let rss_before = resident_kib();
            let started = std::time::Instant::now();
            let expr =
                parse_rqlp_expr(&source).expect("the source byte limit must bound its syntax");
            let elapsed = started.elapsed();
            let rss_after = resident_kib();
            let mut pending = vec![&expr];
            let mut nodes = 0usize;
            let mut retained_bytes = std::mem::size_of::<Expr>();
            while let Some(expr) = pending.pop() {
                assert!(
                    expr.range.start < expr.range.end,
                    "parser nodes consume source bytes"
                );
                nodes += 1;
                match &expr.kind {
                    ExprKind::List(items) | ExprKind::Vector(items) => {
                        retained_bytes += items.capacity() * std::mem::size_of::<Expr>();
                        pending.extend(items);
                    }
                    ExprKind::String(value) | ExprKind::Symbol(value) => {
                        retained_bytes += value.capacity()
                    }
                    ExprKind::Number(_) => {}
                }
            }
            assert_eq!(nodes, 1 + head_atoms + 2 * count);
            assert!(
                nodes > MAX_RQLP_SOURCE_BYTES / 2,
                "two bytes per node is not a valid bound"
            );
            eprintln!(
                "dense-rqlp pattern={pattern:?} bytes={} nodes={nodes} sizeof_expr={} live_expr_bytes={} retained_tree_bytes={retained_bytes} parse_us={} rss_before_kib={rss_before:?} rss_after_kib={rss_after:?}",
                source.len(),
                std::mem::size_of::<Expr>(),
                nodes * std::mem::size_of::<Expr>(),
                elapsed.as_micros()
            );
        }
    }

    #[test]
    fn rqlp_source_byte_and_depth_guards_remain_enforced() {
        let policy = taint_policy("");
        let padded = format!(
            "{policy}{}",
            " ".repeat(MAX_RQLP_SOURCE_BYTES - policy.len())
        );
        assert!(
            parse(&padded).is_ok(),
            "a valid policy at the byte boundary is admitted"
        );
        let oversized = format!("{padded} ");
        assert_eq!(
            parse_rqlp_expr(&oversized).unwrap_err().diagnostic.code,
            "source-too-large"
        );
        let at_depth = format!(
            "{}a{}",
            "(".repeat(MAX_RQLP_SEXP_DEPTH),
            ")".repeat(MAX_RQLP_SEXP_DEPTH)
        );
        assert!(parse_rqlp_expr(&at_depth).is_ok());
        let too_deep = format!("({at_depth})");
        let error = parse_rqlp_expr(&too_deep).unwrap_err();
        assert_eq!(error.diagnostic.code, "invalid-s-expression");
        assert!(error.diagnostic.message.contains("maximum depth"));
    }

    fn taint_policy(extra: &str) -> String {
        format!(
            r#"(policy :id "test.taint" :name "Taint" :message "M" :severity warning
                :analysis (analysis :type taint :mode may
                  :sources (endpoint-set) :sinks (endpoint-set) {extra}))"#
        )
    }

    #[test]
    fn guard_barriers_decode_for_both_match_and_taint() {
        for predicate in [
            "(call-guard :selector (rql (call)) :operand receiver)",
            "(call-guard :selector (rql (call)) :operand (argument :index 0) :requires [(argument :index 1 :equals \"..\")])",
            "(comparison-guard :relation equality :operand either)",
            "(comparison-guard :relation inequality :operand either)",
            "(comparison-guard :relation ordering :operand lesser)",
            "(comparison-guard :relation ordering :operand greater)",
        ] {
            let extra = format!(
                ":guard-barriers [(guard-barrier :id checked :predicate {predicate} :clean-when false :removes [secret])]"
            );
            for source in [
                taint_policy(&extra),
                format!(
                    r#"(policy :id "test.match" :name "Match" :message "M" :severity warning :analysis (analysis :type match :selector (rql (call)) {extra}))"#
                ),
            ] {
                let parsed = parse(&source).unwrap();
                let RqlpDocument::Policy { definition } = parsed.document() else {
                    panic!("expected policy")
                };
                let guards = match &definition.analysis {
                    PolicyAnalysis::Match { spec } => &spec.guards,
                    PolicyAnalysis::Taint { spec } => &spec.guards,
                    _ => panic!("expected match or taint"),
                };
                assert_eq!(guards.barriers.len(), 1);
                assert!(!guards.barriers[0].clean_when);
                parsed.to_inline_local_canonical_semantic_json().unwrap();
                if matches!(definition.analysis, PolicyAnalysis::Match { .. }) {
                    let registry = crate::test_support::registry_with_policy(
                        "test",
                        &source,
                        "a match guard loads with its selector closure",
                    );
                    assert_eq!(registry.policies().count(), 1);
                }
            }
        }
    }

    #[test]
    fn match_guard_inline_projection_requires_closed_selectors() {
        for (selector, requirement) in [
            (r#"(rql-file :path "guard.rql")"#, ""),
            (
                "(rql (call))",
                r#":requires [(receiver :result-of (rql-file :path "origin.rql"))]"#,
            ),
        ] {
            let source = format!(
                r#"(policy :id "test.match" :name "Match" :message "M" :severity warning
              :analysis (analysis :type match :selector (rql (call))
                :guard-barriers [(guard-barrier :id checked
                  :predicate (call-guard :selector {selector} :operand receiver {requirement})
                  :clean-when true :removes [secret])]))"#
            );
            let parsed = parse(&source).unwrap();
            assert!(matches!(
                parsed.to_inline_local_canonical_semantic_json(),
                Err(crate::canonical::InlineLocalSemanticProjectionError::FileSelector { .. })
            ));
        }
    }

    #[test]
    fn guard_barriers_reject_ambiguous_comparison_operand() {
        for predicate in [
            "(comparison-guard :relation ordering :operand either)",
            "(comparison-guard :relation equality :operand lesser)",
            "(comparison-guard :relation inequality :operand greater)",
        ] {
            let source = taint_policy(&format!(
                ":guard-barriers [(guard-barrier :id checked :predicate {predicate} :clean-when true :removes [secret])]"
            ));
            let error = parse(&source).unwrap_err();
            assert_eq!(error.diagnostic.code, "invalid-guard-operand");
        }
    }

    #[test]
    fn conditional_sanitizers_decode_both_analysis_forms_and_offer_hover() {
        for (when, operand, requires) in [
            ("(result true)", "receiver", ""),
            (
                "(result false :index 1)",
                "(argument :index 0)",
                ":requires [(argument :index 1 :constant true) (receiver :result-of (rql (call)))]",
            ),
            (
                "(result nil :index 0)",
                "receiver",
                ":requires [(argument :index 0 :equals \"..\")]",
            ),
            (
                "(result non-nil)",
                "(argument :index 1)",
                ":requires [(receiver :equals false) (argument :index 0 :equals -1.5)]",
            ),
        ] {
            let body = format!(":when {when} :sanitizes {operand} {requires}");
            let source = taint_policy(&format!(
                ":sanitizers (endpoint-set :entries [(sanitizer :id guard :selector (rql (call)) {body} :removes [secret])])"
            ));
            let parsed = parse(&source).unwrap();
            let RqlpDocument::Policy { definition } = parsed.document() else {
                panic!("expected policy")
            };
            let PolicyAnalysis::Taint { spec } = &definition.analysis else {
                panic!("expected taint")
            };
            assert!(matches!(
                &spec.sanitizers.entries[0].kind,
                TaintSanitizerKind::Conditional { .. }
            ));
            parsed.to_inline_local_canonical_semantic_json().unwrap();
            let loadable = source.replace(":sources (endpoint-set)", r#":sources (endpoint-set :entries [(source :id source :display-name "Source" :categories [input] :selector (rql (call)) :bind return-value :labels [secret])])"#)
                .replace(":sinks (endpoint-set)", r#":sinks (endpoint-set :entries [(sink :id sink :display-name "Sink" :categories [output] :selector (rql (call)) :dangerous-operand (argument :index 0) :accepts [secret])])"#);
            let registry = crate::test_support::registry_with_policy(
                "test",
                &loadable,
                "a conditional sanitizer loads",
            );
            let policy = registry.policies().next().unwrap();
            assert!(matches!(
                &policy.resolved_taint().unwrap().sanitizers[0]
                    .definition
                    .kind,
                TaintSanitizerKind::Conditional { .. }
            ));

            for keyword in [
                ":when",
                ":sanitizes",
                ":requires",
                ":constant",
                ":equals",
                ":result-of",
            ] {
                if let Some(offset) = source.find(keyword) {
                    let help = rqlp_source_help_at(&source, offset + 2)
                        .expect("conditional field has hover help");
                    assert!(help.signature.contains(keyword), "{keyword}: {help:?}");
                }
            }
            let flow = flow_policy(&format!(
                ":kills (endpoint-set :entries [(kill :id guard :selector (rql (call)) {body})])"
            ));
            parse(&flow).unwrap();
        }
    }

    #[test]
    fn conditional_sanitizer_validation_reports_authored_ranges() {
        for (body, code) in [
            (
                ":when (result true) :sanitizes receiver :input receiver :output return-value",
                "sanitizer-shape",
            ),
            (":when (result true)", "sanitizer-shape"),
            (":input receiver", "sanitizer-shape"),
            (
                ":when (result true) :sanitizes receiver :requires []",
                "collection-size",
            ),
            (
                ":when (result true) :sanitizes receiver :requires [(receiver :constant false)]",
                "invalid-requirement",
            ),
            (
                ":when (result true) :sanitizes receiver :requires [(receiver :constant true :equals true)]",
                "invalid-requirement",
            ),
            (
                ":when (result true) :sanitizes return-value",
                "binding-not-allowed",
            ),
            (
                ":when (result true) :sanitizes (argument :name \"x\")",
                "binding-not-allowed",
            ),
            (
                ":when (result true) :sanitizes receiver :requires [(receiver :equals nil)]",
                "invalid-literal",
            ),
            (
                ":when (result true) :sanitizes receiver :requires [(receiver :constant true) (receiver :constant true)]",
                "duplicate-requirement",
            ),
            (
                ":when (result true) :sanitizes receiver :requires [(argument :index 1 :constant true)]",
                "sanitizer-arity",
            ),
        ] {
            let source = taint_policy(&format!(
                ":sanitizers (endpoint-set :entries [(sanitizer :id guard :selector (rql (call (arity 1))) {body} :removes [secret])])"
            ));
            let error = parse(&source).unwrap_err().diagnostic;
            assert_eq!(error.code, code, "{body}: {error:?}");
            if code == "invalid-literal" {
                assert_eq!(&source[error.range.clone()], "nil");
            }
            if body.contains(":constant false") {
                assert_eq!(&source[error.range.clone()], "false");
            }
            if code == "duplicate-requirement" {
                let token = "(receiver :constant true)";
                let start = source.rfind(token).unwrap();
                assert_eq!(error.range, start..start + token.len());
            }

            assert!(!source[error.range.clone()].is_empty(), "{body}: {error:?}");
        }
        let source = taint_policy(
            ":sanitizers (endpoint-set :entries [(sanitizer :id guard :selector (rql (call (arity 0))) :when (result true) :sanitizes (argument :index 0) :removes [secret])])",
        );
        assert_eq!(
            parse(&source).unwrap_err().diagnostic.code,
            "sanitizer-arity"
        );
    }

    #[test]
    fn transfer_sanitizer_loaded_policy_identity_is_unchanged() {
        let source = taint_policy(r#":sanitizers (endpoint-set :entries [(sanitizer :id scrub :selector (rql (call)) :input (argument :index 0) :output return-value :removes [secret])])"#)
            .replace(":sources (endpoint-set)", r#":sources (endpoint-set :entries [(source :id source :display-name "Source" :categories [input] :selector (rql (call)) :bind return-value :labels [secret])])"#)
            .replace(":sinks (endpoint-set)", r#":sinks (endpoint-set :entries [(sink :id sink :display-name "Sink" :categories [output] :selector (rql (call)) :dangerous-operand (argument :index 0) :accepts [secret])])"#);
        let source = source.replacen("(policy", "(policy :schema-version 1", 1);
        let registry = crate::test_support::registry_with_policy(
            "test.transfer.identity",
            &source,
            "a transfer sanitizer loads",
        );
        let loaded = registry.policies().next().unwrap();
        let value = crate::canonical_loaded::loaded_policy_to_json(loaded).unwrap();
        let bytes = serde_json_canonicalizer::to_vec(&value).unwrap();
        use sha2::{Digest, Sha256};
        assert_eq!(bytes.len(), 3556);
        assert_eq!(
            brokk_bifrost_analysis::analyzer::canonical_hash::lower_hex_string(
                &Sha256::digest(&bytes).into()
            ),
            "852d262aadaf40cfbb3a6b0d7848ea2f6456bf51b34c56d3982da2431d6de40c"
        );
        assert_eq!(
            loaded.semantic_hash().to_string(),
            "cea454252123288426fe0388c0900a7120589b737bce49f9b84891425f6c287c"
        );
    }

    #[test]
    fn transfer_sanitizer_policy_identity_is_unchanged() {
        let source = taint_policy(
            r#":sanitizers (endpoint-set :entries [(sanitizer :id scrub :selector (rql (call)) :input (argument :index 0) :output return-value :removes [secret])])"#,
        );
        let source = source.replacen("(policy", "(policy :schema-version 1", 1);
        let parsed = parse(&source).unwrap();
        let value = parsed
            .document()
            .to_inline_local_canonical_semantic_json()
            .unwrap();
        let bytes = serde_json_canonicalizer::to_vec(&value).unwrap();
        use sha2::{Digest, Sha256};
        assert_eq!(bytes.len(), 1003);
        assert_eq!(
            brokk_bifrost_analysis::analyzer::canonical_hash::lower_hex_string(
                &Sha256::digest(&bytes).into()
            ),
            "0420a24cd71ca9110162d7977d879c5d59e9f56af72d8c8983abe60721afdd21"
        );
    }

    fn flow_policy(extra: &str) -> String {
        format!(
            r#"(policy :id "test.flow" :name "Flow" :message "M" :severity warning
                :analysis (analysis :type flow :mode may
                  :origins (endpoint-set :entries [
                    (origin :id source :display-name "Source"
                      :selector (rql (language java (call :callee (name "source"))))
                      :bind return-value)])
                  :observations (endpoint-set :entries [
                    (observation :id sink :display-name "Sink"
                      :selector (rql (language java (call :callee (name "sink"))))
                      :observed-operand (argument :index 0))])
                  {extra}))"#
        )
    }

    #[test]
    fn standalone_endpoint_set_preserves_typed_import_edges_and_ranges() {
        let source = r#"(endpoint-set-document
            :schema-version 1
            :kind sources
            :set (endpoint-set :include-files [
                (endpoint-set-file :path "nested.rqlp")
                (endpoint-set-file :path "nested.rqlp")]))"#;
        let parsed = parse_rqlp_source(source, PolicySourceIdentity::new("sources.rqlp"))
            .expect("standalone endpoint-set document");
        let RqlpDocument::EndpointSet { definition } = parsed.document() else {
            panic!("expected endpoint-set document")
        };
        assert_eq!(definition.kind, EndpointSetKind::Sources);
        assert_eq!(definition.spec.sources.include_files.len(), 2);
        assert_eq!(
            definition.spec.sources.include_files[0].path.as_str(),
            "nested.rqlp"
        );
        assert_ne!(
            definition.spec.sources.include_files[0].range,
            definition.spec.sources.include_files[1].range
        );
        assert_eq!(
            parsed.document().to_normalized_authored_json()["set"]["include_files"],
            serde_json::json!([{ "path": "nested.rqlp" }])
        );
    }

    #[test]
    fn standalone_endpoint_sets_reject_typestate_subject_and_event_entries() {
        let subject = r#"(endpoint-set-document
            :kind sources
            :set (endpoint-set :entries [
                (subject :id seed :selector (rql (call)) :subject return-value)]))"#;
        assert_error_token(subject, "wrong-record-kind", "subject");

        let event = r#"(endpoint-set-document
            :kind sources
            :set (endpoint-set :entries [
                (event :id close :on (normal-procedure-exit :scope analysis-root))]))"#;
        assert_error_token(event, "wrong-record-kind", "event");
    }

    #[test]
    fn decodes_relational_assertion_plan_from_variadic_records() {
        let parsed = parse(
            r#"(policy
              :id "test.relational"
              :name "Relational assertion"
              :message "M"
              :severity warning
              :analysis
                (analysis :type assertion
                  (bind :name site :query
                    (rql (occurrences :role [member_position])))
                  (bind :name candidate :query
                    (rql (occurrences :role [member_position])))
                  (join :left site :right candidate :on ((ast_id ast_id)))
                  (group :name by-site :by (site.ast_id)
                    (aggregate :name winners :op count-distinct
                      :value candidate.target_id
                      :where ((candidate.role eq member_position))))
                  (assert :group by-site :value winners
                    :cardinality (exactly 1))))"#,
        )
        .unwrap();
        let normalized = parsed.document.to_normalized_authored_json();
        assert_eq!(
            normalized["analysis"]["plan"]["bindings"][0]["name"],
            "site"
        );
        assert!(normalized["analysis"].get("subject").is_none());
        let RqlpDocument::Policy { definition } = parsed.document else {
            panic!("expected policy")
        };
        let PolicyAnalysis::Assertion { spec } = definition.analysis else {
            panic!("expected assertion policy")
        };
        assert!(spec.asserts.is_empty());
        let plan = spec.relational.expect("relational plan");
        assert_eq!(plan.bindings.len(), 2);
        assert_eq!(plan.joins.len(), 1);
        assert_eq!(plan.groups.len(), 1);
        assert_eq!(plan.assertions.len(), 1);
        assert_eq!(plan.assertions[0].id.as_str(), "by-site-winners");
    }

    fn extended_relational_plan(source: &str) -> RelationalAssertionPlan {
        let parsed = parse(source).expect("the extended relational policy parses");
        let RqlpDocument::Policy { definition } = parsed.document else {
            panic!("expected policy")
        };
        let PolicyAnalysis::Assertion { spec } = definition.analysis else {
            panic!("expected assertion policy")
        };
        spec.relational.expect("relational plan")
    }

    #[test]
    fn legacy_per_binding_policy_records_are_rejected() {
        for record in [
            r#"(filter :over cand :where ((cand.target_count gt 0)))"#,
            r#"(project :name narrow :from cand :columns (cand.ast_id))"#,
            r#"(call :over cand :resolves-to member.widget.create :proof exact)"#,
            r#"(call-argument :over cand :formal-index 0)"#,
        ] {
            let source = format!(
                r#"(policy :id "test.legacy" :name "Legacy" :message "M" :severity warning
                  :analysis (analysis :type assertion
                    (bind :name cand :query (rql (occurrences))) {record}))"#
            );
            let error = parse(&source).expect_err(record).diagnostic;
            assert_eq!(error.code, "wrong-record-kind", "{record}: {error:?}");
        }

        let source = r#"(policy :id "test.legacy-bind" :name "Legacy" :message "M" :severity warning
          :analysis (analysis :type assertion
            (bind :name cand :from site :step member-selection)))"#;
        let error = parse(source).unwrap_err().diagnostic;
        assert_eq!(error.code, "unknown-field");
    }

    /// The ordered-list predicate the #1478 Milestone 4 requires: two ordered
    /// sequences named by their own position columns, compared position by
    /// position rather than as sets.
    fn ordered_equal_policy(left: &str, right: &str) -> String {
        format!(
            r#"(policy
              :id "test.ordered" :name "Ordered" :message "M" :severity warning
              :analysis (analysis :type assertion
                (bind :name arg :query
                  (rql (call-arguments (call-argument-groups
                    (call-shape (language python (call :callee "greet")))))))
                (bind :name param :query
                  (rql (signature-parameters (callable-signature
                    (enclosing-decl (language python (function :name "greet")))))))
                (join :left arg :right param :on ((site_id signature_id)))
                (group :name shape :by (arg.site_id)
                  (aggregate :name parity :op ordered-equal
                    :left ({left})
                    :right ({right})))
                (assert :group shape :value parity :cardinality (exactly 1))))"#
        )
    }

    fn call_policy(id: &str, name: &str, binding: &str, step: &str) -> String {
        format!(
            r#"(policy
              :id "{id}" :name "{name}" :message "M" :severity warning
              :analysis (analysis :type assertion
                (bind :name {binding} :query
                  (rql ({step}
                    (call-bindings (call-shape (call :callee "run"))))))))"#
        )
    }

    fn call_argument_policy(step: &str) -> String {
        call_policy("test.call-argument", "Call argument", "args", step)
    }

    fn exact_call_policy(step: &str) -> String {
        call_policy("test.call", "Call", "calls", step)
    }

    #[test]
    fn decodes_an_ordered_equal_aggregate_over_two_position_columns() {
        let parsed = parse(&ordered_equal_policy(
            "arg.argument_index arg.name",
            "param.parameter_index param.label",
        ))
        .unwrap();
        let RqlpDocument::Policy { definition } = parsed.document else {
            panic!("expected policy")
        };
        let PolicyAnalysis::Assertion { spec } = definition.analysis else {
            panic!("expected assertion policy")
        };
        let plan = spec.relational.expect("relational plan");
        let aggregate = &plan.groups[0].aggregates[0];
        assert_eq!(aggregate.op, RowAggregateOp::OrderedEqual);
        assert!(aggregate.value.is_none());
        let sequences = aggregate.sequences.as_ref().expect("ordered sequences");
        assert_eq!(sequences.left.position.field, "argument_index");
        assert_eq!(sequences.left.value.field, "name");
        assert_eq!(sequences.right.position.field, "parameter_index");
        assert_eq!(sequences.right.value.field, "label");
    }

    #[test]
    fn an_ordered_aggregate_reports_its_own_typing_mistakes_in_range() {
        // Half a comparison is reported at the half that was written.
        let half = ordered_equal_policy(
            "arg.argument_index arg.name",
            "param.parameter_index param.label",
        )
        .replace(":right (param.parameter_index param.label)", "");
        assert_error_token(
            &half,
            "incomplete-ordered-sequence-pair",
            "(arg.argument_index arg.name)",
        );

        // A position column that is not an integer cannot order anything.
        let unordered =
            ordered_equal_policy("arg.name arg.name", "param.parameter_index param.label");
        let error = parse(&unordered).unwrap_err().diagnostic;
        assert_eq!(error.code, "invalid-relational-assertion-plan");
        assert_eq!(&unordered[error.range], "arg.name");
        assert!(
            error.message.contains("position field `arg.name`"),
            "{}",
            error.message
        );

        // Comparing two different scalar types would be false at every
        // position, which is an authoring mistake, not an answer.
        let mismatched = ordered_equal_policy(
            "arg.argument_index arg.spread",
            "param.parameter_index param.label",
        );
        let error = parse(&mismatched).unwrap_err().diagnostic;
        assert_eq!(error.code, "invalid-relational-assertion-plan");
        assert!(
            error
                .message
                .contains("compares a boolean value with a string value"),
            "{}",
            error.message
        );
    }

    #[test]
    fn row_local_call_steps_decode_inside_policy_bindings() {
        let argument = call_argument_policy(r#"call-argument :formal-name "timeout""#);
        let plan = extended_relational_plan(&argument);
        let RowBindingSource::Query(PolicySelector::Inline { query, .. }) =
            &plan.bindings[0].source
        else {
            panic!("fixture uses an inline query")
        };
        assert!(matches!(
            query.plan.steps.last(),
            Some(QueryStep::CallArgument(_))
        ));

        let call = exact_call_policy(
            r#"resolved-call :resolves-to "Widget.create" :proof exact
              :receiver-type (assignable-to "Widget")"#,
        );
        let plan = extended_relational_plan(&call);
        let RowBindingSource::Query(PolicySelector::Inline { query, .. }) =
            &plan.bindings[0].source
        else {
            panic!("fixture uses an inline query")
        };
        assert!(matches!(
            query.plan.steps.last(),
            Some(QueryStep::ResolvedCall(_))
        ));
    }

    #[test]
    fn endpoint_call_binding_selector_is_an_rql_pipeline() {
        let parsed = parse(
            r#"(endpoint
              :id "test.call-binding" :name "Call binding"
              :display-name "Exact argument" :role source :categories [input.user]
              :selector (rql :schema-version 1
                (call-argument :formal-index 0
                  (resolved-call :resolves-to member.statement.execute :proof exact
                    :receiver-type type.statement
                    (call-bindings (call-shape (call :callee "execute"))))))
              :binding (argument :index 0))"#,
        )
        .unwrap();
        let RqlpDocument::Endpoint { definition } = parsed.document else {
            panic!("expected endpoint")
        };
        let PolicySelector::Inline { query, .. } = definition.selector else {
            panic!("expected RQL selector")
        };
        assert!(matches!(
            query.plan.steps.as_slice(),
            [
                brokk_bifrost_rql_api::query::QueryStep::CallShape,
                brokk_bifrost_rql_api::query::QueryStep::CallBindings,
                brokk_bifrost_rql_api::query::QueryStep::ResolvedCall(_),
                brokk_bifrost_rql_api::query::QueryStep::CallArgument(_),
            ]
        ));
    }

    /// The sugar names bindings, and a binding whose rows have no
    /// `site_ast_id` is reported before any workspace query runs.
    #[test]
    fn selected_in_winning_tier_reports_a_binding_that_is_not_a_selection_row() {
        let source = r#"(policy
          :id "test.winning-tier" :name "Winning tier" :message "M" :severity warning
          :analysis (analysis :type assertion
            (bind :name site :query
              (rql (occurrences :role [member_position])))
            (bind :name cand :query
              (rql (callable-applicability (occurrences :role [member_position]))))
            (assert-selected-in-winning-tier :id one-winner
              :site site :candidates cand)))"#;
        let error = parse(source).unwrap_err().diagnostic;
        assert_eq!(error.code, "invalid-relational-assertion-plan");
        assert!(
            error
                .message
                .starts_with("unknown field `site.site_ast_id`; `site` has fields: "),
            "the occurrence row states `ast_id`, not the call site's `site_ast_id`: {}",
            error.message
        );
        assert!(
            error.message.ends_with("see `bifrost --list-row-schemas`"),
            "{}",
            error.message
        );
    }

    #[test]
    fn relational_and_specialized_assertion_forms_cannot_mix() {
        let source = r#"(policy
          :id "test.mixed" :name "Mixed" :message "M" :severity warning
          :analysis (analysis :type assertion
            :subject (rql (language rust (function)))
            :asserts [(assert :id one :at @fn :role declaration_name :expect declaration)]
            (bind :name site :query (rql (occurrences)))))"#;
        assert_error_token(
            source,
            "mixed-assertion-forms",
            "(bind :name site :query (rql (occurrences)))",
        );
    }

    #[test]
    fn call_modeling_modes_are_typed_and_default_to_paranoid() {
        for (authored, expected) in [
            (None, UnmodeledCallBehavior::Paranoid),
            (Some("paranoid"), UnmodeledCallBehavior::Paranoid),
            (Some("optimistic"), UnmodeledCallBehavior::Optimistic),
            (Some("require-model"), UnmodeledCallBehavior::RequireModel),
        ] {
            let extra = authored
                .map(|mode| format!(":call-modeling (call-modeling :unmodeled {mode})"))
                .unwrap_or_default();
            let parsed = parse(&taint_policy(&extra)).unwrap();
            let RqlpDocument::Policy { definition } = parsed.document else {
                panic!("expected policy")
            };
            let PolicyAnalysis::Taint { spec } = definition.analysis else {
                panic!("expected taint policy")
            };
            assert_eq!(spec.call_modeling.unmodeled, expected);
        }

        let invalid =
            taint_policy(":call-modeling (call-modeling :unmodeled assume-everything-is-fine)");
        assert_error_token(&invalid, "invalid-enum-value", "assume-everything-is-fine");

        let optimistic = taint_policy(":call-modeling (call-modeling :unmodeled optimistic)");
        let help = rqlp_source_help_at(&optimistic, optimistic.find("optimistic").unwrap() + 2)
            .expect("registered atom has hover help");
        assert_eq!(help.signature, "optimistic");
        assert!(
            help.description
                .contains("without adding flows through the unseen body")
        );
    }

    #[test]
    fn on_unknown_verdicts_are_typed_and_default_to_abstain() {
        for (authored, expected) in [
            (None, UnknownVerdict::Abstain),
            (Some("abstain"), UnknownVerdict::Abstain),
            (Some("warn-unreliable"), UnknownVerdict::WarnUnreliable),
            (Some("fail-closed"), UnknownVerdict::FailClosed),
            (
                Some("treat-may-as-finding"),
                UnknownVerdict::TreatMayAsFinding,
            ),
        ] {
            let extra = authored
                .map(|verdict| format!(":on-unknown (on-unknown :verdict {verdict})"))
                .unwrap_or_default();
            let parsed = parse(&taint_policy(&extra)).unwrap();
            let RqlpDocument::Policy { definition } = parsed.document else {
                panic!("expected policy")
            };
            assert_eq!(definition.on_unknown.verdict, expected);
        }

        // The record belongs to every analysis kind, not only the ones that
        // model calls.
        let match_policy = r#"(policy :id "test.on-unknown-match" :name "Match" :message "M"
          :severity warning
          :analysis (analysis :type match
            :on-unknown (on-unknown :verdict fail-closed)
            :selector (rql (language python (call :callee (name "eval"))))))"#;
        let parsed = parse(match_policy).unwrap();
        let RqlpDocument::Policy { definition } = parsed.document else {
            panic!("expected policy")
        };
        assert_eq!(definition.on_unknown.verdict, UnknownVerdict::FailClosed);
    }

    #[test]
    fn shared_analysis_scope_decodes_with_source_maps_and_inherited_pin() {
        let source = r#"(policy :id "shared.scope" :name "Shared scope" :message "m" :severity warning :analysis (analysis :type match :languages [jvm java] :where ["src/**"] :rql-schema-version 1 :selector (rql (call :callee (name "eval")))))"#;
        let parsed = parse(source).unwrap();
        let entry_range = |path: &str| {
            parsed
                .source_map()
                .iter()
                .find(|entry| entry.path == path)
                .unwrap_or_else(|| panic!("missing source map entry {path}"))
                .range
                .clone()
        };
        entry_range("/analysis/languages");
        entry_range("/analysis/where");
        let pin_range = entry_range("/analysis/rql_schema_version");
        let RqlpDocument::Policy { definition } = parsed.document() else {
            panic!("expected policy")
        };
        let PolicyAnalysis::Match { spec } = &definition.analysis else {
            panic!("expected match analysis")
        };
        let PolicySelector::Inline { schema, .. } = &spec.selector else {
            panic!("expected inline selector")
        };
        assert_eq!(schema.version, 1);
        assert_eq!(schema.origin, SchemaVersionOrigin::Explicit);
        assert_eq!(entry_range("/analysis/selector/schema_version"), pin_range);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#17890: targeted external selectors were rejected before shared Rust scope was applied"
    )]
    fn targeted_external_selector_uses_effective_shared_scope() {
        let source = r#"(policy :id "shared.target" :name "Shared target" :message "m" :severity warning :analysis (analysis :type match :languages [rust] :selector (rql (exact-external-callee :resolves-to "pkg.call" (call-shape (call))))))"#;
        parse(source).expect("shared Rust scope admits selector");
        let python = source.replace("[rust]", "[python]");
        let error = parse(&python).expect_err("shared Python scope must be rejected");
        assert!(error.diagnostic.message.contains("Rust-only"), "{error:?}");
    }

    #[test]
    fn rql_file_references_carry_shared_context_and_analysis_pin() {
        let source = r#"(policy :id "shared.file" :name "Shared file" :message "m" :severity warning :analysis (analysis :type match :languages [jvm] :where ["src/**"] :rql-schema-version 1 :selector (rql-file :path "queries/rule.rql")))"#;
        let parsed = parse(source).unwrap();
        let reference = &parsed.unresolved_file_selectors()[0];
        assert_eq!(reference.authored_schema_version, None);
        assert_eq!(
            reference.context.schema_version.as_ref().map(|(v, _)| *v),
            Some(1)
        );
        assert_eq!(reference.context.languages.len(), 1);
        assert_eq!(reference.context.where_globs.len(), 1);
    }

    #[test]
    fn inline_pin_conflicting_with_analysis_pin_reports_conflict_with_related_range() {
        let source = r#"(policy :id "shared.conflict" :name "Conflict" :message "m" :severity warning :analysis (analysis :type match :rql-schema-version 1 :selector (rql :schema-version 3 (call :callee (name "eval")))))"#;
        let error = parse(source).unwrap_err();
        assert_eq!(error.diagnostic.code, "conflicting-rql-schema-version");
        let related = &error.diagnostic.related[0];
        assert_eq!(
            related.range.start,
            source.find(":rql-schema-version 1").unwrap() + ":rql-schema-version ".len()
        );
    }

    #[test]
    fn shared_scope_conflicts_and_bad_globs_point_to_analysis_values() {
        let template = r#"(policy :id "shared.errors" :name "Errors" :message "m" :severity warning :analysis (analysis :type match :languages [jvm] :where ["src/**"] :selector (rql (union (call) (language python (call))))))"#;
        let diagnostic = parse(template).unwrap_err().diagnostic;
        assert_eq!(diagnostic.code, "invalid-shared-selector-scope");
        assert_eq!(&template[diagnostic.range], "jvm");
        assert!(diagnostic.message.contains("union[1].languages"));
        assert_eq!(diagnostic.related.len(), 1);
        let invalid_glob = template.replace("src/**", "[").replace("python", "java");
        let diagnostic = parse(&invalid_glob).unwrap_err().diagnostic;
        assert_eq!(diagnostic.code, "invalid-shared-selector-scope");
        assert_eq!(&invalid_glob[diagnostic.range], r#""[""#);
    }

    #[test]
    fn file_wrapper_pin_conflict_is_reported_before_unsupported_pin() {
        let source = r#"(policy :id "shared.file-conflict" :name "Conflict" :message "m" :severity warning :analysis (analysis :type match :rql-schema-version 1 :selector (rql-file :schema-version 3 :path "query.rql")))"#;
        let diagnostic = parse(source).unwrap_err().diagnostic;
        assert_eq!(diagnostic.code, "conflicting-rql-schema-version");
        assert_eq!(&source[diagnostic.range], "3");
        assert_eq!(&source[diagnostic.related[0].range.clone()], "1");
    }

    #[test]
    fn decodes_diagnostic_neutral_endpoint() {
        let parsed = parse(
            r#"(endpoint
              :id "bifrost.sources.http-request-parameter"
              :name "HTTP request parameter"
              :display-name "User-controlled I/O"
              :role source
              :categories [input.user-controlled io.external]
              :selector (rql (call :callee (name "requestParameter")))
              :binding return-value
              :taint
                (source-semantics
                  :labels [attacker-controlled]
                  :evidence (evidence :trust-boundary external))
              :supersedes [])"#,
        )
        .unwrap();
        let RqlpDocument::Endpoint { definition } = parsed.document else {
            panic!("expected endpoint")
        };
        assert_eq!(definition.role, EndpointRole::Source);
        assert_eq!(definition.categories.len(), 2);
        assert!(matches!(
            definition.taint,
            Some(EndpointTaintSemantics::Source { .. })
        ));
    }

    #[test]
    fn decodes_and_documents_indexed_normal_result_bindings() {
        let source = r#"(endpoint
          :schema-version 1
          :id "bifrost.sources.go-resource"
          :name "Go resource"
          :display-name "acquired resource"
          :role source
          :categories [resource.acquire]
          :selector (rql :schema-version 1 (language go (call)))
          :binding (result :index 0)
          :supersedes [])"#;
        let parsed = parse(source).unwrap();
        let RqlpDocument::Endpoint { definition } = parsed.document else {
            panic!("expected endpoint")
        };
        assert_eq!(
            definition.binding,
            PolicyEndpointBinding::ResultIndex { index: 0 }
        );

        let result_offset = source.find("result").unwrap() + 2;
        let help = rqlp_source_help_at(source, result_offset).expect("result record hover help");
        assert!(help.signature.contains("(result :index N)"));
        assert!(help.description.contains("zero-based normal call result"));
    }

    #[test]
    fn decodes_without_flow_clause_and_rejects_a_sink_inside_it() {
        let policy = r#"(policy :schema-version 1 :id "test.negative" :name "Negative"
          :message "negative" :severity warning
          :analysis (analysis :type taint :mode may
            :sources (endpoint-set :entries [(source :id a :display-name "A"
              :categories [input.user-controlled]
              :selector (rql :schema-version 1 (language rust (call)))
              :bind return-value :labels [attacker-controlled])])
            :sinks (endpoint-set :entries [(sink :id s :display-name "S"
              :categories [sink]
              :selector (rql :schema-version 1 (language rust (call)))
              :dangerous-operand (argument :index 0)
              :accepts [attacker-controlled])])
            :without-flow (without-flow
              :sources (endpoint-set :entries [(source :id b :display-name "B"
                :categories [input.user-controlled]
                :selector (rql :schema-version 1 (language rust (call)))
                :bind return-value :labels [partitioned])]))))"#;
        let parsed = parse(policy).expect("secondary clause parses");
        let RqlpDocument::Policy { definition } = parsed.document else {
            panic!("policy document expected")
        };
        let PolicyAnalysis::Taint { spec } = definition.analysis else {
            panic!("taint analysis expected")
        };
        assert_eq!(spec.without_flow.as_ref().unwrap().sources.entries.len(), 1);
        let invalid = policy.replace(
            ":without-flow (without-flow",
            ":without-flow (without-flow :sinks (endpoint-set :entries [])",
        );
        assert!(parse(&invalid).is_err(), "B must not declare sinks");
        let prefix = policy.split(":without-flow").next().unwrap();
        let empty =
            format!("{prefix}:without-flow (without-flow :sources (endpoint-set :entries []))))");
        assert!(
            parse(&empty)
                .unwrap_err()
                .to_string()
                .contains("at least one local source"),
            "B must name a local source"
        );
        let imported = format!(
            "{prefix}:without-flow (without-flow :sources (endpoint-set :include-files [(endpoint-set-file :path \"sources.rqlp\")]))))"
        );
        assert!(
            parse(&imported)
                .unwrap_err()
                .to_string()
                .contains("local :entries only"),
            "B imports have a clause-specific diagnostic"
        );
    }

    #[test]
    fn decodes_set_oriented_taint_policy_and_specific_combination() {
        let parsed = parse(
            r#"(policy
              :schema-version 1
              :id "bifrost.security.untrusted-sql"
              :name "Untrusted data reaches SQL"
              :message (generated-message :relation can-reach)
              :severity warning
              :analysis
                (analysis
                  :type taint
                  :mode may
                  :sources
                    (endpoint-set
                      :include-matches [
                        (match-directory
                          :path "policies/endpoints"
                          :scope recursive
                          :categories (all [input.user-controlled]))]
                      :entries [
                        (source
                          :id "request"
                          :display-name "User input"
                          :categories [input.user-controlled]
                          :selector (rql (call :callee (name "request")))
                          :bind return-value
                          :labels [attacker-controlled])])
                  :sinks
                    (endpoint-set
                      :entries [
                        (sink
                          :id "sql"
                          :display-name "SQL structure"
                          :categories [sql.structure]
                          :selector (rql (call :callee (name "execute")))
                          :dangerous-operand (argument :index 0)
                          :accepts [attacker-controlled])])
                  :finding-combinations [
                    (finding-combination
                      :id "input-to-sql"
                      :source (categories :all [input.user-controlled])
                      :sink (categories :all [sql.structure])
                      :message "User input can alter SQL structure")]))"#,
        )
        .unwrap();
        let RqlpDocument::Policy { definition } = parsed.document else {
            panic!("expected policy")
        };
        let PolicyAnalysis::Taint { spec } = definition.analysis else {
            panic!("expected taint policy")
        };
        assert_eq!(spec.sources.entries.len(), 1);
        assert_eq!(spec.sources.include_matches.len(), 1);
        assert_eq!(spec.sinks.entries.len(), 1);
        assert_eq!(spec.finding_combinations.len(), 1);
    }

    #[test]
    fn rejects_malformed_typestate_transfers() {
        let policy = r#"(policy :schema-version 1 :id "test.cookie.typestate" :name "Cookie state" :message "insecure cookie" :severity warning
 :analysis (analysis :type typestate :mode may
 :subjects (subject-set :entries [(subject :id create :selector (rql :schema-version 1 (language rust (call :callee (name "new")))) :subject return-value) (subject :id builder :selector (rql :schema-version 1 (language rust (call :callee (name "build")))) :subject return-value)])
 :uncertainty (uncertainty :escape inconclusive)
 :automaton (automaton :states [insecure secure violated] :initial insecure :accepting-states [insecure secure] :error-states [violated]
 :transfers [(transfer :id clone :calls (calls :selector (rql :schema-version 1 (language rust (call :callee (name "clone")))) :from receiver :to return-value)) (transfer :id build :calls (calls :selector (rql :schema-version 1 (language rust (call :callee (name "build")))) :from receiver :to return-value))]
 :events [(event :id set_secure_any :calls (calls :selector (rql :schema-version 1 (language rust (call :callee (name "set_secure")))) :subject receiver :phase after-normal-return)) (event :id set_secure_true :supersedes [set_secure_any] :calls (calls :selector (rql :schema-version 1 (language rust (call :callee (name "set_secure")))) :subject receiver :phase after-normal-return :condition (argument-condition :argument (argument :index 0) :equals true))) (event :id secure_any :calls (calls :selector (rql :schema-version 1 (language rust (call :callee (name "secure")))) :subject receiver :phase after-normal-return)) (event :id secure_true :supersedes [secure_any] :calls (calls :selector (rql :schema-version 1 (language rust (call :callee (name "secure")))) :subject receiver :phase after-normal-return :condition (argument-condition :argument (argument :index 0) :equals true))) (event :id add :calls (calls :selector (rql :schema-version 1 (language rust (call :callee (name "add")))) :subject (argument :index 0) :phase before-call))] :transitions [(transition :from insecure :on set_secure_any :to insecure) (transition :from secure :on set_secure_any :to insecure) (transition :from insecure :on set_secure_true :to secure) (transition :from secure :on set_secure_true :to secure) (transition :from insecure :on secure_any :to insecure) (transition :from secure :on secure_any :to insecure) (transition :from insecure :on secure_true :to secure) (transition :from secure :on secure_true :to secure) (transition :from insecure :on add :to violated) (transition :from secure :on add :to secure)])))
"#;
        assert!(parse(policy).is_ok());
        for (source, code) in [
            (
                policy.replace(":to return-value", ":to receiver"),
                "invalid-transfer-destination",
            ),
            (
                policy.replace(":from receiver", ":from unknown-source"),
                "invalid-binding",
            ),
        ] {
            let error = parse(&source).expect_err("malformed transfer must be a source error");
            if code == "invalid-transfer-destination" {
                assert_eq!(error.diagnostic.code, code);
            }
        }
    }

    #[test]
    fn decodes_typestate_events_transitions_and_implicit_terminal() {
        let parsed = parse(
            r#"(policy
              :id "bifrost.test.resource-lifecycle"
              :name "Resource lifecycle"
              :message "Resource is not closed"
              :severity error
              :analysis
                (analysis
                  :type typestate
                  :mode may
                  :subjects (subject-set :entries [])
                  :uncertainty
                    (uncertainty :escape inconclusive)
                  :automaton
                    (automaton
                      :states [open closed error]
                      :initial open
                      :accepting-states [closed]
                      :error-states [error]
                      :events [
                        (event
                          :id close
                          :matches
                            (match-directory
                              :path "policies/endpoints/resources"
                              :scope recursive
                              :role sink
                              :phase after-normal-return
                              :categories (all [resource.close])))]
                      :transitions [
                        (transition :from open :on close :to closed)]
                      :terminal-expectations [
                        (terminal-expectation
                          :id normal-exit-closed
                          :on (normal-procedure-exit :scope analysis-root)
                          :expected-states [closed])])))"#,
        )
        .unwrap();
        let RqlpDocument::Policy { definition } = parsed.document else {
            panic!("expected policy")
        };
        let PolicyAnalysis::Typestate { spec } = definition.analysis else {
            panic!("expected typestate policy")
        };
        assert_eq!(spec.automaton.events.len(), 1);
        assert_eq!(spec.automaton.transitions.len(), 1);
        assert_eq!(spec.automaton.terminal_expectations.len(), 1);
    }

    #[test]
    fn typestate_semantic_effect_set_validates_mapping_and_condition() {
        let source = r#"(policy :id "test.coverage" :name "Coverage" :message "M" :severity warning
          :analysis (analysis :type typestate :mode may
            :subjects (subject-set :entries [])
            :uncertainty (uncertainty :escape inconclusive)
            :automaton (automaton :states [open closed error] :initial open
              :accepting-states [closed] :error-states [error]
              :event-set (event-set :name "test.resource" :version 1 :effects ["test.release"])
              :events [(event :id close :semantic-effect "test.release"
                :calls (calls :selector (rql (call :callee (name "Close")))
                  :subject receiver :phase after-normal-return))]
              :transitions [(transition :from open :on close :to closed)])))"#;
        let parsed = parse(source).expect("mapped effect and event set parse");
        let RqlpDocument::Policy { definition } = parsed.document else {
            panic!("policy")
        };
        let PolicyAnalysis::Typestate { spec } = definition.analysis else {
            panic!("typestate")
        };
        assert_eq!(
            spec.automaton.event_set.as_ref().unwrap().name,
            "test.resource"
        );
        assert_eq!(
            spec.automaton.events[0].semantic_effect.as_deref(),
            Some("test.release")
        );
        for (replacement, expected) in [
            (
                ":effects [\"test.other\"]",
                "semantic-effect-outside-event-set",
            ),
            (
                ":semantic-effect \"test.release\"",
                "event-set-without-mapped-event",
            ),
        ] {
            let invalid = if expected == "event-set-without-mapped-event" {
                source.replace(replacement, "")
            } else {
                source.replace(":effects [\"test.release\"]", replacement)
            };
            assert_eq!(parse(&invalid).unwrap_err().diagnostic.code, expected);
        }
        let conditional = source.replace(":subject receiver :phase after-normal-return",
            ":subject receiver :phase after-normal-return :condition (argument-condition :argument (argument :index 0) :equals true)");
        assert_eq!(
            parse(&conditional).unwrap_err().diagnostic.code,
            "conditional-semantic-effect"
        );
        let invalid_name = source.replace("test.resource", "resource");
        assert_eq!(
            parse(&invalid_name).unwrap_err().diagnostic.code,
            "invalid-semantic-effect-id"
        );
        let invalid_effect = source.replace("test.release", "release");
        assert_eq!(
            parse(&invalid_effect).unwrap_err().diagnostic.code,
            "invalid-semantic-effect-id"
        );
    }

    #[test]
    fn decodes_suspension_boundary_with_exact_range_and_hover() {
        let source = r#"(policy
              :id "bifrost.test.suspension"
              :name "Suspension"
              :message "M"
              :severity error
              :analysis
                (analysis
                  :type typestate
                  :mode may
                  :subjects (subject-set)
                  :uncertainty (uncertainty :escape inconclusive)
                  :automaton
                    (automaton
                      :states [open closed]
                      :initial open
                      :accepting-states [closed]
                      :error-states [open]
                      :events [(event :id suspend
                                :on (suspension-boundary :scope analysis-root))]
                      :transitions [(transition :from open :on suspend :to closed)])))"#;
        let parsed = parse(source).expect("suspension boundary parses");
        let RqlpDocument::Policy { definition } = parsed.document else {
            panic!("expected policy")
        };
        let PolicyAnalysis::Typestate { spec } = definition.analysis else {
            panic!("expected typestate policy")
        };
        let [event] = spec.automaton.events.as_slice() else {
            panic!("expected one typestate event")
        };
        assert!(matches!(
            &event.trigger,
            TypestateEventTrigger::SemanticEvent {
                event: PolicySemanticEvent::SuspensionBoundary {
                    scope: TypestateExitScope::AnalysisRoot
                }
            }
        ));

        let record_offset = source.find("suspension-boundary").unwrap() + 2;
        let record_help = rqlp_source_help_at(source, record_offset)
            .expect("suspension boundary record has hover help");
        assert_eq!(
            record_help.signature,
            "(suspension-boundary :scope analysis-root)"
        );
        let scope_offset = source.find(":scope").unwrap() + 2;
        let scope_help = rqlp_source_help_at(source, scope_offset)
            .expect("suspension boundary scope has hover help");
        assert_eq!(&source[scope_help.range], ":scope");
        assert_eq!(scope_help.signature, ":scope analysis-root");

        let invalid = source.replace("analysis-root", "procedure-root");
        let error = parse(&invalid)
            .expect_err("only analysis-root is supported")
            .diagnostic;
        assert_eq!(error.code, "invalid-enum-value");
        assert_eq!(&invalid[error.range], "procedure-root");
    }

    #[test]
    fn rejects_unknown_duplicate_variant_fields_and_output_controls() {
        let unsupported_before_unknown =
            parse(r#"(policy :schema-version 999 :unknown true)"#).unwrap_err();
        assert_eq!(
            unsupported_before_unknown.diagnostic.code,
            "unsupported-policy-schema-version"
        );

        let unknown = parse(
            r#"(policy :id "p" :name "P" :message "M" :severity warning
                :bogus true
                :analysis (analysis :type match :selector (rql (call))))"#,
        )
        .unwrap_err();
        assert_eq!(unknown.diagnostic.code, "unknown-field");

        let duplicate = parse(
            r#"(policy :id "p" :id "q" :name "P" :message "M" :severity warning
                :analysis (analysis :type match :selector (rql (call))))"#,
        )
        .unwrap_err();
        assert_eq!(duplicate.diagnostic.code, "duplicate-field");

        let wrong_variant = parse(
            r#"(policy :id "p" :name "P" :message "M" :severity warning
                :analysis (analysis :type match :mode may :selector (rql (call))))"#,
        )
        .unwrap_err();
        assert_eq!(wrong_variant.diagnostic.code, "field-not-allowed");

        let output_control = parse(
            r#"(policy :id "p" :name "P" :message "M" :severity warning
                :analysis (analysis :type match :selector (rql (limit 1 (call)))))"#,
        )
        .unwrap_err();
        assert_eq!(
            output_control.diagnostic.code,
            "query-output-control-not-allowed"
        );
    }

    #[test]
    fn keeps_file_selector_typed_and_unresolved_without_io() {
        let parsed = parse(
            r#"(policy :id "p" :name "P" :message "M" :severity warning
                :analysis
                  (analysis :type match :selector
                    (rql-file :schema-version 1 :path "queries/eval.rql")))"#,
        )
        .unwrap();
        assert_eq!(parsed.unresolved_file_selectors.len(), 1);
        assert_eq!(
            parsed.unresolved_file_selectors[0].workspace_path.as_str(),
            "queries/eval.rql"
        );
    }

    #[test]
    fn decodes_classification_refinement_and_legal_cvss_rule() {
        let parsed = parse(
            r#"(policy
              :id "bifrost.security.network-input"
              :name "Network input"
              :message "Network input reaches a sensitive operation"
              :severity (cvss-severity :when-unscored unrated)
              :analysis
                (analysis :type match :selector (rql (call)))
              :classification
                (classification
                  :fallback
                    (classification-id :taxonomy "Bifrost" :id "NETWORK-INPUT")
                  :refinements [
                    (refinement
                      :when (analysis-type :is match)
                      :add [(classification-id :taxonomy "CWE" :id "CWE-20")])]
                  :cvss
                    (cvss
                      :version "4.0"
                      :emit when-base-complete
                      :metric-rules [
                        (metric
                          :name AV
                          :value N
                          :when (analysis-type :is match)
                          :basis policy-assertion
                          :scope vulnerable-system
                          :evidence-refs [policy:self]
                          :rationale "Input reaches the vulnerable system over the network")])))"#,
        )
        .unwrap();
        let RqlpDocument::Policy { definition } = parsed.document else {
            panic!("expected policy")
        };
        let classification = definition.classification.unwrap();
        assert_eq!(classification.refinements.len(), 1);
        assert_eq!(classification.cvss.unwrap().metric_rules.len(), 1);
    }

    #[test]
    fn rejects_policy_wide_duplicate_local_taint_ids_at_the_second_id() {
        let source = r#"(policy :id "test.duplicate" :name "Duplicate" :message "M" :severity warning
          :analysis (analysis :type taint :mode may
            :sources (endpoint-set :entries [
              (source :id shared-entry :display-name "Input" :categories [input]
                :selector (rql (call)) :bind return-value :labels [untrusted])])
            :sinks (endpoint-set :entries [
              (sink :id shared-entry :display-name "Sink" :categories [sink]
                :selector (rql (call)) :dangerous-operand matched-value
                :accepts [untrusted])])))"#;
        let error = parse(source).unwrap_err().diagnostic;
        assert_eq!(error.code, "duplicate-entry-id");
        assert_eq!(&source[error.range.clone()], "shared-entry");
        assert_eq!(error.range.start, source.rfind("shared-entry").unwrap());
    }

    #[test]
    fn validates_classification_and_precedence_references_at_exact_tokens() {
        let classification_without_fallback = taint_policy(
            r#":finding-combinations [(finding-combination :id specific
              :source (categories :all [input]) :sink (categories :all [sink])
              :message "M"
              :add-classifications [(classification-id :taxonomy "CWE" :id "CWE-20")])]"#,
        );
        let error = parse(&classification_without_fallback)
            .unwrap_err()
            .diagnostic;
        assert_eq!(error.code, "combination-classification-without-fallback");
        assert_eq!(
            &classification_without_fallback[error.range],
            r#"[(classification-id :taxonomy "CWE" :id "CWE-20")]"#
        );

        let missing_combination = r#"(policy :id "test.reference" :name "Reference" :message "M"
          :severity warning :analysis (analysis :type taint :mode may
            :sources (endpoint-set) :sinks (endpoint-set))
          :classification (classification
            :fallback (classification-id :taxonomy "test" :id "fallback")
            :refinements [(refinement
              :when (finding-combination :id missing-combination)
              :add [(classification-id :taxonomy "test" :id "specific")])]))"#;
        assert_error_token(
            missing_combination,
            "unknown-finding-combination",
            "missing-combination",
        );

        let missing_expectation = r#"(policy :id "test.expectation" :name "Expectation"
          :message "M" :severity warning
          :analysis (analysis :type typestate :mode may :subjects (subject-set)
            :uncertainty (uncertainty :escape inconclusive)
            :automaton (automaton :states [open closed error] :initial open
              :accepting-states [closed] :error-states [error]
              :events [(event :id finish :on (normal-procedure-exit :scope analysis-root))]
              :transitions [(transition :from open :on finish :to closed)]))
          :classification (classification
            :fallback (classification-id :taxonomy "test" :id "fallback")
            :refinements [(refinement
              :when (typestate-expectation :id missing-expectation)
              :add [(classification-id :taxonomy "test" :id "specific")])]))"#;
        assert_error_token(
            missing_expectation,
            "unknown-typestate-expectation",
            "missing-expectation",
        );

        let unknown_edge = taint_policy(
            r#":finding-combinations [(finding-combination :id broad
              :source (categories :all [input]) :sink (categories :all [sink])
              :message "M" :supersedes [missing-rule])]"#,
        );
        assert_error_token(&unknown_edge, "unknown-supersedes-target", "missing-rule");

        let self_edge = taint_policy(
            r#":finding-combinations [(finding-combination :id self-rule
              :source (categories :all [input]) :sink (categories :all [sink])
              :message "M" :supersedes [self-rule])]"#,
        );
        let error = parse(&self_edge).unwrap_err().diagnostic;
        assert_eq!(error.code, "self-supersedes");
        assert_eq!(&self_edge[error.range.clone()], "self-rule");
        assert_eq!(error.range.start, self_edge.rfind("self-rule").unwrap());

        let cycle = taint_policy(
            r#":finding-combinations [
              (finding-combination :id alpha :source (categories :all [input])
                :sink (categories :all [sink]) :message "A" :supersedes [beta])
              (finding-combination :id beta :source (categories :all [input])
                :sink (categories :all [sink]) :message "B" :supersedes [alpha])]"#,
        );
        let error = parse(&cycle).unwrap_err().diagnostic;
        assert_eq!(error.code, "supersedes-cycle");
        assert_eq!(&cycle[error.range.clone()], "alpha");
        assert_eq!(error.range.start, cycle.rfind("alpha").unwrap());
    }

    #[test]
    fn state_and_call_binding_errors_select_the_exact_token() {
        let unknown_state = r#"(policy :id "test.state" :name "State" :message "M" :severity warning
          :analysis (analysis :type typestate :mode may :subjects (subject-set)
            :uncertainty (uncertainty :escape inconclusive)
            :automaton (automaton :states [open closed error] :initial open
              :accepting-states [missing-state] :error-states [error]
              :events [(event :id finish :on (normal-procedure-exit :scope analysis-root))]
              :transitions [(transition :from open :on finish :to closed)])))"#;
        assert_error_token(unknown_state, "unknown-typestate-state", "missing-state");

        let invalid_binding = r#"(policy :id "test.binding" :name "Binding" :message "M" :severity warning
          :analysis (analysis :type typestate :mode may :subjects (subject-set)
            :uncertainty (uncertainty :escape inconclusive)
            :automaton (automaton :states [open closed error] :initial open
              :accepting-states [closed] :error-states [error]
              :events [(event :id finish :calls (calls :selector (rql (call))
                :subject matched-value :phase before-call))]
              :transitions [(transition :from open :on finish :to closed)])))"#;
        assert_error_token(invalid_binding, "binding-not-allowed", "matched-value");
    }

    #[test]
    fn external_model_field_ports_are_write_destinations_only() {
        // A field record is accepted as a transfer's write destination, with
        // an argument or the receiver as its base.
        let accepted = taint_policy(
            r#":external-models (endpoint-set :entries [(external-model :id store
              :selector (rql (call)) :transfers [
                (transfer :from (argument :index 0)
                  :to (field :name "payload" :of (argument :index 1))
                  :labels [secret] :effect propagate)
                (transfer :from (argument :index 0)
                  :to (field :name "payload" :of receiver)
                  :labels [secret] :effect propagate)])])"#,
        );
        assert_eq!(
            parse(&accepted)
                .expect("field write destinations parse")
                .schema_resolution()
                .version,
            1
        );
        for version in 1..=super::super::schema::POLICY_SCHEMA_VERSION {
            let pinned = accepted.replacen(
                "(policy ",
                &format!("(policy :schema-version {version} "),
                1,
            );
            assert_eq!(parse(&pinned).unwrap().schema_resolution().version, version);
        }

        // A field port is not an input port.
        let field_input = taint_policy(
            r#":external-models (endpoint-set :entries [(external-model :id store
              :selector (rql (call)) :transfers [
                (transfer :from (field :name "payload" :of (argument :index 1))
                  :to return-value :labels [secret] :effect propagate)])])"#,
        );
        let error = parse(&field_input).unwrap_err().diagnostic;
        assert_eq!(error.code, "wrong-record-kind");

        // A field base names the written object, never a call output.
        let output_base = taint_policy(
            r#":external-models (endpoint-set :entries [(external-model :id store
              :selector (rql (call)) :transfers [
                (transfer :from (argument :index 0)
                  :to (field :name "payload" :of return-value)
                  :labels [secret] :effect propagate)])])"#,
        );
        let error = parse(&output_base).unwrap_err().diagnostic;
        assert_eq!(error.code, "binding-not-allowed");

        // Field ports stay out of every other port position.
        let sanitizer_field = taint_policy(
            r#":sanitizers (endpoint-set :entries [(sanitizer :id scrub
              :selector (rql (call))
              :input (field :name "payload" :of receiver)
              :output return-value :removes [secret])])"#,
        );
        let error = parse(&sanitizer_field).unwrap_err().diagnostic;
        assert_eq!(error.code, "wrong-record-kind");
    }

    #[test]
    fn rejects_structurally_duplicate_transfers_predicates_and_metric_rules() {
        let duplicate_transfer = taint_policy(
            r#":external-models (endpoint-set :entries [(external-model :id copy
              :selector (rql (call)) :transfers [
                (transfer :from receiver :to return-value :labels [secret] :effect propagate)
                (transfer :from receiver :to return-value :labels [secret] :effect propagate)])])"#,
        );
        let error = parse(&duplicate_transfer).unwrap_err().diagnostic;
        assert_eq!(error.code, "duplicate-set-value");
        assert!(duplicate_transfer[error.range].starts_with("(transfer"));

        let duplicate_predicate = r#"(policy :id "test.predicates" :name "Predicates" :message "M" :severity warning
          :analysis (analysis :type match :selector (rql (call)))
          :classification (classification
            :fallback (classification-id :taxonomy "test" :id "fallback")
            :refinements [(refinement :when (all [
              (analysis-type :is match) (analysis-type :is match)])
              :add [(classification-id :taxonomy "test" :id "specific")])]))"#;
        let error = parse(duplicate_predicate).unwrap_err().diagnostic;
        assert_eq!(error.code, "duplicate-set-value");
        assert_eq!(
            &duplicate_predicate[error.range],
            "(analysis-type :is match)"
        );

        let metric = r#"(metric :name AV :value N :when (analysis-type :is match)
          :basis policy-assertion :scope vulnerable-system
          :evidence-refs [policy:self] :rationale "Network")"#;
        let duplicate_metrics = format!(
            r#"(policy :id "test.metrics" :name "Metrics" :message "M" :severity warning
              :analysis (analysis :type match :selector (rql (call)))
              :classification (classification
                :fallback (classification-id :taxonomy "test" :id "fallback")
                :cvss (cvss :version "4.0" :emit when-base-complete
                  :metric-rules [{metric} {metric}])))"#
        );
        let error = parse(&duplicate_metrics).unwrap_err().diagnostic;
        assert_eq!(error.code, "duplicate-set-value");
        assert!(duplicate_metrics[error.range].starts_with("(metric"));
    }

    #[test]
    fn schema_version_completion_uses_registry_versions_and_exact_partial_range() {
        let policy = r#"(policy :id "😀" :sch"#;
        let completion = rqlp_source_completion_at(policy, policy.len())
            .expect("policy schema-version completion");
        assert_eq!(&policy[completion.range], ":sch");
        assert_eq!(completion.label, ":schema-version");
        assert_eq!(completion.new_text, ":schema-version 1");

        let mid_token = "(policy :schema)";
        let cursor = mid_token.find(":schema").unwrap() + ":sch".len();
        let completion = rqlp_source_completion_at(mid_token, cursor)
            .expect("mid-token policy schema-version completion");
        assert_eq!(&mid_token[completion.range], ":schema");
        assert_eq!(completion.new_text, ":schema-version 1");

        let inline = "(policy :analysis (analysis :selector (rql ";
        let completion = rqlp_source_completion_at(inline, inline.len())
            .expect("nested RQL schema-version completion");
        assert_eq!(completion.range, inline.len()..inline.len());
        let compatible_rql_version = resolve_rql_schema_version(None).unwrap().version;
        assert_eq!(
            completion.new_text,
            format!(":schema-version {compatible_rql_version}")
        );

        let explicit = "(policy :schema-version 1 ";
        assert!(rqlp_source_completion_at(explicit, explicit.len()).is_none());

        let inside_query = "(policy :analysis (analysis :selector (rql (call ";
        assert!(rqlp_source_completion_at(inside_query, inside_query.len()).is_none());
    }

    #[test]
    fn flow_transforms_decode_as_neutral_input_to_output_carriers() {
        let source = flow_policy(
            r#":transforms (endpoint-set :entries [
                (transform :id normalize
                  :selector (rql (language java (call :callee (name "normalize"))))
                  :input (argument :index 0)
                  :output return-value)])"#,
        );
        let parsed = parse(&source).expect("the flow transform parses");
        let RqlpDocument::Policy { definition } = parsed.document() else {
            panic!("expected policy")
        };
        let PolicyAnalysis::Flow { spec } = &definition.analysis else {
            panic!("expected flow analysis")
        };
        let [transform] = spec.transforms.entries.as_slice() else {
            panic!("expected one flow transform")
        };
        assert_eq!(transform.id.as_str(), "normalize");
        assert_eq!(transform.input, PolicyPort::ArgumentIndex { index: 0 });
        assert_eq!(transform.output, PolicyPort::ReturnValue { path: None });
        assert!(transform.removes.is_empty() && transform.adds.is_empty());

        let canonical = parsed.document().to_normalized_authored_json();
        assert_eq!(canonical["analysis"]["transforms"][0]["id"], "normalize");
        assert!(
            canonical["analysis"]["transforms"][0]
                .get("removes")
                .is_none()
        );
        assert!(canonical["analysis"]["transforms"][0].get("adds").is_none());
    }
}

#[cfg(test)]
mod issue_17731_sink_only_field_ports {
    use super::{PolicySourceIdentity, parse_rqlp_source};

    #[test]
    fn field_ports_are_rejected_outside_sink_operands() {
        let base = r#"(policy :schema-version 4 :id "test.options-object" :name "Options object" :message "Input reaches file" :severity warning
  :analysis (analysis :type taint :mode may :call-modeling (call-modeling :unmodeled optimistic)
    :sources (endpoint-set :entries [(source :id input :display-name "Input" :categories [input.user]
      :selector (rql :schema-version 1 (language javascript (call :callee (name "source"))))
      :bind return-value :labels [untrusted])])
    :sinks (endpoint-set :entries [(sink :id file :display-name "File" :categories [sink.data]
      :selector (rql :schema-version 1 (call-argument :formal-index 0 (call-bindings (call-shape (language javascript (call :callee (name "x")))))))
      :dangerous-operand (field :name "file" :of (argument :index 0)) :accepts [untrusted])])))
"#;
        let source_bad = base.replace(
            ":bind return-value",
            ":bind (field :name \"file\" :of (argument :index 0))",
        );
        let parsed = parse_rqlp_source(base, PolicySourceIdentity::new("good")).unwrap();
        assert_eq!(parsed.schema_resolution().version, 4);
        let old = base.replace("(policy :schema-version 4", "(policy :schema-version 3");
        let error = parse_rqlp_source(&old, PolicySourceIdentity::new("old")).unwrap_err();
        assert_eq!(error.diagnostic.code, "field-port-schema-version");
        let inferred = base.replace("(policy :schema-version 4", "(policy");
        assert_eq!(
            parse_rqlp_source(&inferred, PolicySourceIdentity::new("inferred"))
                .unwrap()
                .schema_resolution()
                .version,
            4
        );
        assert!(parse_rqlp_source(&source_bad, PolicySourceIdentity::new("bad-source")).is_err());
        for entry in [
            ":sanitizers (endpoint-set :entries [(sanitizer :id s :selector (rql :schema-version 1 (call)) :input PORT :output (argument :index 0) :removes [untrusted])])",
            ":transforms (endpoint-set :entries [(transform :id t :selector (rql :schema-version 1 (call)) :input PORT :output (argument :index 0) :adds [untrusted])])",
            ":sanitizers (endpoint-set :entries [(sanitizer :id s :selector (rql :schema-version 1 (call)) :input (argument :index 0) :output PORT :removes [untrusted])])",
            ":transforms (endpoint-set :entries [(transform :id t :selector (rql :schema-version 1 (call)) :input (argument :index 0) :output PORT :adds [untrusted])])",
        ] {
            let doc = format!(
                "(policy :schema-version 4 :id \"test.field-other\" :name \"Other\" :message \"M\" :severity warning :analysis (analysis :type taint :mode may :sources (endpoint-set) :sinks (endpoint-set) {entry}))"
            );
            let good = doc.replace("PORT", "(argument :index 0)");
            let bad = doc.replace("PORT", "(field :name \"file\" :of (argument :index 0))");
            assert!(
                parse_rqlp_source(&good, PolicySourceIdentity::new("good")).is_ok(),
                "{good}"
            );
            assert!(
                parse_rqlp_source(&bad, PolicySourceIdentity::new("bad")).is_err(),
                "{bad}"
            );
        }
    }
}
