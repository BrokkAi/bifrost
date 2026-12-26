//! Resolution of policy `rql-file` selectors through a workspace capability.

use std::fmt;
use std::ops::Range;
use std::path::Path;

use crate::locator::LocatorResolution;
use crate::{
    LoadedModelError, PolicySelector, PolicySelectorPath, ResolvedPolicySelector, SelectorOrigin,
};
use brokk_bifrost_analysis::schema_version::{SchemaVersionOrigin, SchemaVersionResolution};
use brokk_bifrost_analysis::workspace_document::{
    WorkspaceDocument, WorkspaceDocumentError, WorkspaceRoot, read_workspace_document,
};
use brokk_bifrost_rql_api::query::CodeQuery;
use brokk_bifrost_rql_api::query::schema::resolve_rql_schema_version;
use brokk_bifrost_rql_api::query::sexp::{
    code_query_from_expr_with_scope, validate_policy_selector_expr, validate_policy_selector_plan,
};
use brokk_bifrost_rql_api::sexp::{Expr, parse_sexp};

use super::super::source::{
    ParsedRqlpDocument, PolicySourceDiagnostic, PolicySourceError, PolicySourceIdentity,
    PolicySourceIdentityError, PolicySourceRelatedDiagnostic, UnresolvedPolicySelectorReference,
    required_policy_schema_for_selector, source_error as policy_source_error,
    workspace_policy_source_identity,
};

const MAX_REFERENCED_RQL_BYTES: u64 = 64 * 1024;

/// A referenced query together with both authored pins and its effective version.
#[derive(Debug)]
pub(crate) struct ResolvedReferencedRql {
    document: WorkspaceDocument,
    source_identity: PolicySourceIdentity,
    wrapper_authored_schema_version: Option<u32>,
    document_authored_schema_version: Option<u32>,
    schema_resolution: SchemaVersionResolution,
    query: CodeQuery,
}

impl ResolvedReferencedRql {
    pub(crate) fn document(&self) -> &WorkspaceDocument {
        &self.document
    }

    #[cfg(test)]
    pub(crate) const fn wrapper_authored_schema_version(&self) -> Option<u32> {
        self.wrapper_authored_schema_version
    }

    #[cfg(test)]
    pub(crate) const fn document_authored_schema_version(&self) -> Option<u32> {
        self.document_authored_schema_version
    }

    #[cfg(test)]
    pub(crate) const fn schema_resolution(&self) -> SchemaVersionResolution {
        self.schema_resolution
    }
}

/// One resolved selector plus optional file-source provenance retained for the
/// registry's accounting and resolution manifest.
#[derive(Debug)]
pub(crate) struct ResolvedSelectorLoad {
    pub(crate) selector: ResolvedPolicySelector,
    pub(crate) referenced: Option<ResolvedReferencedRql>,
}

/// The query of an inline selector. Callers clone it before they bind the
/// selector's locators in place.
pub(crate) fn inline_selector_query(selector: &PolicySelector) -> Option<&CodeQuery> {
    match selector {
        PolicySelector::Inline { query, .. } => Some(query),
        PolicySelector::File { .. } | PolicySelector::DeclarationSelection(_) => None,
    }
}

/// Resolve a selector from one already parsed policy/endpoint document.
///
/// An inline `selector` arrives with its locators bound, so the caller supplies
/// its `pre_binding` query. `None` means no endpoint identity reads the inline
/// selector. A file selector is bound here and captures its own.
pub(crate) fn resolve_parsed_selector(
    root: Option<&WorkspaceRoot>,
    parsed: &ParsedRqlpDocument,
    selector_path: PolicySelectorPath,
    selector: &PolicySelector,
    pre_binding: Option<CodeQuery>,
    locators: LocatorResolution<'_>,
) -> Result<ResolvedSelectorLoad, SelectorLoadError> {
    match selector {
        PolicySelector::Inline {
            schema,
            query,
            resolved_locators,
        } => {
            let selector = ResolvedPolicySelector::try_new_with_pre_binding(
                selector_path,
                *schema,
                query.clone(),
                pre_binding.unwrap_or_else(|| query.clone()),
                SelectorOrigin::Document {
                    source: parsed.identity().clone(),
                },
                resolved_locators.clone(),
            )?;
            Ok(ResolvedSelectorLoad {
                selector,
                referenced: None,
            })
        }
        PolicySelector::File {
            authored_schema_version,
            path,
            ..
        } => {
            let reference = parsed
                .unresolved_file_selectors()
                .iter()
                .find(|reference| {
                    reference.path == selector_path.as_str()
                        && reference.authored_schema_version == *authored_schema_version
                        && reference.workspace_path == *path
                })
                .ok_or_else(|| SelectorLoadError::MissingReference {
                    path: selector_path.clone(),
                })?;
            let root = root.ok_or_else(|| SelectorLoadError::WorkspaceRequired {
                path: selector_path.clone(),
            })?;
            let mut referenced = resolve_referenced_rql(root, parsed.identity(), reference)?;
            let policy_schema = parsed.schema_resolution();
            let required_schema = required_policy_schema_for_selector(&referenced.query);
            if required_schema > 1
                && (policy_schema.origin != SchemaVersionOrigin::Explicit
                    || policy_schema.version < required_schema)
            {
                let (code, feature) =
                    super::super::source::selector_schema_feature(required_schema);
                return Err(policy_source_error(
                    code,
                    reference.range.clone(),
                    format!("referenced {feature} requires an explicit policy schema pin; set :schema-version {required_schema} or newer"),
                ).into());
            }
            let pre_binding_query = referenced.query.clone();
            let mut resolved_locators = Vec::new();
            super::super::locator::resolve_query_locators(
                &mut referenced.query,
                &mut resolved_locators,
                locators,
            )?;
            let selector = ResolvedPolicySelector::try_new_with_pre_binding(
                selector_path,
                referenced.schema_resolution,
                referenced.query.clone(),
                pre_binding_query,
                SelectorOrigin::ReferencedFile {
                    reference: path.clone(),
                    source: referenced.source_identity.clone(),
                    wrapper_authored_schema_version: referenced.wrapper_authored_schema_version,
                    document_authored_schema_version: referenced.document_authored_schema_version,
                    analysis_authored_schema_version: reference
                        .context
                        .schema_version
                        .as_ref()
                        .map(|(version, _)| *version),
                },
                resolved_locators,
            )?;
            Ok(ResolvedSelectorLoad {
                selector,
                referenced: Some(referenced),
            })
        }
        PolicySelector::DeclarationSelection(reference) => {
            unreachable!(
                "the registry resolves declaration-selection imports itself, not `{}`",
                reference.path
            )
        }
    }
}

/// Read and decode one referenced `.rql` document.
///
/// The source is either the existing raw query form or exactly the explicit
/// envelope `(rql :schema-version N QUERY)`. The document pin determines
/// provenance whenever present, including when an equal wrapper pin agrees.
pub(crate) fn resolve_referenced_rql(
    root: &WorkspaceRoot,
    referrer: &PolicySourceIdentity,
    reference: &UnresolvedPolicySelectorReference,
) -> Result<ResolvedReferencedRql, ReferencedRqlError> {
    let source_identity =
        workspace_policy_source_identity(&reference.workspace_path).map_err(|source| {
            ReferencedRqlError::InvalidSourceIdentity {
                referrer: referrer.clone(),
                reference_range: reference.range.clone(),
                source,
            }
        })?;
    let document = read_workspace_document(
        root,
        Path::new(reference.workspace_path.as_str()),
        &["rql"],
        MAX_REFERENCED_RQL_BYTES,
    )
    .map_err(|source| ReferencedRqlError::Workspace {
        referrer: referrer.clone(),
        reference_range: reference.range.clone(),
        source,
    })?;
    let parsed = parse_sexp(document.source()).map_err(|error| {
        source_error(
            "invalid-referenced-rql-s-expression",
            source_identity.clone(),
            error.range,
            error.message,
            referrer,
            &reference.range,
        )
    })?;
    if let Some(error) = parsed.incomplete {
        return Err(source_error(
            "incomplete-referenced-rql",
            source_identity,
            error.range,
            error.message,
            referrer,
            &reference.range,
        ));
    }
    let expr = parsed.expr.ok_or_else(|| {
        source_error(
            "missing-referenced-rql-query",
            source_identity.clone(),
            document.source().len()..document.source().len(),
            "expected one RQL query expression",
            referrer,
            &reference.range,
        )
    })?;
    let decoded = decode_referenced_rql_document(&expr).map_err(|error| {
        source_error(
            error.code,
            source_identity.clone(),
            error.range,
            error.message,
            referrer,
            &reference.range,
        )
    })?;

    if let (Some((analysis_version, analysis_range)), Some(document_version)) = (
        reference.context.schema_version.as_ref(),
        decoded.authored_schema_version,
    ) && *analysis_version != document_version
    {
        return Err(source_error(
            "conflicting-rql-schema-version",
            source_identity,
            decoded
                .schema_version_range
                .unwrap_or_else(|| expr.range.clone()),
            format!(
                "analysis pins RQL schema version {analysis_version}, but referenced document pins {document_version}"
            ),
            referrer,
            analysis_range,
        ));
    }

    if let (Some(wrapper), Some(document_version)) = (
        reference.authored_schema_version,
        decoded.authored_schema_version,
    ) && wrapper != document_version
    {
        return Err(source_error(
            "conflicting-rql-schema-version",
            source_identity,
            decoded
                .schema_version_range
                .unwrap_or_else(|| expr.range.clone()),
            format!(
                "rql-file wrapper pins schema version {wrapper}, but referenced document pins {document_version}"
            ),
            referrer,
            &reference.range,
        ));
    }

    let mut schema_resolution = match (
        reference.authored_schema_version.or_else(|| {
            reference
                .context
                .schema_version
                .as_ref()
                .map(|(version, _)| *version)
        }),
        decoded.authored_schema_version,
    ) {
        (_, Some(version)) => resolve_rql_schema_version(Some(version)).map_err(|error| {
            source_error(
                "unsupported-rql-schema-version",
                source_identity.clone(),
                decoded
                    .schema_version_range
                    .clone()
                    .unwrap_or_else(|| expr.range.clone()),
                error.to_string(),
                referrer,
                &reference.range,
            )
        })?,
        (Some(version), None) => resolve_rql_schema_version(Some(version)).map_err(|error| {
            source_error(
                "unsupported-rql-schema-version",
                source_identity.clone(),
                expr.range.clone(),
                error.to_string(),
                referrer,
                &reference.range,
            )
        })?,
        (None, None) => resolve_rql_schema_version(None)
            .expect("the compiled-in RQL schema lineage has an implicit head"),
    };
    if decoded.authored_schema_version.is_some() {
        schema_resolution.origin = SchemaVersionOrigin::ReferencedDocumentExplicit;
    }

    validate_policy_selector_expr(decoded.query).map_err(|error| {
        source_error(
            "query-output-control-not-allowed",
            source_identity.clone(),
            error.range,
            error.message,
            referrer,
            &reference.range,
        )
    })?;
    let query = code_query_from_expr_with_scope(
        decoded.query,
        schema_resolution,
        &reference.context.languages,
        &reference.context.where_globs,
    )
    .map_err(|error| {
        let message = error.to_string();
        let shared_field = if error.origin
            == brokk_bifrost_rql_api::query::sexp::QueryExprErrorOrigin::SharedScope
        {
            if error.path == "languages"
                || error.path.ends_with(".languages")
                || error.path.starts_with("languages[")
            {
                Some(&reference.context.languages)
            } else {
                Some(&reference.context.where_globs)
            }
        } else {
            None
        };
        let mut error = source_error(
            "invalid-referenced-rql",
            source_identity.clone(),
            error.range,
            message,
            referrer,
            &reference.range,
        );
        if let ReferencedRqlError::Source { diagnostic, .. } = &mut error
            && let Some(field) = shared_field
            && let (Some(first), Some(last)) = (field.first(), field.last())
        {
            diagnostic.related.push(PolicySourceRelatedDiagnostic {
                source: referrer.clone(),
                range: first.range.start..last.range.end,
                message: "analysis-wide RQL selector constraint".to_string(),
            });
        }
        error
    })?;

    validate_policy_selector_plan(&query, decoded.query).map_err(|error| {
        source_error(
            "join-not-supported-in-policy",
            source_identity.clone(),
            error.range,
            error.message,
            referrer,
            &reference.range,
        )
    })?;

    Ok(ResolvedReferencedRql {
        document,
        source_identity,
        wrapper_authored_schema_version: reference.authored_schema_version,
        document_authored_schema_version: decoded.authored_schema_version,
        schema_resolution,
        query,
    })
}

struct DecodedReferencedRql<'a> {
    authored_schema_version: Option<u32>,
    schema_version_range: Option<Range<usize>>,
    query: &'a Expr,
}

fn decode_referenced_rql_document(
    expr: &Expr,
) -> Result<DecodedReferencedRql<'_>, ReferencedDocumentShapeError> {
    let Some(items) = expr.as_list() else {
        return Ok(DecodedReferencedRql {
            authored_schema_version: None,
            schema_version_range: None,
            query: expr,
        });
    };
    if items.first().and_then(Expr::as_symbol) != Some("rql") {
        return Ok(DecodedReferencedRql {
            authored_schema_version: None,
            schema_version_range: None,
            query: expr,
        });
    }
    if items.len() != 4 || items.get(1).and_then(Expr::as_symbol) != Some(":schema-version") {
        return Err(ReferencedDocumentShapeError {
            code: "invalid-rql-document-envelope",
            range: expr.range.clone(),
            message: "RQL document envelope must be exactly `(rql :schema-version N QUERY)`"
                .to_string(),
        });
    }
    let version_expr = &items[2];
    let version = version_expr
        .as_number()
        .and_then(|value| u32::try_from(value).ok())
        .ok_or_else(|| ReferencedDocumentShapeError {
            code: "invalid-rql-document-schema-version",
            range: version_expr.range.clone(),
            message: "RQL document schema version must be an unsigned 32-bit integer".to_string(),
        })?;
    Ok(DecodedReferencedRql {
        authored_schema_version: Some(version),
        schema_version_range: Some(version_expr.range.clone()),
        query: &items[3],
    })
}

struct ReferencedDocumentShapeError {
    code: &'static str,
    range: Range<usize>,
    message: String,
}

fn source_error(
    code: &'static str,
    source: PolicySourceIdentity,
    range: Range<usize>,
    message: impl Into<String>,
    referrer: &PolicySourceIdentity,
    reference_range: &Range<usize>,
) -> ReferencedRqlError {
    let mut diagnostic = policy_source_error(code, range, message).diagnostic;
    diagnostic.related.push(PolicySourceRelatedDiagnostic {
        source: referrer.clone(),
        range: reference_range.clone(),
        message: "referenced by this rql-file selector".to_string(),
    });
    ReferencedRqlError::Source { source, diagnostic }
}

#[derive(Debug)]
pub(crate) enum ReferencedRqlError {
    Workspace {
        referrer: PolicySourceIdentity,
        reference_range: Range<usize>,
        source: WorkspaceDocumentError,
    },
    InvalidSourceIdentity {
        referrer: PolicySourceIdentity,
        reference_range: Range<usize>,
        source: PolicySourceIdentityError,
    },
    Source {
        source: PolicySourceIdentity,
        diagnostic: PolicySourceDiagnostic,
    },
}

impl fmt::Display for ReferencedRqlError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Workspace {
                referrer,
                reference_range,
                source,
            } => write!(
                formatter,
                "failed to load RQL referenced by `{referrer}` at bytes {}..{}: {source}",
                reference_range.start, reference_range.end
            ),
            Self::InvalidSourceIdentity {
                referrer,
                reference_range,
                source,
            } => write!(
                formatter,
                "invalid RQL source identity referenced by `{referrer}` at bytes {}..{}: {source}",
                reference_range.start, reference_range.end
            ),
            Self::Source { source, diagnostic } => {
                write!(
                    formatter,
                    "invalid referenced RQL `{source}`: {}",
                    diagnostic.message
                )
            }
        }
    }
}

impl std::error::Error for ReferencedRqlError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Workspace { source, .. } => Some(source),
            Self::InvalidSourceIdentity { source, .. } => Some(source),
            Self::Source { .. } => None,
        }
    }
}

#[derive(Debug)]
pub(crate) enum SelectorLoadError {
    MissingReference { path: PolicySelectorPath },
    WorkspaceRequired { path: PolicySelectorPath },
    Referenced(ReferencedRqlError),
    Policy(PolicySourceError),
    Model(LoadedModelError),
}

impl fmt::Display for SelectorLoadError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingReference { path } => {
                write!(
                    formatter,
                    "parsed source is missing file-selector provenance for {path}"
                )
            }
            Self::WorkspaceRequired { path } => {
                write!(formatter, "selector {path} requires a workspace root")
            }
            Self::Referenced(error) => error.fmt(formatter),
            Self::Policy(error) => error.fmt(formatter),
            Self::Model(error) => error.fmt(formatter),
        }
    }
}

impl std::error::Error for SelectorLoadError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Referenced(error) => Some(error),
            Self::Policy(error) => Some(error),
            Self::Model(error) => Some(error),
            Self::MissingReference { .. } | Self::WorkspaceRequired { .. } => None,
        }
    }
}

impl From<ReferencedRqlError> for SelectorLoadError {
    fn from(error: ReferencedRqlError) -> Self {
        Self::Referenced(error)
    }
}

impl From<LoadedModelError> for SelectorLoadError {
    fn from(error: LoadedModelError) -> Self {
        Self::Model(error)
    }
}

impl From<PolicySourceError> for SelectorLoadError {
    fn from(error: PolicySourceError) -> Self {
        Self::Policy(error)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use brokk_bifrost_analysis::analyzer::semantic::WorkspaceRelativePath;
    use std::fs;
    use tempfile::TempDir;

    fn reference(wrapper: Option<u32>) -> UnresolvedPolicySelectorReference {
        UnresolvedPolicySelectorReference {
            path: "/analysis/selector".to_string(),
            authored_schema_version: wrapper,
            workspace_path: WorkspaceRelativePath::new("queries/query.rql").unwrap(),
            range: 12..42,
            context: Default::default(),
        }
    }

    fn resolve(
        source: &str,
        wrapper: Option<u32>,
    ) -> Result<ResolvedReferencedRql, ReferencedRqlError> {
        let temp = TempDir::new().unwrap();
        fs::create_dir(temp.path().join("queries")).unwrap();
        fs::write(temp.path().join("queries/query.rql"), source).unwrap();
        let root = WorkspaceRoot::open(temp.path()).unwrap();
        resolve_referenced_rql(
            &root,
            &PolicySourceIdentity::new("policies/root.rqlp"),
            &reference(wrapper),
        )
    }

    #[test]
    fn resolves_all_wrapper_document_version_precedence_cases() {
        let neither = resolve("(name \"A\")", None).unwrap();
        assert_eq!(neither.wrapper_authored_schema_version(), None);
        assert_eq!(neither.document_authored_schema_version(), None);
        assert_eq!(
            neither.schema_resolution(),
            resolve_rql_schema_version(None).unwrap()
        );

        let wrapper = resolve("(name \"A\")", Some(1)).unwrap();
        assert_eq!(wrapper.wrapper_authored_schema_version(), Some(1));
        assert_eq!(wrapper.document_authored_schema_version(), None);
        assert_eq!(
            wrapper.schema_resolution().origin,
            SchemaVersionOrigin::Explicit
        );

        let document = resolve("(rql :schema-version 1 (name \"A\"))", None).unwrap();
        assert_eq!(document.wrapper_authored_schema_version(), None);
        assert_eq!(document.document_authored_schema_version(), Some(1));
        assert_eq!(
            document.schema_resolution().origin,
            SchemaVersionOrigin::ReferencedDocumentExplicit
        );

        let agreeing = resolve("(rql :schema-version 1 (name \"A\"))", Some(1)).unwrap();
        assert_eq!(agreeing.wrapper_authored_schema_version(), Some(1));
        assert_eq!(agreeing.document_authored_schema_version(), Some(1));
        assert_eq!(
            agreeing.schema_resolution().origin,
            SchemaVersionOrigin::ReferencedDocumentExplicit
        );
    }

    #[test]
    fn referenced_policy_selector_distinguishes_keyword_join_from_join_operator() {
        resolve("(call :kwargs [(join (identifier))])", None).unwrap();
        let source = "(join :kind inner :on (id id) :left (enclosing-decl (function)) :right (enclosing-decl (function)))";
        let error = resolve(source, None).unwrap_err();
        let ReferencedRqlError::Source { diagnostic, .. } = error else {
            panic!("expected source diagnostic");
        };
        assert_eq!(diagnostic.code, "join-not-supported-in-policy");
        assert_eq!(&source[diagnostic.range], "join");
    }

    #[test]
    fn conflict_precedes_unsupported_document_version() {
        let error = resolve("(rql :schema-version 3 (name \"A\"))", Some(1)).unwrap_err();
        let ReferencedRqlError::Source { diagnostic, .. } = error else {
            panic!("expected source diagnostic");
        };
        assert_eq!(diagnostic.code, "conflicting-rql-schema-version");
        assert_eq!(diagnostic.range, 21..22);
        assert_eq!(diagnostic.related[0].source.as_str(), "policies/root.rqlp");
        assert_eq!(diagnostic.related[0].range, 12..42);
    }

    #[test]
    fn analysis_pin_is_inherited_and_conflicts_point_to_both_documents() {
        let temp = TempDir::new().unwrap();
        fs::create_dir(temp.path().join("queries")).unwrap();
        let path = temp.path().join("queries/query.rql");
        fs::write(&path, "(name \"A\")").unwrap();
        let root = WorkspaceRoot::open(temp.path()).unwrap();
        let identity = PolicySourceIdentity::new("policies/root.rqlp");
        let mut reference = reference(None);
        reference.context.schema_version = Some((1, 101..102));
        let inherited = resolve_referenced_rql(&root, &identity, &reference).unwrap();
        assert_eq!(inherited.schema_resolution().version, 1);
        assert_eq!(
            inherited.schema_resolution().origin,
            SchemaVersionOrigin::Explicit
        );
        assert_eq!(inherited.wrapper_authored_schema_version(), None);
        fs::write(&path, "(rql :schema-version 3 (name \"A\"))").unwrap();
        let error = resolve_referenced_rql(&root, &identity, &reference).unwrap_err();
        let ReferencedRqlError::Source { source, diagnostic } = error else {
            panic!("expected source diagnostic");
        };
        assert_eq!(source.as_str(), "queries/query.rql");
        assert_eq!(diagnostic.code, "conflicting-rql-schema-version");
        assert_eq!(diagnostic.range, 21..22);
        assert_eq!(diagnostic.related[0].source, identity);
        assert_eq!(diagnostic.related[0].range, 101..102);
    }

    #[test]
    fn source_identity_is_bounded_before_referenced_rql_io() {
        let temp = TempDir::new().unwrap();
        let root = WorkspaceRoot::open(temp.path()).unwrap();
        let reference = UnresolvedPolicySelectorReference {
            path: "/analysis/selector".to_string(),
            authored_schema_version: None,
            workspace_path: WorkspaceRelativePath::new(format!(
                "queries/{}.rql",
                "a".repeat(1_024)
            ))
            .unwrap(),
            range: 12..42,
            context: Default::default(),
        };

        let error = resolve_referenced_rql(
            &root,
            &PolicySourceIdentity::new("policies/root.rqlp"),
            &reference,
        )
        .unwrap_err();

        assert!(matches!(
            error,
            ReferencedRqlError::InvalidSourceIdentity {
                source: PolicySourceIdentityError::TooLong,
                ..
            }
        ));
    }

    #[test]
    fn rejects_non_exact_envelope_and_policy_output_controls() {
        let envelope = resolve("(rql (name \"A\"))", None).unwrap_err();
        let ReferencedRqlError::Source { diagnostic, .. } = envelope else {
            panic!("expected source diagnostic");
        };
        assert_eq!(diagnostic.code, "invalid-rql-document-envelope");

        let output_control = resolve("(limit 1 (name \"A\"))", None).unwrap_err();
        let ReferencedRqlError::Source { diagnostic, .. } = output_control else {
            panic!("expected source diagnostic");
        };
        assert_eq!(diagnostic.code, "query-output-control-not-allowed");
        assert_eq!(diagnostic.range, 1..6);
    }
}

#[cfg(test)]
mod row_path_schema_tests {
    use super::*;
    use crate::loading::load_endpoint_closure;
    use crate::source::parse_rqlp_source;

    #[test]
    #[brokk_bifrost_test_macros::hardwon("#21011: referenced file ownership requires schema seven")]
    fn referenced_file_target_ownership_checks_policy_pin() {
        let temp = tempfile::TempDir::new().unwrap();
        std::fs::write(
            temp.path().join("query.rql"),
            "(file-target-ownership-of (file-of (language python (call))))",
        )
        .unwrap();
        let root = WorkspaceRoot::open(temp.path()).unwrap();
        for version in 1..=7 {
            let text = format!(
                r#"(endpoint :schema-version {version} :id "source-a" :name "A" :display-name "A" :role source :categories [test] :selector (rql-file :path "query.rql") :binding matched-value :supersedes [])"#
            );
            let parsed =
                parse_rqlp_source(&text, PolicySourceIdentity::new("endpoint.rqlp")).unwrap();
            let result = load_endpoint_closure(
                Some(&root),
                parsed,
                text.as_bytes(),
                LocatorResolution::Deferred,
            );
            if version < 7 {
                assert!(
                    result
                        .unwrap_err()
                        .to_string()
                        .contains("file target ownership")
                );
            } else {
                assert_eq!(result.unwrap().endpoint.schema_resolution().version, 7);
            }
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon("#21011: referenced code row path requires schema six")]
    fn referenced_code_row_path_checks_policy_pin() {
        let temp = tempfile::TempDir::new().unwrap();
        std::fs::write(
            temp.path().join("query.rql"),
            r#"(filter :where ((path eq "app.py")) (language python (call)))"#,
        )
        .unwrap();
        let root = WorkspaceRoot::open(temp.path()).unwrap();
        for version in [5, 6] {
            let text = format!(
                r#"(endpoint :schema-version {version} :id "source-a" :name "A" :display-name "A" :role source :categories [test] :selector (rql-file :path "query.rql") :binding matched-value :supersedes [])"#
            );
            let parsed =
                parse_rqlp_source(&text, PolicySourceIdentity::new("endpoint.rqlp")).unwrap();
            let result = load_endpoint_closure(
                Some(&root),
                parsed,
                text.as_bytes(),
                LocatorResolution::Deferred,
            );
            if version == 5 {
                assert!(result.unwrap_err().to_string().contains("code-row path"));
            } else {
                assert_eq!(result.unwrap().endpoint.schema_resolution().version, 6);
            }
        }
    }
}
