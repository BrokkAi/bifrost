//! Workspace-safe source loading seams for policy registries.
//!
//! This module stops at parsed documents, resolved RQL selectors, and
//! transactional endpoint-directory inputs. Catalog composition and final
//! [`LoadedPolicy`](super::LoadedPolicy) construction remain separate.

mod directory;
mod selector;

use std::fmt;
use std::path::Path;

use brokk_bifrost_analysis::analyzer::semantic::{
    WorkspaceRelativePath, WorkspaceRelativePathError,
};
use brokk_bifrost_analysis::workspace_document::{
    WorkspaceDocument, WorkspaceDocumentError, WorkspaceRoot, read_workspace_document,
};

use super::locator::{LocatorResolution, resolve_selector_locators};
use super::source::{
    MAX_RQLP_SOURCE_BYTES, ParsedRqlpDocument, PolicySourceError, PolicySourceIdentity,
    PolicySourceIdentityError, parse_rqlp_source, workspace_policy_source_identity,
};
use super::{
    LoadedEndpoint, LoadedModelError, PolicySelectorPath, PolicySelectorPathError, RqlpDocument,
};

pub(crate) use directory::{
    EndpointDirectoryError, MatchDirectoryLimitError, MatchDirectoryLimits,
    enumerate_endpoint_directory,
};
pub(crate) use selector::{
    ResolvedReferencedRql, SelectorLoadError, inline_selector_query, resolve_parsed_selector,
};

pub(crate) const MAX_POLICY_DOCUMENT_BYTES: u64 = MAX_RQLP_SOURCE_BYTES as u64;

/// One capability-read RQLP source and its parser-validated authoring model.
#[derive(Debug)]
pub(crate) struct LoadedRqlpSource {
    workspace_path: WorkspaceRelativePath,
    document: WorkspaceDocument,
    parsed: ParsedRqlpDocument,
}

impl LoadedRqlpSource {
    pub(crate) fn workspace_path(&self) -> &WorkspaceRelativePath {
        &self.workspace_path
    }

    pub(crate) fn parsed(&self) -> &ParsedRqlpDocument {
        &self.parsed
    }

    pub(crate) fn into_parts(
        self,
    ) -> (WorkspaceRelativePath, WorkspaceDocument, ParsedRqlpDocument) {
        (self.workspace_path, self.document, self.parsed)
    }
}

/// Read and parse exactly one `.rqlp` file beneath `root`.
pub(crate) fn read_rqlp_document(
    root: &WorkspaceRoot,
    relative_path: &Path,
) -> Result<LoadedRqlpSource, PolicyDocumentLoadError> {
    let (workspace_path, identity) = workspace_policy_path_and_identity(relative_path)?;
    let document = read_workspace_document(
        root,
        workspace_path.as_path(),
        &["rqlp"],
        MAX_POLICY_DOCUMENT_BYTES,
    )?;
    parse_workspace_rqlp_document_with_identity(document, workspace_path, identity)
}

/// Loaded closure of one standalone endpoint source, before any aggregate
/// dependency composition.
#[derive(Debug)]
pub(crate) struct LoadedEndpointClosure {
    endpoint: LoadedEndpoint,
    referenced_selector: Option<ResolvedReferencedRql>,
    retained_source_and_selector_bytes: usize,
}

impl LoadedEndpointClosure {
    #[cfg(test)]
    pub(crate) fn referenced_selector(&self) -> Option<&ResolvedReferencedRql> {
        self.referenced_selector.as_ref()
    }

    #[cfg(test)]
    pub(crate) const fn retained_source_and_selector_bytes(&self) -> usize {
        self.retained_source_and_selector_bytes
    }

    pub(crate) fn into_parts(self) -> (LoadedEndpoint, Option<ResolvedReferencedRql>, usize) {
        (
            self.endpoint,
            self.referenced_selector,
            self.retained_source_and_selector_bytes,
        )
    }
}

/// Close the selector of one parser-validated endpoint document.
///
/// `root` may be absent for byte registration only when the endpoint selector
/// is inline. The returned byte charge includes the original endpoint bytes
/// plus referenced RQL bytes, if any.
pub(crate) fn load_endpoint_closure(
    root: Option<&WorkspaceRoot>,
    parsed: ParsedRqlpDocument,
    source_bytes: &[u8],
    locators: LocatorResolution<'_>,
) -> Result<LoadedEndpointClosure, EndpointClosureError> {
    let source = parsed.identity().clone();
    let schema_resolution = parsed.schema_resolution();
    let mut definition = match parsed.document() {
        RqlpDocument::Endpoint { definition } => definition.as_ref().clone(),
        RqlpDocument::Policy { .. }
        | RqlpDocument::EndpointSet { .. }
        | RqlpDocument::DeclarationSelection { .. } => {
            return Err(EndpointClosureError::WrongDocumentKind);
        }
    };
    let locators = locators.endpoints();
    let pre_binding = inline_selector_query(&definition.selector).cloned();
    resolve_selector_locators(&mut definition.selector, locators)?;
    let selector_path = PolicySelectorPath::new("/endpoint/selector")?;
    let resolved = resolve_parsed_selector(
        root,
        &parsed,
        selector_path,
        &definition.selector,
        pre_binding,
        locators,
    )?;
    let referenced_bytes = resolved
        .referenced
        .as_ref()
        .map_or(0, |reference| reference.document().source().len());
    let retained_source_and_selector_bytes = source_bytes
        .len()
        .checked_add(referenced_bytes)
        .ok_or(EndpointClosureError::RetainedByteCountOverflow)?;
    let endpoint = LoadedEndpoint::try_new(
        definition,
        source,
        source_bytes,
        schema_resolution,
        resolved.selector,
    )?;
    Ok(LoadedEndpointClosure {
        endpoint,
        referenced_selector: resolved.referenced,
        retained_source_and_selector_bytes,
    })
}

fn parse_workspace_rqlp_document(
    document: WorkspaceDocument,
) -> Result<LoadedRqlpSource, PolicyDocumentLoadError> {
    let (workspace_path, identity) = workspace_policy_path_and_identity(document.relative_path())?;
    parse_workspace_rqlp_document_with_identity(document, workspace_path, identity)
}

fn workspace_policy_path_and_identity(
    relative_path: &Path,
) -> Result<(WorkspaceRelativePath, PolicySourceIdentity), PolicyDocumentLoadError> {
    let workspace_path = WorkspaceRelativePath::try_from_path(relative_path).map_err(|source| {
        PolicyDocumentLoadError::InvalidWorkspacePath {
            path: relative_path.to_path_buf(),
            source,
        }
    })?;
    let identity = workspace_policy_source_identity(&workspace_path).map_err(|source| {
        PolicyDocumentLoadError::InvalidSourceIdentity {
            identity: PolicySourceIdentity::new(workspace_path.as_str()),
            source,
        }
    })?;
    Ok((workspace_path, identity))
}

fn parse_workspace_rqlp_document_with_identity(
    document: WorkspaceDocument,
    workspace_path: WorkspaceRelativePath,
    identity: PolicySourceIdentity,
) -> Result<LoadedRqlpSource, PolicyDocumentLoadError> {
    let parsed = parse_rqlp_source(document.source(), identity.clone())
        .map_err(|source| PolicyDocumentLoadError::InvalidSource { identity, source })?;
    Ok(LoadedRqlpSource {
        workspace_path,
        document,
        parsed,
    })
}

#[derive(Debug)]
pub(crate) enum PolicyDocumentLoadError {
    Workspace(WorkspaceDocumentError),
    InvalidWorkspacePath {
        path: std::path::PathBuf,
        source: WorkspaceRelativePathError,
    },
    InvalidSourceIdentity {
        identity: PolicySourceIdentity,
        source: PolicySourceIdentityError,
    },
    InvalidSource {
        identity: PolicySourceIdentity,
        source: PolicySourceError,
    },
}

impl fmt::Display for PolicyDocumentLoadError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Workspace(error) => error.fmt(formatter),
            Self::InvalidWorkspacePath { path, source } => write!(
                formatter,
                "invalid portable workspace path `{}`: {source}",
                path.display()
            ),
            Self::InvalidSourceIdentity { source, .. } => {
                write!(formatter, "invalid policy source identity: {source}")
            }
            Self::InvalidSource { identity, source } => {
                write!(formatter, "invalid RQLP document `{identity}`: {source}")
            }
        }
    }
}

impl std::error::Error for PolicyDocumentLoadError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Workspace(error) => Some(error),
            Self::InvalidWorkspacePath { source, .. } => Some(source),
            Self::InvalidSourceIdentity { source, .. } => Some(source),
            Self::InvalidSource { source, .. } => Some(source),
        }
    }
}

impl From<WorkspaceDocumentError> for PolicyDocumentLoadError {
    fn from(error: WorkspaceDocumentError) -> Self {
        Self::Workspace(error)
    }
}

#[derive(Debug)]
pub(crate) enum EndpointClosureError {
    WrongDocumentKind,
    SelectorPath(PolicySelectorPathError),
    Selector(SelectorLoadError),
    Model(LoadedModelError),
    Source(PolicySourceError),
    RetainedByteCountOverflow,
}

impl fmt::Display for EndpointClosureError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::WrongDocumentKind => {
                formatter.write_str("endpoint registration requires an endpoint document")
            }
            Self::SelectorPath(error) => error.fmt(formatter),
            Self::Selector(error) => error.fmt(formatter),
            Self::Model(error) => error.fmt(formatter),
            Self::Source(error) => error.fmt(formatter),
            Self::RetainedByteCountOverflow => {
                formatter.write_str("endpoint retained byte count overflowed")
            }
        }
    }
}

impl std::error::Error for EndpointClosureError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::SelectorPath(error) => Some(error),
            Self::Selector(error) => Some(error),
            Self::Model(error) => Some(error),
            Self::Source(error) => Some(error),
            Self::WrongDocumentKind | Self::RetainedByteCountOverflow => None,
        }
    }
}

impl From<PolicySelectorPathError> for EndpointClosureError {
    fn from(error: PolicySelectorPathError) -> Self {
        Self::SelectorPath(error)
    }
}

impl From<SelectorLoadError> for EndpointClosureError {
    fn from(error: SelectorLoadError) -> Self {
        Self::Selector(error)
    }
}

impl From<LoadedModelError> for EndpointClosureError {
    fn from(error: LoadedModelError) -> Self {
        Self::Model(error)
    }
}

impl From<PolicySourceError> for EndpointClosureError {
    fn from(error: PolicySourceError) -> Self {
        Self::Source(error)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use tempfile::TempDir;

    fn endpoint(selector: &str) -> String {
        format!(
            "(endpoint :id \"source-a\" :name \"Source A\" :display-name \"Source A\" :role source :categories [test] :selector {selector} :binding matched-value :supersedes [])"
        )
    }

    #[test]
    fn closes_file_endpoint_and_charges_referenced_bytes() {
        let temp = TempDir::new().unwrap();
        fs::create_dir(temp.path().join("queries")).unwrap();
        let query = "(rql :schema-version 1 (name \"A\"))";
        fs::write(temp.path().join("queries/a.rql"), query).unwrap();
        let source = endpoint("(rql-file :schema-version 1 :path \"queries/a.rql\")");
        let parsed = parse_rqlp_source(
            &source,
            PolicySourceIdentity::new("policies/endpoint-a.rqlp"),
        )
        .unwrap();
        let root = WorkspaceRoot::open(temp.path()).unwrap();

        let loaded = load_endpoint_closure(
            Some(&root),
            parsed,
            source.as_bytes(),
            LocatorResolution::Required,
        )
        .unwrap();

        let reference = loaded.referenced_selector().unwrap();
        assert_eq!(reference.wrapper_authored_schema_version(), Some(1));
        assert_eq!(reference.document_authored_schema_version(), Some(1));
        assert_eq!(
            loaded.retained_source_and_selector_bytes(),
            source.len() + query.len()
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#17997: unpinned referenced access left policy schema metadata stale"
    )]
    fn referenced_resolved_value_access_checks_explicit_policy_pin() {
        let temp = TempDir::new().unwrap();
        fs::create_dir(temp.path().join("queries")).unwrap();
        fs::write(temp.path().join("queries/a.rql"), "(resolved-value :resolves-to target :proof exact :access read (language python (decorator)))").unwrap();
        let root = WorkspaceRoot::open(temp.path()).unwrap();
        let source = endpoint("(rql-file :path \"queries/a.rql\")");
        for version in [None, Some(4), Some(5)] {
            let text = match version {
                Some(version) => source.replacen(
                    "(endpoint ",
                    &format!("(endpoint :schema-version {version} "),
                    1,
                ),
                None => source.clone(),
            };
            let parsed =
                parse_rqlp_source(&text, PolicySourceIdentity::new("policies/endpoint.rqlp"))
                    .unwrap();
            let result = load_endpoint_closure(
                Some(&root),
                parsed,
                text.as_bytes(),
                LocatorResolution::Deferred,
            );
            if version != Some(5) {
                assert!(
                    result
                        .unwrap_err()
                        .to_string()
                        .contains("set :schema-version 5")
                );
            } else {
                let loaded = result.unwrap();
                assert_eq!(loaded.endpoint.schema_resolution().version, 5);
            }
        }

        for version in [None, Some(4), Some(5)] {
            let pin = version
                .map(|v| format!(" :schema-version {v}"))
                .unwrap_or_default();
            let text = format!(
                r#"(policy{pin} :id "test.file" :name "File" :message "m" :severity warning :analysis (analysis :type match :selector (rql-file :path "queries/a.rql")))"#
            );
            let mut registry = crate::PolicyRegistry::new_for_workspace(
                temp.path().to_path_buf(),
                std::sync::Arc::new(crate::TaintCatalogRegistry::new_without_workspace(
                    Default::default(),
                )),
                Default::default(),
            )
            .unwrap();
            let result = registry.register_policy_bytes_deferred(
                PolicySourceIdentity::new("policy.rqlp"),
                text.as_bytes(),
            );
            if version != Some(5) {
                assert!(
                    result
                        .unwrap_err()
                        .to_string()
                        .contains("set :schema-version 5")
                );
            } else {
                assert_eq!(result.unwrap().schema_resolution().version, 5);
            }
        }
    }

    #[test]
    fn endpoint_closure_rejects_policy_document() {
        let source = r#"(policy
          :id "policy-a"
          :name "Policy A"
          :message "Message"
          :severity warning
          :analysis (analysis :type match :selector (rql (name "A"))))"#;
        let parsed =
            parse_rqlp_source(source, PolicySourceIdentity::new("embedded:policy-a")).unwrap();

        assert!(matches!(
            load_endpoint_closure(None, parsed, source.as_bytes(), LocatorResolution::Required),
            Err(EndpointClosureError::WrongDocumentKind)
        ));
    }
}
