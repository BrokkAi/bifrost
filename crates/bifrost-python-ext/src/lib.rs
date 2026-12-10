use brokk_bifrost::{
    Language, SearchToolsService, SearchToolsServiceError, SearchToolsServiceErrorCode,
    mcp_common::McpRenderOptions,
    mcp_registry::resolve_server_spec_for_render_options,
    scoped_project::{ScopedProjectOptions, create_scoped_service_with_options},
    searchtools_render::RenderOptions,
};
use pyo3::exceptions::{PyBlockingIOError, PyRuntimeError, PyValueError};
use pyo3::prelude::*;
use pyo3::types::PyDict;
use std::collections::BTreeSet;
use std::path::PathBuf;

#[pyclass(name = "SearchToolsNativeSession")]
pub struct SearchToolsNativeSession {
    inner: SearchToolsService,
}

#[pymethods]
impl SearchToolsNativeSession {
    #[new]
    #[pyo3(signature = (root, manual=false, sources=None, revision=None, without_project_build=false))]
    fn new(
        py: Python<'_>,
        root: &str,
        manual: bool,
        sources: Option<Vec<String>>,
        revision: Option<String>,
        without_project_build: bool,
    ) -> PyResult<Self> {
        brokk_bifrost::install_bifrost_semantic_model_packs().map_err(PyRuntimeError::new_err)?;
        if without_project_build && sources.is_none() {
            return Err(PyValueError::new_err(
                "without_project_build requires sources",
            ));
        }
        if sources.is_some() && manual {
            return Err(PyValueError::new_err(
                "manual=True cannot be combined with sources; scoped sessions are already manual",
            ));
        }
        if revision.is_some() && sources.is_none() {
            return Err(PyValueError::new_err(
                "revision requires sources for a scoped session",
            ));
        }
        let root = PathBuf::from(root);
        let service = py
            .detach(move || {
                if let Some(sources) = sources {
                    create_scoped_service_with_options(
                        root,
                        &sources,
                        revision.as_deref(),
                        // The Python embedding has no host approval inventory.
                        ScopedProjectOptions {
                            without_project_build,
                            ..ScopedProjectOptions::default()
                        },
                    )
                } else if manual {
                    SearchToolsService::new_manual_persisted(root)
                } else {
                    SearchToolsService::new_for_python(root)
                }
            })
            .map_err(PyRuntimeError::new_err)?;
        Ok(Self { inner: service })
    }

    fn call_tool_json(&self, py: Python<'_>, name: &str, arguments_json: &str) -> PyResult<String> {
        let name = name.to_owned();
        let arguments_json = arguments_json.to_owned();
        detach_tool_call(py, || self.inner.call_tool_json(&name, &arguments_json))
    }

    fn call_tool_payload_json(
        &self,
        py: Python<'_>,
        name: &str,
        arguments_json: &str,
        render_line_numbers: bool,
    ) -> PyResult<String> {
        let name = name.to_owned();
        let arguments_json = arguments_json.to_owned();
        detach_tool_call(py, || {
            self.inner.call_tool_payload_json(
                &name,
                &arguments_json,
                RenderOptions {
                    render_line_numbers,
                },
            )
        })
    }

    fn close(&self) -> PyResult<()> {
        self.inner.close().map_err(service_error_to_py)
    }

    /// Force a git-reachability GC of the unified cache and block until done.
    /// Detaches from the Python interpreter while waiting; not for the retrieval path.
    fn gc(&self, py: Python<'_>) -> PyResult<()> {
        py.detach(|| self.inner.request_cache_gc())
            .map_err(service_error_to_py)
    }

    /// Report the deferred versions observed by the latest background pass.
    /// Estimated bytes are payload only, excluding SQLite index, page and WAL overhead.
    fn cache_gc_report<'py>(&self, py: Python<'py>) -> PyResult<Option<Bound<'py, PyDict>>> {
        let Some(report) = py
            .detach(|| self.inner.cache_gc_report())
            .map_err(service_error_to_py)?
        else {
            return Ok(None);
        };
        let result = PyDict::new(py);
        result.set_item("complete", report.completed)?;
        result.set_item("deferred_versions", report.deferred.versions)?;
        result.set_item("deferred_logical_rows", report.deferred.logical_rows)?;
        result.set_item("deferred_estimated_bytes", report.deferred.estimated_bytes)?;
        Ok(Some(result))
    }
}

fn detach_tool_call(
    py: Python<'_>,
    call: impl FnOnce() -> Result<String, SearchToolsServiceError> + Send,
) -> PyResult<String> {
    py.detach(call).map_err(service_error_to_py)
}

fn service_error_to_py(err: SearchToolsServiceError) -> PyErr {
    match err.code {
        SearchToolsServiceErrorCode::InvalidParams
        | SearchToolsServiceErrorCode::StaleWorkspaceGeneration { .. } => {
            PyValueError::new_err(err.message)
        }
        SearchToolsServiceErrorCode::CacheGcBusy => PyBlockingIOError::new_err(err.message),
        SearchToolsServiceErrorCode::UnknownTool
        | SearchToolsServiceErrorCode::WorkspaceUnavailable
        | SearchToolsServiceErrorCode::SnapshotInstallRefused
        | SearchToolsServiceErrorCode::DeadlineExceeded
        | SearchToolsServiceErrorCode::Internal => PyRuntimeError::new_err(err.message),
    }
}

#[pyfunction]
#[pyo3(signature = (toolset="core", render_line_numbers=true))]
fn tool_descriptors_json(toolset: &str, render_line_numbers: bool) -> PyResult<String> {
    let spec = resolve_server_spec_for_render_options(
        toolset,
        McpRenderOptions {
            render_line_numbers,
        },
    )
    .map_err(PyValueError::new_err)?;
    serde_json::to_string(&spec.tool_descriptors)
        .map_err(|err| PyRuntimeError::new_err(err.to_string()))
}

/// The complete `query_code` vocabulary this build can emit, as JSON.
///
/// Every list comes from the producing registry itself, not from a copy: the
/// row domains are the one declaration site behind `result_type`, and the
/// three diagnostic vocabularies publish their own labels. A client mirrors
/// these lists, so reading them live is what makes a missing client member a
/// failing test instead of a `ValueError` in a user's call (#2898).
#[pyfunction]
fn code_query_variant_inventory_json() -> PyResult<String> {
    let result_types = brokk_bifrost::rql::search::ALL_DETAILED_CODE_QUERY_DOMAINS
        .iter()
        .map(|domain| domain.label())
        // A pair has a query-local recursive shape rather than a native
        // detailed-domain entry, but is still a public result variant.
        .chain(std::iter::once("pair"))
        .collect::<Vec<_>>();
    let inventory = serde_json::json!({
        "result_types": result_types,
        "diagnostic_codes": brokk_bifrost::rql::CodeQueryDiagnosticCode::LABELS,
        "diagnostic_impacts": brokk_bifrost::rql::CodeQueryDiagnosticImpact::LABELS,
        "completion_kinds": brokk_bifrost::rql::CodeQueryCompletion::KIND_LABELS,
    });
    serde_json::to_string(&inventory).map_err(|err| PyRuntimeError::new_err(err.to_string()))
}

/// Every file extension (including reference-only siblings, e.g. TS/JS's `.vue`/`.svelte`) for the
/// language(s) present among `paths`, derived from bifrost's own [`Language`] table rather than a
/// caller-maintained copy of it. Pure and does not open a workspace: a caller can scope a
/// [`SearchToolsNativeSession`]'s `sources` to a diff's own language(s) before paying the cost of
/// indexing anything -- e.g. skip a large unrelated frontend when a diff only touches backend code.
#[pyfunction]
fn extensions_for_paths(paths: Vec<String>) -> Vec<String> {
    let mut extensions = BTreeSet::new();
    for path in &paths {
        let Some(extension) = std::path::Path::new(path)
            .extension()
            .and_then(|value| value.to_str())
        else {
            continue;
        };
        let language = Language::from_extension(extension);
        if language == Language::None {
            continue;
        }
        extensions.extend(language.extensions().iter().copied());
        extensions.extend(language.reference_only_sibling_extensions().iter().copied());
    }
    extensions.into_iter().map(String::from).collect()
}

#[pymodule]
fn _native(module: &Bound<'_, PyModule>) -> PyResult<()> {
    brokk_bifrost::ensure_global_rayon_pool();
    module.add_class::<SearchToolsNativeSession>()?;
    module.add_function(wrap_pyfunction!(tool_descriptors_json, module)?)?;
    module.add_function(wrap_pyfunction!(code_query_variant_inventory_json, module)?)?;
    module.add_function(wrap_pyfunction!(extensions_for_paths, module)?)?;
    Ok(())
}
