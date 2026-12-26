use crate::{
    SearchToolsService, SearchToolsServiceError, SearchToolsServiceErrorCode, ToolOutput,
    searchtools_render::RenderOptions,
};
use brokk_bifrost_analysis::analyzer::common::serialized_json_len;
use brokk_bifrost_tools::searchtools::{SkimFile, SkimFilesResult};
use brokk_bifrost_tools::searchtools_render::RenderText;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::ffi::OsStr;
use std::path::{Component, Path, PathBuf};
use std::time::{Duration, Instant};

use crate::path_normalization::NormalizePath;
pub(crate) use brokk_bifrost_analysis::path_utils::contains_glob_syntax;

pub(crate) fn is_windows_namespace_spelling(raw: &str) -> bool {
    if !cfg!(windows) && !raw.contains('\\') {
        return false;
    }
    let path = raw.replace('\\', "/");
    path.starts_with("//") || path.starts_with("/??/")
}

/// Refuse Windows network and device namespaces unless the spelling is inside
/// a separately approved UNC root. This check performs no filesystem I/O.
pub(crate) fn admit_windows_path(raw: &str, root: &Path) -> Result<(), String> {
    if !cfg!(windows) && !raw.contains('\\') {
        return Ok(());
    }
    let path = raw.replace('\\', "/");
    if path.starts_with("/??/") || path.starts_with("//./") {
        return Err(absolute_path_outside_workspace_error(raw, root));
    }
    if path.starts_with("//?/") && !path.starts_with("//?/UNC/") {
        let tail = &path[4..];
        if tail.as_bytes().get(1) != Some(&b':')
            || !tail.as_bytes()[0].is_ascii_alphabetic()
            || tail.as_bytes().get(2) != Some(&b'/')
        {
            return Err(absolute_path_outside_workspace_error(raw, root));
        }
    }
    #[cfg(windows)]
    if let Some(Component::Prefix(prefix)) = Path::new(&raw.replace('/', "\\")).components().next()
    {
        use std::path::Prefix;
        match prefix.kind() {
            Prefix::Disk(_)
            | Prefix::VerbatimDisk(_)
            | Prefix::UNC(_, _)
            | Prefix::VerbatimUNC(_, _) => {}
            Prefix::DeviceNS(_) | Prefix::Verbatim(_) => {
                return Err(absolute_path_outside_workspace_error(raw, root));
            }
        }
    }
    fn unc_parts(path: &str) -> Option<Vec<&str>> {
        let path = path.strip_prefix("//?/UNC/").unwrap_or(path);
        let path = path.strip_prefix("//").unwrap_or(path);
        let parts: Vec<_> = path.split('/').filter(|part| !part.is_empty()).collect();
        (parts.len() >= 2).then_some(parts)
    }

    let dangerous = path.starts_with("//");
    if !dangerous {
        return Ok(());
    }
    let refused = || absolute_path_outside_workspace_error(raw, root);
    if path.starts_with("//?/") && !path.starts_with("//?/UNC/") {
        return Ok(()); // Verbatim local disk.
    }
    let Some(root) = root.to_str() else {
        return Err(refused());
    };
    let root = root.replace('\\', "/");
    if !(root.starts_with("//?/UNC/") || (root.starts_with("//") && !root.starts_with("//?/"))) {
        return Err(refused());
    }
    let Some(root_parts) = unc_parts(&root) else {
        return Err(refused());
    };
    let Some(path_parts) = unc_parts(&path) else {
        return Err(refused());
    };
    if root_parts
        .iter()
        .any(|part| *part == ".." || *part == "." || contains_glob_syntax(part))
        || path_parts.iter().any(|part| *part == ".." || *part == ".")
        || !path_parts.starts_with(&root_parts)
    {
        return Err(refused());
    }
    Ok(())
}

#[cfg(test)]
thread_local! {
    pub(crate) static FAIL_PATH_PROBE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

pub(crate) fn before_path_probe() {
    #[cfg(test)]
    FAIL_PATH_PROBE.with(|fail| assert!(!fail.get(), "filesystem probe reached"));
}

pub(crate) fn is_unc_spelling(raw: &str) -> bool {
    if !is_windows_namespace_spelling(raw) {
        return false;
    }
    let raw = raw.replace('\\', "/");
    raw.starts_with("//?/UNC/")
        || (raw.starts_with("//") && !raw.starts_with("//?/") && !raw.starts_with("//./"))
}

pub(crate) fn absolute_path_outside_workspace_error(raw: &str, workspace_root: &Path) -> String {
    format!(
        "absolute path is outside active workspace: {} (workspace: {})",
        raw,
        workspace_root.display()
    )
}

#[cfg(test)]
mod windows_path_admission_tests {
    use super::*;
    use brokk_bifrost_test_macros::hardwon;

    #[test]
    #[hardwon("#18292: UNC and device paths must be checked before filesystem probes")]
    fn refuses_unapproved_network_paths() {
        let local = Path::new("C:/workspace");
        for path in [
            r"\\attacker\share\a",
            r"\\?\UNC\attacker\share\a",
            r"\\.\UNC\attacker\share",
            r"\??\UNC\attacker\share",
            r"\/attacker\share",
            r"\\?\GLOBALROOT\Device\Mup\a",
        ] {
            assert!(admit_windows_path(path, local).is_err(), "{path}");
        }
        let root = Path::new(r"\\server\share\repo");
        for path in [r"\\server\share\repo\a", r"\\?\UNC\server\share\repo\a"] {
            assert!(admit_windows_path(path, root).is_ok(), "{path}");
        }
        for path in [
            r"\\server\share\repo-other\a",
            r"\\server\share\repo\..\outside",
            r"\\SERVER\share\repo\a",
        ] {
            assert!(admit_windows_path(path, root).is_err(), "{path}");
        }
    }

    #[test]
    #[hardwon("#18292: unapproved UNC arguments must not trigger filesystem probes")]
    fn tool_arguments_refuse_before_probe() {
        FAIL_PATH_PROBE.with(|fail| fail.set(true));
        let root = Path::new("C:/workspace");
        let literal = crate::tool_arguments::normalize_tool_arguments(
            "get_file_contents",
            json!({"file_paths": [r"\\attacker\share\a"]}),
            root,
        );
        let revision = crate::tool_arguments::normalize_tool_arguments(
            "get_file_contents",
            json!({"file_paths": [r"HEAD:\\attacker\share\a"]}),
            root,
        );
        let glob = canonical_relative_glob(r"\\attacker\share\*.rs", root);
        assert!(literal.is_err());
        assert!(revision.is_err());
        assert!(matches!(glob, Some(Err(_))));
        let approved = std::panic::catch_unwind(|| {
            canonical_relative_glob(
                r"\\server\share\repo\*.rs",
                Path::new(r"\\server\share\repo"),
            )
        });
        FAIL_PATH_PROBE.with(|fail| fail.set(false));
        assert!(
            approved.is_err(),
            "approved path must reach the filesystem seam"
        );
    }

    #[cfg(windows)]
    #[test]
    #[hardwon("#18292: forward slash UNC and device spellings require admission on Windows")]
    fn forward_slash_windows_namespaces_are_refused() {
        let root = Path::new(r"C:\workspace");
        for path in [
            "//attacker/share/*.rs",
            "//?/UNC/attacker/share/a",
            "//./UNC/attacker/share",
        ] {
            assert!(admit_windows_path(path, root).is_err(), "{path}");
        }
    }

    #[cfg(unix)]
    #[test]
    #[hardwon("#18292: repeated Unix root separators remain local workspace paths")]
    fn repeated_unix_root_separators_remain_local() {
        let temp = tempfile::tempdir_in("/tmp").unwrap();
        let file = temp.path().join("file.rs");
        std::fs::write(&file, "fn local() {}\n").unwrap();
        for extra in ["/", "//"] {
            let raw = format!("{extra}{}", file.display());
            let normalized = crate::tool_arguments::normalize_tool_arguments(
                "get_file_contents",
                json!({"file_paths": [raw]}),
                Path::new("/tmp"),
            )
            .unwrap();
            let expected = file.strip_prefix("/tmp").unwrap().to_string_lossy();
            assert_eq!(normalized["file_paths"][0], expected.as_ref());
        }
    }
}

pub(crate) fn strip_workspace_root<'a>(
    absolute_path: &'a str,
    workspace_root: &str,
) -> Option<&'a str> {
    let root = workspace_root.trim_end_matches('/');
    if absolute_path == root {
        return Some("");
    }
    absolute_path.strip_prefix(&format!("{root}/"))
}

/// The workspace-relative slash spelling of the absolute glob `raw`, judged by
/// canonical paths, or `None` when the glob's literal prefix does not exist.
///
/// The components before the first one with glob syntax are canonicalized and
/// compared with the canonical root, as a literal absolute path is. Comparing
/// the raw text instead rejects a glob inside the workspace whenever the caller
/// spells the root differently from its canonical form: a Windows 8.3 short
/// name or a drive path against the verbatim `\\?\` root (#8802), or a
/// symlinked temporary directory.
pub(crate) fn canonical_relative_glob(
    raw: &str,
    workspace_root: &Path,
) -> Option<Result<String, String>> {
    if let Err(error) = admit_windows_path(raw, workspace_root) {
        return Some(Err(error));
    }
    before_path_probe();
    // Inside a verbatim `\\?\` path `/` is not a separator, so a slash glob
    // appended to the canonical root (`\\?\C:\root/src/**/*.java`) would
    // parse as one component naming the whole tail. Re-spell the prefix in its
    // ordinary form, where both separators split.
    let mut components = Path::new(raw).components();
    let raw_path = match components.next() {
        Some(Component::Prefix(prefix)) if prefix.kind().is_verbatim() => {
            let mut ordinary = PathBuf::from(prefix.as_os_str()).normalize();
            ordinary.push(components.as_path());
            ordinary
        }
        _ => PathBuf::from(raw),
    };
    let mut prefix = PathBuf::new();
    let mut pattern = Vec::new();
    for component in raw_path.components() {
        let part = component.as_os_str().to_string_lossy();
        // A verbatim `\\?\` prefix is not glob syntax.
        let is_glob = matches!(component, Component::Normal(_)) && contains_glob_syntax(&part);
        if pattern.is_empty() && !is_glob {
            prefix.push(component);
        } else {
            pattern.push(part.into_owned());
        }
    }
    let canonical_prefix = prefix.canonicalize().ok()?;
    let canonical_root = workspace_root
        .canonicalize()
        .unwrap_or_else(|_| workspace_root.to_path_buf());
    let Ok(relative) = canonical_prefix.strip_prefix(&canonical_root) else {
        return Some(Err(absolute_path_outside_workspace_error(
            raw,
            workspace_root,
        )));
    };
    let parts: Vec<String> = relative
        .components()
        .map(|component| component.as_os_str().to_string_lossy().into_owned())
        .chain(pattern)
        .collect();
    Some(Ok(parts.join("/")))
}

const GET_SUMMARIES_RESPONSE_BUDGET_BYTES: usize = 4_096;
pub const MCP_ANALYZER_REQUEST_BUDGET_SECS_ENV: &str = "BIFROST_MCP_REQUEST_BUDGET_SECS";
/// The budget every interactive request gets when no operator configured one.
///
/// Without it a request that waits out cold initialization (#3279: a
/// `search_symbols` call sat in its workspace-readiness wait past two minutes
/// with no result and no cancellation state) or a slow scan runs unbounded,
/// which is indistinguishable from a hung server. Sixty seconds matches the
/// budget the interactive-latency benchmarks measure against
/// ([`BENCHMARK_MCP_REQUEST_BUDGET_SECS`]), so the default and the measured
/// contract agree.
pub(crate) const DEFAULT_INTERACTIVE_REQUEST_BUDGET: Duration = Duration::from_secs(60);
/// The budget a synchronous `run_policy` gets when no operator configured one.
///
/// Policy evaluation is the one tool whose cost scales with the whole corpus
/// times the policy count, and #3279 left it unbounded so an interactive timer
/// would not cut a batch run short. #3351 is what that costs a real client: a
/// diff-scoped correctness check against the self repository outlived the
/// client's own 300-second tool deadline and came back with no report, no
/// findings and no completion state, and a subsequent full-pack request did the
/// same. Four minutes leaves a minute of margin under that observed deadline.
/// A client that genuinely needs the batch window asks for an MCP Task, whose
/// ten-minute TTL `run_policy` already qualifies for and which no fallback
/// budget touches.
pub(crate) const DEFAULT_POLICY_REQUEST_BUDGET: Duration = Duration::from_secs(240);
/// How long before its request deadline a policy run stops its analyzer.
///
/// A budget expiry has two possible answers: the host's typed budget error, or
/// the canonical policy report the analyzer builds when it observes the
/// deadline itself. The analyzer is synchronous and cooperative while the
/// host's timer is exact, so without a head start the timer usually wins and
/// the completion state the report carries -- status, terminal stage,
/// completed and pending policy ids, stage timings -- is lost. Reserving this
/// much of the budget for that unwinding lets the canonical report arrive
/// inside the tool deadline. The host's timer remains the backstop for work
/// that cannot stop in time, such as a base-revision build parked on a lock.
pub(crate) const POLICY_REPORT_GRACE: Duration = Duration::from_secs(5);
#[doc(hidden)]
pub const BENCHMARK_MCP_REQUEST_BUDGET_SECS: u64 = 60;
pub(crate) const AGENTS_GUIDANCE_URI: &str = "bifrost://agent-guidance/agents.md";
pub(crate) const AGENTS_GUIDANCE_MIME_TYPE: &str = "text/markdown";
pub(crate) const CODEX_MCP_CLIENT_NAME: &str = "codex-mcp-client";
pub(crate) const CODEX_SANDBOX_STATE_META_CAPABILITY: &str = "codex/sandbox-state-meta";
pub(crate) const AGENTS_GUIDANCE_TEXT: &str =
    include_str!("../resources/agent-guidance/bifrost-agents.md");
/// The resource that carries the `query_code` step reference. The wire tool
/// and `steps` descriptions name it instead of repeating the reference.
pub(crate) const QUERY_STEP_REFERENCE_URI: &str = "bifrost://query-code/steps";

#[doc(hidden)]
pub const BENCHMARK_PROFILE_BOUNDARY_METHOD: &str = "bifrost/benchmark-profile-boundary";
#[doc(hidden)]
pub const BENCHMARK_PROFILE_BOUNDARY_MARKER: &str =
    "\n\u{1e}bifrost-benchmark-profile-boundary\u{1e}\n";
#[doc(hidden)]
pub const MCP_FILE_WATCHER_ENV: &str = "BIFROST_MCP_FILE_WATCHER";

pub const MCP_DISCOVERY_TEXT_MAX_CHARS: usize = 2_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct McpRenderOptions {
    pub render_line_numbers: bool,
}

impl Default for McpRenderOptions {
    fn default() -> Self {
        Self {
            render_line_numbers: RenderOptions::default().render_line_numbers,
        }
    }
}

#[derive(Debug, Clone)]
pub struct McpServerSpec {
    pub instructions: String,
    pub tool_names: HashSet<String>,
    pub tool_descriptors: Vec<Value>,
    pub(crate) workspace_readiness: HashMap<String, WorkspaceReadinessRequirement>,
}

/// Checks `BIFROST_MCP_REQUEST_BUDGET_SECS` once at server startup, so a bad
/// value exits 1 before the first request. [`RequestBudget::resolve`] reads the
/// value again per request and relies on this check having passed.
pub(crate) fn validate_mcp_analyzer_request_budget_env() -> Result<(), String> {
    mcp_analyzer_request_budget().map(|_| ())
}

fn mcp_analyzer_request_budget() -> Result<Option<Duration>, String> {
    mcp_analyzer_request_budget_secs(std::env::var(MCP_ANALYZER_REQUEST_BUDGET_SECS_ENV).ok())
        .map(|seconds| seconds.map(Duration::from_secs))
}

/// The budget that bounds one accepted request, and the instant it expires.
///
/// The two travel together because every diagnostic about an expired request
/// has to name the budget that actually applied. Resolving them separately is
/// what produced #3396: the deadline honored the fallback ladder (#3279) while
/// the admission timeout re-read only the configured knob, so a timeout the
/// ladder itself created panicked the server as if no budget had applied.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct RequestBudget {
    budget: Duration,
    deadline: Instant,
}

impl RequestBudget {
    /// The bound on a request accepted at `accepted_at`: the operator's
    /// configured `BIFROST_MCP_REQUEST_BUDGET_SECS`, or the fallback rung for
    /// the tool and workspace state. `None` means the request is unbounded.
    pub(crate) fn resolve(tool_name: &str, accepted_at: Instant) -> Option<Self> {
        // Validated at startup, so a value that fails to parse here cannot occur.
        let configured = mcp_analyzer_request_budget()
            .expect("BIFROST_MCP_REQUEST_BUDGET_SECS was validated at server startup");
        Self::with_configured(configured, tool_name, accepted_at)
    }

    /// [`Self::resolve`] with the configured knob supplied by the caller, so
    /// the ladder itself is testable without touching the process environment.
    pub(crate) fn with_configured(
        configured_budget: Option<Duration>,
        tool_name: &str,
        accepted_at: Instant,
    ) -> Option<Self> {
        configured_budget
            .or_else(|| fallback_request_budget(tool_name))
            .map(|budget| Self {
                budget,
                deadline: accepted_at + budget,
            })
    }

    /// The budget for diagnostics: the value a timeout names, never a second
    /// reading of the configured knob.
    pub(crate) fn budget(&self) -> Duration {
        self.budget
    }

    /// The instant the request expires, shared by the readiness wait, the
    /// admission wait, and the execution timer.
    pub(crate) fn deadline(&self) -> Instant {
        self.deadline
    }
}

/// The budget a request falls back to when no operator configured one.
///
/// The ladder, and why each rung is where it is:
///
/// * A configured `BIFROST_MCP_REQUEST_BUDGET_SECS` always wins, for every
///   tool, so operators and benchmarks keep one knob.
/// * `run_policy` gets [`DEFAULT_POLICY_REQUEST_BUDGET`]: a synchronous policy
///   run is the one batch-shaped call, and #3351 showed that leaving it
///   unbounded loses the whole call to the client's own deadline. The MCP Task
///   path keeps the ten-minute TTL for callers that want the full window.
/// * The serial workspace-mutating tools get no fallback. Their work is
///   already serialized by the workspace lock, and cutting a mutation
///   mid-flight on a timer nobody asked for trades a rare slow call for a
///   broken one.
/// * All other analyzer calls get the normal interactive execution budget.
///   Initial workspace preparation returns not-ready before admission.
pub(crate) fn fallback_request_budget(tool_name: &str) -> Option<Duration> {
    if tool_name == "run_policy" {
        return Some(DEFAULT_POLICY_REQUEST_BUDGET);
    }
    if serial_tool_request(tool_name) {
        return None;
    }
    Some(DEFAULT_INTERACTIVE_REQUEST_BUDGET)
}

/// The instant a request asks its analyzer to stop.
///
/// Every tool stops at its request deadline. A synchronous `run_policy` stops
/// [`POLICY_REPORT_GRACE`] earlier so the canonical deadline report it can
/// produce is ready before the host's own timer fires; the timer still answers
/// with the typed budget error when the work cannot stop in time. The reserve
/// is capped at a quarter of the request's own budget, so a deliberately short
/// operator budget still spends most of its window on real work instead of on
/// an immediate cancellation.
pub(crate) fn analyzer_stop_deadline(
    tool_name: &str,
    accepted_at: Instant,
    deadline: Instant,
) -> Instant {
    if tool_name != "run_policy" {
        return deadline;
    }
    deadline_before_grace(accepted_at, deadline)
}

pub(crate) fn usage_scan_soft_deadline(
    tool_name: &str,
    accepted_at: Instant,
    deadline: Instant,
) -> Option<Instant> {
    matches!(
        tool_name,
        "scan_usages_by_location" | "scan_usages_by_reference"
    )
    .then(|| deadline_before_grace(accepted_at, deadline))
}

fn deadline_before_grace(accepted_at: Instant, deadline: Instant) -> Instant {
    let remaining = deadline.saturating_duration_since(accepted_at);
    let grace = POLICY_REPORT_GRACE.min(remaining / 4);
    deadline.checked_sub(grace).unwrap_or(deadline)
}

fn mcp_analyzer_request_budget_secs(value: Option<String>) -> Result<Option<u64>, String> {
    let Some(value) = value else {
        return Ok(None);
    };
    // A run that asked for a budget must never silently proceed without one:
    // an eval measuring latency against a typo'd budget measures nothing.
    let seconds = value.parse::<u64>().map_err(|_| {
        format!("{MCP_ANALYZER_REQUEST_BUDGET_SECS_ENV} must be a positive integer, got {value:?}")
    })?;
    if seconds == 0 {
        return Err(format!(
            "{MCP_ANALYZER_REQUEST_BUDGET_SECS_ENV} must be a positive integer, got 0"
        ));
    }
    Ok(Some(seconds))
}

pub(crate) fn request_correlation_id(id: &Value) -> String {
    let encoded = serde_json::to_string(id).expect("JSON-RPC request IDs always serialize");
    format!(
        "sha256:{}",
        brokk_bifrost_core::analyzer::canonical_hash::lower_hex_string(
            &Sha256::digest(encoded.as_bytes()).into()
        )
    )
}

pub fn build_server_spec_with_hidden(
    instructions: impl Into<String>,
    mut tool_descriptors: Vec<Value>,
    hidden_tool_names: Vec<String>,
) -> Result<McpServerSpec, String> {
    let instructions = instructions.into();
    let instruction_chars = instructions.chars().count();
    if instruction_chars > MCP_DISCOVERY_TEXT_MAX_CHARS {
        return Err(format!(
            "MCP server instructions contain {instruction_chars} characters; maximum is {MCP_DISCOVERY_TEXT_MAX_CHARS}"
        ));
    }
    let mut tool_names = HashSet::with_capacity(tool_descriptors.len());
    let mut workspace_readiness = HashMap::with_capacity(tool_descriptors.len());
    for descriptor in &mut tool_descriptors {
        let Some(name) = descriptor
            .get("name")
            .and_then(Value::as_str)
            .map(str::to_string)
        else {
            return Err("tool descriptor missing string name".to_string());
        };
        workspace_readiness.insert(
            name.clone(),
            crate::mcp_common::workspace_readiness(descriptor),
        );
        descriptor
            .as_object_mut()
            .expect("tool descriptor is an object")
            .remove(WORKSPACE_READINESS_MARKER);
        let Some(description) = descriptor.get("description").and_then(Value::as_str) else {
            return Err(format!(
                "tool descriptor `{name}` missing string description"
            ));
        };
        let description_chars = description.chars().count();
        if description_chars > MCP_DISCOVERY_TEXT_MAX_CHARS {
            return Err(format!(
                "tool descriptor `{name}` description contains {description_chars} characters; maximum is {MCP_DISCOVERY_TEXT_MAX_CHARS}"
            ));
        }
        // The single point where a generated output schema reaches a
        // descriptor. Every consumer of a server spec -- the MCP host, the CLI
        // `--tool-help`, the Python module -- goes through here, and the
        // descriptors themselves stay hand-written JSON.
        if let Some(output_schema) = crate::output_schemas::output_schema_for(&name) {
            let previous = descriptor
                .as_object_mut()
                .expect("a descriptor with a string name is a JSON object")
                .insert("outputSchema".to_string(), output_schema);
            assert!(
                previous.is_none(),
                "tool descriptor `{name}` already declares an outputSchema"
            );
        }
        tool_names.insert(name);
    }
    tool_names.extend(hidden_tool_names);

    Ok(McpServerSpec {
        instructions,
        tool_names,
        tool_descriptors,
        workspace_readiness,
    })
}

pub(crate) fn file_watching_enabled(value: Option<&OsStr>) -> Result<bool, String> {
    match value {
        None => Ok(true),
        Some(value) if value == "on" => Ok(true),
        Some(value) if value == "off" => Ok(false),
        Some(value) => Err(format!(
            "{MCP_FILE_WATCHER_ENV} must be `on` or `off`, not `{}`",
            value.to_string_lossy()
        )),
    }
}

pub(crate) fn serial_tool_request(tool_name: &str) -> bool {
    matches!(
        tool_name,
        "activate_workspace"
            | "refresh"
            | "update_paths"
            | "update_to_revision"
            | "get_active_workspace"
    )
}

pub(crate) fn client_root_to_path(root: &str) -> Result<PathBuf, String> {
    let native_path = PathBuf::from(root);
    if native_path.is_absolute() {
        return Ok(native_path);
    }

    file_uri_to_path(root)
}

pub(crate) fn file_uri_to_path(uri: &str) -> Result<PathBuf, String> {
    let parsed =
        url::Url::parse(uri).map_err(|error| format!("invalid root URI `{uri}`: {error}"))?;
    if parsed.scheme() != "file" {
        return Err(format!(
            "unsupported root URI scheme `{}`; expected file",
            parsed.scheme()
        ));
    }
    parsed
        .to_file_path()
        .map_err(|()| format!("root URI is not a local filesystem path: {uri}"))
        .and_then(|path| {
            if path.is_absolute() {
                Ok(path)
            } else {
                Err(format!("root URI is not absolute: {uri}"))
            }
        })
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn attach_run_policy_correlation(
    output: ToolOutput,
    request_correlation_id: Option<&str>,
) -> ToolOutput {
    let Some(request_correlation_id) = request_correlation_id else {
        return output;
    };
    match output {
        ToolOutput::Structured {
            mut structured,
            rendered_text,
        } => {
            structured
                .as_object_mut()
                .expect("run_policy structured output must be an object")
                .insert(
                    "request_correlation_id".to_string(),
                    Value::String(request_correlation_id.to_string()),
                );
            ToolOutput::Structured {
                structured,
                rendered_text,
            }
        }
        output => {
            debug_assert!(false, "run_policy output must be structured");
            output
        }
    }
}

pub(crate) fn attach_run_policy_correlation_result(
    mut output: rmcp::model::CallToolResult,
    request_correlation_id: Option<&str>,
) -> rmcp::model::CallToolResult {
    let Some(request_correlation_id) = request_correlation_id else {
        return output;
    };
    if let Some(structured) = output.structured_content.as_mut()
        && let Some(object) = structured.as_object_mut()
    {
        object.insert(
            "request_correlation_id".to_string(),
            Value::String(request_correlation_id.to_string()),
        );
    }
    output
}

pub(crate) const UNBOUND_WORKSPACE_MESSAGE: &str = "Bifrost is not bound to a workspace. The MCP client must provide an approved filesystem root via roots/list or Codex sandbox-state metadata, or the server must be started with --root <path>.";

pub(crate) fn fit_get_summaries_output_to_budget(
    service: &SearchToolsService,
    output: ToolOutput,
    render_options: RenderOptions,
) -> Result<ToolOutput, SearchToolsServiceError> {
    let ToolOutput::Structured {
        mut structured,
        rendered_text: base_rendered_text,
    } = output
    else {
        return Ok(output);
    };

    if let Some(object) = structured.as_object_mut() {
        object
            .entry("degraded".to_string())
            .or_insert_with(|| json!(false));
        object
            .entry("degradation".to_string())
            .or_insert(Value::Null);
    }

    let original_bytes = serialized_json_len(&structured);
    let summaries_len = structured
        .get("summaries")
        .and_then(Value::as_array)
        .map(|items| items.len())
        .unwrap_or(0);
    if original_bytes <= GET_SUMMARIES_RESPONSE_BUDGET_BYTES {
        return Ok(ToolOutput::Structured {
            structured,
            rendered_text: base_rendered_text,
        });
    }

    if summaries_len == 0 {
        mark_listing_budget_degradation(&mut structured, original_bytes);
        let budgeted = shrink_get_summaries_value_to_budget(structured);
        let rendered_text =
            render_budgeted_get_summaries_text(&budgeted, None, render_options.render_line_numbers);
        return Ok(ToolOutput::Structured {
            structured: budgeted,
            rendered_text: Some(rendered_text),
        });
    }

    let (budgeted, rendered_text) =
        degrade_get_summaries_value(service, structured, original_bytes, render_options)?;
    Ok(ToolOutput::Structured {
        structured: budgeted,
        rendered_text: Some(rendered_text),
    })
}

fn degrade_get_summaries_value(
    service: &SearchToolsService,
    mut structured: Value,
    original_bytes: usize,
    render_options: RenderOptions,
) -> Result<(Value, String), SearchToolsServiceError> {
    let mut compact_text = None;
    if let Some((compact_structured, rendered)) = compact_symbols_from_summaries(&structured) {
        compact_text = Some(rendered);
        structured =
            compact_only_get_summaries_value(structured, compact_structured, original_bytes);
    } else {
        let compact_paths = summary_paths_for_compaction(&structured);
        if !compact_paths.is_empty() {
            let compact_output = service.call_tool_output(
                "list_symbols",
                json!({ "file_patterns": compact_paths }),
                render_options,
            )?;
            compact_text = rendered_text_for_output(&compact_output);
            let ToolOutput::Structured {
                structured: compact_structured,
                ..
            } = compact_output
            else {
                return Err(SearchToolsServiceError {
                    code: SearchToolsServiceErrorCode::Internal,
                    message: "list_symbols returned non-structured output during MCP budgeting"
                        .to_string(),
                    workspace_incomplete: None,
                    retryable_stale_generation: false,
                    query_path_normalization: false,
                    refills_on_retry: false,
                });
            };
            compact_text =
                compact_text.map(|text| strip_compact_completion_footer(text, &compact_structured));
            // The rerun read can be incomplete although the summaries were
            // complete; the degraded result must say so at the top level.
            fold_fallback_completion(&mut structured, &compact_structured);
            structured =
                compact_only_get_summaries_value(structured, compact_structured, original_bytes);
        }
    }

    let structured = shrink_get_summaries_value_to_budget(structured);
    let text = render_budgeted_get_summaries_text(
        &structured,
        compact_text,
        render_options.render_line_numbers,
    );
    Ok((structured, text))
}

/// Fold the completion of the `list_symbols` fallback that replaces oversized
/// summaries into the result's own: complete only when both are, the first
/// reason wins (as in `fold_read_completion`), and a fallback that does not say
/// `complete: true` fails closed (#12929).
fn fold_fallback_completion(structured: &mut Value, fallback: &Value) {
    if fallback.get("complete").and_then(Value::as_bool) == Some(true) {
        return;
    }
    let Some(object) = structured.as_object_mut() else {
        return;
    };
    object.insert("complete".to_string(), json!(false));
    let has_reason = object
        .get("incomplete_reason")
        .is_some_and(|reason| !reason.is_null());
    if !has_reason && let Some(reason) = fallback.get("incomplete_reason") {
        object.insert("incomplete_reason".to_string(), reason.clone());
    }
}

fn mark_listing_budget_degradation(structured: &mut Value, original_bytes: usize) {
    let Some(object) = structured.as_object_mut() else {
        return;
    };
    object.insert("degraded".to_string(), json!(true));
    object.insert(
        "degradation".to_string(),
        json!({
            "reason": "response_budget_exceeded",
            "requested_format": "container_listing",
            "returned_format": "truncated_container_listing",
            "budget_bytes": GET_SUMMARIES_RESPONSE_BUDGET_BYTES,
            "original_bytes": original_bytes,
            "message": "The container listing exceeded the response budget and was truncated. Re-call get_summaries with a narrower directory or package target."
        }),
    );
}

fn summary_paths_for_compaction(structured: &Value) -> Vec<String> {
    structured
        .get("summaries")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|summary| {
            let label = summary.get("label")?.as_str()?;
            let path = summary.get("path")?.as_str()?;
            (label == path).then(|| path.to_string())
        })
        .collect()
}

fn compact_only_get_summaries_value(
    mut structured: Value,
    mut compact_structured: Value,
    original_bytes: usize,
) -> Value {
    compact_structured["complete"] = json!(
        structured
            .get("complete")
            .and_then(Value::as_bool)
            .unwrap_or(false)
    );
    if let Some(object) = compact_structured.as_object_mut() {
        object.remove("incomplete_reason");
        if let Some(reason) = structured.get("incomplete_reason") {
            object.insert("incomplete_reason".to_string(), reason.clone());
        }
    }
    if let Some(object) = structured.as_object_mut() {
        object.insert("summaries".to_string(), json!([]));
        object.insert("compact_symbols".to_string(), compact_structured);
        object.insert("degraded".to_string(), json!(true));
        object.insert(
            "degradation".to_string(),
            json!({
                "reason": "response_budget_exceeded",
                "requested_format": "summaries",
                "returned_format": "compact_symbols",
                "budget_bytes": GET_SUMMARIES_RESPONSE_BUDGET_BYTES,
                "original_bytes": original_bytes,
                "message": "Full summaries exceeded the response budget; returned compact declaration outlines. Re-call get_summaries with narrower targets or get_symbol_sources for exact bodies."
            }),
        );
    }
    structured
}

/// Builds the budgeted outline from the summary payload that was already
/// assembled for this request. Re-running `list_symbols` here would re-resolve
/// every parent and discard the persisted summary projection's work.
fn compact_symbols_from_summaries(structured: &Value) -> Option<(Value, String)> {
    let summaries = structured.get("summaries")?.as_array()?;
    if summaries.is_empty() {
        return None;
    }

    let mut files = Vec::with_capacity(summaries.len());
    for summary in summaries {
        let path = summary.get("path")?.as_str()?;
        if summary.get("label")?.as_str()? != path {
            return None;
        }
        let elements = summary.get("elements")?.as_array()?;
        let file = compact_file_from_summary(path, elements)?;
        files.push(file);
    }
    files.sort_by(|left, right| left.path.cmp(&right.path));

    // The outline is rebuilt from this result's own summaries, so it is exactly
    // as complete as the result; an absent `complete` fails closed (#12929).
    let compact = SkimFilesResult {
        truncated: false,
        total_files: files.len(),
        files,
        complete: structured
            .get("complete")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        incomplete_reason: structured
            .get("incomplete_reason")
            .and_then(|reason| serde_json::from_value(reason.clone()).ok()),
        note: None,
        ambiguous_paths: Vec::new(),
    };
    let text = compact.render_text(RenderOptions::default());
    Some((
        serde_json::to_value(compact).expect("serializable compact outline"),
        text,
    ))
}

fn compact_file_from_summary(path: &str, elements: &[Value]) -> Option<SkimFile> {
    if elements.is_empty() {
        return None;
    }

    let mut parents = HashMap::new();
    for element in elements {
        let symbol = element.get("symbol")?.as_str()?;
        let parent = element
            .get("parent_symbol")
            .and_then(Value::as_str)
            .map(str::to_string);
        let is_module = element.get("kind")?.as_str()? == "module";
        parents
            .entry(symbol.to_string())
            .or_insert((parent, is_module));
    }

    let mut ordered = elements.to_vec();
    ordered.sort_by(|left, right| {
        left["start_line"]
            .as_u64()
            .cmp(&right["start_line"].as_u64())
            .then_with(|| left["end_line"].as_u64().cmp(&right["end_line"].as_u64()))
            .then_with(|| left["symbol"].as_str().cmp(&right["symbol"].as_str()))
    });

    let mut loc = 0;
    let mut lines = Vec::with_capacity(ordered.len());
    for element in ordered {
        let symbol = element.get("symbol")?.as_str()?;
        let kind = element.get("kind")?.as_str()?;
        loc = loc.max(element.get("end_line")?.as_u64()? as usize);
        if kind == "module" {
            lines.push(format!("# {symbol}"));
            continue;
        }

        let parent = element.get("parent_symbol").and_then(Value::as_str);
        let depth = compact_symbol_depth(parent, &parents);
        lines.push(format!(
            "{}- {}",
            "  ".repeat(depth),
            compact_symbol_label(symbol)
        ));
    }
    (loc > 0).then(|| SkimFile {
        path: path.to_owned(),
        loc,
        lines,
    })
}

fn compact_symbol_depth(
    parent: Option<&str>,
    parents: &HashMap<String, (Option<String>, bool)>,
) -> usize {
    let mut depth = 0;
    let mut current = parent;
    for _ in 0..parents.len() {
        let Some(symbol) = current else {
            break;
        };
        let Some((next_parent, is_module)) = parents.get(symbol) else {
            break;
        };
        if *is_module {
            break;
        }
        depth += 1;
        current = next_parent.as_deref();
    }
    depth
}

fn compact_symbol_label(symbol: &str) -> &str {
    let mut start = 0;
    for separator in [".", "::", "$", "+"] {
        if let Some(index) = symbol.rfind(separator) {
            start = start.max(index + separator.len());
        }
    }
    symbol
        .get(start..)
        .filter(|label| !label.is_empty())
        .unwrap_or(symbol)
}

/// The trailing `Incomplete:` notice for a result JSON that reports itself
/// incomplete. An absent `complete` is read as incomplete: fail closed (#12929).
fn incomplete_notice(structured: &Value) -> Option<String> {
    if structured.get("complete").and_then(Value::as_bool) == Some(true) {
        return None;
    }
    let reason = structured.get("incomplete_reason").and_then(|reason| {
        serde_json::from_value::<brokk_bifrost_tools::searchtools::SummaryIncompleteReason>(
            reason.clone(),
        )
        .ok()
    });
    Some(brokk_bifrost_tools::searchtools::read_incomplete_notice(
        reason,
    ))
}

/// Preserve the producer's rendered body, removing only its generated trailing
/// completion notice before the budget renderer appends the folded result's.
fn strip_compact_completion_footer(text: String, compact: &Value) -> String {
    match incomplete_notice(compact)
        .and_then(|notice| text.strip_suffix(&notice).map(str::trim_end))
    {
        Some(body) => body.to_owned(),
        None => text,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#15918: compact fallback re-render lost its file cap and ambiguous-path recovery text"
    )]
    fn compact_fallback_preserves_truncation_before_completion_notice() {
        use brokk_bifrost_analysis::path_utils::AmbiguousPathInput;
        use brokk_bifrost_tools::searchtools::SummaryIncompleteReason;
        let fallback = SkimFilesResult {
            files: vec![SkimFile {
                path: "a.rs".into(),
                loc: 1,
                lines: vec!["fn a()".into()],
            }],
            truncated: true,
            total_files: 12,
            note: Some("Narrow file_patterns to see the rest.".into()),
            ambiguous_paths: vec![AmbiguousPathInput {
                input: "A.rs".into(),
                matches: vec!["one/A.rs".into(), "two/A.rs".into()],
            }],
            complete: false,
            incomplete_reason: Some(SummaryIncompleteReason::SemanticEvidenceUnavailable),
        };
        let rendered = fallback.render_text(RenderOptions::default());
        let compact = serde_json::to_value(fallback).unwrap();
        let body = strip_compact_completion_footer(rendered.clone(), &compact);
        let mut original =
            json!({"complete": false, "incomplete_reason": "cancelled", "summaries": []});
        fold_fallback_completion(&mut original, &compact);
        let result = compact_only_get_summaries_value(original, compact, 100);
        let text = render_budgeted_get_summaries_text(&result, Some(body.clone()), true);
        assert!(text.contains(&body));
        assert!(text.contains("Results truncated: showing 1 of 12 files selected by recent activity when available. Results are displayed alphabetically."));
        assert!(text.contains("Note: Narrow file_patterns to see the rest."));
        assert!(text.contains("A.rs") && text.contains("one/A.rs") && text.contains("two/A.rs"));
        assert!(text.ends_with(&incomplete_notice(&result).unwrap()));
        assert_eq!(text.matches("Incomplete:").count(), 1);
        assert!(!text.contains("structured semantic evidence was unavailable"));
    }

    #[test]
    fn public_server_spec_accepts_instructions_at_character_limit_and_rejects_over() {
        let instructions = "x".repeat(MCP_DISCOVERY_TEXT_MAX_CHARS);
        let spec = build_server_spec_with_hidden(
            instructions.clone(),
            Vec::new(),
            vec!["hidden".to_string()],
        )
        .expect("instructions at the public character limit are accepted");
        assert_eq!(spec.instructions, instructions);
        assert!(spec.tool_names.contains("hidden"));

        assert!(
            build_server_spec_with_hidden(
                format!("{}x", "x".repeat(MCP_DISCOVERY_TEXT_MAX_CHARS)),
                Vec::new(),
                vec!["hidden".to_string()],
            )
            .is_err()
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#15918: budget fallback compact symbols disagreed with folded result completion"
    )]
    fn compact_fallback_inherits_folded_completion_and_notice() {
        for fallback in [
            json!({"complete": true, "files": []}),
            json!({"complete": false, "incomplete_reason": "semantic_evidence_unavailable", "files": []}),
        ] {
            let mut original =
                json!({"complete": false, "incomplete_reason": "cancelled", "summaries": []});
            fold_fallback_completion(&mut original, &fallback);
            let rendered = match incomplete_notice(&fallback) {
                Some(notice) => format!("outline\n\n{notice}"),
                None => "outline".to_owned(),
            };
            let body = strip_compact_completion_footer(rendered, &fallback);
            let result = compact_only_get_summaries_value(original, fallback, 100);
            let compact = &result["compact_symbols"];
            assert_eq!(compact["complete"], result["complete"]);
            assert_eq!(compact["incomplete_reason"], result["incomplete_reason"]);
            let text = render_budgeted_get_summaries_text(&result, Some(body), true);
            let notice = incomplete_notice(&result).unwrap();
            assert!(text.ends_with(&notice), "{text}");
            assert_eq!(text.matches("Incomplete:").count(), 1);
        }
    }

    #[test]
    fn an_incomplete_list_symbols_fallback_makes_the_degraded_result_incomplete() {
        let fallback = json!({
            "truncated": false,
            "total_files": 1,
            "files": [],
            "complete": false,
            "incomplete_reason": "semantic_evidence_unavailable",
        });
        let mut structured = json!({ "summaries": [], "complete": true });
        fold_fallback_completion(&mut structured, &fallback);
        assert_eq!(structured["complete"], json!(false));
        assert_eq!(
            structured["incomplete_reason"],
            json!("semantic_evidence_unavailable")
        );
        let notice = brokk_bifrost_tools::searchtools::read_incomplete_notice(Some(
            brokk_bifrost_tools::searchtools::SummaryIncompleteReason::SemanticEvidenceUnavailable,
        ));
        let huge = "x".repeat(GET_SUMMARIES_RESPONSE_BUDGET_BYTES * 2);
        let rendered = render_budgeted_get_summaries_text(&structured, Some(huge), true);
        assert!(rendered.len() <= GET_SUMMARIES_RESPONSE_BUDGET_BYTES);
        assert!(rendered.ends_with(&notice), "{rendered}");

        // The first reason wins, a complete fallback changes nothing, and a
        // fallback that does not say `complete` fails closed.
        let mut earlier = json!({ "complete": false, "incomplete_reason": "cancelled" });
        fold_fallback_completion(&mut earlier, &fallback);
        assert_eq!(earlier["incomplete_reason"], json!("cancelled"));
        let mut untouched = json!({ "complete": true });
        fold_fallback_completion(&mut untouched, &json!({ "complete": true }));
        assert_eq!(untouched["complete"], json!(true));
        let mut closed = json!({ "complete": true });
        fold_fallback_completion(&mut closed, &json!({ "files": [] }));
        assert_eq!(closed["complete"], json!(false));
    }

    #[test]
    fn an_incomplete_compact_outline_keeps_its_notice_through_the_text_budget() {
        let summaries = json!([{
            "label": "src/Thing.java",
            "path": "src/Thing.java",
            "elements": [
                { "symbol": "demo.Thing", "kind": "class", "start_line": 3, "end_line": 12 }
            ]
        }]);
        let notice = brokk_bifrost_tools::searchtools::read_incomplete_notice(Some(
            brokk_bifrost_tools::searchtools::SummaryIncompleteReason::SemanticEvidenceUnavailable,
        ));
        let incomplete = json!({
            "summaries": summaries,
            "complete": false,
            "incomplete_reason": "semantic_evidence_unavailable",
        });
        let (compact, text) = compact_symbols_from_summaries(&incomplete).expect("compact");
        assert_eq!(compact["complete"], json!(false));
        assert!(text.ends_with(&notice), "{text}");

        // A complete result adds nothing; an absent `complete` fails closed.
        let complete = json!({ "summaries": summaries, "complete": true });
        let (_, text) = compact_symbols_from_summaries(&complete).expect("compact");
        assert!(!text.contains("Incomplete:"), "{text}");
        let absent = json!({ "summaries": summaries });
        let (compact, text) = compact_symbols_from_summaries(&absent).expect("compact");
        assert_eq!(compact["complete"], json!(false));
        assert!(text.contains("Incomplete:"), "{text}");

        // The MCP text budget truncates the outline, never the notice.
        let huge = "x".repeat(GET_SUMMARIES_RESPONSE_BUDGET_BYTES * 2);
        let rendered = render_budgeted_get_summaries_text(&incomplete, Some(huge), true);
        assert!(
            rendered.len() <= GET_SUMMARIES_RESPONSE_BUDGET_BYTES,
            "{}",
            rendered.len()
        );
        assert!(rendered.ends_with(&notice), "{rendered}");
        assert!(rendered.contains("[truncated for MCP text budget"));
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#15918: moving the completion notice to the end stripped the same words out of a workspace path"
    )]
    fn only_the_generated_notice_footer_moves_to_the_end_of_budgeted_text() {
        let notice = brokk_bifrost_tools::searchtools::read_incomplete_notice(Some(
            brokk_bifrost_tools::searchtools::SummaryIncompleteReason::SemanticEvidenceUnavailable,
        ));
        let incomplete = json!({
            "summaries": [],
            "complete": false,
            "incomplete_reason": "semantic_evidence_unavailable",
        });
        // A block that names the notice words in content and also ends with the
        // generated footer: the content stays, the footer moves.
        let compact = format!("docs/{notice}/Thing.java (3 lines)\nclass Thing\n\n{notice}");
        let rendered = render_budgeted_get_summaries_text(&incomplete, Some(compact), true);
        assert!(
            rendered.starts_with(&format!("docs/{notice}/Thing.java (3 lines)")),
            "{rendered}"
        );
        assert_eq!(rendered.matches(notice.as_str()).count(), 2, "{rendered}");
        assert!(rendered.ends_with(&notice), "{rendered}");
    }

    #[test]
    fn compact_summary_reuses_parent_aware_elements() {
        let structured = json!({
            "summaries": [{
                "label": "src/Thing.java",
                "path": "src/Thing.java",
                "elements": [
                    { "symbol": "demo", "kind": "module", "start_line": 1, "end_line": 1 },
                    { "symbol": "demo.Thing", "kind": "class", "start_line": 3, "end_line": 12 },
                    { "symbol": "demo.Thing.value", "kind": "field", "parent_symbol": "demo.Thing", "start_line": 4, "end_line": 4 },
                    { "symbol": "demo.Thing.Inner", "kind": "class", "parent_symbol": "demo.Thing", "start_line": 6, "end_line": 11 },
                    { "symbol": "demo.Thing.Inner.run", "kind": "function", "parent_symbol": "demo.Thing.Inner", "start_line": 7, "end_line": 9 }
                ]
            }]
        });

        let (compact, text) = compact_symbols_from_summaries(&structured).expect("compact summary");
        assert_eq!(
            compact["files"][0]["lines"],
            json!(["# demo", "- Thing", "  - value", "  - Inner", "    - run"])
        );
        assert_eq!(12, compact["files"][0]["loc"]);
        assert!(text.contains("src/Thing.java (12 lines)"), "{text}");
    }
}

fn shrink_compact_symbols_value_to_budget(mut structured: Value) -> Value {
    loop {
        let serialized_bytes = serialized_json_len(&structured);
        if serialized_bytes <= GET_SUMMARIES_RESPONSE_BUDGET_BYTES {
            return structured;
        }
        let Some(files) = structured
            .get_mut("compact_symbols")
            .and_then(|value| value.get_mut("files"))
            .and_then(Value::as_array_mut)
        else {
            return structured;
        };
        if files.len() <= 1 {
            let mut remaining_bytes = serialized_bytes;
            if let Some(compact) = structured
                .get_mut("compact_symbols")
                .and_then(Value::as_object_mut)
            {
                let was_truncated = compact
                    .get("truncated")
                    .and_then(Value::as_bool)
                    .expect("compact symbols have a truncation flag");
                compact.insert("truncated".to_string(), json!(true));
                if !was_truncated {
                    remaining_bytes -= 1;
                }
            }
            let Some(lines) = structured
                .get_mut("compact_symbols")
                .and_then(|compact| compact.get_mut("files"))
                .and_then(Value::as_array_mut)
                .and_then(|files| files.first_mut())
                .and_then(|file| file.get_mut("lines"))
                .and_then(Value::as_array_mut)
            else {
                return structured;
            };
            while remaining_bytes > GET_SUMMARIES_RESPONSE_BUDGET_BYTES {
                let Some(line) = lines.pop() else {
                    return structured;
                };
                remaining_bytes -= serialized_json_len(&line) + usize::from(!lines.is_empty());
            }
            continue;
        }
        files.pop();
        if let Some(compact) = structured
            .get_mut("compact_symbols")
            .and_then(Value::as_object_mut)
        {
            compact.insert("truncated".to_string(), json!(true));
        }
    }
}

fn shrink_get_summaries_value_to_budget(structured: Value) -> Value {
    let mut structured = shrink_compact_symbols_value_to_budget(structured);
    loop {
        if serialized_json_len(&structured) <= GET_SUMMARIES_RESPONSE_BUDGET_BYTES {
            return structured;
        }
        let Some(listings) = structured.get_mut("listings").and_then(Value::as_array_mut) else {
            return structured;
        };
        let Some(index) = listings
            .iter()
            .enumerate()
            .filter_map(|(index, listing)| {
                let len = listing.get("entries")?.as_array()?.len();
                (len > 0).then_some((index, len))
            })
            .max_by_key(|(_, len)| *len)
            .map(|(index, _)| index)
        else {
            return structured;
        };
        let Some(listing) = listings[index].as_object_mut() else {
            return structured;
        };
        if let Some(entries) = listing.get_mut("entries").and_then(Value::as_array_mut) {
            entries.pop();
        }
        listing.insert("truncated".to_string(), json!(true));
    }
}

fn render_budgeted_get_summaries_text(
    structured: &Value,
    compact_text: Option<String>,
    render_line_numbers: bool,
) -> String {
    let note = structured
        .get("degradation")
        .and_then(|value| value.get("message"))
        .and_then(Value::as_str)
        .map(|message| format!("Note: {message}"))
        .unwrap_or_default();
    let mut blocks = Vec::new();
    if !note.is_empty() {
        blocks.push(note);
    }
    if let Some(compact_text) = compact_text.filter(|text| !text.is_empty()) {
        blocks.push(compact_text);
    }
    blocks.extend(render_container_listings_json(
        structured,
        render_line_numbers,
    ));
    // Budgeting rebuilds the text from JSON, so the too-broad paragraphs the
    // analyzer renderer emits have to be rebuilt here too; a skipped target is
    // exactly the kind of thing an agent must not lose to a size degradation.
    blocks.extend(render_too_broad_json(structured));
    if blocks.is_empty() {
        blocks.push("No matching summaries found.".to_string());
    }
    // The result's own read incompleteness is the last thing the text says, and
    // the budget never cuts it: a partial outline must not read as complete.
    // Only the generated footer a block ends with moves to the end; the same
    // words elsewhere in a block (a workspace path, say) are content.
    let notice = incomplete_notice(structured);
    if let Some(notice) = &notice {
        blocks = blocks
            .into_iter()
            .map(|block| match block.strip_suffix(notice.as_str()) {
                Some(body) => body.trim_end().to_owned(),
                None => block,
            })
            .filter(|block| !block.is_empty())
            .collect();
    }
    let tail = notice
        .map(|notice| format!("\n\n{notice}"))
        .unwrap_or_default();
    let mut text = blocks.join("\n\n");
    if text.len() + tail.len() > GET_SUMMARIES_RESPONSE_BUDGET_BYTES {
        let suffix = "\n\n[truncated for MCP text budget; inspect structuredContent for full compact result]";
        let keep = GET_SUMMARIES_RESPONSE_BUDGET_BYTES.saturating_sub(suffix.len() + tail.len());
        text.truncate(text.floor_char_boundary(keep));
        text.push_str(suffix);
    }
    if text.is_empty() {
        tail.trim_start().to_owned()
    } else {
        text + &tail
    }
}

fn render_too_broad_json(structured: &Value) -> Vec<String> {
    structured
        .get("too_broad")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|scope| {
            let target = scope.get("target")?.as_str()?;
            let matched = scope.get("matched")?.as_u64()?;
            let cap = scope.get("cap")?.as_u64()?;
            let sample = scope
                .get("sample")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .collect::<Vec<_>>();
            Some(format!(
                "Too broad: target {target} matched {matched} files, over the {cap} file limit for one target, so it was skipped.\nSample of the match: {}\nNarrow the target to a subdirectory, list the specific files you want, or call list_symbols for an outline of the whole match.",
                sample.join(", ")
            ))
        })
        .collect()
}

fn render_container_listings_json(structured: &Value, render_line_numbers: bool) -> Vec<String> {
    structured
        .get("listings")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|listing| {
            let target = listing.get("target")?.as_str()?;
            let label = match listing.get("kind")?.as_str()? {
                "directory" => "Directory",
                "package" => "Package",
                _ => return None,
            };
            let languages = listing
                .get("languages")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .collect::<Vec<_>>();
            let language_suffix = if languages.is_empty() {
                String::new()
            } else {
                format!(" ({})", languages.join(", "))
            };
            let mut lines = vec![format!("{label} {target}{language_suffix}")];
            let entries = listing.get("entries")?.as_array()?;
            lines.extend(entries.iter().filter_map(|entry| {
                let kind = entry.get("kind")?.as_str()?;
                match kind {
                    "directory" => Some(format!("[directory] {}", entry.get("path")?.as_str()?)),
                    "file" => Some(format!("[file] {}", entry.get("path")?.as_str()?)),
                    "package" => {
                        let languages = entry
                            .get("languages")
                            .and_then(Value::as_array)
                            .into_iter()
                            .flatten()
                            .filter_map(Value::as_str)
                            .collect::<Vec<_>>();
                        let suffix = if languages.is_empty() {
                            String::new()
                        } else {
                            format!("; {}", languages.join(", "))
                        };
                        Some(format!(
                            "[package{suffix}] {}",
                            entry.get("qualified_name")?.as_str()?
                        ))
                    }
                    "type" => {
                        let path = entry.get("path")?.as_str()?;
                        let location = if render_line_numbers {
                            format!(
                                "{path}:{}..{}",
                                entry.get("start_line")?.as_u64()?,
                                entry.get("end_line")?.as_u64()?
                            )
                        } else {
                            path.to_string()
                        };
                        Some(format!(
                            "[type; {}] {}: {location}",
                            entry.get("language")?.as_str()?,
                            entry.get("symbol")?.as_str()?
                        ))
                    }
                    _ => None,
                }
            }));
            if entries.is_empty() {
                lines.push("(empty)".to_string());
            }
            if listing
                .get("truncated")
                .and_then(Value::as_bool)
                .unwrap_or(false)
            {
                lines.push(format!(
                    "[showing {} of {} entries]",
                    entries.len(),
                    listing
                        .get("total_entries")
                        .and_then(Value::as_u64)
                        .unwrap_or(entries.len() as u64)
                ));
            }
            Some(lines.join("\n"))
        })
        .collect()
}

fn rendered_text_for_output(output: &ToolOutput) -> Option<String> {
    match output {
        ToolOutput::QueryResponse(response) => Some(response.render_text()),
        ToolOutput::Structured { rendered_text, .. } => rendered_text.clone(),
        ToolOutput::Text(text) => Some(text.clone()),
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum WorkspaceReadinessRequirement {
    Required,
    Exempt,
    /// Exempt only when the request provides the named string argument with the
    /// declared value; missing or other values remain readiness-gated so
    /// shared-cache paths return `workspace_not_ready` promptly during startup.
    ExemptWhenStringArgEquals {
        arg: String,
        value: String,
    },
}

impl WorkspaceReadinessRequirement {
    pub(crate) fn requires_workspace(&self, arguments: &Value) -> bool {
        match self {
            Self::Required => true,
            Self::Exempt => false,
            Self::ExemptWhenStringArgEquals { arg, value } => {
                arguments.get(arg.as_str()).and_then(Value::as_str) != Some(value.as_str())
            }
        }
    }
}

pub(crate) const WORKSPACE_READINESS_MARKER: &str = "_bifrostWorkspaceReadiness";

pub(crate) fn workspace_readiness(descriptor: &Value) -> WorkspaceReadinessRequirement {
    match descriptor.get(WORKSPACE_READINESS_MARKER) {
        Some(Value::String(marker)) if marker == "exempt" => WorkspaceReadinessRequirement::Exempt,
        Some(Value::Object(map)) => match (
            map.get("arg").and_then(Value::as_str),
            map.get("value").and_then(Value::as_str),
        ) {
            (Some(arg), Some(value)) => WorkspaceReadinessRequirement::ExemptWhenStringArgEquals {
                arg: arg.to_owned(),
                value: value.to_owned(),
            },
            _ => WorkspaceReadinessRequirement::Required,
        },
        _ => WorkspaceReadinessRequirement::Required,
    }
}

pub(crate) fn readiness_exempt(mut descriptor: Value) -> Value {
    descriptor[WORKSPACE_READINESS_MARKER] = Value::String("exempt".to_owned());
    descriptor
}

pub(crate) fn readiness_exempt_when_arg_equals(
    mut descriptor: Value,
    arg: &str,
    value: &str,
) -> Value {
    descriptor[WORKSPACE_READINESS_MARKER] = json!({
        "arg": arg,
        "value": value,
    });
    descriptor
}

pub fn tool_descriptor(name: &str, description: &str, input_schema: Value) -> Value {
    json!({
        "name": name,
        "description": description,
        "inputSchema": input_schema,
        "annotations": {
            "readOnlyHint": true,
            "destructiveHint": false,
            "idempotentHint": true,
            "openWorldHint": false,
        }
    })
}

pub fn mutating_tool_descriptor(name: &str, description: &str, input_schema: Value) -> Value {
    json!({
        "name": name,
        "description": description,
        "inputSchema": input_schema,
        "annotations": {
            "readOnlyHint": false,
            "destructiveHint": false,
            "idempotentHint": true,
            "openWorldHint": false,
        }
    })
}

pub fn json_schema_object(required: &[&str]) -> Value {
    json!({
        "type": "object",
        "properties": {},
        "required": required,
    })
}

pub fn symbol_names_schema() -> Value {
    json!({
        "type": "object",
        "properties": {
            "symbols": {
                "type": "array",
                "maxItems": crate::searchtools::SYMBOL_LOOKUP_MAX_SYMBOLS,
                "items": {
                    "type": "string",
                    "maxLength": crate::searchtools::SYMBOL_LOOKUP_MAX_SYMBOL_BYTES
                },
                "description": "Fully qualified or short symbol names to resolve, or project-relative file paths/globs for file-backed symbol views."
            }
        },
        "required": ["symbols"]
    })
}

pub fn summaries_schema() -> Value {
    json!({
        "type": "object",
        "properties": {
            "targets": {
                "type": "array",
                "items": { "type": "string" },
                "description": "Targets may be mixed in one call. Use a project-relative directory like an `ls`: it returns immediate child directories and git-visible files (tracked or unignored), including non-source files, without recursively flattening descendants; gitignored files are excluded. Use an OO namespace or language import/package path like a semantic `ls`: it returns direct child packages and top-level types declared in that exact package. A real filesystem directory wins if a target could mean either. Literal files, globs, and class/module symbols return ranged code summaries. Oversized ordinary summaries degrade to compact_symbols; oversized listings retain a total count and set truncated. Examples: \"src/auth\", \"com.example.auth\", \"github.com/cli/cli/v2/internal/skills/discovery\", \"src/auth/**/*.rs\", \"MyClass\"."
            }
        },
        "required": ["targets"]
    })
}

pub fn weight_knob_descriptor(
    description_prefix: &str,
    default_value: i32,
    pick_threshold: WeightThreshold,
) -> Value {
    let cmp = match pick_threshold {
        WeightThreshold::Negative => "<",
        WeightThreshold::NonPositive => "<=",
    };
    json!({
        "type": "integer",
        "description": format!(
            "{description_prefix}; values {cmp} 0 use the brokk default ({default_value})."
        )
    })
}

#[derive(Clone, Copy)]
pub enum WeightThreshold {
    Negative,
    NonPositive,
}

#[cfg(test)]
mod shared_tests {
    use super::*;
    use brokk_bifrost_test_macros::hardwon;

    #[test]
    #[hardwon("#1031: plugin package cwd was accepted as the analyzer workspace root")]
    fn file_uri_round_trips_native_absolute_paths() {
        let path = std::env::current_dir()
            .expect("current directory")
            .join("workspace with spaces");
        let uri = url::Url::from_file_path(&path).expect("file URI");
        assert_eq!(file_uri_to_path(uri.as_str()).unwrap(), path);
    }

    #[test]
    #[hardwon("#1067: Cursor's bare absolute workspace root was rejected")]
    fn absolute_native_workspace_root_is_accepted() {
        let path = std::env::current_dir()
            .expect("current directory")
            .join("workspace with spaces");
        assert_eq!(
            client_root_to_path(path.to_str().expect("native path")).unwrap(),
            path
        );
    }

    #[test]
    #[hardwon("#1031: relative client roots could select the wrong workspace")]
    fn relative_native_workspace_root_is_rejected() {
        let error = client_root_to_path("workspace").unwrap_err();
        assert!(error.contains("invalid root URI `workspace`"), "{error}");
    }

    #[test]
    #[hardwon("#1031: non-file client roots were not rejected at the workspace boundary")]
    fn file_uri_rejects_non_file_schemes() {
        let error = file_uri_to_path("https://example.com/workspace").unwrap_err();
        assert!(
            error.contains("unsupported root URI scheme `https`"),
            "{error}"
        );
    }

    #[test]
    #[hardwon("#3279: a configured request budget must override every fallback")]
    fn explicit_request_budget_wins_over_every_fallback() {
        let accepted_at = Instant::now();
        let configured_budget = Duration::from_secs(8);

        for (tool_name, _cold_workspace) in [
            ("get_summaries", true),
            ("search_symbols", true),
            ("search_symbols", false),
            ("run_policy", false),
            ("refresh", true),
        ] {
            let configured =
                RequestBudget::with_configured(Some(configured_budget), tool_name, accepted_at)
                    .unwrap_or_else(|| panic!("{tool_name} should honor a configured budget"));
            assert_eq!(configured.budget(), configured_budget);
            assert_eq!(configured.deadline(), accepted_at + configured_budget);
        }
    }

    #[test]
    #[hardwon(
        "#3279: cold discovery and non-discovery requests received the wrong readiness budget"
    )]
    fn interactive_reads_get_the_default_budget_warm_or_cold() {
        let accepted_at = Instant::now();
        for (tool_name, cold_workspace) in [
            ("search_symbols", true),
            ("search_symbols", false),
            ("get_summaries", false),
            ("scan_usages_by_reference", false),
            ("get_symbol_sources", false),
        ] {
            let budget = RequestBudget::with_configured(None, tool_name, accepted_at)
                .unwrap_or_else(|| panic!("{tool_name} must be bounded by the default budget"));
            assert_eq!(
                budget.budget(),
                DEFAULT_INTERACTIVE_REQUEST_BUDGET,
                "{tool_name} (cold={cold_workspace})"
            );
            assert_eq!(
                budget.deadline(),
                accepted_at + DEFAULT_INTERACTIVE_REQUEST_BUDGET
            );
        }
    }

    #[test]
    #[hardwon("#3351: policy request fallback must not bound serial workspace mutations")]
    fn mutation_tools_have_no_fallback_budget() {
        let accepted_at = Instant::now();
        for (tool_name, cold_workspace) in [
            ("refresh", false),
            ("update_paths", false),
            ("update_to_revision", false),
            ("activate_workspace", false),
            ("get_active_workspace", false),
        ] {
            assert_eq!(
                RequestBudget::with_configured(None, tool_name, accepted_at),
                None,
                "{tool_name} (cold={cold_workspace}) must stay unbounded without a configured budget"
            );
        }
    }

    /// Issue #3351: a synchronous policy run is bounded, because the client's
    /// own tool deadline is not something the server can see. The bound sits
    /// below the 300-second deadline the issue measured.
    #[test]
    #[hardwon("#3351: synchronous policy runs outlived the client's 300-second deadline")]
    fn synchronous_policy_runs_get_the_policy_budget() {
        let accepted_at = Instant::now();
        for cold_workspace in [false, true] {
            let budget = RequestBudget::with_configured(None, "run_policy", accepted_at)
                .unwrap_or_else(|| {
                    panic!("run_policy (cold={cold_workspace}) must be bounded by default")
                });
            assert_eq!(budget.budget(), DEFAULT_POLICY_REQUEST_BUDGET);
            assert_eq!(
                budget.deadline(),
                accepted_at + DEFAULT_POLICY_REQUEST_BUDGET
            );
        }
        assert!(
            DEFAULT_POLICY_REQUEST_BUDGET < Duration::from_secs(300),
            "the fallback must leave room under the client deadline the issue reported"
        );
        // A configured budget still wins, including one below the fallback.
        let configured = RequestBudget::with_configured(
            Some(Duration::from_secs(30)),
            "run_policy",
            accepted_at,
        )
        .expect("a configured budget applies to run_policy");
        assert_eq!(configured.budget(), Duration::from_secs(30));
        assert_eq!(configured.deadline(), accepted_at + Duration::from_secs(30));
    }

    #[test]
    #[hardwon(
        "#3351: policy evaluation consumed the request deadline before its report was returned"
    )]
    fn only_policy_runs_stop_their_analyzer_before_the_request_deadline() {
        let accepted_at = Instant::now();
        let deadline = accepted_at + Duration::from_secs(240);
        assert_eq!(
            analyzer_stop_deadline("run_policy", accepted_at, deadline),
            deadline - POLICY_REPORT_GRACE
        );
        for tool_name in ["search_symbols", "get_summaries", "refresh"] {
            assert_eq!(
                analyzer_stop_deadline(tool_name, accepted_at, deadline),
                deadline
            );
        }
        for tool_name in ["scan_usages_by_location", "scan_usages_by_reference"] {
            assert_eq!(
                usage_scan_soft_deadline(tool_name, accepted_at, deadline),
                Some(deadline - POLICY_REPORT_GRACE)
            );
        }
        assert_eq!(
            usage_scan_soft_deadline("get_summaries", accepted_at, deadline),
            None
        );
        // A budget shorter than the grace keeps most of its own window: the
        // reserve never becomes the whole request.
        let short = accepted_at + Duration::from_secs(4);
        assert_eq!(
            analyzer_stop_deadline("run_policy", accepted_at, short),
            short - Duration::from_secs(1)
        );
        assert_eq!(
            usage_scan_soft_deadline("scan_usages_by_location", accepted_at, short),
            Some(short - Duration::from_secs(1))
        );
    }

    #[test]
    #[hardwon("#1296: oversized MCP request ids made deadline diagnostics unbounded")]
    fn oversized_request_ids_produce_bounded_log_safe_correlation_ids() {
        let first = request_correlation_id(&Value::String("x".repeat(1024 * 1024)));
        let second = request_correlation_id(&Value::String("y".repeat(1024 * 1024)));

        assert_eq!(first.len(), "sha256:".len() + 64);
        assert!(first.starts_with("sha256:"));
        assert!(
            first["sha256:".len()..]
                .bytes()
                .all(|byte| byte.is_ascii_hexdigit())
        );
        assert_ne!(first, second);
    }

    #[test]
    fn compact_summary_leaves_symbol_targets_on_the_legacy_path() {
        let structured = json!({
            "summaries": [{
                "label": "demo.Thing",
                "path": "src/Thing.java",
                "elements": [{
                    "symbol": "demo.Thing",
                    "kind": "class",
                    "start_line": 3,
                    "end_line": 12
                }]
            }]
        });

        assert!(compact_symbols_from_summaries(&structured).is_none());
    }

    #[test]
    fn oversized_container_listing_is_truncated_to_budget() {
        let entries = (0..200)
            .map(|index| {
                json!({
                    "kind": "file",
                    "name": format!("generated_file_{index:03}.rs"),
                    "path": format!("src/generated/generated_file_{index:03}.rs"),
                })
            })
            .collect::<Vec<_>>();
        let mut structured = json!({
            "summaries": [],
            "listings": [{
                "target": "src/generated",
                "kind": "directory",
                "entries": entries,
                "total_entries": 200,
                "truncated": false,
            }],
            "not_found": [],
            "ambiguous": [],
            "ambiguous_paths": [],
            "degraded": false,
            "degradation": null,
        });
        let original_bytes = serialized_json_len(&structured);

        mark_listing_budget_degradation(&mut structured, original_bytes);
        let structured = shrink_get_summaries_value_to_budget(structured);

        assert!(
            serialized_json_len(&structured) <= GET_SUMMARIES_RESPONSE_BUDGET_BYTES,
            "{}",
            serialized_json_len(&structured)
        );
        assert_eq!(true, structured["degraded"]);
        assert_eq!(true, structured["listings"][0]["truncated"]);
        assert_eq!(200, structured["listings"][0]["total_entries"]);
        assert!(
            structured["listings"][0]["entries"]
                .as_array()
                .is_some_and(|entries| entries.len() < 200)
        );
        let rendered = render_budgeted_get_summaries_text(&structured, None, true);
        assert!(rendered.contains("Directory src/generated"), "{rendered}");
        assert!(rendered.contains("of 200 entries"), "{rendered}");
    }

    #[test]
    #[hardwon("e94b47fdc24e: default 5-second MCP budget timed out cold workspaces")]
    fn request_budget_defaults_to_unbounded_and_opts_into_any_positive_deadline() {
        assert_eq!(mcp_analyzer_request_budget_secs(None), Ok(None));
        assert_eq!(
            mcp_analyzer_request_budget_secs(Some("5".to_string())),
            Ok(Some(5))
        );
        assert_eq!(
            mcp_analyzer_request_budget_secs(Some(BENCHMARK_MCP_REQUEST_BUDGET_SECS.to_string())),
            Ok(Some(BENCHMARK_MCP_REQUEST_BUDGET_SECS))
        );
        assert_eq!(
            mcp_analyzer_request_budget_secs(Some("600".to_string())),
            Ok(Some(600))
        );
    }

    #[test]
    #[hardwon("e94b47fdc24e: invalid MCP budget configuration was silently accepted")]
    fn request_budget_rejects_unparseable_values_at_startup() {
        assert_eq!(
            mcp_analyzer_request_budget_secs(Some("invalid".to_string())),
            Err(
                "BIFROST_MCP_REQUEST_BUDGET_SECS must be a positive integer, got \"invalid\""
                    .to_string()
            )
        );
    }

    #[test]
    #[hardwon("e94b47fdc24e: zero MCP budget configuration was silently accepted")]
    fn request_budget_rejects_zero_at_startup() {
        assert_eq!(
            mcp_analyzer_request_budget_secs(Some("0".to_string())),
            Err("BIFROST_MCP_REQUEST_BUDGET_SECS must be a positive integer, got 0".to_string())
        );
    }
}
