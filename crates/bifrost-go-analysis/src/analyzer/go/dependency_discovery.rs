use brokk_bifrost_core::cancellation::CancellationToken;

use brokk_bifrost_core::analyzer::canonical_hash::{
    CanonicalHasher, lower_hex_string, sha256_bytes,
};

use brokk_bifrost_analysis::analyzer::dependency_support::{
    declare_external_discovery_reads_complete, refuse_external_discovery_reads,
    report_external_discovery_read,
};
use brokk_bifrost_analysis::analyzer::semantic_model::CatalogCoordinate;
use brokk_bifrost_analysis::analyzer::semantic_model::dependency::{
    ExternalObservation, ExternalVerifier, FoundHostTool, HostToolLookup, PathObservationOp,
    observe_path, resolves_through_process_path,
};
use brokk_bifrost_analysis::analyzer::semantic_model::{
    ExternalDiscoveryRead, UnverifiableDiscoveryRead,
};
use brokk_bifrost_core::analyzer::ProjectFile;
use brokk_bifrost_core::analyzer::project::{
    ListingOmissionMatcher, Project, SharedWorkspaceFileListing, WorkspaceFileOmissionReason,
};
use brokk_bifrost_core::content_digest::{
    FILE_TIMESTAMP_GRANULARITY, FileIdentity, metadata_change_identity, open_regular_file,
};
use brokk_bifrost_core::path_normalization::NormalizePath;
use brokk_bifrost_go::build_files::{BuildFileLimits, GoDirective, parse_go_mod, parse_go_work};
use brokk_bifrost_semantic::analyzer::semantic::ids::StableDigest;

use brokk_bifrost_analysis::analyzer::semantic_model::DependencyArtifactRole;

use brokk_bifrost_analysis::analyzer::semantic_model::DependencyDiscoveryOutcome;

use brokk_bifrost_analysis::analyzer::semantic_model::DependencyDiscoveryProfile;

use brokk_bifrost_analysis::analyzer::semantic_model::DependencyPackDiagnostic;
use brokk_bifrost_analysis::analyzer::semantic_model::DependencyPackDiagnosticFields;

use brokk_bifrost_analysis::analyzer::semantic_model::DependencyPackDiagnosticSeverity;

use brokk_bifrost_analysis::analyzer::semantic_model::DependencyPackLimits;

use brokk_bifrost_analysis::analyzer::semantic_model::DependencyProvenance;

use brokk_bifrost_semantic_model::analyzer::semantic_model::producer::ExternalArtifactKind;

use brokk_bifrost_analysis::analyzer::semantic_model::ResolvedDependency;

use brokk_bifrost_analysis::analyzer::semantic_model::ResolvedDependencyArtifact;

use brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelActivationEvidence;

use brokk_bifrost_analysis::analyzer::semantic_model::SuppressedDiagnostics;
use brokk_bifrost_analysis::analyzer::semantic_model::ToolchainFloorExpectation;
use brokk_bifrost_analysis::analyzer::topology::DependencyScope;

use brokk_bifrost_core::analyzer::config::GoAnalyzerConfig;

use brokk_bifrost_core::analyzer::config::GoDependencyDiscoveryConfig;

use brokk_bifrost_core::analyzer::config::GoDependencyDiscoveryMode;

use brokk_bifrost_core::process::BoundedProcessRequest;

use brokk_bifrost_core::process::run_bounded_process;
use semver::Version;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::{OsStr, OsString};
use std::io::Read;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

const MAX_GO_ENV_STDOUT_BYTES: usize = 1024 * 1024;
pub(crate) const MAX_GO_LIST_STDOUT_BYTES: usize = 64 * 1024 * 1024;
const MAX_GO_STDERR_BYTES: usize = 1024 * 1024;
const MAX_GO_METADATA_BYTES: u64 = 4 * 1024 * 1024;
const MAX_EXTERNAL_GO_FILE_RECEIPTS: usize = 8192;
const MAX_EXTERNAL_GO_FILE_BYTES: u64 = 4 * 1024 * 1024;

pub use brokk_bifrost_go::package_discovery::{
    GoBuildConfiguration, GoEnvironment, GoModule, GoPackage, GoPackageDiscovery, GoPackageError,
    host_build_configuration, selected_build_configuration,
};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct DiscoveredGoPackage {
    pub import_path: String,
    #[serde(default)]
    pub name: String,
    pub directory: String,
    pub files: Vec<String>,
    pub ignored_go_files: Vec<String>,
    pub cgo_files: Vec<String>,
}

fn go_list_stderr_is_benign(stderr: &[u8], patterns: &[String]) -> bool {
    if stderr.is_empty() {
        return true;
    }
    let Ok(text) = std::str::from_utf8(stderr) else {
        return false;
    };
    let text = text.strip_suffix('\n').unwrap_or(text);
    !text.is_empty()
        && text.split('\n').all(|line| {
            let line = line.strip_suffix('\r').unwrap_or(line);
            patterns
                .iter()
                .any(|pattern| line == format!("go: warning: \"{pattern}\" matched no packages"))
        })
}

#[derive(Debug, Clone)]
struct GoInvocation {
    args: Vec<OsString>,
    env: Vec<(OsString, OsString)>,
    stdout_limit: usize,
    description: &'static str,
}

#[derive(Debug)]
struct GoCommandOutput {
    stdout: Vec<u8>,
    stderr: Vec<u8>,
}

#[derive(Debug, Clone)]
enum GoCommandError {
    /// The Go process ran to completion and exited with a normal non-zero exit code.
    ExitedNonZero { message: String },
    /// Spawn failure, timeout, output limit, cancellation, or signal termination:
    /// never certifiable from file receipts.
    ProcessFailure { message: String },
}

impl GoCommandError {
    fn message(self) -> String {
        match self {
            Self::ExitedNonZero { message } | Self::ProcessFailure { message } => message,
        }
    }

    fn exited_normally(&self) -> bool {
        matches!(self, Self::ExitedNonZero { .. })
    }
}

trait GoCommandRunner {
    /// Whether `executable` is installed, observed without running it. Only
    /// the system runner observes the host; a scripted runner stands for a
    /// present tool.
    fn observe_tool(
        &self,
        executable: &Path,
        _cancellation: Option<&CancellationToken>,
    ) -> brokk_bifrost_analysis::analyzer::semantic_model::HostToolLookup {
        brokk_bifrost_analysis::analyzer::semantic_model::HostToolLookup::Present(
            brokk_bifrost_analysis::analyzer::semantic_model::FoundHostTool::synthetic_for_tests(
                executable.to_path_buf(),
                executable.to_path_buf(),
            ),
        )
    }

    fn run(
        &self,
        executable: &Path,
        root: &Path,
        config: &GoDependencyDiscoveryConfig,
        invocation: &GoInvocation,
        cancellation: Option<&CancellationToken>,
    ) -> Result<Vec<u8>, GoCommandError>;

    fn run_with_stderr(
        &self,
        executable: &Path,
        root: &Path,
        config: &GoDependencyDiscoveryConfig,
        invocation: &GoInvocation,
        cancellation: Option<&CancellationToken>,
    ) -> Result<GoCommandOutput, GoCommandError> {
        self.run(executable, root, config, invocation, cancellation)
            .map(|stdout| GoCommandOutput {
                stdout,
                stderr: Vec::new(),
            })
    }
}

struct SystemGoCommandRunner;

impl GoCommandRunner for SystemGoCommandRunner {
    fn observe_tool(
        &self,
        executable: &Path,
        cancellation: Option<&CancellationToken>,
    ) -> brokk_bifrost_analysis::analyzer::semantic_model::HostToolLookup {
        // The stat calls can block on a slow mount; a cancelled request makes
        // none, and its discovery reports the cancellation.
        if cancellation.is_some_and(CancellationToken::is_cancelled) {
            return brokk_bifrost_analysis::analyzer::semantic_model::HostToolLookup::Unknown;
        }
        brokk_bifrost_analysis::analyzer::dependency_support::observe_host_tool_for_discovery(
            executable,
        )
    }

    fn run(
        &self,
        executable: &Path,
        root: &Path,
        config: &GoDependencyDiscoveryConfig,
        invocation: &GoInvocation,
        cancellation: Option<&CancellationToken>,
    ) -> Result<Vec<u8>, GoCommandError> {
        self.run_with_stderr(executable, root, config, invocation, cancellation)
            .map(|output| output.stdout)
    }

    fn run_with_stderr(
        &self,
        executable: &Path,
        root: &Path,
        config: &GoDependencyDiscoveryConfig,
        invocation: &GoInvocation,
        cancellation: Option<&CancellationToken>,
    ) -> Result<GoCommandOutput, GoCommandError> {
        let output = run_bounded_process(
            &BoundedProcessRequest {
                program: executable.as_os_str().to_os_string(),
                args: invocation.args.clone(),
                env: invocation.env.clone(),
                clear_env: true,
                cwd: root.to_path_buf(),
                stdin: None,
                timeout: config.timeout,
                stdout_limit: invocation.stdout_limit,
                stderr_limit: MAX_GO_STDERR_BYTES,
                description: invocation.description.to_owned(),
            },
            || cancellation.is_some_and(CancellationToken::is_cancelled),
        )
        .map_err(|message| GoCommandError::ProcessFailure { message })?;
        if output.status.success() {
            return Ok(GoCommandOutput {
                stdout: output.stdout,
                stderr: output.stderr,
            });
        }
        let stderr = String::from_utf8_lossy(&output.stderr);
        let message = format!(
            "{} exited with {}: {}",
            invocation.description,
            output.status,
            stderr.trim()
        );
        if output.status.code().is_some() {
            Err(GoCommandError::ExitedNonZero { message })
        } else {
            Err(GoCommandError::ProcessFailure { message })
        }
    }
}

/// Canonical source membership and the independently filtered semantic product.
/// None means discovery was disabled or failed before decoding primary records.
#[derive(Debug)]
pub struct GoDiscoveryOutcome {
    pub canonical: Option<GoPackageDiscovery>,
    pub semantic_packs: DependencyDiscoveryOutcome,
    pub(crate) failure: Option<DependencyPackDiagnostic>,
    /// Raw `go list` stdout bytes this outcome decoded, used as the
    /// retained-size estimate for bounded publication. Zero when discovery
    /// failed before producing a tool record.
    pub retained_bytes: usize,
}

impl From<DependencyDiscoveryOutcome> for GoDiscoveryOutcome {
    fn from(semantic_packs: DependencyDiscoveryOutcome) -> Self {
        Self {
            canonical: None,
            semantic_packs,
            failure: None,
            retained_bytes: 0,
        }
    }
}

impl GoDiscoveryOutcome {
    pub(crate) fn failure_message(&self) -> Option<&str> {
        self.failure
            .as_ref()
            .or_else(|| self.semantic_packs.diagnostics.first())
            .map(|diagnostic| diagnostic.message.as_str())
    }
}

pub fn resolve_go_semantic_pack_dependencies(
    config: &GoAnalyzerConfig,
    project: &dyn Project,
    limits: &DependencyPackLimits,
    cancellation: Option<&CancellationToken>,
) -> DependencyDiscoveryOutcome {
    discover_go_packages(config, project, limits, cancellation).semantic_packs
}

/// Run during reconciliation; never rerun against live files for an old revision.
pub fn discover_go_packages(
    config: &GoAnalyzerConfig,
    project: &dyn Project,
    limits: &DependencyPackLimits,
    cancellation: Option<&CancellationToken>,
) -> GoDiscoveryOutcome {
    discover_with_runner(
        config,
        project,
        limits,
        cancellation,
        &SystemGoCommandRunner,
    )
}

#[cfg(test)]
fn resolve_with_runner(
    config: &GoAnalyzerConfig,
    project: &dyn Project,
    limits: &DependencyPackLimits,
    cancellation: Option<&CancellationToken>,
    runner: &dyn GoCommandRunner,
) -> DependencyDiscoveryOutcome {
    discover_with_runner(config, project, limits, cancellation, runner).semantic_packs
}

fn discover_with_runner(
    config: &GoAnalyzerConfig,
    project: &dyn Project,
    limits: &DependencyPackLimits,
    cancellation: Option<&CancellationToken>,
    runner: &dyn GoCommandRunner,
) -> GoDiscoveryOutcome {
    // A Go toolchain that is not installed is a deterministic answer: the
    // absence receipts carry it until the tool appears or PATH changes. Domain
    // workers are reached only after `go env` ran, so this single-domain entry,
    // on the capturing thread, is the one place that can declare it.
    // An invalid configuration is reported first, with or without a toolchain.
    let discovery = &config.dependency_discovery;
    if discovery.mode == GoDependencyDiscoveryMode::Disabled {
        declare_external_discovery_reads_complete();
        return DependencyDiscoveryOutcome::complete(Vec::new()).into();
    }
    let observed_tool = if validate_config(discovery).is_ok() {
        match runner.observe_tool(
            discovery
                .go_executable
                .as_deref()
                .unwrap_or_else(|| Path::new("go")),
            cancellation,
        ) {
            HostToolLookup::Absent(missing) => {
                if cancellation.is_some_and(CancellationToken::is_cancelled) {
                    refuse_with(UnverifiableDiscoveryRead::ProcessOutput);
                    return cancelled_outcome().into();
                }
                declare_external_discovery_reads_complete();
                // Through the bounded collector, so a zero diagnostic limit suppresses
                // and counts it like every other discovery diagnostic.
                let mut diagnostics =
                    brokk_bifrost_analysis::analyzer::semantic_model::dependency::BoundedDependencyDiagnostics::new(
                        limits,
                    );
                diagnostics.push(DependencyPackDiagnostic::host_tool_not_installed(
                    &missing,
                    "go.tool_not_installed",
                    "Go",
                    limits.max_diagnostic_message_bytes,
                ));
                let mut outcome = DependencyDiscoveryOutcome::complete(Vec::new());
                outcome.complete = false;
                (outcome.diagnostics, outcome.suppressed_diagnostics) = diagnostics.finish();
                return outcome.into();
            }
            HostToolLookup::Present(found) => Some(found),
            HostToolLookup::Unknown => {
                refuse_with(UnverifiableDiscoveryRead::ProcessOutput);
                None
            }
        }
    } else {
        None
    };
    let outcome = discover_domain_with_runner(
        config,
        project,
        limits,
        cancellation,
        runner,
        &Default::default(),
        None,
        observed_tool.as_ref(),
        None,
        None,
    );
    if !outcome.semantic_packs.cancelled
        && !cancellation.is_some_and(CancellationToken::is_cancelled)
    {
        declare_external_discovery_reads_complete();
    }
    outcome
}

#[allow(clippy::too_many_arguments)]
fn discover_domain_with_runner(
    config: &GoAnalyzerConfig,
    project: &dyn Project,
    limits: &DependencyPackLimits,
    cancellation: Option<&CancellationToken>,
    runner: &dyn GoCommandRunner,
    domain: &brokk_bifrost_go::package_discovery::GoDiscoveryDomain,
    environment: Option<(GoEnvironment, bool)>,
    observed_tool: Option<&FoundHostTool>,
    receipt_cache: Option<&GoReconciliationReceiptCache>,
    observed_workspace_go_sources: Option<
        &brokk_bifrost_analysis::analyzer::store::go_package_context::GoInputObservation,
    >,
) -> GoDiscoveryOutcome {
    let discovery = &config.dependency_discovery;
    if discovery.mode == GoDependencyDiscoveryMode::Disabled {
        return DependencyDiscoveryOutcome::complete(Vec::new()).into();
    }
    let Some(host_root) =
        brokk_bifrost_analysis::analyzer::dependency_support::host_external_root(project)
    else {
        refuse_with(UnverifiableDiscoveryRead::ProcessOutput);
        return failed_outcome(
            "go.host_inputs_unavailable",
            "Go workspace host inputs are unavailable without a host root".to_owned(),
            cancellation,
            limits,
        );
    };
    if let Err(error) = validate_config(discovery) {
        refuse_with(UnverifiableDiscoveryRead::ProcessOutput);
        return failed_outcome("go.config_invalid", error, cancellation, limits);
    }
    if cancellation.is_some_and(CancellationToken::is_cancelled) {
        refuse_with(UnverifiableDiscoveryRead::ProcessOutput);
        return cancelled_outcome().into();
    }
    let staging = match stage_tree_go_inputs(project, cancellation) {
        Ok(staging) => staging,
        Err(error) => {
            if cancellation.is_some_and(CancellationToken::is_cancelled) {
                refuse_with(UnverifiableDiscoveryRead::ProcessOutput);
                return cancelled_outcome().into();
            }
            refuse_with(UnverifiableDiscoveryRead::ProcessOutput);
            return failed_outcome("go.workspace_stage_failed", error, cancellation, limits);
        }
    };
    // The tool runs in the private copy when the host checkout cannot stand in
    // for the pinned tree; every project-side read, receipt and product path
    // stays on the project or its host root, never the copy.
    let effective_root = staging.as_ref().map_or(host_root, |staging| staging.root());
    let root = effective_root.join(&domain.directory);
    let receipt_root = host_root.join(&domain.directory);
    let product_root = project.root().join(&domain.directory);
    let executable = discovery
        .go_executable
        .as_deref()
        .unwrap_or_else(|| Path::new("go"));
    let command_gowork = if domain.gowork_path.is_empty() {
        OsString::from("off")
    } else {
        effective_root.join(&domain.gowork_path).into_os_string()
    };
    let roots = vec![project.root().to_path_buf(), host_root.to_path_buf()];
    let staging_root = staging.as_ref().map(|s| s.root());
    let Some(selected_cache) = select_go_build_cache(&roots, staging_root) else {
        refuse_with(UnverifiableDiscoveryRead::ProcessOutput);
        return failed_outcome(
            "go.cache_unavailable",
            "no usable Go build cache".to_owned(),
            cancellation,
            limits,
        );
    };
    let mut base_env = hardened_environment(discovery);
    set_env(&mut base_env, "GOCACHE", selected_cache.as_os_str());
    set_env(&mut base_env, "GOWORK", &command_gowork);
    let env_invocation = go_env_invocation(base_env, "Go environment discovery");
    // Recapture an omitted cache field against the selection used below.
    let recapture = environment.as_ref().is_some_and(|(environment, _)| {
        environment
            .settings
            .get("GOCACHE")
            .is_none_or(|cache| cache.is_empty())
    });
    let observed_for_recapture = if recapture {
        match runner.observe_tool(executable, cancellation) {
            HostToolLookup::Present(found) => Some(found),
            HostToolLookup::Absent(_) | HostToolLookup::Unknown => None,
        }
    } else {
        None
    };
    let observed_tool = observed_tool.or(observed_for_recapture.as_ref());
    let environment = environment.filter(|_| !recapture);
    let mut ext_receipt_count = 0usize;
    let (environment, toolchain_certified) = if let Some((mut environment, certified)) = environment
    {
        if !verify_reported_go_cache(&mut environment, &selected_cache, &roots, staging_root) {
            refuse_with(UnverifiableDiscoveryRead::ProcessOutput);
            return failed_outcome(
                "go.cache_unavailable",
                "reported Go build cache is unavailable".to_owned(),
                cancellation,
                limits,
            );
        }
        (environment, certified)
    } else {
        let env_bytes =
            match runner.run(executable, &root, discovery, &env_invocation, cancellation) {
                Ok(bytes) => bytes,
                Err(error) => {
                    refuse_with(UnverifiableDiscoveryRead::ProcessOutput);
                    return failed_outcome("go.env_failed", error.message(), cancellation, limits);
                }
            };
        let mut environment: GoEnvironment = match serde_json::from_slice(&env_bytes) {
            Ok(environment) => environment,
            Err(error) => {
                refuse_with(UnverifiableDiscoveryRead::ProcessOutput);
                return failed_outcome(
                    "go.env_invalid_json",
                    format!("Go environment discovery returned invalid JSON: {error}"),
                    cancellation,
                    limits,
                );
            }
        };
        let mut reported_environment = environment.clone();
        if !verify_reported_go_cache(&mut environment, &selected_cache, &roots, staging_root) {
            refuse_with(UnverifiableDiscoveryRead::ProcessOutput);
            return failed_outcome(
                "go.cache_unavailable",
                "reported Go build cache is unavailable".to_owned(),
                cancellation,
                limits,
            );
        }
        rebase_staged_gowork(
            project,
            effective_root,
            &domain.gowork_path,
            &mut environment,
        );
        rebase_staged_gowork(
            project,
            effective_root,
            &domain.gowork_path,
            &mut reported_environment,
        );
        let toolchain_certified = if let Some(found) = observed_tool {
            // The observation outlives this call and re-runs `go env`, so it
            // records a durable working directory and the environment's own
            // GOWORK, never the private copy's paths.
            let receipt_gowork = if environment.gowork.is_empty() {
                OsString::from("off")
            } else {
                OsString::from(environment.gowork.as_str())
            };
            let mut receipt_env_invocation = env_invocation.clone();
            set_env(&mut receipt_env_invocation.env, "GOWORK", &receipt_gowork);
            record_go_toolchain_observation(
                found,
                if staging.is_some() {
                    host_root
                } else {
                    root.as_path()
                },
                &receipt_gowork,
                &receipt_env_invocation,
                discovery,
                &reported_environment,
                &mut ext_receipt_count,
            )
        } else {
            refuse_with(UnverifiableDiscoveryRead::ProcessOutput);
            false
        };
        (environment, toolchain_certified)
    };
    let build_configuration =
        selected_build_configuration(discovery, &environment.goos, &environment.goarch);
    if build_configuration.goos.is_empty() || build_configuration.goarch.is_empty() {
        refuse_with(UnverifiableDiscoveryRead::ProcessOutput);
        return failed_outcome(
            "go.target_missing",
            "Go environment discovery did not return a target GOOS and GOARCH".to_owned(),
            cancellation,
            limits,
        );
    }
    // Whether the pinned tree vendored its dependencies decides the module
    // mode, so it is read from the copy the tool will see. The receipt names
    // the durable workspace file the project holds instead.
    let vendor = root.join("vendor").join("modules.txt").is_file();
    let base_certified = toolchain_certified
        && record_workspace_file_or_absent(
            project,
            &receipt_root.join("vendor").join("modules.txt"),
        );
    let mut list_args = vec![
        OsString::from("list"),
        OsString::from("-deps"),
        OsString::from("-test"),
        OsString::from("-json"),
        OsString::from("-e"),
        OsString::from(if vendor {
            "-mod=vendor"
        } else {
            "-mod=readonly"
        }),
    ];
    if !build_configuration.tags.is_empty() {
        list_args.push(OsString::from(format!(
            "-tags={}",
            build_configuration.tags.join(",")
        )));
    }
    let list_patterns: Vec<String> = if domain.gowork_path.is_empty() {
        discovery.workspace_patterns.clone()
    } else {
        domain
            .modules
            .iter()
            .map(|(_, module)| format!("{module}/..."))
            .collect()
    };
    list_args.extend(list_patterns.iter().map(OsString::from));
    let mut list_env = target_environment(
        discovery,
        &environment,
        &build_configuration.goos,
        &build_configuration.goarch,
        &selected_cache,
    );
    // The environment's GOWORK names the project's own tree; the tool reads
    // the private copy that this invocation runs in.
    set_env(&mut list_env, "GOWORK", &command_gowork);
    let list_invocation = GoInvocation {
        args: list_args,
        env: list_env,
        stdout_limit: MAX_GO_LIST_STDOUT_BYTES,
        description: "Go package discovery",
    };
    let package_bytes = match runner.run_with_stderr(
        executable,
        &root,
        discovery,
        &list_invocation,
        cancellation,
    ) {
        Ok(output) if go_list_stderr_is_benign(&output.stderr, &list_patterns) => output.stdout,
        Ok(output) => {
            refuse_with(UnverifiableDiscoveryRead::ProcessOutput);
            // No canonical matches other acquisition failures and lets reconciliation clear stale profiles.
            let message = String::from_utf8_lossy(&output.stderr);
            let trimmed = message.trim();
            let message = if trimmed.is_empty() {
                message.into_owned()
            } else {
                trimmed.to_owned()
            };
            return failed_outcome("go.list_unverified_stderr", message, cancellation, limits);
        }
        Err(error) => {
            if cancellation.is_some_and(CancellationToken::is_cancelled) {
                refuse_with(UnverifiableDiscoveryRead::ProcessOutput);
                return failed_outcome("go.list_failed", error.message(), cancellation, limits);
            }
            let exited_normally = error.exited_normally();
            let message = error.message();
            let receipts_certified = if exited_normally {
                base_certified
                    && record_failed_or_incomplete_list_receipts(
                        project,
                        domain,
                        &receipt_root,
                        &environment,
                        vendor,
                        Some(&message),
                        observed_workspace_go_sources,
                    )
            } else {
                refuse_with(UnverifiableDiscoveryRead::ProcessOutput);
                false
            };
            let mut outcome = failed_outcome_with_basis(
                "go.list_failed",
                message.clone(),
                cancellation,
                limits,
                receipts_certified,
            );
            // An unsuccessful root invocation has no per-file selection
            // authority. Retain its structured failure alongside inventory
            // placements instead of erasing them with an empty tool profile.
            let packages = discovery
                .workspace_patterns
                .iter()
                .map(|pattern| GoPackage {
                    import_path: pattern.clone(),
                    name: String::new(),
                    dir: receipt_root.clone(),
                    standard: false,
                    incomplete: true,
                    error: Some(GoPackageError {
                        err: message.clone(),
                        import_stack: Vec::new(),
                        pos: String::new(),
                    }),
                    module: None,
                    go_files: Vec::new(),
                    cgo_files: Vec::new(),
                    ignored_go_files: Vec::new(),
                    imports: Vec::new(),
                    import_map: BTreeMap::new(),
                    for_test: String::new(),
                    test_go_files: Vec::new(),
                    x_test_go_files: Vec::new(),
                    test_imports: Vec::new(),
                    x_test_imports: Vec::new(),
                    deps_errors: Vec::new(),
                    ..Default::default()
                })
                .collect();
            outcome.canonical = Some(GoPackageDiscovery {
                domain: domain.clone(),
                input_digest: None,
                failure: outcome
                    .failure
                    .as_ref()
                    .map(|failure| failure.message.clone()),
                packages,
                environment: environment.clone(),
                build_configuration: build_configuration.clone(),
                workspace_patterns: discovery.workspace_patterns.clone(),
                vendor,
            });
            return outcome;
        }
    };
    if cancellation.is_some_and(CancellationToken::is_cancelled) {
        refuse_with(UnverifiableDiscoveryRead::ProcessOutput);
        return cancelled_outcome().into();
    }
    let mut packages = match parse_package_stream(&package_bytes) {
        Ok(packages) => packages,
        Err(error) => {
            refuse_with(UnverifiableDiscoveryRead::ProcessOutput);
            return failed_outcome("go.list_invalid_json", error, cancellation, limits);
        }
    };
    let retained_bytes = package_bytes.len();
    drop(package_bytes);
    // Classify while the go-list output and its generated cache files are
    // still one observation. Publication must not reread ephemeral cache files.
    let tested = packages
        .iter()
        .filter(|p| {
            p.for_test.is_empty() && (!p.test_go_files.is_empty() || !p.x_test_go_files.is_empty())
        })
        .map(|p| p.import_path.clone())
        .collect::<BTreeSet<_>>();
    if let Some(cache) = environment.settings.get("GOCACHE") {
        packages.retain(|package| !synthetic_testmain(package, &tested, Path::new(cache)));
    }
    if project.host_external_context().is_some()
        && !rebase_and_verify_hosted_go_packages(
            project,
            effective_root,
            &environment,
            &mut packages,
        )
    {
        refuse_with(UnverifiableDiscoveryRead::ProcessOutput);
        return failed_outcome(
            "go.host_checkout_mismatch",
            "Go tool package files do not match the pinned tree revision".to_owned(),
            cancellation,
            limits,
        );
    }
    let needs_cgo_probe = domain.directory.is_empty()
        && discovery.mode == GoDependencyDiscoveryMode::FullProduction
        && packages.iter().any(|package| {
            package.cgo_files.is_empty()
                && package.ignored_go_files.iter().any(|path| {
                    !path
                        .file_name()
                        .and_then(OsStr::to_str)
                        .is_some_and(|name| name.ends_with("_test.go"))
                })
        });
    let mut receipts_certified = base_certified;
    if !needs_cgo_probe {
        receipts_certified = base_certified
            && record_package_receipts(
                project,
                domain,
                &receipt_root,
                &environment,
                &packages,
                vendor,
                discovery.mode,
                &mut ext_receipt_count,
                receipt_cache,
            );
    }
    let certify_incomplete = |packages: &[GoPackage]| {
        if !packages.iter().any(|package| {
            package.incomplete || package.error.is_some() || !package.deps_errors.is_empty()
        }) {
            return true;
        }
        if !go_list_incomplete_packages_certified(packages)
            || (vendor
                && !record_missing_vendor_package_receipts(project, &root, &receipt_root, packages))
        {
            refuse_with(UnverifiableDiscoveryRead::ProcessOutput);
            return false;
        }
        record_failed_or_incomplete_list_receipts(
            project,
            domain,
            &receipt_root,
            &environment,
            vendor,
            None,
            observed_workspace_go_sources,
        )
    };
    receipts_certified &= certify_incomplete(&packages);
    let canonical = GoPackageDiscovery {
        domain: domain.clone(),
        input_digest: None,
        failure: None,
        packages: packages.clone(),
        environment: environment.clone(),
        build_configuration: build_configuration.clone(),
        workspace_patterns: discovery.workspace_patterns.clone(),
        vendor,
    };
    let finish = |mut outcome: GoDiscoveryOutcome| {
        outcome.canonical = Some(canonical);
        outcome.retained_bytes = retained_bytes;
        outcome
    };
    if !domain.directory.is_empty() {
        return finish(DependencyDiscoveryOutcome::complete(Vec::new()).into());
    }
    if discovery.mode == GoDependencyDiscoveryMode::CuratedPackEvidence {
        return finish(
            build_curated_pack_evidence_outcome(
                packages,
                &environment,
                &build_configuration.goos,
                &build_configuration.goarch,
                discovery,
                vendor,
                limits,
                receipts_certified,
            )
            .into(),
        );
    }
    debug_assert_eq!(discovery.mode, GoDependencyDiscoveryMode::FullProduction);
    if needs_cgo_probe {
        let mut cgo_invocation = list_invocation;
        set_env(&mut cgo_invocation.env, "CGO_ENABLED", OsStr::new("1"));
        cgo_invocation.description = "Go cgo surface discovery";
        let cgo_bytes = match runner.run_with_stderr(
            executable,
            &root,
            discovery,
            &cgo_invocation,
            cancellation,
        ) {
            Ok(output) if go_list_stderr_is_benign(&output.stderr, &list_patterns) => output.stdout,
            Ok(output) => {
                refuse_with(UnverifiableDiscoveryRead::ProcessOutput);
                let message = String::from_utf8_lossy(&output.stderr);
                let trimmed = message.trim();
                let message = if trimmed.is_empty() {
                    message.into_owned()
                } else {
                    trimmed.to_owned()
                };
                return finish(failed_outcome(
                    "go.cgo_probe_unverified_stderr",
                    message,
                    cancellation,
                    limits,
                ));
            }
            Err(error) => {
                refuse_with(UnverifiableDiscoveryRead::ProcessOutput);
                return finish(failed_outcome(
                    "go.cgo_probe_failed",
                    error.message(),
                    cancellation,
                    limits,
                ));
            }
        };
        if cancellation.is_some_and(CancellationToken::is_cancelled) {
            refuse_with(UnverifiableDiscoveryRead::ProcessOutput);
            return finish(cancelled_outcome().into());
        }
        let mut cgo_packages = match parse_package_stream(&cgo_bytes) {
            Ok(packages) => packages,
            Err(error) => {
                refuse_with(UnverifiableDiscoveryRead::ProcessOutput);
                return finish(failed_outcome(
                    "go.cgo_probe_invalid_json",
                    error,
                    cancellation,
                    limits,
                ));
            }
        };
        drop(cgo_bytes);
        let cgo_tested = cgo_packages
            .iter()
            .filter(|p| {
                p.for_test.is_empty()
                    && (!p.test_go_files.is_empty() || !p.x_test_go_files.is_empty())
            })
            .map(|p| p.import_path.clone())
            .collect::<BTreeSet<_>>();
        if let Some(cache) = environment.settings.get("GOCACHE") {
            cgo_packages
                .retain(|package| !synthetic_testmain(package, &cgo_tested, Path::new(cache)));
        }
        if project.host_external_context().is_some()
            && !rebase_and_verify_hosted_go_packages(
                project,
                effective_root,
                &environment,
                &mut cgo_packages,
            )
        {
            refuse_with(UnverifiableDiscoveryRead::ProcessOutput);
            return finish(failed_outcome(
                "go.cgo_probe_host_mismatch",
                "Go cgo package files do not match the pinned tree revision".to_owned(),
                cancellation,
                limits,
            ));
        }
        if !certify_incomplete(&cgo_packages) {
            refuse_with(UnverifiableDiscoveryRead::ProcessOutput);
            return finish(failed_outcome(
                "go.cgo_probe_incomplete",
                "Go cgo surface discovery was not verifiable".to_owned(),
                cancellation,
                limits,
            ));
        }
        receipts_certified &= record_package_receipts(
            project,
            domain,
            &receipt_root,
            &environment,
            packages.iter().chain(&cgo_packages),
            vendor,
            discovery.mode,
            &mut ext_receipt_count,
            receipt_cache,
        );
        let cgo_files = cgo_packages
            .into_iter()
            .filter(|package| !package.cgo_files.is_empty())
            .map(|package| (package.import_path, package.cgo_files))
            .collect::<BTreeMap<_, _>>();
        for package in &mut packages {
            if let Some(files) = cgo_files.get(&package.import_path) {
                package.cgo_files.clone_from(files);
            }
        }
        #[cfg(test)]
        CGO_RECEIPT_COUNT_FOR_TEST.with(|count| count.set(Some(ext_receipt_count)));
    }
    finish(
        build_outcome(
            project,
            packages,
            &environment,
            &product_root,
            &build_configuration.goos,
            &build_configuration.goarch,
            discovery,
            vendor,
            limits,
            receipts_certified,
        )
        .into(),
    )
}

#[allow(clippy::too_many_arguments)]
fn build_curated_pack_evidence_outcome(
    packages: Vec<GoPackage>,
    environment: &GoEnvironment,
    goos: &str,
    goarch: &str,
    config: &GoDependencyDiscoveryConfig,
    vendor: bool,
    limits: &DependencyPackLimits,
    receipts_certified: bool,
) -> DependencyDiscoveryOutcome {
    let mut modules = BTreeMap::new();
    let mut diagnostics = Vec::new();
    let mut observed_standard = false;
    for package in packages {
        push_package_incompleteness_diagnostic(
            &package,
            &mut diagnostics,
            limits,
            receipts_certified,
        );
        if package.module.as_ref().is_some_and(|module| module.main) {
            continue;
        }
        if package.standard {
            observed_standard |=
                !package.incomplete && package.error.is_none() && package.deps_errors.is_empty();
            continue;
        }
        let Some(module) = package.module else {
            diagnostics.push(error_diagnostic_with_basis(
                "go.module_missing",
                Some(package.import_path.clone()),
                format!("Go package {} has no module metadata", package.import_path),
                limits,
                receipts_certified,
            ));
            continue;
        };
        modules.entry(module_id(&module)).or_insert(module);
    }

    let target = format!(
        "go-{}-{}",
        goos.to_ascii_lowercase(),
        goarch.to_ascii_lowercase()
    );
    let configuration = configuration_identity(config, vendor);
    let toolchain = CatalogCoordinate {
        name: "go".to_owned(),
        version: go_version(&environment.goversion),
    };
    let mut dependencies = modules
        .into_iter()
        .map(|(module_id, module)| ResolvedDependency {
            id: format!("go:curated:{module_id}"),
            evidence: SemanticModelActivationEvidence {
                authored_block: None,
                language: "go".to_owned(),
                ecosystem: "go-module".to_owned(),
                package: None,
                module: Some(CatalogCoordinate {
                    name: module.path.clone(),
                    version: module_version(&module.version),
                }),
                toolchain: Some(toolchain.clone()),
                target: Some(target.clone()),
                configuration: Some(configuration.clone()),
                production_input_digest: None,
                verified_raw_artifacts: Vec::new(),
            },
            provenance: module_provenance(&module),
            artifacts: Vec::new(),
            scope: DependencyScope::Unknown,
            declared_by: None,
        })
        .collect::<Vec<_>>();
    if observed_standard && let Some(version) = &toolchain.version {
        dependencies.push(ResolvedDependency {
            id: format!("go:curated:stdlib:{version}"),
            evidence: SemanticModelActivationEvidence {
                authored_block: None,
                language: "go".to_owned(),
                ecosystem: "go-stdlib".to_owned(),
                package: None,
                module: None,
                toolchain: Some(toolchain),
                target: Some(target),
                configuration: Some(configuration),
                production_input_digest: None,
                verified_raw_artifacts: Vec::new(),
            },
            provenance: vec![DependencyProvenance {
                key: "go.version".to_owned(),
                value: environment.goversion.clone(),
            }],
            artifacts: Vec::new(),
            scope: DependencyScope::Unknown,
            declared_by: None,
        });
    }

    let mut suppressed_diagnostics = SuppressedDiagnostics::default();
    if dependencies.len() > limits.max_dependencies {
        // Dropped dependencies are not diagnostics; the breach itself is
        // reported as the error diagnostic pushed here.
        suppressed_diagnostics.warnings = dependencies.len() - limits.max_dependencies;
        dependencies.truncate(limits.max_dependencies);
        diagnostics.push(error_diagnostic(
            "limit.dependencies",
            None,
            format!(
                "Go dependency discovery exceeded the configured limit {}",
                limits.max_dependencies
            ),
            limits,
        ));
    }
    if diagnostics.len() > limits.max_diagnostics {
        // Go discovery emits error-severity diagnostics only.
        suppressed_diagnostics.errors = diagnostics.len() - limits.max_diagnostics;
        diagnostics.truncate(limits.max_diagnostics);
    }
    DependencyDiscoveryOutcome {
        incomplete_reason: None,
        profile: DependencyDiscoveryProfile {
            metadata_inputs_considered: 2,
            dependencies_resolved: dependencies.len(),
            informational_evidence: Vec::new(),
        },
        dependencies,
        complete: diagnostics.is_empty() && suppressed_diagnostics.total() == 0,
        diagnostics,
        suppressed_diagnostics,
        cancelled: false,
    }
}

fn hardened_environment(config: &GoDependencyDiscoveryConfig) -> Vec<(OsString, OsString)> {
    let build_configuration = host_build_configuration(config);
    let mut env = reviewed_host_environment(|name| {
        let value = std::env::var_os(name);
        report_external_discovery_read(ExternalDiscoveryRead::Environment {
            name: name.into(),
            value: value.clone(),
            working_directory: None,
        });
        value
    });
    // Pin GOFLAGS in the child environment, and also record the host value
    // conservatively so host GOFLAGS changes invalidate cached activation.
    report_external_discovery_read(ExternalDiscoveryRead::Environment {
        name: "GOFLAGS".into(),
        value: std::env::var_os("GOFLAGS"),
        working_directory: None,
    });
    env.extend([
        // #7002: belt-and-braces against git credential prompts; downloads and VCS stamping are already disabled.
        os_env("GIT_TERMINAL_PROMPT", "0"),
        os_env("GOTOOLCHAIN", "local"),
        os_env("GOPROXY", "off"),
        os_env("GOSUMDB", "off"),
        os_env("GOENV", "off"),
        os_env("GOWORK", "off"),
        os_env("GOFLAGS", "-buildvcs=false"),
        os_env(
            "CGO_ENABLED",
            if build_configuration.cgo_enabled {
                "1"
            } else {
                "0"
            },
        ),
    ]);
    if let Some(path) = &config.gopath {
        env.push((OsString::from("GOPATH"), path.as_os_str().to_os_string()));
    }
    if let Some(path) = &config.gomodcache {
        env.push((
            OsString::from("GOMODCACHE"),
            path.as_os_str().to_os_string(),
        ));
    }
    if let Some(goos) = &config.goos {
        env.push(os_env("GOOS", goos));
    }
    if let Some(goarch) = &config.goarch {
        env.push(os_env("GOARCH", goarch));
    }
    env
}

/// The one `go env -json` capture. It names no key, so it reports the Go
/// command's complete effective configuration under `env`, the hardened
/// environment discovery runs `go list` in. [`GoEnvironment`] keeps all of it, and
/// the build profile folds it (#11607).
fn go_env_invocation(env: Vec<(OsString, OsString)>, description: &'static str) -> GoInvocation {
    GoInvocation {
        args: ["env", "-json"].into_iter().map(OsString::from).collect(),
        env,
        stdout_limit: MAX_GO_ENV_STDOUT_BYTES,
        description,
    }
}

fn is_go_workspace_input(rel_path: &Path) -> bool {
    rel_path.extension().is_some_and(|ext| ext == "go")
        || matches!(
            rel_path.file_name().and_then(|name| name.to_str()),
            Some("go.mod" | "go.work")
        )
        || rel_path.ends_with(Path::new("vendor/modules.txt"))
}

// Match omissions against each inventory's file and directory predicates.
fn go_listing_omissions<'a>(
    project: &dyn Project,
    listing: &'a SharedWorkspaceFileListing,
    dir_may_contain: impl Fn(&Path) -> bool,
    matches: impl Fn(&Path) -> bool,
) -> Vec<&'a brokk_bifrost_core::analyzer::project::WorkspaceFileOmission> {
    let mut matcher = ListingOmissionMatcher::new(listing.omissions());
    let mut rows: Vec<_> = listing.omissions().iter().collect();
    rows.sort_unstable();
    rows.into_iter()
        .filter(|row| {
            if matches!(
                row.reason,
                WorkspaceFileOmissionReason::Symlink | WorkspaceFileOmissionReason::NonUtf8Name
            ) && listing
                .files()
                .contains(&ProjectFile::new(project.root(), &row.path))
            {
                return false;
            }
            matcher.omission_may_hide(row, &dir_may_contain, &matches)
        })
        .collect()
}

/// A private, short-lived copy of the project's Go workspace inputs.
///
/// `go env`, `go list` and the cgo probe read a checkout. A tree-backed
/// project's host checkout may hold edits, extra untracked `.go` files, or no
/// working tree at all (a bare repository), so discovery runs those commands
/// against this copy of the pinned tree instead. The copy lives only for the
/// call that made it and is removed when the guard drops.
struct GoWorkspaceStaging {
    // Held only to remove the copied tree when staging ends.
    _directory: tempfile::TempDir,
    root: PathBuf,
}

impl GoWorkspaceStaging {
    fn root(&self) -> &Path {
        &self.root
    }
}

#[cfg(test)]
type GoStagingFileCopiedHook = Box<dyn FnOnce(&Path)>;

#[cfg(test)]
thread_local! {
    static GO_STAGING_FILE_COPIED_HOOK:
        std::cell::RefCell<Option<GoStagingFileCopiedHook>> = const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
fn on_go_staging_file_copied(hook: impl FnOnce(&Path) + 'static) {
    GO_STAGING_FILE_COPIED_HOOK.with(|slot| *slot.borrow_mut() = Some(Box::new(hook)));
}

/// Copy a tree-backed project's Go workspace inputs into a private directory.
///
/// `None` means `project` is a live-disk project (`host_external_context()` is
/// `None`), so the toolchain may run directly in `host_root`. Every tree-backed
/// project gets private staging so untracked files, edits to manifests or
/// `go.sum`, or modified embedded assets in the host checkout never leak into
/// discovery—even when the project's logical root happens to match `host_root`.
///
/// Every relative path is validated before it is written, the directory is
/// canonicalized so the tool's absolute package paths rebase deterministically,
/// and nothing is created as or through a symlink. Files named by a package's
/// `//go:embed` directives are staged too: the Go command requires the matched
/// files on disk or it reports the package incomplete.
fn stage_tree_go_inputs(
    project: &dyn Project,
    cancellation: Option<&CancellationToken>,
) -> Result<Option<GoWorkspaceStaging>, String> {
    if project.host_external_context().is_none() {
        return Ok(None);
    }
    if cancellation.is_some_and(CancellationToken::is_cancelled) {
        return Err("Go workspace staging was cancelled".to_owned());
    }
    let directory = tempfile::Builder::new()
        .prefix("bifrost-go-workspace-")
        .tempdir()
        .map_err(|error| format!("cannot create a private Go workspace: {error}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o700))
            .map_err(|error| format!("cannot restrict the private Go workspace: {error}"))?;
    }
    let root = directory
        .path()
        .canonicalize()
        .map_err(|error| format!("cannot resolve the private Go workspace: {error}"))?;
    let listing = project
        .all_files_with_omissions()
        .map_err(|error| format!("cannot list Go workspace inputs: {error}"))?;
    let files = listing.files();
    #[cfg(test)]
    let notify_staged_file = || {
        GO_STAGING_FILE_COPIED_HOOK.with(|hook| {
            if let Some(hook) = hook.borrow_mut().take() {
                hook(directory.path());
            }
        });
    };
    let stage = |rel: &Path, bytes: &[u8]| -> Result<(), String> {
        validate_staged_relative_path(rel)?;
        let destination = root.join(rel);
        if let Some(parent) = destination.parent() {
            std::fs::create_dir_all(parent).map_err(|error| {
                format!(
                    "cannot create Go workspace directory {}: {error}",
                    parent.display()
                )
            })?;
        }
        std::fs::write(&destination, bytes).map_err(|error| {
            format!(
                "cannot write Go workspace input {}: {error}",
                destination.display()
            )
        })?;
        Ok(())
    };
    // The package directory and normalized pattern of every `//go:embed`
    // directive in a staged Go source.
    let mut embed_patterns: Vec<(PathBuf, String)> = Vec::new();
    for file in files.iter() {
        if cancellation.is_some_and(CancellationToken::is_cancelled) {
            return Err("Go workspace staging was cancelled".to_owned());
        }
        let rel = file.rel_path();
        if !is_staged_go_workspace_input(rel) {
            continue;
        }
        let snapshot = project.read_file_snapshot(file).map_err(|error| {
            format!("cannot read Go workspace input {}: {error}", rel.display())
        })?;
        stage(rel, snapshot.bytes())?;
        #[cfg(test)]
        notify_staged_file();
        if cancellation.is_some_and(CancellationToken::is_cancelled) {
            return Err("Go workspace staging was cancelled".to_owned());
        }
        if rel.extension().and_then(OsStr::to_str) == Some("go")
            && let Ok(source) = std::str::from_utf8(snapshot.bytes())
        {
            let package_dir = rel.parent().unwrap_or(Path::new("")).to_path_buf();
            embed_patterns.extend(
                parse_go_embed_directives(source)
                    .into_iter()
                    .map(|pattern| (package_dir.clone(), pattern)),
            );
        }
    }
    let omissions = go_listing_omissions(
        project,
        &listing,
        |_| true,
        |rel| {
            is_staged_go_workspace_input(rel)
            || brokk_bifrost_analysis::analyzer::store::WorkspaceConfigurationInput::is_native_input(
                brokk_bifrost_core::analyzer::model::Language::Go, rel)
            || embed_patterns.iter().any(|(package_dir, pattern)| {
                rel.strip_prefix(package_dir)
                    .ok()
                    .and_then(go_embed_relative_path)
                    .is_some_and(|sub_rel| go_embed_pattern_matches(pattern, &sub_rel))
            })
        },
    );
    if let Some(omission) = omissions.first() {
        return Err(format!(
            "Go workspace input may be omitted at {}: {:?}",
            omission.path.display(),
            omission.reason
        ));
    }
    // A `//go:embed` pattern names files that are not Go build inputs. Without
    // them `go list` reports that the pattern matched no files and marks the
    // package incomplete, so stage every listed file a directive resolves to
    // inside its package directory. This pass runs only when a staged source
    // actually embeds something.
    if !embed_patterns.is_empty() {
        for file in files.iter() {
            if cancellation.is_some_and(CancellationToken::is_cancelled) {
                return Err("Go workspace staging was cancelled".to_owned());
            }
            let rel = file.rel_path();
            if is_staged_go_workspace_input(rel) {
                continue;
            }
            let embedded = embed_patterns.iter().any(|(package_dir, pattern)| {
                let Ok(package_relative) = rel.strip_prefix(package_dir) else {
                    return false;
                };
                let Some(sub_rel) = go_embed_relative_path(package_relative) else {
                    return false;
                };
                go_embed_pattern_matches(pattern, &sub_rel)
            });
            if !embedded {
                continue;
            }
            let snapshot = project.read_file_snapshot(file).map_err(|error| {
                format!("cannot read Go workspace input {}: {error}", rel.display())
            })?;
            stage(rel, snapshot.bytes())?;
            #[cfg(test)]
            notify_staged_file();
            if cancellation.is_some_and(CancellationToken::is_cancelled) {
                return Err("Go workspace staging was cancelled".to_owned());
            }
        }
    }
    if cancellation.is_some_and(CancellationToken::is_cancelled) {
        return Err("Go workspace staging was cancelled".to_owned());
    }
    Ok(Some(GoWorkspaceStaging {
        _directory: directory,
        root,
    }))
}

/// Whether one project file is an input the Go command reads from the
/// workspace: module and workspace manifests, Go sources, cgo and assembly
/// companions, and the whole `vendor` tree (its packages can embed files).
fn is_staged_go_workspace_input(rel: &Path) -> bool {
    if is_go_workspace_input(rel)
        || matches!(
            rel.file_name().and_then(OsStr::to_str),
            Some("go.sum" | "go.work.sum")
        )
        || rel
            .components()
            .any(|component| component.as_os_str() == OsStr::new("vendor"))
    {
        return true;
    }
    matches!(
        rel.extension().and_then(OsStr::to_str),
        Some("c" | "h" | "hh" | "hpp" | "cc" | "cpp" | "cxx" | "s" | "S" | "syso")
    )
}

/// The normalized `//go:embed` patterns of one Go source file.
///
/// Parsed from actual Go `comment` syntax nodes via `tree-sitter-go` so
/// `//go:embed` text inside raw string literals or multiline block comments is
/// never mistaken for an active directive. Each directive must be a line
/// comment with `//go:embed` followed by a space or
/// tab. Its arguments are Go string literals or unquoted tokens; a malformed or
/// unterminated literal ends the directive's arguments. Patterns that would
/// leave the package directory (an absolute path or a `..` segment) are dropped
/// rather than matched.
fn parse_go_embed_directives(source: &str) -> Vec<String> {
    if !source.contains("//go:embed") {
        return Vec::new();
    }
    let mut parser = tree_sitter::Parser::new();
    if parser
        .set_language(&tree_sitter_go::LANGUAGE.into())
        .is_err()
    {
        return Vec::new();
    }
    let Some(tree) = parser.parse(source, None) else {
        return Vec::new();
    };
    let mut patterns = Vec::new();
    let mut stack = vec![tree.root_node()];
    while let Some(node) = stack.pop() {
        if node.kind() == "comment" {
            let Some(text) = source.get(node.byte_range()) else {
                continue;
            };
            let text = text.trim_end_matches(['\r', '\n']);
            let Some(arguments) = text.strip_prefix("//go:embed") else {
                continue;
            };
            if !matches!(arguments.chars().next(), Some(' ' | '\t')) {
                continue;
            }
            let Some(line_prefix_start) =
                node.start_byte().checked_sub(node.start_position().column)
            else {
                continue;
            };
            if !source[line_prefix_start..node.start_byte()]
                .bytes()
                .all(|byte| matches!(byte, b' ' | b'\t'))
            {
                continue;
            }
            parse_go_embed_directive_arguments(arguments, &mut patterns);
            continue;
        }
        let mut cursor = node.walk();
        let children: Vec<_> = node.children(&mut cursor).collect();
        for child in children.into_iter().rev() {
            stack.push(child);
        }
    }
    patterns
}

fn parse_go_embed_directive_arguments(arguments: &str, patterns: &mut Vec<String>) {
    let characters: Vec<char> = arguments.chars().collect();
    let mut index = 0;
    while index < characters.len() {
        if matches!(characters[index], ' ' | '\t') {
            index += 1;
            continue;
        }
        let (token, next) = match characters[index] {
            '"' => match parse_go_embed_quoted(&characters, index) {
                Some(parsed) => parsed,
                None => break,
            },
            '`' => match parse_go_embed_raw(&characters, index) {
                Some(parsed) => parsed,
                None => break,
            },
            _ => {
                let start = index;
                while index < characters.len() && !matches!(characters[index], ' ' | '\t') {
                    index += 1;
                }
                (characters[start..index].iter().collect(), index)
            }
        };
        index = next;
        if let Some(pattern) = normalize_go_embed_pattern(&token) {
            patterns.push(pattern);
        }
    }
}

/// Decode the double-quoted Go string at `characters[start]`, returning its
/// value and the index just past the closing quote. `None` means the literal
/// is unterminated or holds an invalid escape.
fn parse_go_embed_quoted(characters: &[char], start: usize) -> Option<(String, usize)> {
    let mut decoded = Vec::new();
    let mut index = start + 1;
    while index < characters.len() {
        match characters[index] {
            '"' => return Some((String::from_utf8(decoded).ok()?, index + 1)),
            '\\' => {
                let (bytes, next) = parse_go_embed_escape(characters, index + 1)?;
                decoded.extend(bytes);
                index = next;
            }
            character => {
                let mut bytes = [0; 4];
                decoded.extend_from_slice(character.encode_utf8(&mut bytes).as_bytes());
                index += 1;
            }
        }
    }
    None
}

/// Decode one escape sequence of a Go string literal beginning at `start`.
fn parse_go_embed_escape(characters: &[char], start: usize) -> Option<(Vec<u8>, usize)> {
    let escaped = *characters.get(start)?;
    let simple = match escaped {
        'a' => Some('\u{7}'),
        'b' => Some('\u{8}'),
        'f' => Some('\u{c}'),
        'n' => Some('\n'),
        'r' => Some('\r'),
        't' => Some('\t'),
        'v' => Some('\u{b}'),
        '\\' => Some('\\'),
        '"' => Some('"'),
        '\'' => Some('\''),
        _ => None,
    };
    if let Some(character) = simple {
        let mut bytes = [0; 4];
        return Some((
            character.encode_utf8(&mut bytes).as_bytes().to_vec(),
            start + 1,
        ));
    }
    let hex = |digits: usize| -> Option<(u32, usize)> {
        let mut value = 0;
        for offset in 0..digits {
            value = value * 16 + characters.get(start + 1 + offset)?.to_digit(16)?;
        }
        Some((value, start + 1 + digits))
    };
    match escaped {
        'x' => {
            let (value, next) = hex(2)?;
            Some((vec![u8::try_from(value).ok()?], next))
        }
        'u' | 'U' => {
            let (value, next) = hex(if escaped == 'u' { 4 } else { 8 })?;
            let value = char::from_u32(value)?;
            let mut bytes = [0; 4];
            Some((value.encode_utf8(&mut bytes).as_bytes().to_vec(), next))
        }
        '0'..='7' => {
            let mut value = 0;
            for offset in 0..3 {
                value = value * 8 + characters.get(start + offset)?.to_digit(8)?;
            }
            Some((vec![u8::try_from(value).ok()?], start + 3))
        }
        _ => None,
    }
}

/// Decode the backtick raw string at `characters[start]`. `None` means the
/// literal is unterminated.
fn parse_go_embed_raw(characters: &[char], start: usize) -> Option<(String, usize)> {
    let mut index = start + 1;
    while index < characters.len() {
        if characters[index] == '`' {
            return Some((characters[start + 1..index].iter().collect(), index + 1));
        }
        index += 1;
    }
    None
}

/// Strip `all:`, `./` and a trailing `/` from one `//go:embed` pattern, and
/// refuse patterns that could name a path outside the package directory.
/// `"."` names the package directory itself.
fn normalize_go_embed_pattern(raw: &str) -> Option<String> {
    let mut pattern = raw.strip_prefix("all:").unwrap_or(raw);
    if pattern.is_empty() || pattern.starts_with('/') {
        return None;
    }
    while let Some(stripped) = pattern.strip_prefix("./") {
        pattern = stripped;
    }
    if pattern.starts_with('/') {
        return None;
    }
    let pattern = pattern.trim_end_matches('/');
    if pattern.is_empty() || pattern == "." {
        return Some(".".to_owned());
    }
    if pattern.split('/').any(|segment| segment == "..") {
        return None;
    }
    Some(pattern.to_owned())
}

/// A project file path relative to a package directory, spelt with `/`
/// separators, or `None` when it is not a plain UTF-8 relative path.
fn go_embed_relative_path(relative: &Path) -> Option<String> {
    let mut segments = Vec::new();
    for component in relative.components() {
        match component {
            Component::Normal(segment) => segments.push(segment.to_str()?),
            _ => return None,
        }
    }
    if segments.is_empty() {
        None
    } else {
        Some(segments.join("/"))
    }
}

/// Whether one normalized `//go:embed` pattern covers `sub_rel`, a
/// slash-separated path under the pattern's package directory.
///
/// Matching any leading run of `sub_rel`'s segments counts: in Go a pattern
/// that names a directory embeds every file in its subtree, and `"."` names
/// the package directory itself.
fn go_embed_pattern_matches(pattern: &str, sub_rel: &str) -> bool {
    if sub_rel.is_empty() {
        return false;
    }
    if pattern == "." {
        return true;
    }
    let pattern_segments: Vec<&str> = pattern.split('/').collect();
    let relative_segments: Vec<&str> = sub_rel.split('/').collect();
    if pattern_segments.len() > relative_segments.len() {
        return false;
    }
    pattern_segments
        .iter()
        .zip(&relative_segments[..pattern_segments.len()])
        .all(|(pattern, relative)| go_embed_segment_matches(pattern, relative))
}

/// Match one `path.Match` segment pattern against one path segment. `*`
/// matches any run of characters, `?` matches one, `[...]` is a character
/// class, and `\` escapes the next character.
fn go_embed_segment_matches(pattern: &str, name: &str) -> bool {
    let pattern: Vec<char> = pattern.chars().collect();
    let name: Vec<char> = name.chars().collect();
    let mut pattern_index = 0;
    let mut name_index = 0;
    let mut star_pattern = None;
    let mut star_name = 0;
    while name_index < name.len() {
        if pattern_index < pattern.len() {
            match pattern[pattern_index] {
                '*' => {
                    star_pattern = Some(pattern_index);
                    star_name = name_index;
                    pattern_index += 1;
                    continue;
                }
                '?' => {
                    pattern_index += 1;
                    name_index += 1;
                    continue;
                }
                '[' => {
                    if let Some((true, next)) =
                        go_embed_character_class(&pattern[pattern_index..], name[name_index])
                    {
                        pattern_index += next;
                        name_index += 1;
                        continue;
                    }
                }
                '\\' => {
                    if pattern_index + 1 < pattern.len()
                        && pattern[pattern_index + 1] == name[name_index]
                    {
                        pattern_index += 2;
                        name_index += 1;
                        continue;
                    }
                }
                character if character == name[name_index] => {
                    pattern_index += 1;
                    name_index += 1;
                    continue;
                }
                _ => {}
            }
        }
        let Some(star) = star_pattern else {
            return false;
        };
        star_name += 1;
        name_index = star_name;
        pattern_index = star + 1;
    }
    while pattern_index < pattern.len() && pattern[pattern_index] == '*' {
        pattern_index += 1;
    }
    pattern_index == pattern.len()
}

/// Match a `[...]` character class at the start of `pattern`, returning
/// whether `character` is a member and the index just past the closing `]`.
/// `None` reports a malformed class, as Go's `path.Match` does.
fn go_embed_character_class(pattern: &[char], character: char) -> Option<(bool, usize)> {
    let mut index = 1;
    let negated = matches!(pattern.get(index), Some('^'));
    if negated {
        index += 1;
    }
    let mut matched = false;
    let mut ranges = 0;
    while index < pattern.len() {
        if pattern[index] == ']' {
            return (ranges > 0).then_some((matched != negated, index + 1));
        }
        let (low, after_low) = go_embed_class_character(pattern, index)?;
        let (high, after_high) = if pattern.get(after_low) == Some(&'-')
            && pattern.get(after_low + 1).is_some_and(|next| *next != ']')
        {
            go_embed_class_character(pattern, after_low + 1)?
        } else {
            (low, after_low)
        };
        if (low..=high).contains(&character) {
            matched = true;
        }
        ranges += 1;
        index = after_high;
    }
    None
}

/// One character of a `[...]` class: a literal, or `\` followed by a literal.
fn go_embed_class_character(pattern: &[char], index: usize) -> Option<(char, usize)> {
    match *pattern.get(index)? {
        '\\' => Some((*pattern.get(index + 1)?, index + 2)),
        ']' | '-' => None,
        character => Some((character, index + 1)),
    }
}

/// Refuse a relative path that is not a plain sequence of normal components.
/// A private copy never creates or follows a symlink, so a path that could
/// name a different directory than the project's (an absolute path, `..`, an
/// empty component or a NUL) is not a project member.
fn validate_staged_relative_path(rel: &Path) -> Result<(), String> {
    if rel.as_os_str().is_empty() {
        return Err("Go workspace input has an empty path".to_owned());
    }
    for component in rel.components() {
        match component {
            Component::Normal(part)
                if part.to_str().is_some() && !part.as_encoded_bytes().contains(&0) => {}
            _ => {
                return Err(format!(
                    "Go workspace input path {} is not a plain relative path",
                    rel.display()
                ));
            }
        }
    }
    Ok(())
}

/// The durable spelling of `go env`'s GOWORK after discovery ran in a staged
/// copy: the staged directory dies after the call, so the environment, receipts
/// and published context name the project's own tree instead.
fn rebase_staged_gowork(
    project: &dyn Project,
    staged_root: &Path,
    gowork_path: &str,
    environment: &mut GoEnvironment,
) {
    if environment.gowork.is_empty() || environment.gowork == "off" {
        return;
    }
    // Prefer the tool's own cleaned relative spelling so a later re-observation
    // of the same toolchain folds the same environment digest. If the tool
    // echoed another spelling, the requested project path is still the only
    // durable one, so a private copy's path never escapes.
    let rel = strip_source_root(Path::new(&environment.gowork), staged_root)
        .unwrap_or_else(|| PathBuf::from(gowork_path));
    environment.gowork = project.root().join(rel).to_string_lossy().into_owned();
}

/// The source-root-relative spelling of a path the tool reported.
///
/// A private copy's root is canonicalized, so on Windows it is a verbatim
/// (`\\?\`) path while the tool may report an ordinary one. Normalization
/// collapses that spelling difference, and no `..` can appear in a path the
/// tool resolved beneath its own working directory.
fn strip_source_root(path: &Path, source_root: &Path) -> Option<PathBuf> {
    if let Ok(rel) = path.strip_prefix(source_root) {
        return Some(rel.to_path_buf());
    }
    let normalized_path = path.to_path_buf().normalize();
    let normalized_root = source_root.to_path_buf().normalize();
    normalized_path
        .strip_prefix(&normalized_root)
        .ok()
        .map(Path::to_path_buf)
}

/// Rewrite a path the tool reported beneath the root it ran in to the same
/// coordinate beneath the project root. The root is the host checkout when no
/// staging was needed and the private copy otherwise.
fn rebase_path_from_source_root(
    path: &Path,
    source_root: &Path,
    project_root: &Path,
) -> Option<PathBuf> {
    strip_source_root(path, source_root).map(|rel| project_root.join(rel))
}

fn rebase_source_root_context(module: &mut GoModule, source_root: &Path, project_root: &Path) {
    if let Some(rebased) = rebase_path_from_source_root(&module.dir, source_root, project_root) {
        module.dir = rebased;
    }
    if let Some(rebased) = rebase_path_from_source_root(&module.go_mod, source_root, project_root) {
        module.go_mod = rebased;
    }
}

/// Rebase the packages a tool run reported beneath `source_root` (the host
/// checkout, or the private staged copy) to the project root, and verify that
/// every workspace file it named is still a member of the pinned tree. A
/// file that is not a member means the tool saw something the tree does not
/// hold, so the caller must fail closed.
fn rebase_and_verify_hosted_go_packages(
    project: &dyn Project,
    source_root: &Path,
    environment: &GoEnvironment,
    packages: &mut [GoPackage],
) -> bool {
    let project_root = project.root();
    let gocache = environment
        .settings
        .get("GOCACHE")
        .filter(|value| !value.is_empty())
        .map(|value| PathBuf::from(value).normalize());
    for package in packages.iter_mut() {
        if let Some(rebased) = rebase_path_from_source_root(&package.dir, source_root, project_root)
        {
            let is_synthesized_test_main =
                package.import_path.ends_with(".test") && package.name == "main";
            if let Ok(rel_dir) = rebased.strip_prefix(project_root) {
                for name in &package.go_files {
                    // `go list -test` synthesizes `<pkg>.test` (`package main`)
                    // with an absolute `_testmain.go` path inside `GOCACHE`;
                    // `record_package_receipts` independently verifies its
                    // canonical `GOCACHE` containment.
                    if is_synthesized_test_main
                        && name.is_absolute()
                        && gocache
                            .as_ref()
                            .is_some_and(|cache| name.clone().normalize().starts_with(cache))
                    {
                        continue;
                    }
                    let rel = if name.is_absolute() {
                        let Some(rel) = strip_source_root(name, source_root) else {
                            return false;
                        };
                        rel
                    } else if rel_dir.as_os_str().is_empty() {
                        name.clone()
                    } else {
                        rel_dir.join(name)
                    };
                    if project.file_by_rel_path(&rel).is_none() {
                        return false;
                    }
                }
                for name in package
                    .cgo_files
                    .iter()
                    .chain(&package.test_go_files)
                    .chain(&package.x_test_go_files)
                {
                    let rel = if name.is_absolute() {
                        let Some(rel) = strip_source_root(name, source_root) else {
                            return false;
                        };
                        rel
                    } else if rel_dir.as_os_str().is_empty() {
                        name.clone()
                    } else {
                        rel_dir.join(name)
                    };
                    if project.file_by_rel_path(&rel).is_none() {
                        return false;
                    }
                }
            }
            package.dir = rebased;
        }
        if let Some(module) = package.module.as_mut() {
            rebase_source_root_context(module, source_root, project_root);
            if let Some(replacement) = module.replace.as_mut() {
                rebase_source_root_context(replacement, source_root, project_root);
            }
        }
    }
    true
}

fn validate_config(config: &GoDependencyDiscoveryConfig) -> Result<(), String> {
    if config.workspace_patterns.is_empty() {
        return Err("Go dependency discovery requires at least one workspace pattern".to_owned());
    }
    for pattern in &config.workspace_patterns {
        if pattern.is_empty() || pattern.starts_with('-') || pattern.contains('\0') {
            return Err(format!("invalid Go workspace pattern {pattern:?}"));
        }
    }
    if let Some(goos) = &config.goos
        && !valid_go_identifier(goos)
    {
        return Err(format!("invalid GOOS value {goos:?}"));
    }
    if let Some(goarch) = &config.goarch
        && !valid_go_identifier(goarch)
    {
        return Err(format!("invalid GOARCH value {goarch:?}"));
    }
    for tag in &config.build_tags {
        if !valid_go_identifier(tag) {
            return Err(format!("invalid Go build tag {tag:?}"));
        }
    }
    Ok(())
}

fn valid_go_identifier(value: &str) -> bool {
    !value.is_empty()
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'.'))
}

// Select before starting Go: its module index writes even for `go list -e`.
fn go_cache_candidates(
    mut env: impl FnMut(&str) -> Option<OsString>,
    fallback: Option<PathBuf>,
) -> Vec<PathBuf> {
    let explicit = env("GOCACHE").filter(|v| !v.is_empty());
    if explicit.as_deref() == Some(OsStr::new("off")) {
        return Vec::new();
    }
    // The reviewed child environment omits XDG_CACHE_HOME; the machine cache
    // fallback independently honors BIFROST_CACHE_ROOT and XDG_CACHE_HOME.
    let first = explicit.map(PathBuf::from).or_else(|| {
        if cfg!(windows) {
            env("LOCALAPPDATA")
                .filter(|v| !v.is_empty())
                .map(PathBuf::from)
                .map(|p| p.join("go-build"))
        } else if cfg!(target_os = "macos") {
            env("HOME")
                .filter(|v| !v.is_empty())
                .map(PathBuf::from)
                .map(|p| p.join("Library/Caches/go-build"))
        } else {
            env("HOME")
                .filter(|v| !v.is_empty())
                .map(PathBuf::from)
                .map(|p| p.join(".cache/go-build"))
        }
    });
    first.into_iter().chain(fallback).collect()
}

fn resolve_go_cache_path(path: &Path) -> Option<(PathBuf, PathBuf)> {
    use std::path::Component;
    if !path.is_absolute()
        || path == Path::new("off")
        || path.to_str().is_none()
        || path
            .components()
            .any(|part| matches!(part, Component::ParentDir))
    {
        return None;
    }
    let mut resolved = PathBuf::new();
    let mut nearest = PathBuf::new();
    for component in path.components() {
        match component {
            Component::Prefix(_) | Component::RootDir => {
                resolved.push(component.as_os_str());
                nearest = resolved.clone();
            }
            Component::CurDir => {}
            Component::ParentDir => return None,
            Component::Normal(part) => {
                resolved.push(part);
                match resolved.symlink_metadata() {
                    Ok(_) => {
                        resolved = resolved.canonicalize().ok()?;
                        nearest = resolved.clone();
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                    Err(_) => return None,
                }
            }
        }
    }
    Some((resolved, nearest))
}

fn usable_go_cache_path(
    path: &Path,
    roots: &[PathBuf],
    staging_parent: Option<&Path>,
) -> Option<(PathBuf, PathBuf)> {
    let (resolved, nearest) = resolve_go_cache_path(path)?;
    let normalized = path.to_path_buf().normalize();
    if let Some(parent) = staging_parent {
        let lexical = parent.to_path_buf().normalize();
        let canonical = parent.canonicalize().ok();
        if [&normalized, &resolved].iter().any(|candidate| {
            lexical.starts_with(candidate)
                || canonical.as_ref().is_some_and(|p| p.starts_with(candidate))
        }) {
            return None;
        }
    }
    roots
        .iter()
        .all(|root| {
            let lexical = root.clone().normalize();
            let canonical = root.canonicalize().ok();
            [&normalized, &resolved].iter().all(|candidate| {
                !candidate.starts_with(&lexical)
                    && !lexical.starts_with(candidate)
                    && !canonical.as_ref().is_some_and(|root| {
                        candidate.starts_with(root) || root.starts_with(candidate)
                    })
            })
        })
        .then_some((resolved, nearest))
}

#[cfg(unix)]
fn is_bucket_dir_writable(bucket: &Path) -> bool {
    use std::os::unix::ffi::OsStrExt;
    let Ok(path) = std::ffi::CString::new(bucket.as_os_str().as_bytes()) else {
        return false;
    };
    // Bionic rejects every nonzero faccessat flag, including AT_EACCESS, with
    // EINVAL. Android never runs code with euid != uid, so flags 0 checks the
    // same effective credentials there. Elsewhere AT_EACCESS preserves
    // effective-UID and ACL semantics.
    #[cfg(target_os = "android")]
    const ACCESS_FLAGS: libc::c_int = 0;
    #[cfg(not(target_os = "android"))]
    const ACCESS_FLAGS: libc::c_int = libc::AT_EACCESS;
    // SAFETY: path is NUL-terminated and remains valid for the call.
    unsafe {
        libc::faccessat(
            libc::AT_FDCWD,
            path.as_ptr(),
            libc::W_OK | libc::X_OK,
            ACCESS_FLAGS,
        ) == 0
    }
}

#[cfg(windows)]
fn is_bucket_dir_writable(bucket: &Path) -> bool {
    use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
    const FILE_ADD_FILE: u32 = 0x0002;
    const FILE_ADD_SUBDIRECTORY: u32 = 0x0004;
    const FILE_READ_ATTRIBUTES: u32 = 0x0080;
    const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
    // Conservative sufficient-condition boundary matching Unix `faccessat(W_OK | X_OK)`
    // and Go's full cache contract (`cmd/go/internal/cache/cache.go`; tracked in #22094):
    // a bucket ACL granting only `FILE_ADD_FILE` fails closed to fallback/unavailable.
    let Ok(file) = std::fs::OpenOptions::new()
        .access_mode(FILE_READ_ATTRIBUTES | FILE_ADD_FILE | FILE_ADD_SUBDIRECTORY)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
        .open(bucket)
    else {
        return false;
    };
    file.metadata().is_ok_and(|meta| {
        meta.is_dir() && meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT == 0
    })
}

#[cfg(not(any(unix, windows)))]
fn is_bucket_dir_writable(_bucket: &Path) -> bool {
    false
}

fn dir_accepts_new_entries(path: &Path) -> bool {
    std::fs::symlink_metadata(path).is_ok_and(|meta| {
        !meta.file_type().is_symlink() && meta.is_dir() && is_bucket_dir_writable(path)
    })
}

fn existing_go_cache_dir_usable(
    path: &Path,
    roots: &[PathBuf],
    staging_parent: Option<&Path>,
) -> bool {
    let Some((resolved, _)) = usable_go_cache_path(path, roots, staging_parent) else {
        return false;
    };
    existing_go_cache_dir_usable_resolved(path, &resolved)
}

fn existing_go_cache_dir_usable_resolved(path: &Path, resolved: &Path) -> bool {
    let Ok(canonical) = path.canonicalize() else {
        return false;
    };
    if canonical != resolved || !dir_accepts_new_entries(&canonical) {
        return false;
    }
    for name in ["README", "trim.txt"] {
        match std::fs::symlink_metadata(canonical.join(name)) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Ok(meta) if meta.is_file() && !meta.file_type().is_symlink() => {}
            _ => return false,
        }
    }
    const HEX: &[u8; 16] = b"0123456789abcdef";
    for byte in 0u8..=255 {
        let name = [HEX[(byte >> 4) as usize], HEX[(byte & 15) as usize]];
        let bucket = canonical.join(std::str::from_utf8(&name).expect("ASCII hex"));
        match std::fs::symlink_metadata(&bucket) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Ok(meta)
                if !meta.file_type().is_symlink()
                    && meta.is_dir()
                    && is_bucket_dir_writable(&bucket) => {}
            _ => return false,
        }
    }
    true
}

#[cfg(test)]
fn choose_go_cache(
    candidates: &[PathBuf],
    roots: &[PathBuf],
    mut probe: impl FnMut(&Path) -> bool,
) -> Option<PathBuf> {
    candidates
        .iter()
        .find(|path| usable_go_cache_path(path, roots, None).is_some() && probe(path))
        .cloned()
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum GoCacheCandidateStatus {
    ExistingUsable,
    CreatableMissing,
}

fn go_cache_candidate_status(
    path: &Path,
    roots: &[PathBuf],
    staging_parent: Option<&Path>,
) -> Option<GoCacheCandidateStatus> {
    let (resolved, nearest) = usable_go_cache_path(path, roots, staging_parent)?;
    match std::fs::symlink_metadata(path) {
        Ok(_) => existing_go_cache_dir_usable_resolved(path, &resolved)
            .then_some(GoCacheCandidateStatus::ExistingUsable),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            dir_accepts_new_entries(&nearest).then_some(GoCacheCandidateStatus::CreatableMissing)
        }
        Err(_) => None,
    }
}

fn select_first_go_cache_candidate(
    candidates: &[PathBuf],
    roots: &[PathBuf],
    staging_parent: Option<&Path>,
) -> Option<(PathBuf, GoCacheCandidateStatus)> {
    candidates.iter().find_map(|path| {
        go_cache_candidate_status(path, roots, staging_parent).map(|status| (path.clone(), status))
    })
}

struct GoBuildCacheObservation {
    candidates: Vec<PathBuf>,
    roots: Vec<PathBuf>,
    staged: bool,
    selected: Option<PathBuf>,
}
impl ExternalObservation for GoBuildCacheObservation {
    fn still_matches(&self) -> bool {
        let candidates = go_cache_candidates(
            |name| std::env::var_os(name),
            brokk_bifrost_core::gitblob::machine_cache_dir().map(|p| p.join("go-build")),
        );
        if candidates != self.candidates {
            return false;
        }
        let parent = self.staged.then(std::env::temp_dir);
        match (
            select_first_go_cache_candidate(&candidates, &self.roots, parent.as_deref()),
            &self.selected,
        ) {
            (Some((path, GoCacheCandidateStatus::ExistingUsable)), Some(selected)) => {
                path == *selected
            }
            (None, None) => true,
            _ => false,
        }
    }
}

fn select_go_build_cache(
    durable_roots: &[PathBuf],
    staging_root: Option<&Path>,
) -> Option<PathBuf> {
    let staged = staging_root.is_some();
    let staging_parent = staged.then(std::env::temp_dir);
    let mut cold_roots = durable_roots.to_vec();
    cold_roots.extend(staging_root.map(Path::to_path_buf));
    let candidates = go_cache_candidates(
        |name| std::env::var_os(name),
        brokk_bifrost_core::gitblob::machine_cache_dir().map(|p| p.join("go-build")),
    );
    let selected = match select_first_go_cache_candidate(
        &candidates,
        &cold_roots,
        staging_parent.as_deref(),
    ) {
        Some((path, GoCacheCandidateStatus::ExistingUsable)) => Some(path),
        Some((path, GoCacheCandidateStatus::CreatableMissing))
            if std::fs::create_dir_all(&path).is_ok()
                && existing_go_cache_dir_usable(&path, &cold_roots, staging_parent.as_deref()) =>
        {
            Some(path)
        }
        _ => None,
    };
    let mut hash = CanonicalHasher::new(b"bifrost.go-build-cache-observation.v1");
    for path in &candidates {
        hash.field("candidate", path.as_os_str().as_encoded_bytes());
    }
    for root in durable_roots {
        hash.field("root", root.as_os_str().as_encoded_bytes());
    }
    hash.field("staged", &[u8::from(staged)]);
    if let Some(path) = &selected {
        hash.field("selected", path.as_os_str().as_encoded_bytes());
    }
    let observation = GoBuildCacheObservation {
        candidates,
        roots: durable_roots.to_vec(),
        staged,
        selected: selected.clone(),
    };
    report_external_discovery_read(ExternalDiscoveryRead::Observed {
        identity: StableDigest::from_array(hash.finish()),
        verifier: ExternalVerifier(Arc::new(observation)),
    });
    selected
}

struct ReportedGoBuildCacheObservation {
    path: PathBuf,
    roots: Vec<PathBuf>,
    staged: bool,
}
impl ExternalObservation for ReportedGoBuildCacheObservation {
    fn still_matches(&self) -> bool {
        let parent = self.staged.then(std::env::temp_dir);
        existing_go_cache_dir_usable(&self.path, &self.roots, parent.as_deref())
    }
}

fn verify_reported_go_cache(
    environment: &mut GoEnvironment,
    selected: &Path,
    durable_roots: &[PathBuf],
    staging_root: Option<&Path>,
) -> bool {
    let selected_str = selected.to_str().expect("selected Go cache must be UTF-8");
    let reported = environment
        .settings
        .get("GOCACHE")
        .filter(|s| !s.is_empty());
    if reported.is_none_or(|reported| reported == selected_str) {
        environment
            .settings
            .insert("GOCACHE".into(), selected_str.to_owned());
        return true;
    }
    let other = reported.expect("checked above");
    if other == "off" || other.contains('\u{fffd}') {
        return false;
    }
    let path = Path::new(other);
    let staged = staging_root.is_some();
    let staging_parent = staged.then(std::env::temp_dir);
    let mut cold_roots = durable_roots.to_vec();
    cold_roots.extend(staging_root.map(Path::to_path_buf));
    if !existing_go_cache_dir_usable(path, &cold_roots, staging_parent.as_deref()) {
        return false;
    }
    let mut hash = CanonicalHasher::new(b"bifrost.go-reported-build-cache.v1");
    hash.field("path", path.as_os_str().as_encoded_bytes());
    for root in durable_roots {
        hash.field("root", root.as_os_str().as_encoded_bytes());
    }
    hash.field("staged", &[u8::from(staged)]);
    report_external_discovery_read(ExternalDiscoveryRead::Observed {
        identity: StableDigest::from_array(hash.finish()),
        verifier: ExternalVerifier(Arc::new(ReportedGoBuildCacheObservation {
            path: path.to_path_buf(),
            roots: durable_roots.to_vec(),
            staged,
        })),
    });
    true
}

fn target_environment(
    config: &GoDependencyDiscoveryConfig,
    environment: &GoEnvironment,
    goos: &str,
    goarch: &str,
    selected_cache: &Path,
) -> Vec<(OsString, OsString)> {
    let mut env = hardened_environment(config);
    set_env(&mut env, "GOOS", OsStr::new(goos));
    set_env(&mut env, "GOARCH", OsStr::new(goarch));
    set_env(&mut env, "GOWORK", OsStr::new(&environment.gowork));
    set_env(&mut env, "GOROOT", environment.goroot.as_os_str());
    set_env(&mut env, "GOPATH", environment.gopath.as_os_str());
    set_env(&mut env, "GOMODCACHE", environment.gomodcache.as_os_str());
    let cache = environment
        .settings
        .get("GOCACHE")
        .filter(|s| !s.is_empty())
        .map_or(selected_cache.as_os_str(), |cache| OsStr::new(cache));
    set_env(&mut env, "GOCACHE", cache);
    env
}

fn reviewed_host_environment(
    mut value: impl FnMut(&str) -> Option<OsString>,
) -> Vec<(OsString, OsString)> {
    [
        "PATH",
        "HOME",
        "USERPROFILE",
        "LOCALAPPDATA",
        "GOCACHE",
        "TMPDIR",
        "TEMP",
        "TMP",
        "SYSTEMROOT",
        "WINDIR",
    ]
    .into_iter()
    .filter_map(|name| value(name).map(|value| (OsString::from(name), value)))
    .collect()
}

fn os_env(name: &str, value: &str) -> (OsString, OsString) {
    (OsString::from(name), OsString::from(value))
}

fn set_env(env: &mut Vec<(OsString, OsString)>, name: &str, value: &OsStr) {
    env.retain(|(key, _)| key != name);
    env.push((OsString::from(name), value.to_os_string()));
}

// Test binaries have no source members in the workspace. Require the actual
// content-addressed Go cache output and its corresponding tested package; a
// name alone is also a valid user package identity.
fn synthetic_testmain(package: &GoPackage, tested: &BTreeSet<String>, cache: &Path) -> bool {
    let Some(base) = package.import_path.strip_suffix(".test") else {
        return false;
    };
    if package.name != "main"
        || !tested.contains(base)
        || !package.for_test.is_empty()
        || package.go_files.len() != 1
        || !package.cgo_files.is_empty()
        || !package.test_go_files.is_empty()
        || !package.x_test_go_files.is_empty()
        || !package.ignored_go_files.is_empty()
        || package.incomplete
        || package.error.is_some()
        || !package.deps_errors.is_empty()
        || package.has_other_sources()
    {
        return false;
    }
    let file = &package.go_files[0];
    if !cache.is_absolute() || !file.is_absolute() {
        return false;
    }
    let (Some(prefix), Some(name)) = (file.parent().and_then(Path::file_name), file.file_name())
    else {
        return false;
    };
    let (Some(prefix), Some(name)) = (prefix.to_str(), name.to_str()) else {
        return false;
    };
    let Some(hex) = name.strip_suffix("-d") else {
        return false;
    };
    if hex.len() != 64
        || !hex
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        || prefix != &hex[..2]
    {
        return false;
    }
    // Canonical containment also prevents a symlinked cache subdirectory from
    // escaping the observed cache. The file itself must not be a symlink.
    let (Ok(cache), Ok(parent), Ok(metadata)) = (
        cache.canonicalize(),
        file.parent().unwrap_or(cache).canonicalize(),
        std::fs::symlink_metadata(file),
    ) else {
        return false;
    };
    if parent != cache.join(prefix)
        || !metadata.file_type().is_file()
        || metadata.len() > MAX_EXTERNAL_GO_FILE_BYTES
    {
        return false;
    }
    // The path comes from tool output, so bound the read like other external
    // Go file reads; the file may grow after the metadata check.
    let Ok(bytes) = std::fs::File::open(file).map_err(drop).and_then(|reader| {
        brokk_bifrost_analysis::analyzer::dependency_support::read_bounded_bytes(
            reader,
            MAX_EXTERNAL_GO_FILE_BYTES,
        )
        .map_err(drop)
    }) else {
        return false;
    };
    brokk_bifrost_core::analyzer::canonical_hash::lower_hex_string(
        &brokk_bifrost_core::analyzer::canonical_hash::sha256_bytes(&bytes),
    ) == hex
}

fn parse_package_stream(bytes: &[u8]) -> Result<Vec<GoPackage>, String> {
    let values = serde_json::Deserializer::from_slice(bytes).into_iter::<GoPackage>();
    values
        .enumerate()
        .map(|(index, value)| {
            value.map_err(|error| format!("Go package record {index} is invalid: {error}"))
        })
        .collect()
}

#[derive(Debug)]
struct DependencyGroup {
    id: String,
    root: PathBuf,
    module: Option<GoModule>,
    packages: Vec<DiscoveredGoPackage>,
    source_paths: Vec<PathBuf>,
}

fn push_package_incompleteness_diagnostic(
    package: &GoPackage,
    diagnostics: &mut Vec<DependencyPackDiagnostic>,
    limits: &DependencyPackLimits,
    receipts_certified: bool,
) {
    if let Some(error) = &package.error {
        diagnostics.push(error_diagnostic_with_basis(
            "go.package_incomplete",
            Some(package.import_path.clone()),
            format!(
                "Go package {} is incomplete: {}",
                package.import_path, error.err
            ),
            limits,
            receipts_certified,
        ));
    } else if package.incomplete {
        diagnostics.push(error_diagnostic_with_basis(
            "go.package_incomplete",
            Some(package.import_path.clone()),
            format!("Go package {} is incomplete", package.import_path),
            limits,
            receipts_certified,
        ));
    }
}

#[allow(clippy::too_many_arguments)]
fn build_outcome(
    project: &dyn Project,
    packages: Vec<GoPackage>,
    environment: &GoEnvironment,
    project_root: &Path,
    goos: &str,
    goarch: &str,
    config: &GoDependencyDiscoveryConfig,
    vendor: bool,
    limits: &DependencyPackLimits,
    receipts_certified: bool,
) -> DependencyDiscoveryOutcome {
    let mut groups: BTreeMap<String, DependencyGroup> = BTreeMap::new();
    let mut diagnostics = Vec::new();
    let import_names = packages
        .iter()
        .filter(|package| !package.name.is_empty())
        .map(|package| (package.import_path.clone(), package.name.clone()))
        .collect::<BTreeMap<_, _>>();
    let import_names_json =
        serde_json::to_string(&import_names).expect("Go import names are JSON serializable");
    let workspace_identity =
        match workspace_metadata_identity(project, &packages, &environment.gowork, project_root) {
            Ok(identity) => identity,
            Err(error) => {
                diagnostics.push(error_diagnostic(
                    "go.workspace_metadata_invalid",
                    None,
                    error,
                    limits,
                ));
                "workspace-unavailable".to_owned()
            }
        };
    let vendor_identity = if vendor {
        match file_identity_in_project(project, &project_root.join("vendor").join("modules.txt")) {
            Ok(identity) => Some(identity),
            Err(error) => {
                diagnostics.push(error_diagnostic(
                    "go.vendor_metadata_invalid",
                    None,
                    error,
                    limits,
                ));
                None
            }
        }
    } else {
        None
    };
    let goroot_source = environment.goroot.join("src");
    let vendor_root = project_root.join("vendor");
    for package in packages {
        if package.module.as_ref().is_some_and(|module| module.main) {
            continue;
        }
        push_package_incompleteness_diagnostic(
            &package,
            &mut diagnostics,
            limits,
            receipts_certified,
        );
        if !package.cgo_files.is_empty() {
            diagnostics.push(error_diagnostic_with_basis(
                "go.cgo_unsupported",
                Some(package.import_path.clone()),
                format!(
                    "Go package {} requires cgo files {:?}, which exact API discovery does not model",
                    package.import_path, package.cgo_files
                ),
                limits,
                receipts_certified,
            ));
        }
        if package.go_files.is_empty() {
            continue;
        }
        let (key, id, root, module) = if package.standard {
            (
                "stdlib".to_owned(),
                format!("go:stdlib:{}", environment.goversion),
                goroot_source.clone(),
                None,
            )
        } else if vendor && package.dir.starts_with(&vendor_root) {
            let Some(module) = package.module.clone() else {
                diagnostics.push(error_diagnostic_with_basis(
                    "go.module_missing",
                    Some(package.import_path.clone()),
                    format!(
                        "vendored Go package {} has no module metadata",
                        package.import_path
                    ),
                    limits,
                    receipts_certified,
                ));
                continue;
            };
            let module_id = module_id(&module);
            (
                format!("vendor:{module_id}"),
                format!("go:vendor:{module_id}"),
                vendor_root.clone(),
                Some(module),
            )
        } else {
            let Some(module) = package.module.clone() else {
                diagnostics.push(error_diagnostic_with_basis(
                    "go.module_missing",
                    Some(package.import_path.clone()),
                    format!("Go package {} has no module metadata", package.import_path),
                    limits,
                    receipts_certified,
                ));
                continue;
            };
            let effective = module.replace.as_deref().unwrap_or(&module);
            if effective.dir.as_os_str().is_empty() {
                diagnostics.push(error_diagnostic(
                    "go.module_root_missing",
                    Some(package.import_path.clone()),
                    format!("Go module {} has no local source directory", module.path),
                    limits,
                ));
                continue;
            }
            let module_id = module_id(&module);
            (
                format!("module:{module_id}"),
                format!("go:module:{module_id}"),
                effective.dir.clone(),
                Some(module),
            )
        };
        let package_record = match validate_package(project, &package, &root) {
            Ok(record) => record,
            Err(error) => {
                diagnostics.push(error_diagnostic(
                    "go.source_path_invalid",
                    Some(package.import_path.clone()),
                    error,
                    limits,
                ));
                continue;
            }
        };
        let source_paths = package_record.files.iter().map(PathBuf::from);
        let group = groups.entry(key).or_insert_with(|| DependencyGroup {
            id,
            root,
            module,
            packages: Vec::new(),
            source_paths: Vec::new(),
        });
        group.source_paths.extend(source_paths);
        group.packages.push(package_record);
    }
    let target = format!(
        "go-{}-{}",
        goos.to_ascii_lowercase(),
        goarch.to_ascii_lowercase()
    );
    let configuration = configuration_identity(config, vendor);
    let toolchain = CatalogCoordinate {
        name: "go".to_owned(),
        version: go_version(&environment.goversion),
    };
    let mut dependencies = Vec::new();
    for (_, mut group) in groups {
        group.packages.sort_by(|left, right| {
            left.import_path
                .cmp(&right.import_path)
                .then_with(|| left.directory.cmp(&right.directory))
        });
        group.packages.dedup();
        group.source_paths.sort();
        group.source_paths.dedup();
        if group.source_paths.len() > limits.max_source_files_per_artifact {
            diagnostics.push(error_diagnostic(
                "limit.source_files",
                Some(group.id),
                format!(
                    "Go source set exceeded the configured file limit {}",
                    limits.max_source_files_per_artifact
                ),
                limits,
            ));
            continue;
        }
        if group
            .source_paths
            .iter()
            .any(|path| path.components().count() > limits.max_source_path_depth)
        {
            diagnostics.push(error_diagnostic(
                "limit.source_path_depth",
                Some(group.id),
                format!(
                    "Go source set exceeded the configured path-depth limit {}",
                    limits.max_source_path_depth
                ),
                limits,
            ));
            continue;
        }
        let packages_json = serde_json::to_string(&group.packages)
            .expect("discovered Go package metadata is serializable");
        let module_coordinate = group.module.as_ref().map(|module| CatalogCoordinate {
            name: module.path.clone(),
            version: module_version(&module.version),
        });
        let mut provenance = vec![
            DependencyProvenance {
                key: "go.packages".to_owned(),
                value: packages_json,
            },
            DependencyProvenance {
                key: "go.version".to_owned(),
                value: environment.goversion.clone(),
            },
            DependencyProvenance {
                key: "go.import_names".to_owned(),
                value: import_names_json.clone(),
            },
            DependencyProvenance {
                key: "go.workspace".to_owned(),
                value: workspace_identity.clone(),
            },
        ];
        if let Some(identity) = &vendor_identity {
            provenance.push(DependencyProvenance {
                key: "go.vendor".to_owned(),
                value: identity.clone(),
            });
        }
        if let Some(module) = &group.module {
            provenance.extend(module_provenance(module));
        }
        dependencies.push(ResolvedDependency {
            id: group.id,
            evidence: SemanticModelActivationEvidence {
                authored_block: None,
                language: "go".to_owned(),
                ecosystem: if group.module.is_some() {
                    "go-module".to_owned()
                } else {
                    "go-stdlib".to_owned()
                },
                package: None,
                module: module_coordinate,
                toolchain: Some(toolchain.clone()),
                target: Some(target.clone()),
                configuration: Some(configuration.clone()),
                production_input_digest: None,
                verified_raw_artifacts: Vec::new(),
            },
            provenance,
            artifacts: vec![ResolvedDependencyArtifact::source_set(
                DependencyArtifactRole::Sources,
                ExternalArtifactKind::GoSourceSet,
                group.root,
                group.source_paths,
            )],
            scope: DependencyScope::Unknown,
            declared_by: None,
        });
    }
    let mut suppressed_diagnostics = SuppressedDiagnostics::default();
    if dependencies.len() > limits.max_dependencies {
        // Dropped dependencies are not diagnostics; the breach itself is
        // reported as the error diagnostic pushed here.
        suppressed_diagnostics.warnings = dependencies.len() - limits.max_dependencies;
        dependencies.truncate(limits.max_dependencies);
        diagnostics.push(error_diagnostic(
            "limit.dependencies",
            None,
            format!(
                "Go dependency discovery exceeded the configured limit {}",
                limits.max_dependencies
            ),
            limits,
        ));
    }
    if diagnostics.len() > limits.max_diagnostics {
        // Go discovery emits error-severity diagnostics only.
        suppressed_diagnostics.errors = diagnostics.len() - limits.max_diagnostics;
        diagnostics.truncate(limits.max_diagnostics);
    }
    DependencyDiscoveryOutcome {
        incomplete_reason: None,
        profile: DependencyDiscoveryProfile {
            metadata_inputs_considered: 2,
            dependencies_resolved: dependencies.len(),
            informational_evidence: Vec::new(),
        },
        dependencies,
        complete: diagnostics.is_empty() && suppressed_diagnostics.total() == 0,
        diagnostics,
        suppressed_diagnostics,
        cancelled: false,
    }
}

fn validate_package(
    project: &dyn Project,
    package: &GoPackage,
    root: &Path,
) -> Result<DiscoveredGoPackage, String> {
    // A tree-backed project's module and vendor roots are project coordinates,
    // not host directories, so their canonical form is the coordinate itself.
    // Standard-library and module-cache packages stay host paths and resolve
    // as before.
    let tree_coordinates = project.host_external_context().is_some()
        && root.starts_with(project.root())
        && package.dir.starts_with(project.root());
    let canonical_root = if tree_coordinates {
        root.to_path_buf()
    } else {
        root.canonicalize()
            .map_err(|error| format!("cannot resolve source root {}: {error}", root.display()))?
    };
    let canonical_directory = if tree_coordinates {
        package.dir.clone()
    } else {
        package.dir.canonicalize().map_err(|error| {
            format!(
                "cannot resolve package directory {}: {error}",
                package.dir.display()
            )
        })?
    };
    let directory = canonical_directory
        .strip_prefix(&canonical_root)
        .map_err(|_| {
            format!(
                "package directory {} escapes source root {}",
                package.dir.display(),
                root.display()
            )
        })?
        .to_path_buf();
    let mut files = Vec::with_capacity(package.go_files.len());
    for file in &package.go_files {
        if file.components().count() != 1
            || file
                .components()
                .any(|component| !matches!(component, Component::Normal(_)))
        {
            return Err(format!("selected Go file path {file:?} is not a file name"));
        }
        let path = canonical_directory.join(file);
        let canonical_file = if tree_coordinates {
            path.clone()
        } else {
            path.canonicalize().map_err(|error| {
                format!(
                    "cannot resolve selected Go file {}: {error}",
                    path.display()
                )
            })?
        };
        let relative = canonical_file.strip_prefix(&canonical_root).map_err(|_| {
            format!(
                "selected Go file {} escapes its source root",
                path.display()
            )
        })?;
        files.push(normalize_relative_path(relative)?);
    }
    files.sort();
    files.dedup();
    Ok(DiscoveredGoPackage {
        import_path: package.import_path.clone(),
        name: package.name.clone(),
        directory: normalize_relative_path(&directory)?,
        files,
        ignored_go_files: normalize_file_names(&package.ignored_go_files)?,
        cgo_files: normalize_file_names(&package.cgo_files)?,
    })
}

fn normalize_file_names(paths: &[PathBuf]) -> Result<Vec<String>, String> {
    let mut normalized = paths
        .iter()
        .map(|path| {
            if path.components().count() != 1
                || path
                    .components()
                    .any(|component| !matches!(component, Component::Normal(_)))
            {
                return Err(format!("Go file path {path:?} is not a file name"));
            }
            normalize_relative_path(path)
        })
        .collect::<Result<Vec<_>, _>>()?;
    normalized.sort();
    normalized.dedup();
    Ok(normalized)
}

fn normalize_relative_path(path: &Path) -> Result<String, String> {
    let mut segments = Vec::new();
    for component in path.components() {
        match component {
            Component::Normal(segment) => segments.push(
                segment
                    .to_str()
                    .ok_or_else(|| format!("Go source path {path:?} is not UTF-8"))?,
            ),
            _ => return Err(format!("Go source path {path:?} is not normalized")),
        }
    }
    if segments.is_empty() {
        return Ok(String::new());
    }
    Ok(segments.join("/"))
}

fn module_id(module: &GoModule) -> String {
    if !module.version.is_empty() {
        format!("{}@{}", module.path, module.version)
    } else if let Some(replacement) = &module.replace {
        if !replacement.version.is_empty() {
            format!(
                "{}=>{}@{}",
                module.path, replacement.path, replacement.version
            )
        } else {
            format!("{}@local", module.path)
        }
    } else {
        format!("{}@local", module.path)
    }
}

fn module_provenance(module: &GoModule) -> Vec<DependencyProvenance> {
    let mut provenance = vec![
        DependencyProvenance {
            key: "module.path".to_owned(),
            value: module.path.clone(),
        },
        DependencyProvenance {
            key: "module.version".to_owned(),
            value: module.version.clone(),
        },
        DependencyProvenance {
            key: "module.sum".to_owned(),
            value: module.sum.clone(),
        },
    ];
    if let Some(replacement) = &module.replace {
        provenance.push(DependencyProvenance {
            key: "module.replacement".to_owned(),
            value: if replacement.version.is_empty() {
                format!("local:{}", replacement.path.replace('\\', "/"))
            } else {
                format!("{}@{}", replacement.path, replacement.version)
            },
        });
    }
    provenance
}

fn module_version(raw: &str) -> Option<Version> {
    Version::parse(raw.strip_prefix('v').unwrap_or(raw)).ok()
}

fn go_version(raw: &str) -> Option<Version> {
    let version = raw.strip_prefix("go").unwrap_or(raw);
    // Initial Go releases before 1.21 omit the patch component (go1.15).
    if let Ok(version) =
        Version::parse(version).or_else(|_| Version::parse(&format!("{version}.0")))
    {
        return Some(version);
    }
    for marker in ["rc", "beta"] {
        let Some(marker_offset) = version.find(marker) else {
            continue;
        };
        let (release, prerelease) = version.split_at(marker_offset);
        let ordinal = prerelease.strip_prefix(marker)?;
        if ordinal.is_empty() || !ordinal.bytes().all(|byte| byte.is_ascii_digit()) {
            return None;
        }
        let release = if release.bytes().filter(|byte| *byte == b'.').count() == 1 {
            format!("{release}.0")
        } else {
            release.to_owned()
        };
        return Version::parse(&format!("{release}-{marker}.{ordinal}")).ok();
    }
    None
}

fn workspace_metadata_identity(
    project: &dyn Project,
    packages: &[GoPackage],
    gowork: &str,
    project_root: &Path,
) -> Result<String, String> {
    let mut metadata = BTreeMap::new();
    if !gowork.is_empty() && gowork != "off" {
        let path = Path::new(gowork);
        metadata.insert(
            "go.work".to_owned(),
            file_identity_in_project(project, path)?,
        );
        let sum = path.with_extension("work.sum");
        if metadata_file_exists(project, &sum)? {
            metadata.insert(
                "go.work.sum".to_owned(),
                file_identity_in_project(project, &sum)?,
            );
        }
    }
    for module in packages
        .iter()
        .filter_map(|package| package.module.as_ref())
        .filter(|module| module.main && !module.go_mod.as_os_str().is_empty())
    {
        metadata.insert(
            format!("module:{}:go.mod", module.path),
            file_identity_in_project(project, &module.go_mod)?,
        );
        let sum = module.go_mod.with_file_name("go.sum");
        if metadata_file_exists(project, &sum)? {
            metadata.insert(
                format!("module:{}:go.sum", module.path),
                file_identity_in_project(project, &sum)?,
            );
        }
    }
    if metadata.is_empty() {
        for name in ["go.mod", "go.sum"] {
            let path = project_root.join(name);
            if metadata_file_exists(project, &path)? {
                metadata.insert(name.to_owned(), file_identity_in_project(project, &path)?);
            }
        }
    }
    if metadata.is_empty() {
        return Ok("off".to_owned());
    }
    let encoded =
        serde_json::to_vec(&metadata).expect("Go workspace metadata identity is JSON serializable");
    Ok(format!(
        "workspace:{}",
        lower_hex_string(&sha256_bytes(&encoded))
    ))
}

fn workspace_relative<'a>(project: &dyn Project, path: &'a Path) -> Option<&'a Path> {
    path.strip_prefix(project.root()).ok().or_else(|| {
        brokk_bifrost_analysis::analyzer::dependency_support::host_external_root(project)
            .and_then(|root| path.strip_prefix(root).ok())
    })
}

fn metadata_file_exists(project: &dyn Project, path: &Path) -> Result<bool, String> {
    if project.host_external_context().is_some() {
        let Some(rel) = workspace_relative(project, path) else {
            return Err(format!(
                "Go workspace metadata {} is outside the selected tree",
                path.display()
            ));
        };
        return match project.lookup_literal(rel).1 {
            brokk_bifrost_core::analyzer::project_reads::WorkspacePathKind::File => Ok(true),
            brokk_bifrost_core::analyzer::project_reads::WorkspacePathKind::Absent => Ok(false),
            _ => Err(format!(
                "Go workspace metadata {} is unavailable",
                path.display()
            )),
        };
    }
    Ok(path.is_file())
}

fn file_identity_in_project(project: &dyn Project, path: &Path) -> Result<String, String> {
    if let Some(rel) = workspace_relative(project, path) {
        let project_file = ProjectFile::new(project.root().to_path_buf(), rel.to_path_buf());
        match project.read_source_snapshot(&project_file) {
            Ok(snapshot) => {
                let bytes = snapshot.source().as_bytes();
                if bytes.len() as u64 > MAX_GO_METADATA_BYTES {
                    return Err(format!(
                        "Go metadata file {} exceeds {} bytes",
                        path.display(),
                        MAX_GO_METADATA_BYTES
                    ));
                }
                return Ok(lower_hex_string(&sha256_bytes(bytes)));
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => {
                return Err(format!(
                    "cannot read Go metadata file {}: {error}",
                    path.display()
                ));
            }
        }
    }
    if project.host_external_context().is_some() && workspace_relative(project, path).is_some() {
        return Err(format!(
            "Go metadata file {} is unavailable in the tree",
            path.display()
        ));
    }
    file_identity(path)
}

fn file_identity(path: &Path) -> Result<String, String> {
    let metadata = path.metadata().map_err(|error| {
        format!(
            "cannot inspect Go metadata file {}: {error}",
            path.display()
        )
    })?;
    if !metadata.is_file() {
        return Err(format!("Go metadata path {} is not a file", path.display()));
    }
    if metadata.len() > MAX_GO_METADATA_BYTES {
        return Err(format!(
            "Go metadata file {} exceeds {} bytes",
            path.display(),
            MAX_GO_METADATA_BYTES
        ));
    }
    let bytes = std::fs::read(path)
        .map_err(|error| format!("cannot read Go metadata file {}: {error}", path.display()))?;
    Ok(lower_hex_string(&sha256_bytes(&bytes)))
}

fn configuration_identity(config: &GoDependencyDiscoveryConfig, vendor: bool) -> String {
    let encoded = serde_json::to_vec(&serde_json::json!({
        "cgo": false,
        "module_mode": if vendor { "vendor" } else { "readonly" },
        "tags": config.build_tags,
    }))
    .expect("Go discovery configuration is JSON serializable");
    format!("go-config-{}", lower_hex_string(&sha256_bytes(&encoded)))
}

fn error_diagnostic(
    code: &str,
    dependency_id: Option<String>,
    message: String,
    limits: &DependencyPackLimits,
) -> DependencyPackDiagnostic {
    error_diagnostic_with_basis(code, dependency_id, message, limits, false)
}

fn error_diagnostic_with_basis(
    code: &str,
    dependency_id: Option<String>,
    mut message: String,
    limits: &DependencyPackLimits,
    recorded_reads: bool,
) -> DependencyPackDiagnostic {
    if message.len() > limits.max_diagnostic_message_bytes {
        let mut boundary = limits.max_diagnostic_message_bytes;
        while !message.is_char_boundary(boundary) {
            boundary -= 1;
        }
        message.truncate(boundary);
    }
    let fields = DependencyPackDiagnosticFields {
        severity: DependencyPackDiagnosticSeverity::Error,
        code: code.to_owned(),
        dependency_id,
        location: None,
        message,
    };
    if recorded_reads {
        DependencyPackDiagnostic::recorded_reads(fields)
    } else {
        DependencyPackDiagnostic::new(fields)
    }
}

fn failed_outcome(
    code: &str,
    message: String,
    cancellation: Option<&CancellationToken>,
    limits: &DependencyPackLimits,
) -> GoDiscoveryOutcome {
    failed_outcome_with_basis(code, message, cancellation, limits, false)
}

fn failed_outcome_with_basis(
    code: &str,
    message: String,
    cancellation: Option<&CancellationToken>,
    limits: &DependencyPackLimits,
    recorded_reads: bool,
) -> GoDiscoveryOutcome {
    if cancellation.is_some_and(CancellationToken::is_cancelled) {
        return cancelled_outcome().into();
    }
    let mut diagnostics =
        brokk_bifrost_analysis::analyzer::semantic_model::dependency::BoundedDependencyDiagnostics::new(
            limits,
        );
    let failure = error_diagnostic_with_basis(code, None, message, limits, recorded_reads);
    diagnostics.push(failure.clone());
    let (diagnostics, suppressed_diagnostics) = diagnostics.finish();
    let semantic_packs = DependencyDiscoveryOutcome {
        incomplete_reason: None,
        dependencies: Vec::new(),
        diagnostics,
        suppressed_diagnostics,
        complete: false,
        cancelled: false,
        profile: DependencyDiscoveryProfile::default(),
    };
    GoDiscoveryOutcome {
        canonical: None,
        semantic_packs,
        failure: Some(failure),
        retained_bytes: 0,
    }
}

pub(crate) fn push_bounded_diagnostic(
    outcome: &mut DependencyDiscoveryOutcome,
    limits: &DependencyPackLimits,
    diagnostic: DependencyPackDiagnostic,
) {
    let mut collector = brokk_bifrost_analysis::analyzer::semantic_model::dependency::BoundedDependencyDiagnostics::new(limits);
    collector.diagnostics = std::mem::take(&mut outcome.diagnostics);
    collector.suppressed = std::mem::take(&mut outcome.suppressed_diagnostics);
    collector.push(diagnostic);
    (outcome.diagnostics, outcome.suppressed_diagnostics) = collector.finish();
}

/// Append module activation rows for every module a validated
/// `vendor/modules.txt` selects and the toolchain route did not already name
/// (#9052).
///
/// A vendored build compiles exactly the listed module versions, and the
/// files-only acquisition publishes such a module as a complete `locked` row
/// only when the listing is consistent with its `go.mod` (#9047). That is
/// exact activation evidence without a Go toolchain or module cache. Bare
/// `go.mod` requirements, checksums, unvalidated listings and replaced modules
/// name no selected version, so they activate nothing: their activation stays
/// with `go list`, which reports the selected graph. A limit that may have
/// omitted rows is reported, not dropped.
pub(crate) fn append_vendor_activation_rows(
    outcome: &mut DependencyDiscoveryOutcome,
    config: &GoAnalyzerConfig,
    project: &dyn Project,
    limits: &DependencyPackLimits,
    cancellation: Option<&CancellationToken>,
) {
    use brokk_bifrost_analysis::analyzer::semantic_model::{
        DependencyEvidenceGapKind, DependencyEvidenceKind, DependencyFileEvidenceLimits,
    };
    if config.dependency_discovery.mode == GoDependencyDiscoveryMode::Disabled || outcome.cancelled
    {
        return;
    }
    let evidence_limits = DependencyFileEvidenceLimits::default();
    let listing = match project.all_files_with_omissions() {
        Ok(listing) => listing,
        Err(error) => {
            outcome.complete = false;
            push_bounded_diagnostic(
                outcome,
                limits,
                error_diagnostic("go.vendor_files", None, error.to_string(), limits),
            );
            return;
        }
    };
    let omissions = go_listing_omissions(
        project,
        &listing,
        |_| true,
        |path| {
            brokk_bifrost_go::packages::go_vendor_root(path).is_some()
                || path.file_name().is_some_and(|name| name == "go.mod")
        },
    );
    for omission in &omissions {
        outcome.complete = false;
        push_bounded_diagnostic(
            outcome,
            limits,
            error_diagnostic(
                "go.vendor_files.omitted",
                None,
                format!(
                    "Go vendor input may be omitted at {}: {:?}",
                    omission.path.display(),
                    omission.reason
                ),
                limits,
            ),
        );
    }
    let files = listing.files();
    let mut snapshots = Vec::new();
    // A build file that was not read leaves no row and no gap, so it must
    // also withhold the toolchain floor: it could declare a lower `go` line.
    let mut unread_build_file = !omissions.is_empty();
    for file in files.iter().filter(|file| {
        brokk_bifrost_go::packages::go_vendor_root(file.rel_path()).is_some()
            || file
                .rel_path()
                .file_name()
                .is_some_and(|name| name == "go.mod")
    }) {
        match project.read_source_snapshot_limited(file, evidence_limits.max_file_bytes) {
            Ok(Some(snapshot)) => snapshots.push((file.rel_path().to_path_buf(), snapshot)),
            Ok(None) => {
                unread_build_file = true;
                outcome.complete = false;
                push_bounded_diagnostic(
                    outcome,
                    limits,
                    error_diagnostic(
                        "go.vendor_evidence_incomplete",
                        None,
                        format!(
                            "{} exceeds the {}-byte evidence limit; vendored module activation may omit modules",
                            file.rel_path().display(),
                            evidence_limits.max_file_bytes
                        ),
                        limits,
                    ),
                );
            }
            Err(error) => {
                unread_build_file = true;
                outcome.complete = false;
                push_bounded_diagnostic(
                    outcome,
                    limits,
                    error_diagnostic(
                        "go.vendor_files",
                        None,
                        format!("{}: {error}", file.rel_path().display()),
                        limits,
                    ),
                );
            }
        }
    }
    let snapshots = snapshots
        .iter()
        .map(|(path, snapshot)| super::build_evidence::GoBuildSnapshot {
            path,
            source: snapshot.source(),
            oid: snapshot.oid(),
        })
        .collect::<Vec<_>>();
    let evidence = super::build_evidence::collect_go_build_evidence(
        &snapshots,
        &evidence_limits,
        cancellation,
    );
    for gap in &evidence.gaps {
        if matches!(
            gap.kind,
            DependencyEvidenceGapKind::Limit | DependencyEvidenceGapKind::Cancelled
        ) {
            outcome.complete = false;
            push_bounded_diagnostic(
                outcome,
                limits,
                error_diagnostic(
                    "go.vendor_evidence_incomplete",
                    None,
                    format!(
                        "{}: {}; vendored module activation may omit modules",
                        gap.build_file.display(),
                        gap.message
                    ),
                    limits,
                ),
            );
        }
    }
    if !unread_build_file
        && let Some(floor) = declared_toolchain_floor(outcome, &snapshots, &evidence)
    {
        outcome.expect_toolchain_floor(ToolchainFloorExpectation {
            language: brokk_bifrost_core::analyzer::model::Language::Go,
            pack_ecosystem: "go-stdlib",
            toolchain: "go",
            floor,
            ceiling: Version::new(2, 0, 0),
        });
    }
    let named = outcome
        .dependencies
        .iter()
        .filter_map(|dependency| Some(dependency.evidence.module.as_ref()?.name.clone()))
        .collect::<std::collections::HashSet<_>>();
    for row in evidence.rows {
        if row.ecosystem != super::build_evidence::GO_MODULE_ECOSYSTEM
            || row.kind != DependencyEvidenceKind::Locked
            || !row.complete
            || row.source.as_deref() != Some(format!("module:{}", row.package).as_str())
            || named.contains(&row.package)
        {
            continue;
        }
        let version = row
            .exact_version
            .as_deref()
            .expect("locked rows name a version");
        let mut provenance = vec![
            DependencyProvenance {
                key: "module.path".to_owned(),
                value: row.package.clone(),
            },
            DependencyProvenance {
                key: "module.version".to_owned(),
                value: version.to_owned(),
            },
            DependencyProvenance {
                key: "go.vendor_listing".to_owned(),
                value: row.build_file.to_string_lossy().replace('\\', "/"),
            },
        ];
        provenance.sort_by(|left, right| left.key.cmp(&right.key));
        outcome.dependencies.push(ResolvedDependency {
            id: format!(
                "go:vendored:{}:{}@{version}",
                row.build_file.to_string_lossy().replace('\\', "/"),
                row.package
            ),
            evidence: SemanticModelActivationEvidence {
                authored_block: None,
                language: "go".to_owned(),
                ecosystem: super::build_evidence::GO_MODULE_ECOSYSTEM.to_owned(),
                package: None,
                module: Some(CatalogCoordinate {
                    name: row.package.clone(),
                    version: module_version(version),
                }),
                toolchain: None,
                target: None,
                configuration: None,
                production_input_digest: None,
                verified_raw_artifacts: Vec::new(),
            },
            provenance,
            artifacts: Vec::new(),
            scope: DependencyScope::Unknown,
            declared_by: row.declared_by.clone(),
        });
        outcome.profile.dependencies_resolved += 1;
    }
}

/// The lowest Go release every workspace module admits, read from the
/// modules' `go` directives when no observed toolchain selected the standard
/// library (#12499).
///
/// Since Go 1.21 the go command refuses to build a module whose `go` line is
/// newer than itself, so a toolchain that builds the workspace is at least
/// the lowest `go` line among its modules. That is a floor, not the
/// toolchain: it may be any later release, and a toolchain older than Go 1.21
/// does not enforce the line, so packs selected from the floor are
/// approximate. A language version such as `go 1.26` also admits that
/// release's candidates, which carry its frozen API; the floor reads it as
/// the 1.26.0 release.
///
/// There is no floor when a module states no `go` line (Go then assumes
/// 1.16), or when its build file was rejected, cut short or unparsable: an
/// unread module could declare a lower line. The caller withholds the floor
/// for a build file it could not read at all, which leaves no gap here.
fn declared_toolchain_floor(
    outcome: &DependencyDiscoveryOutcome,
    snapshots: &[super::build_evidence::GoBuildSnapshot<'_>],
    evidence: &brokk_bifrost_analysis::analyzer::semantic_model::DependencyFileEvidence,
) -> Option<Version> {
    use brokk_bifrost_analysis::analyzer::semantic_model::DependencyEvidenceGapKind;
    if outcome
        .dependencies
        .iter()
        .any(|dependency| dependency.evidence.ecosystem == "go-stdlib")
        || evidence.gaps.iter().any(|gap| {
            matches!(
                gap.kind,
                DependencyEvidenceGapKind::Limit | DependencyEvidenceGapKind::Cancelled
            )
        })
    {
        return None;
    }
    let mut floor = None::<Version>;
    for snapshot in snapshots {
        if snapshot.path.file_name() != Some(OsStr::new("go.mod"))
            || brokk_bifrost_go::package_discovery::go_tool_ignores_directory(
                snapshot.path.parent().expect("a go.mod path has a parent"),
            )
        {
            continue;
        }
        let declared = evidence.rows.iter().find(|row| {
            row.build_file.as_path() == snapshot.path
                && row.ecosystem == super::build_evidence::GO_TOOLCHAIN_ECOSYSTEM
                && row.complete
                && row.conditions.iter().any(|condition| {
                    condition.kind == "go_constraint"
                        && condition.value == "declared_language_requirement"
                })
        })?;
        let version = go_version(declared.version_requirement.as_deref()?)?;
        floor = Some(floor.map_or(version.clone(), |floor| floor.min(version)));
    }
    floor
}

fn cancelled_outcome() -> DependencyDiscoveryOutcome {
    DependencyDiscoveryOutcome::cancelled_with_message("Go dependency discovery was cancelled")
}

/// Environment observation precedes the reconciliation-only rerun decision.
pub(crate) fn domain_environment(
    config: &GoAnalyzerConfig,
    project: &dyn Project,
    domain: &brokk_bifrost_go::package_discovery::GoDiscoveryDomain,
    cancellation: &CancellationToken,
) -> Result<(GoEnvironment, bool), String> {
    let config = &config.dependency_discovery;
    let Some(host_root) =
        brokk_bifrost_analysis::analyzer::dependency_support::host_external_root(project)
    else {
        refuse_with(UnverifiableDiscoveryRead::ProcessOutput);
        return Err("Go workspace host inputs are unavailable without a host root".to_owned());
    };
    let staging = match stage_tree_go_inputs(project, Some(cancellation)) {
        Ok(staging) => staging,
        Err(error) => {
            if cancellation.is_cancelled() {
                refuse_with(UnverifiableDiscoveryRead::ProcessOutput);
                return Err("Go workspace staging was cancelled".to_owned());
            }
            refuse_with(UnverifiableDiscoveryRead::ProcessOutput);
            return Err(error);
        }
    };
    // The environment query runs in the private copy when the host checkout
    // cannot stand in for the pinned tree. Its GOWORK result is rebased to the
    // project's own tree before it becomes part of a profile or a receipt.
    let effective_root = staging.as_ref().map_or(host_root, |staging| staging.root());
    let command_gowork = if domain.gowork_path.is_empty() {
        OsString::from("off")
    } else {
        effective_root.join(&domain.gowork_path).into_os_string()
    };
    let roots = vec![project.root().to_path_buf(), host_root.to_path_buf()];
    let staging_root = staging.as_ref().map(|s| s.root());
    let Some(selected_cache) = select_go_build_cache(&roots, staging_root) else {
        refuse_with(UnverifiableDiscoveryRead::ProcessOutput);
        return Err("no usable Go build cache".to_owned());
    };
    let mut env = hardened_environment(config);
    set_env(&mut env, "GOCACHE", selected_cache.as_os_str());
    set_env(&mut env, "GOWORK", &command_gowork);
    let executable = config
        .go_executable
        .as_deref()
        .unwrap_or_else(|| Path::new("go"));
    // A missing toolchain runs nothing here: the caller falls back to
    // single-domain discovery, which reports it from the absence receipts.
    let found = match SystemGoCommandRunner.observe_tool(executable, Some(cancellation)) {
        HostToolLookup::Absent(_) => {
            return Err(format!("{} is not installed", executable.display()));
        }
        HostToolLookup::Present(found) => Some(found),
        HostToolLookup::Unknown => {
            refuse_with(UnverifiableDiscoveryRead::ProcessOutput);
            None
        }
    };
    let root = effective_root.join(&domain.directory);
    let env_invocation = go_env_invocation(env, "Go domain environment discovery");
    let bytes = match SystemGoCommandRunner.run(
        executable,
        &root,
        config,
        &env_invocation,
        Some(cancellation),
    ) {
        Ok(bytes) => bytes,
        Err(error) => {
            refuse_with(UnverifiableDiscoveryRead::ProcessOutput);
            return Err(error.message());
        }
    };
    let mut environment: GoEnvironment = match serde_json::from_slice(&bytes) {
        Ok(environment) => environment,
        Err(error) => {
            refuse_with(UnverifiableDiscoveryRead::ProcessOutput);
            return Err(format!("invalid Go environment: {error}"));
        }
    };
    let mut reported_environment = environment.clone();
    if !verify_reported_go_cache(&mut environment, &selected_cache, &roots, staging_root) {
        refuse_with(UnverifiableDiscoveryRead::ProcessOutput);
        return Err("reported Go build cache is unavailable".to_owned());
    }
    rebase_staged_gowork(
        project,
        effective_root,
        &domain.gowork_path,
        &mut environment,
    );
    rebase_staged_gowork(
        project,
        effective_root,
        &domain.gowork_path,
        &mut reported_environment,
    );
    let mut ext_receipt_count = 0usize;
    let toolchain_certified = if let Some(found) = found.as_ref() {
        // The observation outlives this call and re-runs `go env`, so it
        // records a durable working directory and the environment's own
        // GOWORK, never the private copy's paths.
        let receipt_gowork = if environment.gowork.is_empty() {
            OsString::from("off")
        } else {
            OsString::from(environment.gowork.as_str())
        };
        let mut receipt_env_invocation = env_invocation.clone();
        set_env(&mut receipt_env_invocation.env, "GOWORK", &receipt_gowork);
        record_go_toolchain_observation(
            found,
            if staging.is_some() {
                host_root
            } else {
                root.as_path()
            },
            &receipt_gowork,
            &receipt_env_invocation,
            config,
            &reported_environment,
            &mut ext_receipt_count,
        )
    } else {
        refuse_with(UnverifiableDiscoveryRead::ProcessOutput);
        false
    };
    Ok((environment, toolchain_certified))
}

#[derive(Default)]
pub(crate) struct GoReconciliationReceiptCache {
    files: std::sync::Mutex<
        std::collections::HashMap<
            PathBuf,
            (
                brokk_bifrost_core::content_digest::FileIdentity,
                ExternalDiscoveryRead,
                usize,
            ),
        >,
    >,
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn discover_domain(
    config: &GoAnalyzerConfig,
    project: &dyn Project,
    limits: &DependencyPackLimits,
    cancellation: &CancellationToken,
    domain: &brokk_bifrost_go::package_discovery::GoDiscoveryDomain,
    environment: (GoEnvironment, bool),
    receipt_cache: Option<&GoReconciliationReceiptCache>,
    observed_workspace_go_sources: Option<
        &brokk_bifrost_analysis::analyzer::store::go_package_context::GoInputObservation,
    >,
) -> GoDiscoveryOutcome {
    discover_domain_with_runner(
        config,
        project,
        limits,
        Some(cancellation),
        &SystemGoCommandRunner,
        domain,
        Some(environment),
        None,
        receipt_cache,
        observed_workspace_go_sources,
    )
}

fn refuse_with(kind: UnverifiableDiscoveryRead) {
    report_external_discovery_read(ExternalDiscoveryRead::Unverifiable(kind));
    refuse_external_discovery_reads();
}

fn go_environment_digest(environment: &GoEnvironment) -> StableDigest {
    use brokk_bifrost_go::package_discovery::PER_INVOCATION_GO_ENV_KEYS;
    let mut hash = CanonicalHasher::new(b"bifrost.go-environment.v1");
    hash.field("goversion", environment.goversion.as_bytes());
    hash.field("goroot", environment.goroot.as_os_str().as_encoded_bytes());
    hash.field("gopath", environment.gopath.as_os_str().as_encoded_bytes());
    hash.field(
        "gomodcache",
        environment.gomodcache.as_os_str().as_encoded_bytes(),
    );
    hash.field("goos", environment.goos.as_bytes());
    hash.field("goarch", environment.goarch.as_bytes());
    hash.field("gowork", environment.gowork.as_bytes());
    let stable_settings = environment
        .settings
        .iter()
        .filter(|(key, _)| !PER_INVOCATION_GO_ENV_KEYS.contains(&key.as_str()))
        .collect::<Vec<_>>();
    hash.sequence(
        "settings",
        &stable_settings,
        |hash, (key, value): &(&String, &String)| {
            hash.field("key", key.as_bytes());
            hash.field("value", value.as_bytes());
        },
    );
    StableDigest::from_array(hash.finish())
}

#[allow(clippy::large_enum_variant)]
enum GoToolchainVerificationMode {
    Direct {
        exe_identity: FileIdentity,
    },
    /// For host shims/wrappers (e.g. `mise`), host-tool trust assumes the shim
    /// dispatches `go env` and `go list` to the same toolchain; we verify the
    /// shim file itself (`shim_identity` or a `File` receipt when <= 4 MiB),
    /// the underlying `GOROOT/bin/go` binary, and live `go env -json` output.
    Shim {
        cwd: PathBuf,
        env: Vec<(OsString, OsString)>,
        timeout: Duration,
        environment_digest: StableDigest,
        shim_identity: Option<FileIdentity>,
        goroot_go: Option<(PathBuf, FileIdentity)>,
    },
}

struct GoToolchainObservation {
    resolved_exe: PathBuf,
    canonical_exe: PathBuf,
    mode: GoToolchainVerificationMode,
}

impl ExternalObservation for GoToolchainObservation {
    fn still_matches(&self) -> bool {
        if !matches!(resolves_through_process_path(&self.resolved_exe), Ok(false)) {
            return false;
        }
        if self.resolved_exe.canonicalize().ok().as_deref() != Some(self.canonical_exe.as_path()) {
            return false;
        }
        match &self.mode {
            GoToolchainVerificationMode::Direct { exe_identity } => {
                metadata_change_identity(&self.canonical_exe)
                    .ok()
                    .flatten()
                    .as_ref()
                    == Some(exe_identity)
            }
            GoToolchainVerificationMode::Shim {
                cwd,
                env,
                timeout,
                environment_digest,
                shim_identity,
                goroot_go,
            } => {
                if let Some(expected) = shim_identity
                    && metadata_change_identity(&self.canonical_exe)
                        .ok()
                        .flatten()
                        .as_ref()
                        != Some(expected)
                {
                    return false;
                }
                if let Some((goroot_go_path, expected)) = goroot_go
                    && metadata_change_identity(goroot_go_path)
                        .ok()
                        .flatten()
                        .as_ref()
                        != Some(expected)
                {
                    return false;
                }
                let Ok(output) = run_bounded_process(
                    &BoundedProcessRequest {
                        program: self.resolved_exe.as_os_str().to_os_string(),
                        args: vec![OsString::from("env"), OsString::from("-json")],
                        cwd: cwd.clone(),
                        clear_env: true,
                        env: env.clone(),
                        stdin: None,
                        timeout: *timeout,
                        stdout_limit: MAX_GO_ENV_STDOUT_BYTES,
                        stderr_limit: MAX_GO_STDERR_BYTES,
                        description: "Go toolchain observation verification".to_owned(),
                    },
                    || false,
                ) else {
                    return false;
                };
                if !output.status.success() {
                    return false;
                }
                let Ok(environment) = serde_json::from_slice::<GoEnvironment>(&output.stdout)
                else {
                    return false;
                };
                go_environment_digest(&environment) == *environment_digest
            }
        }
    }
}

fn record_executable_receipt(
    path: &Path,
    observed_at: SystemTime,
    ext_receipt_count: &mut usize,
) -> Option<Option<FileIdentity>> {
    let Ok(metadata) = std::fs::metadata(path) else {
        refuse_with(UnverifiableDiscoveryRead::ProcessOutput);
        return None;
    };
    if !metadata.is_file() {
        refuse_with(UnverifiableDiscoveryRead::ProcessOutput);
        return None;
    }
    if metadata.len() <= MAX_EXTERNAL_GO_FILE_BYTES {
        record_external_file_receipt(path, ext_receipt_count, None)?;
        Some(None)
    } else {
        let Some(identity) = metadata_change_identity(path)
            .ok()
            .flatten()
            .filter(|id| !id.racy_at(observed_at, FILE_TIMESTAMP_GRANULARITY))
        else {
            refuse_with(UnverifiableDiscoveryRead::ProcessOutput);
            return None;
        };
        Some(Some(identity))
    }
}

fn starts_with_shebang(path: &Path) -> std::io::Result<bool> {
    let mut file = open_regular_file(path)?;
    let mut prefix = [0u8; 2];
    let read = file.read(&mut prefix)?;
    Ok(read == 2 && prefix == *b"#!")
}

fn record_external_file_receipt(
    path: &Path,
    count: &mut usize,
    cache: Option<&GoReconciliationReceiptCache>,
) -> Option<usize> {
    if *count >= MAX_EXTERNAL_GO_FILE_RECEIPTS {
        refuse_with(UnverifiableDiscoveryRead::ExternalCacheWalk);
        return None;
    }
    let observed_at = SystemTime::now();
    let identity = metadata_change_identity(path).ok().flatten();
    if let (Some(cache), Some(current_id)) = (cache, identity.as_ref()) {
        let hit = {
            let guard = cache
                .files
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard
                .get(path)
                .filter(|(cached_id, _, _)| cached_id == current_id)
                .map(|(_, read, len)| (read.clone(), *len))
        };
        if let Some((cached_read, cached_len)) = hit {
            report_external_discovery_read(cached_read);
            *count += 1;
            return Some(cached_len);
        }
    }
    let Ok(file) = open_regular_file(path) else {
        refuse_with(UnverifiableDiscoveryRead::ExternalCacheWalk);
        return None;
    };
    let mut bytes = Vec::new();
    if file
        .take(MAX_EXTERNAL_GO_FILE_BYTES.saturating_add(1))
        .read_to_end(&mut bytes)
        .is_err()
        || bytes.len() as u64 > MAX_EXTERNAL_GO_FILE_BYTES
    {
        refuse_with(UnverifiableDiscoveryRead::ExternalCacheWalk);
        return None;
    }
    let len = bytes.len();
    let read = ExternalDiscoveryRead::file_with_identity(path, &bytes, identity, observed_at);
    if let (
        Some(cache),
        ExternalDiscoveryRead::File {
            identity: Some(non_racy_id),
            ..
        },
    ) = (cache, &read)
    {
        let mut guard = cache
            .files
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.insert(path.to_path_buf(), (non_racy_id.clone(), read.clone(), len));
    }
    report_external_discovery_read(read);
    *count += 1;
    Some(len)
}

fn record_external_file_or_absent(
    path: &Path,
    count: &mut usize,
    cache: Option<&GoReconciliationReceiptCache>,
) -> bool {
    match std::fs::metadata(path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            report_external_discovery_read(ExternalDiscoveryRead::AbsentFile {
                absolute_path: path.to_path_buf(),
            });
            true
        }
        Ok(_) => record_external_file_receipt(path, count, cache).is_some(),
        Err(_) => {
            refuse_with(UnverifiableDiscoveryRead::ExternalCacheWalk);
            false
        }
    }
}

fn record_path_observation(path: &Path, op: PathObservationOp) -> bool {
    if let Some(digest) = observe_path(path, op) {
        report_external_discovery_read(ExternalDiscoveryRead::PathObservation {
            absolute_path: path.to_path_buf(),
            op,
            digest,
        });
        true
    } else {
        refuse_with(UnverifiableDiscoveryRead::ExternalCacheWalk);
        false
    }
}

fn record_workspace_file_or_absent(project: &dyn Project, abs_path: &Path) -> bool {
    let Some(rel) = workspace_relative(project, abs_path) else {
        refuse_with(UnverifiableDiscoveryRead::ExternalCacheWalk);
        return false;
    };
    let project_file = ProjectFile::new(project.root().to_path_buf(), rel.to_path_buf());
    match project.read_source_snapshot(&project_file) {
        Ok(_) => true,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            // A live-disk project's workspace file is the host file, so its
            // absence is a host fact worth a receipt. A tree-backed project's
            // file set is the authority and its Go input observation records a
            // configuration file appearing, while the host checkout may hold
            // an unrelated file there; the host must not certify this absence.
            if project.host_external_context().is_none() {
                report_external_discovery_read(ExternalDiscoveryRead::AbsentFile {
                    absolute_path: abs_path.to_path_buf(),
                });
            }
            true
        }
        Err(_) => {
            refuse_with(UnverifiableDiscoveryRead::ExternalCacheWalk);
            false
        }
    }
}

fn record_go_toolchain_observation(
    found: &FoundHostTool,
    cwd: &Path,
    gowork: &OsStr,
    env_invocation: &GoInvocation,
    config: &GoDependencyDiscoveryConfig,
    environment: &GoEnvironment,
    ext_receipt_count: &mut usize,
) -> bool {
    let resolved_exe = found.path().to_path_buf();
    let canonical_exe = found.canonical_path().to_path_buf();
    if !canonical_exe.is_file()
        || !matches!(resolves_through_process_path(&resolved_exe), Ok(false))
    {
        refuse_with(UnverifiableDiscoveryRead::ProcessOutput);
        return false;
    }
    if environment.goroot.as_os_str().is_empty() {
        refuse_with(UnverifiableDiscoveryRead::ProcessOutput);
        return false;
    }
    let version_path = environment.goroot.join("VERSION");
    let version_len = record_external_file_receipt(&version_path, ext_receipt_count, None);
    let go_env_ok =
        record_external_file_or_absent(&environment.goroot.join("go.env"), ext_receipt_count, None);
    let version_non_empty = version_len.is_some_and(|len| len > 0);
    if version_len.is_none() || !go_env_ok {
        return false;
    }

    let environment_digest = go_environment_digest(environment);
    let observed_at = SystemTime::now();
    // The distribution's launcher is `bin/go` on Unix and `bin/go.exe` on
    // Windows. Its canonical path names the same file the child runs when PATH
    // resolves to the installation.
    let goroot_go_path = environment
        .goroot
        .join("bin")
        .join(format!("go{}", std::env::consts::EXE_SUFFIX));
    let direct_exe_identity = if version_non_empty
        && goroot_go_path.canonicalize().ok().as_deref() == Some(canonical_exe.as_path())
        && matches!(starts_with_shebang(&canonical_exe), Ok(false))
    {
        metadata_change_identity(&canonical_exe)
            .ok()
            .flatten()
            .filter(|id| !id.racy_at(observed_at, FILE_TIMESTAMP_GRANULARITY))
    } else {
        None
    };

    let (mode_tag, mode) = if let Some(exe_identity) = direct_exe_identity {
        (
            b"direct".as_slice(),
            GoToolchainVerificationMode::Direct { exe_identity },
        )
    } else {
        let Some(shim_identity) =
            record_executable_receipt(&canonical_exe, observed_at, ext_receipt_count)
        else {
            return false;
        };
        let goroot_go_candidate = goroot_go_path;
        let goroot_go = match std::fs::metadata(&goroot_go_candidate) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                report_external_discovery_read(ExternalDiscoveryRead::AbsentFile {
                    absolute_path: goroot_go_candidate,
                });
                None
            }
            Ok(_) => {
                let Ok(canonical_goroot_go) = goroot_go_candidate.canonicalize() else {
                    refuse_with(UnverifiableDiscoveryRead::ProcessOutput);
                    return false;
                };
                if !record_path_observation(&goroot_go_candidate, PathObservationOp::Canonicalize) {
                    return false;
                }
                let Some(id) =
                    record_executable_receipt(&canonical_goroot_go, observed_at, ext_receipt_count)
                else {
                    return false;
                };
                id.map(|id| (canonical_goroot_go, id))
            }
            Err(_) => {
                refuse_with(UnverifiableDiscoveryRead::ProcessOutput);
                return false;
            }
        };
        (
            b"shim".as_slice(),
            GoToolchainVerificationMode::Shim {
                cwd: cwd.to_path_buf(),
                env: env_invocation.env.clone(),
                timeout: config.timeout.min(Duration::from_secs(5)),
                environment_digest,
                shim_identity,
                goroot_go,
            },
        )
    };

    let mut hash = CanonicalHasher::new(b"bifrost.go-toolchain-observation.v1");
    hash.field("resolved_exe", resolved_exe.as_os_str().as_encoded_bytes());
    hash.field(
        "canonical_exe",
        canonical_exe.as_os_str().as_encoded_bytes(),
    );
    hash.field("cwd", cwd.as_os_str().as_encoded_bytes());
    hash.field("gowork", gowork.as_encoded_bytes());
    hash.field("environment_digest", environment_digest.as_bytes());
    hash.field("mode", mode_tag);
    let identity = StableDigest::from_array(hash.finish());

    report_external_discovery_read(ExternalDiscoveryRead::Observed {
        identity,
        verifier: ExternalVerifier(Arc::new(GoToolchainObservation {
            resolved_exe,
            canonical_exe,
            mode,
        })),
    });
    true
}

fn record_ancestor_go_mod_absences(root: &Path, project: &dyn Project) -> bool {
    for ancestor in root.ancestors() {
        let go_mod = ancestor.join("go.mod");
        match std::fs::metadata(&go_mod) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                report_external_discovery_read(ExternalDiscoveryRead::AbsentFile {
                    absolute_path: go_mod,
                });
            }
            Ok(_) => {
                if brokk_bifrost_analysis::analyzer::dependency_support::host_external_root(project)
                    .is_some_and(|host| ancestor.starts_with(host))
                {
                    if !record_workspace_file_or_absent(project, &go_mod) {
                        return false;
                    }
                } else {
                    refuse_with(UnverifiableDiscoveryRead::ExternalCacheWalk);
                    return false;
                }
            }
            Err(_) => {
                refuse_with(UnverifiableDiscoveryRead::ExternalCacheWalk);
                return false;
            }
        }
    }
    true
}

fn escape_go_module_segment(input: &str) -> String {
    let mut escaped = String::with_capacity(input.len());
    for ch in input.chars() {
        if ch.is_ascii_uppercase() {
            escaped.push('!');
            escaped.push(ch.to_ascii_lowercase());
        } else {
            escaped.push(ch);
        }
    }
    escaped
}

#[allow(clippy::too_many_arguments)]
fn record_package_receipts<'a>(
    project: &dyn Project,
    domain: &brokk_bifrost_go::package_discovery::GoDiscoveryDomain,
    root: &Path,
    environment: &GoEnvironment,
    packages: impl IntoIterator<Item = &'a GoPackage>,
    vendor: bool,
    _mode: GoDependencyDiscoveryMode,
    ext_receipt_count: &mut usize,
    receipt_cache: Option<&GoReconciliationReceiptCache>,
) -> bool {
    let go_mod = root.join("go.mod");
    let go_sum = root.join("go.sum");
    if !record_workspace_file_or_absent(project, &go_mod)
        || !record_workspace_file_or_absent(project, &go_sum)
    {
        return false;
    }
    if !domain.gowork_path.is_empty() {
        let gowork =
            brokk_bifrost_analysis::analyzer::dependency_support::host_external_root(project)
                .expect("host root established")
                .join(&domain.gowork_path);
        let gowork_sum = gowork.with_extension("work.sum");
        if !record_workspace_file_or_absent(project, &gowork)
            || !record_workspace_file_or_absent(project, &gowork_sum)
        {
            return false;
        }
    } else if !go_mod.is_file() && !record_ancestor_go_mod_absences(root, project) {
        return false;
    }

    // A tree-backed project classifies its workspace packages lexically, so a
    // host root that no longer exists (a bare repository or a removed
    // checkout) need not stop receipts for project coordinates. A path that is
    // neither a project coordinate nor an external cache still refuses below.
    let canonical_project_root =
        brokk_bifrost_analysis::analyzer::dependency_support::host_external_root(project)
            .and_then(|root| root.canonicalize().ok());
    let canonical_goroot_src = environment.goroot.join("src").canonicalize().ok();
    let canonical_gomodcache = if environment.gomodcache.as_os_str().is_empty() {
        None
    } else {
        environment.gomodcache.canonicalize().ok()
    };

    let canonical_gocache = environment
        .settings
        .get("GOCACHE")
        .filter(|value| !value.is_empty())
        .and_then(|value| Path::new(value).canonicalize().ok());

    let mut seen_list_dirs = BTreeSet::new();
    let mut seen_canon_dirs = BTreeSet::new();
    let mut seen_ext_files = BTreeSet::new();
    let mut seen_workspace_files = BTreeSet::new();
    let canonical_vendor_root = if vendor {
        root.join("vendor").canonicalize().ok()
    } else {
        None
    };
    // A rebased package directory is a project coordinate, not a host path, so
    // the synthetic root of a tree-backed project never canonicalizes. These
    // lexical coordinates classify its vendored and replaced packages without
    // consulting the host checkout.
    let workspace_vendor_root = project.root().join(&domain.directory).join("vendor");

    let mut record_ws = |path: &Path| -> bool {
        if !seen_workspace_files.insert(path.to_path_buf()) {
            return true;
        }
        record_workspace_file_or_absent(project, path)
    };

    for package in packages {
        if let Some(module) = package.module.as_ref()
            && module.main
        {
            if !module.go_mod.as_os_str().is_empty()
                && (!record_ws(&module.go_mod)
                    || !record_ws(&module.go_mod.with_file_name("go.sum")))
            {
                return false;
            }
            let is_synthesized_test_main =
                package.import_path.ends_with(".test") && package.name == "main";
            for file in &package.go_files {
                if is_synthesized_test_main
                    && file.is_absolute()
                    && canonical_gocache.as_ref().is_some_and(|gocache| {
                        file.canonicalize()
                            .is_ok_and(|canonical| canonical.starts_with(gocache))
                    })
                {
                    continue;
                }
                let path = if file.is_absolute() {
                    file.clone()
                } else {
                    package.dir.join(file)
                };
                if !record_ws(&path) {
                    return false;
                }
            }
            for file in package
                .cgo_files
                .iter()
                .chain(&package.ignored_go_files)
                .chain(&package.test_go_files)
                .chain(&package.x_test_go_files)
            {
                let path = if file.is_absolute() {
                    file.clone()
                } else {
                    package.dir.join(file)
                };
                if !record_ws(&path) {
                    return false;
                }
            }
            continue;
        }

        if vendor
            && (package.dir.starts_with(&workspace_vendor_root)
                || canonical_vendor_root.as_ref().is_some_and(|vendor_root| {
                    package
                        .dir
                        .canonicalize()
                        .is_ok_and(|canonical_dir| canonical_dir.starts_with(vendor_root))
                }))
        {
            for file in package
                .go_files
                .iter()
                .chain(&package.cgo_files)
                .chain(&package.ignored_go_files)
            {
                let path = if file.is_absolute() {
                    file.clone()
                } else {
                    package.dir.join(file)
                };
                if !record_ws(&path) {
                    return false;
                }
            }
            continue;
        }

        if package.dir.as_os_str().is_empty() && (package.incomplete || package.error.is_some()) {
            continue;
        }

        if package.standard {
            let Some(goroot_src) = canonical_goroot_src.as_ref() else {
                refuse_with(UnverifiableDiscoveryRead::ExternalCacheWalk);
                return false;
            };
            let Ok(canonical_pkg_dir) = package.dir.canonicalize() else {
                refuse_with(UnverifiableDiscoveryRead::ExternalCacheWalk);
                return false;
            };
            if !canonical_pkg_dir.starts_with(goroot_src) {
                refuse_with(UnverifiableDiscoveryRead::ExternalCacheWalk);
                return false;
            }
            if seen_list_dirs.insert(package.dir.clone())
                && !record_path_observation(&package.dir, PathObservationOp::ListNames)
            {
                return false;
            }
            for file in package
                .go_files
                .iter()
                .chain(&package.cgo_files)
                .chain(&package.ignored_go_files)
            {
                let path = if file.is_absolute() {
                    file.clone()
                } else {
                    package.dir.join(file)
                };
                if seen_ext_files.insert(path.clone())
                    && record_external_file_receipt(&path, ext_receipt_count, receipt_cache)
                        .is_none()
                {
                    return false;
                }
            }
            continue;
        }

        // External module package.
        let Some(module) = package.module.as_ref() else {
            // Legacy GOPATH/src package without module metadata: fail closed.
            refuse_with(UnverifiableDiscoveryRead::ExternalCacheWalk);
            return false;
        };
        let effective = module.replace.as_deref().unwrap_or(module);
        if effective.dir.as_os_str().is_empty() {
            refuse_with(UnverifiableDiscoveryRead::ExternalCacheWalk);
            return false;
        }
        let effective_in_project = effective.dir.starts_with(project.root());
        let canonical_eff_dir = if effective_in_project {
            None
        } else {
            match effective.dir.canonicalize() {
                Ok(dir) => Some(dir),
                Err(_) => {
                    refuse_with(UnverifiableDiscoveryRead::ExternalCacheWalk);
                    return false;
                }
            }
        };
        if effective_in_project
            || canonical_project_root.as_ref().is_some_and(|project_root| {
                canonical_eff_dir
                    .as_ref()
                    .is_some_and(|dir| dir.starts_with(project_root))
            })
        {
            let mod_path = if effective.go_mod.as_os_str().is_empty() {
                effective.dir.join("go.mod")
            } else {
                effective.go_mod.clone()
            };
            if !record_ws(&mod_path) {
                return false;
            }
            for file in package
                .go_files
                .iter()
                .chain(&package.cgo_files)
                .chain(&package.ignored_go_files)
            {
                let path = if file.is_absolute() {
                    file.clone()
                } else {
                    package.dir.join(file)
                };
                if !record_ws(&path) {
                    return false;
                }
            }
        } else if canonical_gomodcache.as_ref().is_some_and(|mc| {
            canonical_eff_dir
                .as_ref()
                .is_some_and(|dir| dir.starts_with(mc))
        }) {
            if seen_canon_dirs.insert(effective.dir.clone())
                && !record_path_observation(&effective.dir, PathObservationOp::Canonicalize)
            {
                return false;
            }
            let mod_path = if effective.go_mod.as_os_str().is_empty() {
                effective.dir.join("go.mod")
            } else {
                effective.go_mod.clone()
            };
            if seen_ext_files.insert(mod_path.clone())
                && !record_external_file_or_absent(&mod_path, ext_receipt_count, receipt_cache)
            {
                return false;
            }
            if seen_list_dirs.insert(package.dir.clone())
                && !record_path_observation(&package.dir, PathObservationOp::ListNames)
            {
                return false;
            }
            for file in package
                .go_files
                .iter()
                .chain(&package.cgo_files)
                .chain(&package.ignored_go_files)
            {
                let path = if file.is_absolute() {
                    file.clone()
                } else {
                    package.dir.join(file)
                };
                if seen_ext_files.insert(path.clone())
                    && record_external_file_receipt(&path, ext_receipt_count, receipt_cache)
                        .is_none()
                {
                    return false;
                }
            }
        } else {
            // External local replace outside project.root() and GOMODCACHE: fail closed.
            refuse_with(UnverifiableDiscoveryRead::ExternalCacheWalk);
            return false;
        }
    }
    true
}

fn read_workspace_text(project: &dyn Project, abs_path: &Path) -> Option<String> {
    let rel = workspace_relative(project, abs_path)?;
    let project_file = ProjectFile::new(project.root().to_path_buf(), rel.to_path_buf());
    let snapshot = project.read_source_snapshot(&project_file).ok()?;
    Some(snapshot.source().to_owned())
}

fn go_list_failure_matches_missing_go_mod(message: &str) -> bool {
    message.contains("go.mod file not found")
        || message.contains("does not contain main module")
        || message.contains("cannot find main module")
}

fn go_list_failure_matches_missing_external_module(message: &str) -> bool {
    message.contains("updates to go.mod needed")
        || message.contains("missing go.sum entry")
        || message.contains("module lookup disabled by GOPROXY=off")
        || message.contains("cannot find module providing package")
        || message.contains("no required module provides package")
}

fn go_package_error_is_certified_by_recorded_reads(message: &str) -> bool {
    go_list_failure_matches_missing_external_module(message)
        || go_list_failure_matches_missing_go_mod(message)
        || message.contains("relative import paths are not supported in module mode")
        || message.contains("local import \"")
        || message.contains("ambiguous import:")
        || message.contains("found packages ")
        || message.contains("parsing //go:build line:")
        || message.contains("source files not allowed when not using cgo or SWIG")
        || message.contains("import cycle not allowed")
        || message.contains("no Go files in ")
        || message.contains("build constraints exclude all Go files")
        || message.contains("expected 'package', found")
        || message.contains("does not contain modules listed in go.work")
        || message.contains("matched no packages")
}

fn go_list_incomplete_packages_certified(packages: &[GoPackage]) -> bool {
    for package in packages {
        if !(package.incomplete || package.error.is_some() || !package.deps_errors.is_empty()) {
            continue;
        }
        let mut saw_error = false;
        if let Some(error) = &package.error {
            saw_error = true;
            if !go_package_error_is_certified_by_recorded_reads(&error.err) {
                return false;
            }
        }
        for dep_error in &package.deps_errors {
            saw_error = true;
            if !go_package_error_is_certified_by_recorded_reads(&dep_error.err) {
                return false;
            }
        }
        if !saw_error {
            return false;
        }
    }
    true
}

fn record_missing_vendor_package_receipts(
    project: &dyn Project,
    executed_root: &Path,
    receipt_root: &Path,
    packages: &[GoPackage],
) -> bool {
    use brokk_bifrost_core::analyzer::project_reads::{
        WorkspacePathKind, admitted_workspace_path_kind,
    };
    let is_safe_vendor_import_path = |path: &str| {
        !path.is_empty()
            && !path.contains(['\\', '\0', ':'])
            && !path.chars().any(char::is_whitespace)
            && !path
                .split('/')
                .any(|segment| segment.is_empty() || segment == "." || segment == "..")
    };

    // In `go list -deps -test -json -e -mod=vendor`, an ImportMissingError
    // omits the missing package from `ImportStack` (whose tail is the
    // importer) and attaches the same error struct to both the missing
    // dependency's own package record (`ImportPath`, empty `Dir`, no `Module`)
    // and every importer's `DepsErrors`. Bind each error structurally from its
    // missing-package record and refuse any unbound or conflicting error.
    let mut missing_paths = BTreeSet::new();
    let mut bound_errors: std::collections::HashMap<(&str, &[String], &str), &str> =
        std::collections::HashMap::new();
    for package in packages {
        let Some(error) = package.error.as_ref() else {
            continue;
        };
        if !go_list_failure_matches_missing_external_module(&error.err) {
            continue;
        }
        if !package.dir.as_os_str().is_empty()
            || package.module.is_some()
            || !is_safe_vendor_import_path(&package.import_path)
        {
            refuse_with(UnverifiableDiscoveryRead::ProcessOutput);
            return false;
        }
        let key = (
            error.err.as_str(),
            error.import_stack.as_slice(),
            error.pos.as_str(),
        );
        if let Some(&existing) = bound_errors.get(&key)
            && existing != package.import_path.as_str()
        {
            refuse_with(UnverifiableDiscoveryRead::ProcessOutput);
            return false;
        }
        bound_errors.insert(key, package.import_path.as_str());
        missing_paths.insert(package.import_path.as_str());
    }
    for package in packages {
        for dep_error in &package.deps_errors {
            if !go_list_failure_matches_missing_external_module(&dep_error.err) {
                continue;
            }
            let key = (
                dep_error.err.as_str(),
                dep_error.import_stack.as_slice(),
                dep_error.pos.as_str(),
            );
            if !bound_errors.contains_key(&key) {
                refuse_with(UnverifiableDiscoveryRead::ProcessOutput);
                return false;
            }
        }
    }
    for import_path in missing_paths {
        let executed_path = executed_root.join("vendor").join(import_path);
        match std::fs::symlink_metadata(&executed_path) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            _ => {
                refuse_with(UnverifiableDiscoveryRead::ProcessOutput);
                return false;
            }
        }
        let receipt_path = receipt_root.join("vendor").join(import_path);
        let Some(rel) = workspace_relative(project, &receipt_path) else {
            refuse_with(UnverifiableDiscoveryRead::ProcessOutput);
            return false;
        };
        // The admitted check suppresses read recording; lookup records the
        // corresponding selected-view path observation for replay.
        if admitted_workspace_path_kind(project, rel) != WorkspacePathKind::Absent
            || project.lookup_literal(rel).1 != WorkspacePathKind::Absent
        {
            refuse_with(UnverifiableDiscoveryRead::ProcessOutput);
            return false;
        }
        if project.host_external_context().is_none() {
            report_external_discovery_read(ExternalDiscoveryRead::AbsentFile {
                absolute_path: receipt_path,
            });
        }
    }
    true
}

fn record_failed_or_incomplete_list_receipts(
    project: &dyn Project,
    domain: &brokk_bifrost_go::package_discovery::GoDiscoveryDomain,
    root: &Path,
    environment: &GoEnvironment,
    vendor: bool,
    list_failure_message: Option<&str>,
    observed_workspace_go_sources: Option<
        &brokk_bifrost_analysis::analyzer::store::go_package_context::GoInputObservation,
    >,
) -> bool {
    let go_mod_path = root.join("go.mod");
    // Case 1: no go.mod at root and no gowork.
    if !go_mod_path.is_file() && domain.gowork_path.is_empty() {
        if let Some(message) = list_failure_message
            && !go_list_failure_matches_missing_go_mod(message)
        {
            refuse_with(UnverifiableDiscoveryRead::ProcessOutput);
            return false;
        }
        return record_ancestor_go_mod_absences(root, project);
    }

    let Some(canonical_project_root) =
        brokk_bifrost_analysis::analyzer::dependency_support::host_external_root(project)
            .and_then(|root| root.canonicalize().ok())
    else {
        refuse_with(UnverifiableDiscoveryRead::ExternalCacheWalk);
        return false;
    };

    let mut mod_paths = Vec::new();
    let mut workspace_modules = BTreeSet::new();
    let mut local_replaces_ok = true;
    #[allow(clippy::type_complexity)]
    let mut module_replaces: BTreeMap<
        (String, Option<String>),
        (String, Option<String>, bool),
    > = BTreeMap::new();

    if !domain.gowork_path.is_empty() {
        let host_root =
            brokk_bifrost_analysis::analyzer::dependency_support::host_external_root(project)
                .expect("host root established");
        let gowork_abs = host_root.join(&domain.gowork_path);
        if !gowork_abs.starts_with(host_root) {
            refuse_with(UnverifiableDiscoveryRead::ExternalCacheWalk);
            return false;
        }
        if !record_workspace_file_or_absent(project, &gowork_abs.with_extension("work.sum")) {
            return false;
        }
        let Some(gowork_text) = read_workspace_text(project, &gowork_abs) else {
            refuse_with(UnverifiableDiscoveryRead::ExternalCacheWalk);
            return false;
        };
        let doc = parse_go_work(&gowork_text, &BuildFileLimits::default(), || false);
        if !doc.issues.is_empty() {
            if doc.issues.iter().all(|issue| {
                issue.kind == brokk_bifrost_go::build_files::BuildFileIssueKind::Malformed
            }) {
                if let Some(message) = list_failure_message
                    && !message.contains("errors parsing go.work")
                {
                    refuse_with(UnverifiableDiscoveryRead::ProcessOutput);
                    return false;
                }
                return true;
            }
            refuse_with(UnverifiableDiscoveryRead::ExternalCacheWalk);
            return false;
        }
        for entry in &doc.entries {
            if let GoDirective::Replace {
                module,
                version,
                source,
                source_version,
                local,
            } = &entry.directive
            {
                if *local {
                    let target = gowork_abs
                        .parent()
                        .unwrap_or(project.root())
                        .join(&source.value);
                    let in_project = target
                        .canonicalize()
                        .is_ok_and(|c| c.starts_with(&canonical_project_root));
                    if !in_project {
                        local_replaces_ok = false;
                    }
                }
                module_replaces.insert(
                    (
                        module.value.clone(),
                        version.as_ref().map(|v| v.value.clone()),
                    ),
                    (
                        source.value.clone(),
                        source_version.as_ref().map(|v| v.value.clone()),
                        *local,
                    ),
                );
            }
        }
        for (dir, module_name) in &domain.modules {
            workspace_modules.insert(module_name.clone());
            mod_paths.push(
                brokk_bifrost_analysis::analyzer::dependency_support::host_external_root(project)
                    .expect("host root established")
                    .join(dir)
                    .join("go.mod"),
            );
        }
    }
    if go_mod_path.is_file() && !mod_paths.contains(&go_mod_path) {
        mod_paths.push(go_mod_path);
    }
    if !local_replaces_ok || mod_paths.is_empty() {
        refuse_with(UnverifiableDiscoveryRead::ExternalCacheWalk);
        return false;
    }

    let mut requires = Vec::new();
    let mut any_mod_missing_module_decl = false;
    for mod_path in &mod_paths {
        if !record_workspace_file_or_absent(project, &mod_path.with_file_name("go.sum")) {
            return false;
        }
        let Some(mod_text) = read_workspace_text(project, mod_path) else {
            refuse_with(UnverifiableDiscoveryRead::ExternalCacheWalk);
            return false;
        };
        let doc = parse_go_mod(&mod_text, &BuildFileLimits::default(), || false);
        if !doc.issues.is_empty() {
            // Syntax error or missing module declaration in go.mod: go.mod is
            // in project_read_keys -> covered once `go list`'s reported failure
            // actually attributes the exit to go.mod rather than a transient error.
            if doc.issues.iter().all(|issue| {
                issue.kind == brokk_bifrost_go::build_files::BuildFileIssueKind::Malformed
            }) {
                if let Some(message) = list_failure_message
                    && !message.contains("errors parsing go.mod")
                    && !message.contains("missing module declaration")
                {
                    refuse_with(UnverifiableDiscoveryRead::ProcessOutput);
                    return false;
                }
                return true;
            }
            refuse_with(UnverifiableDiscoveryRead::ExternalCacheWalk);
            return false;
        }
        let mut has_module_decl = false;
        for entry in &doc.entries {
            match &entry.directive {
                GoDirective::Module(name) => {
                    has_module_decl = true;
                    workspace_modules.insert(name.value.clone());
                }
                GoDirective::Require {
                    module, version, ..
                } => {
                    requires.push((module.value.clone(), version.value.clone()));
                }
                GoDirective::Replace {
                    module,
                    version,
                    source,
                    source_version,
                    local,
                } => {
                    if *local {
                        let target = mod_path
                            .parent()
                            .unwrap_or(project.root())
                            .join(&source.value);
                        let in_project = target
                            .canonicalize()
                            .is_ok_and(|c| c.starts_with(&canonical_project_root));
                        if !in_project {
                            refuse_with(UnverifiableDiscoveryRead::ExternalCacheWalk);
                            return false;
                        }
                    }
                    module_replaces.insert(
                        (
                            module.value.clone(),
                            version.as_ref().map(|v| v.value.clone()),
                        ),
                        (
                            source.value.clone(),
                            source_version.as_ref().map(|v| v.value.clone()),
                            *local,
                        ),
                    );
                }
                _ => {}
            }
        }
        if !has_module_decl {
            any_mod_missing_module_decl = true;
        }
    }

    if any_mod_missing_module_decl && let Some(message) = list_failure_message {
        if message.contains("missing module declaration") {
            return true;
        }
        refuse_with(UnverifiableDiscoveryRead::ProcessOutput);
        return false;
    }

    if vendor {
        if let Some(message) = list_failure_message
            && !message.contains("inconsistent vendoring")
        {
            refuse_with(UnverifiableDiscoveryRead::ProcessOutput);
            return false;
        }
        if !record_workspace_file_or_absent(project, &root.join("vendor").join("modules.txt")) {
            return false;
        }
        return record_or_skip_domain_workspace_go_sources(
            project,
            root,
            observed_workspace_go_sources,
        );
    }

    let mut external_targets = BTreeSet::new();
    for (module, version) in requires {
        if workspace_modules.contains(&module) {
            continue;
        }
        let replacement = module_replaces
            .get(&(module.clone(), Some(version.clone())))
            .or_else(|| module_replaces.get(&(module.clone(), None)));
        if let Some((src, src_ver, local)) = replacement {
            if *local {
                continue;
            }
            if let Some(v) = src_ver {
                external_targets.insert((src.clone(), v.clone()));
            } else {
                external_targets.insert((src.clone(), version));
            }
        } else {
            external_targets.insert((module, version));
        }
    }

    if external_targets.is_empty() {
        if list_failure_message.is_some() {
            // `go list` exited non-zero despite a syntactically valid non-vendored
            // go.mod with a module declaration and no missing external targets;
            // the recorded files do not explain the failure, so fail closed.
            refuse_with(UnverifiableDiscoveryRead::ProcessOutput);
            return false;
        }
        return record_or_skip_domain_workspace_go_sources(
            project,
            root,
            observed_workspace_go_sources,
        );
    }

    if let Some(message) = list_failure_message
        && !go_list_failure_matches_missing_external_module(message)
    {
        refuse_with(UnverifiableDiscoveryRead::ProcessOutput);
        return false;
    }
    if !record_or_skip_domain_workspace_go_sources(project, root, observed_workspace_go_sources) {
        return false;
    }

    let gomodcache = &environment.gomodcache;
    if gomodcache.as_os_str().is_empty() {
        refuse_with(UnverifiableDiscoveryRead::ExternalCacheWalk);
        return false;
    }
    match std::fs::metadata(gomodcache) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            report_external_discovery_read(ExternalDiscoveryRead::AbsentFile {
                absolute_path: gomodcache.clone(),
            });
            return true;
        }
        Err(_) => {
            refuse_with(UnverifiableDiscoveryRead::ExternalCacheWalk);
            return false;
        }
        Ok(_) => {}
    }

    // Check if gomodcache has no module entries (only empty, or only `cache/`
    // containing at most an empty or absent `download/`). Observe non-speculatively
    // before reporting so a fallthrough never leaves a sticky refusal.
    if let Ok(entries) = std::fs::read_dir(gomodcache) {
        let names = entries
            .filter_map(|e| e.ok().map(|e| e.file_name()))
            .collect::<Vec<_>>();
        let only_cache_or_empty =
            names.is_empty() || (names.len() == 1 && names[0].as_os_str() == OsStr::new("cache"));
        if only_cache_or_empty {
            let cache_dir = gomodcache.join("cache");
            let download_dir = cache_dir.join("download");
            let cache_only_download_or_absent = match std::fs::read_dir(&cache_dir) {
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => true,
                Ok(entries) => {
                    let cache_names = entries
                        .filter_map(|e| e.ok().map(|e| e.file_name()))
                        .collect::<Vec<_>>();
                    cache_names.is_empty()
                        || (cache_names.len() == 1
                            && cache_names[0].as_os_str() == OsStr::new("download"))
                }
                Err(_) => false,
            };
            let download_empty_or_absent = match std::fs::read_dir(&download_dir) {
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => true,
                Ok(mut entries) => entries.next().is_none(),
                Err(_) => false,
            };
            if cache_only_download_or_absent
                && download_empty_or_absent
                && let (Some(mod_digest), Some(cache_digest), Some(download_digest)) = (
                    observe_path(gomodcache, PathObservationOp::ListNames),
                    observe_path(&cache_dir, PathObservationOp::ListNames),
                    observe_path(&download_dir, PathObservationOp::ListNames),
                )
            {
                report_external_discovery_read(ExternalDiscoveryRead::PathObservation {
                    absolute_path: gomodcache.clone(),
                    op: PathObservationOp::ListNames,
                    digest: mod_digest,
                });
                report_external_discovery_read(ExternalDiscoveryRead::PathObservation {
                    absolute_path: cache_dir,
                    op: PathObservationOp::ListNames,
                    digest: cache_digest,
                });
                report_external_discovery_read(ExternalDiscoveryRead::PathObservation {
                    absolute_path: download_dir,
                    op: PathObservationOp::ListNames,
                    digest: download_digest,
                });
                return true;
            }
        }
    }

    // Populated gomodcache: every external target must be absent in all 4 cache locations.
    for (module_path, version) in external_targets {
        let esc_path = escape_go_module_segment(&module_path);
        let esc_ver = escape_go_module_segment(&version);
        let candidates = [
            gomodcache.join(format!("{esc_path}@{esc_ver}")),
            gomodcache
                .join("cache")
                .join("download")
                .join(&esc_path)
                .join("@v")
                .join(format!("{esc_ver}.zip")),
            gomodcache
                .join("cache")
                .join("download")
                .join(&esc_path)
                .join("@v")
                .join(format!("{esc_ver}.mod")),
            gomodcache
                .join("cache")
                .join("download")
                .join(&esc_path)
                .join("@v")
                .join(format!("{esc_ver}.info")),
        ];
        for candidate in candidates {
            match std::fs::metadata(&candidate) {
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    report_external_discovery_read(ExternalDiscoveryRead::AbsentFile {
                        absolute_path: candidate,
                    });
                }
                _ => {
                    refuse_with(UnverifiableDiscoveryRead::ExternalCacheWalk);
                    return false;
                }
            }
        }
    }
    true
}

fn record_or_skip_domain_workspace_go_sources(
    project: &dyn Project,
    root: &Path,
    observed_workspace_go_sources: Option<
        &brokk_bifrost_analysis::analyzer::store::go_package_context::GoInputObservation,
    >,
) -> bool {
    if let Some(obs) = observed_workspace_go_sources {
        if workspace_relative(project, root).is_none() {
            refuse_with(UnverifiableDiscoveryRead::ExternalCacheWalk);
            return false;
        }
        debug_assert!(obs.all_workspace_go_sources_observed);
        #[cfg(debug_assertions)]
        debug_assert_eq!(obs.observed_project_root, project.root());
        return true;
    }
    record_domain_workspace_go_sources(project, root)
}

fn record_domain_workspace_go_sources(project: &dyn Project, root: &Path) -> bool {
    let Some(rel_root) = workspace_relative(project, root) else {
        refuse_with(UnverifiableDiscoveryRead::ExternalCacheWalk);
        return false;
    };
    let Ok(listing) = project.all_files_with_omissions() else {
        refuse_with(UnverifiableDiscoveryRead::ExternalCacheWalk);
        return false;
    };
    if !go_listing_omissions(
        project,
        &listing,
        |dir| {
            rel_root.as_os_str().is_empty()
                || dir.starts_with(rel_root)
                || rel_root.starts_with(dir)
        },
        |path| {
            (rel_root.as_os_str().is_empty() || path.starts_with(rel_root))
                && brokk_bifrost_core::analyzer::model::Language::from_path(path)
                    == brokk_bifrost_core::analyzer::model::Language::Go
        },
    )
    .is_empty()
    {
        refuse_with(UnverifiableDiscoveryRead::ExternalCacheWalk);
        return false;
    }
    for file in listing.files().iter() {
        let rel = file.rel_path();
        if !rel_root.as_os_str().is_empty() && !rel.starts_with(rel_root) {
            continue;
        }
        if brokk_bifrost_core::analyzer::model::Language::from_path(rel)
            != brokk_bifrost_core::analyzer::model::Language::Go
        {
            continue;
        }
        if project.read_source_snapshot(file).is_err() {
            refuse_with(UnverifiableDiscoveryRead::ExternalCacheWalk);
            return false;
        }
    }
    true
}

#[cfg(test)]
mod tests {
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#20912: Go discovery overlooked omitted workspace inputs"
    )]
    fn go_discovery_listing_omissions_cover_links() {
        use brokk_bifrost_core::analyzer::project::{
            FileSetProject, Project, WorkspaceFileOmission, WorkspaceFileOmissionReason as R,
        };
        use std::{path::PathBuf, sync::Arc};
        let root = tempfile::tempdir().unwrap();
        for (reason, path, entries, admitted, expected) in [
            (
                R::SymlinkToDirectory,
                "link",
                Some(vec!["go.mod"]),
                false,
                true,
            ),
            (
                R::SymlinkToDirectory,
                "link",
                Some(vec!["README.md"]),
                false,
                false,
            ),
            (R::SymlinkToDirectory, "link", None, false, true),
            (R::DanglingSymlink, "go.mod", None, false, true),
            (R::DanglingSymlink, "missing-directory", None, false, false),
            (R::DanglingSymlink, "notes.txt", None, false, false),
            (R::DanglingSymlink, "foo.go", None, false, true),
            (R::UnreadableSymlink, "unknown-link", None, false, true),
            (R::Symlink, "go.mod", None, true, false),
            (R::Symlink, "go.sum", None, false, true),
        ] {
            let row = WorkspaceFileOmission {
                path: path.into(),
                reason,
                link_target: (reason == R::SymlinkToDirectory && entries.is_some())
                    .then(|| PathBuf::from("target")),
                bounded: None,
                directory_entries: entries.map(|items| {
                    Arc::from(items.into_iter().map(PathBuf::from).collect::<Vec<_>>())
                }),
            };
            let files = if admitted {
                vec![PathBuf::from(path)]
            } else {
                vec![]
            };
            let project = FileSetProject::from_listing(root.path(), files, vec![row]);
            let listing = project.all_files_with_omissions().unwrap();
            let omissions = super::go_listing_omissions(
                &project,
                &listing,
                |_| true,
                super::is_staged_go_workspace_input,
            );
            assert_eq!(!omissions.is_empty(), expected, "{reason:?}: {path}");
        }
    }
    #[cfg(unix)]
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#20912: admitted non-UTF-8 Go files were mistaken for omitted inputs"
    )]
    fn go_discovery_reads_admitted_non_utf8_sources() {
        use brokk_bifrost_core::analyzer::project::{
            FileSetProject, FilesystemProject, Project, WorkspaceFileOmission,
            WorkspaceFileOmissionReason,
        };
        use std::os::unix::ffi::OsStringExt;
        use std::{ffi::OsString, path::PathBuf};

        let root = tempfile::tempdir().unwrap();
        let path = PathBuf::from(OsString::from_vec(b"pkg\xff.go".to_vec()));
        let row = WorkspaceFileOmission {
            path: path.clone(),
            reason: WorkspaceFileOmissionReason::NonUtf8Name,
            link_target: None,
            bounded: None,
            directory_entries: None,
        };
        for admitted in [false, true] {
            let files = admitted.then(|| path.clone());
            let project = FileSetProject::from_listing(root.path(), files, vec![row.clone()]);
            let listing = project.all_files_with_omissions().unwrap();
            let omissions = super::go_listing_omissions(
                &project,
                &listing,
                |_| true,
                super::is_staged_go_workspace_input,
            );
            assert_eq!(omissions.is_empty(), admitted);
            if !admitted {
                assert_eq!(omissions.len(), 1);
                assert_eq!(omissions[0].path, path);
                assert_eq!(
                    omissions[0].reason,
                    WorkspaceFileOmissionReason::NonUtf8Name
                );
            }
        }

        std::fs::write(root.path().join(&path), "package p\n").unwrap();
        let project = FilesystemProject::new(root.path()).unwrap();
        let listing = project.all_files_with_omissions().unwrap();
        assert!(
            listing
                .files()
                .contains(&super::ProjectFile::new(project.root(), &path))
        );
        assert!(listing.omissions().iter().any(|omission| {
            omission.path == path && omission.reason == WorkspaceFileOmissionReason::NonUtf8Name
        }));
        assert!(super::record_domain_workspace_go_sources(
            &project,
            project.root()
        ));

        let missing_root = tempfile::tempdir().unwrap();
        let missing = FileSetProject::from_listing(missing_root.path(), [path], vec![row]);
        assert!(!super::record_domain_workspace_go_sources(
            &missing,
            missing.root()
        ));
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#20912: Go vendor discovery silently omitted linked manifests"
    )]
    fn vendor_discovery_reports_linked_manifest() {
        use brokk_bifrost_core::analyzer::project::{
            FileSetProject, WorkspaceFileOmission, WorkspaceFileOmissionReason,
        };
        use std::{path::PathBuf, sync::Arc};
        let root = tempfile::tempdir().unwrap();
        for (entry, expected) in [("go.mod", true), ("README.md", false), ("foo.go", false)] {
            let project = FileSetProject::from_listing(
                root.path(),
                Vec::<PathBuf>::new(),
                vec![WorkspaceFileOmission {
                    path: "link".into(),
                    reason: WorkspaceFileOmissionReason::SymlinkToDirectory,
                    link_target: Some("target".into()),
                    bounded: None,
                    directory_entries: Some(Arc::from([PathBuf::from(entry)])),
                }],
            );
            let mut outcome = super::DependencyDiscoveryOutcome::complete(Vec::new());
            super::append_vendor_activation_rows(
                &mut outcome,
                &super::GoAnalyzerConfig::default(),
                &project,
                &Default::default(),
                None,
            );
            assert_eq!(!outcome.complete, expected, "{entry}");
            assert_eq!(
                outcome
                    .diagnostics
                    .iter()
                    .any(|d| d.code == "go.vendor_files.omitted"),
                expected
            );
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#19356: synthetic go list testmain under GOCACHE marked Go package context incomplete"
    )]
    fn testmain_requires_content_addressed_cache_and_tested_package() {
        let temp = tempfile::tempdir().unwrap();
        let cache = temp.path().join("cache");
        let bytes = b"generated test main";
        let hash = brokk_bifrost_core::analyzer::canonical_hash::lower_hex_string(
            &brokk_bifrost_core::analyzer::canonical_hash::sha256_bytes(bytes),
        );
        let dir = cache.join(&hash[..2]);
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join(format!("{hash}-d"));
        std::fs::write(&file, bytes).unwrap();
        let mut package: GoPackage = serde_json::from_value(serde_json::json!({
            "ImportPath": "example.com/p.test", "Name":"main", "GoFiles":[file]
        }))
        .unwrap();
        let tested = BTreeSet::from(["example.com/p".to_owned()]);
        assert!(synthetic_testmain(&package, &tested, &cache));
        assert!(synthetic_testmain(
            &package,
            &tested,
            &cache.join("..").join("cache")
        ));
        assert!(!synthetic_testmain(&package, &BTreeSet::new(), &cache));
        package.go_files.push(temp.path().join("unselected.go"));
        assert!(!synthetic_testmain(&package, &tested, &cache));
        package.go_files.pop();
        package.name = "p".into();
        assert!(!synthetic_testmain(&package, &tested, &cache));
        package.name = "main".into();
        assert!(!synthetic_testmain(&package, &tested, temp.path()));
        let outside = temp.path().join("user.go");
        std::fs::write(&outside, b"package main").unwrap();
        package.go_files[0] = outside;
        assert!(!synthetic_testmain(&package, &tested, &cache));
        package.go_files[0] = file.clone();
        package.s_files.push("user.s".into());
        assert!(!synthetic_testmain(&package, &tested, &cache));
        package.s_files.clear();
        std::fs::write(&file, b"wrong contents").unwrap();
        assert!(!synthetic_testmain(&package, &tested, &cache));
        std::fs::remove_file(&file).unwrap();
        assert!(!synthetic_testmain(&package, &tested, &cache));
        // A correctly named cache entry above the external read bound is
        // refused rather than read whole into memory.
        let big = vec![b'x'; MAX_EXTERNAL_GO_FILE_BYTES as usize + 1];
        let big_hash = brokk_bifrost_core::analyzer::canonical_hash::lower_hex_string(
            &brokk_bifrost_core::analyzer::canonical_hash::sha256_bytes(&big),
        );
        std::fs::create_dir_all(cache.join(&big_hash[..2])).unwrap();
        let big_file = cache.join(&big_hash[..2]).join(format!("{big_hash}-d"));
        std::fs::write(&big_file, &big).unwrap();
        package.go_files[0] = big_file;
        assert!(!synthetic_testmain(&package, &tested, &cache));
    }

    use crate::analyzer::go::dependency_discovery::*;
    #[cfg(target_os = "linux")]
    use crate::test_support::OTHER_TOOLCHAIN_GO_ENV_SCRIPT;
    use brokk_bifrost_analysis::analyzer::dependency_support::capture_external_discovery_reads;
    use brokk_bifrost_analysis::analyzer::semantic_model::ResolvedDependencyArtifactInput;

    use brokk_bifrost_core::analyzer::config::GoAnalyzerConfig;

    use brokk_bifrost_core::analyzer::config::GoDependencyDiscoveryConfig;

    use brokk_bifrost_core::analyzer::config::GoDependencyDiscoveryMode;

    use brokk_bifrost_core::analyzer::model::Language;

    use brokk_bifrost_core::analyzer::project::TestProject;
    use brokk_bifrost_test_macros::hardwon;
    use std::cell::RefCell;
    use std::collections::VecDeque;
    use std::process::Command;
    use std::time::Duration;

    fn vendor_limit_case(limit: usize, already: bool) {
        let root = tempfile::tempdir().unwrap();
        std::fs::write(root.path().join("go.mod"), vec![b'x'; 4 * 1024 * 1024 + 1]).unwrap();
        let project = TestProject::new(root.path(), Language::Go);
        let config = GoAnalyzerConfig::default();
        let limits = DependencyPackLimits {
            max_diagnostics: limit,
            ..Default::default()
        };
        let mut outcome = DependencyDiscoveryOutcome::complete(Vec::new());
        if already {
            outcome.diagnostics.push(error_diagnostic(
                "existing",
                None,
                "existing".into(),
                &limits,
            ));
            outcome.suppressed_diagnostics.errors = 2;
        }
        append_vendor_activation_rows(&mut outcome, &config, &project, &limits, None);
        assert!(!outcome.complete);
        assert_eq!(
            outcome.diagnostics.len(),
            if already { 1 } else { limit.min(1) }
        );
        assert_eq!(
            outcome.suppressed_diagnostics.errors,
            if already { 3 } else { usize::from(limit == 0) }
        );
        if limit > 1 {
            assert_eq!(outcome.diagnostics[0].code, "go.vendor_evidence_incomplete");
        }
    }

    #[test]
    #[hardwon("#19895: vendor evidence diagnostics exceeded zero limit")]
    fn vendor_zero_diagnostic_limit() {
        vendor_limit_case(0, false);
    }

    #[test]
    #[hardwon("#19895: vendor evidence diagnostics exceeded an already saturated limit")]
    fn vendor_saturated_diagnostic_limit() {
        vendor_limit_case(1, true);
    }

    #[test]
    #[hardwon("#19895: vendor evidence diagnostic remains visible with budget")]
    fn vendor_large_diagnostic_limit() {
        vendor_limit_case(10, false);
    }

    #[derive(Default)]
    struct FakeRunner {
        outputs: RefCell<VecDeque<Result<Vec<u8>, String>>>,
        invocations: RefCell<Vec<GoInvocation>>,
        roots: RefCell<Vec<PathBuf>>,
    }

    impl FakeRunner {
        fn with_outputs(outputs: impl IntoIterator<Item = Vec<u8>>) -> Self {
            Self {
                outputs: RefCell::new(outputs.into_iter().map(Ok).collect()),
                invocations: RefCell::new(Vec::new()),
                roots: RefCell::new(Vec::new()),
            }
        }
    }

    #[test]
    fn active_go_discovery_refuses_external_carry() {
        let root = tempfile::tempdir().unwrap();
        let project = TestProject::new(root.path(), Language::Go);
        let (_, reads) = capture_external_discovery_reads(|| {
            resolve_with_runner(
                &GoAnalyzerConfig::default(),
                &project,
                &DependencyPackLimits::default(),
                None,
                &FakeRunner::with_outputs([b"{}".to_vec()]),
            )
        });
        assert!(!reads.complete);
        assert!(reads.keys.iter().any(|read| matches!(
            read,
            ExternalDiscoveryRead::Unverifiable(UnverifiableDiscoveryRead::ProcessOutput)
        )));
    }

    #[cfg(unix)]
    #[test]
    #[hardwon(
        "#14521: a missing go hid an invalid Go configuration and ignored the diagnostic limits"
    )]
    fn a_missing_go_reports_invalid_configuration_first_and_bounds_its_message() {
        let host = tempfile::tempdir().unwrap();
        let root = tempfile::tempdir().unwrap();
        let project = TestProject::new(root.path(), Language::Go);
        let mut config = GoAnalyzerConfig::default();
        config.dependency_discovery.go_executable = Some(host.path().join("go"));
        let limits = DependencyPackLimits {
            max_diagnostic_message_bytes: 16,
            ..DependencyPackLimits::default()
        };
        let discover = |config: &GoAnalyzerConfig| {
            discover_go_packages(config, &project, &limits, None)
                .semantic_packs
                .diagnostics
        };
        let missing = discover(&config);
        assert_eq!(
            missing
                .iter()
                .map(|diagnostic| diagnostic.code.as_str())
                .collect::<Vec<_>>(),
            ["go.tool_not_installed"]
        );
        assert!(missing[0].message.len() <= 16, "{missing:?}");
        let silent = DependencyPackLimits {
            max_diagnostics: 0,
            ..limits
        };
        let suppressed = discover_go_packages(&config, &project, &silent, None).semantic_packs;
        assert!(suppressed.diagnostics.is_empty(), "{suppressed:?}");
        assert_eq!(suppressed.suppressed_diagnostics.total(), 1);
        config.dependency_discovery.build_tags = vec!["not valid".to_owned()];
        assert_eq!(
            discover(&config)
                .iter()
                .map(|diagnostic| diagnostic.code.as_str())
                .collect::<Vec<_>>(),
            ["go.config_invalid"]
        );
    }

    #[test]
    #[hardwon("#14706: failed discovery outcomes bypassed the diagnostic count limit")]
    fn invalid_config_respects_diagnostic_count_limit() {
        let root = tempfile::tempdir().unwrap();
        let project = TestProject::new(root.path(), Language::Go);
        let mut config = GoAnalyzerConfig::default();
        config.dependency_discovery.build_tags = vec!["not valid".to_owned()];
        for max_diagnostics in [1, 0] {
            let limits = DependencyPackLimits {
                max_diagnostics,
                ..DependencyPackLimits::default()
            };
            let outcome = discover_go_packages(&config, &project, &limits, None).semantic_packs;
            assert!(!outcome.complete);
            assert_eq!(outcome.diagnostics.len(), max_diagnostics, "{outcome:?}");
            assert_eq!(outcome.suppressed_diagnostics.total(), 1 - max_diagnostics);
            if max_diagnostics == 1 {
                assert_eq!(outcome.diagnostics[0].code, "go.config_invalid");
            }
        }
    }

    #[test]
    #[hardwon("#14706: suppressed go list failure lost build selection and domain failure")]
    fn failed_list_preserves_selection_error_at_zero_diagnostic_limit() {
        use std::sync::Arc;

        let root = tempfile::tempdir().unwrap();
        let project: Arc<dyn Project> = Arc::new(TestProject::new(root.path(), Language::Go));
        let config = brokk_bifrost_core::analyzer::config::AnalyzerConfig::default();
        let context =
            brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::ephemeral_store_context(
                project.as_ref(),
            )
            .unwrap();
        let analyzer = super::super::GoAnalyzer::new_with_config_store_context(
            Arc::clone(&project),
            config.clone(),
            context,
            None,
        )
        .unwrap();

        for code in [
            "go.list_failed",
            "go.env_failed",
            "go.list_invalid_json",
            "go.config_invalid",
        ] {
            let mut baseline = None;
            for max_diagnostics in [1, 0] {
                let limits = DependencyPackLimits {
                    max_diagnostics,
                    max_diagnostic_message_bytes: 32,
                    ..Default::default()
                };
                let mut go_config = config.go.clone();
                let outputs = match code {
                    "go.list_failed" => vec![
                        Ok(environment(root.path())),
                        Err("list failed deliberately".to_owned()),
                    ],
                    "go.env_failed" => vec![Err("env failed deliberately".to_owned())],
                    "go.list_invalid_json" => {
                        vec![Ok(environment(root.path())), Ok(b"not json".to_vec())]
                    }
                    _ => {
                        go_config.dependency_discovery.build_tags = vec!["not valid".to_owned()];
                        vec![]
                    }
                };
                let runner = FakeRunner {
                    outputs: RefCell::new(outputs.into()),
                    ..Default::default()
                };
                let outcome =
                    discover_with_runner(&go_config, project.as_ref(), &limits, None, &runner);
                assert_eq!(
                    outcome.semantic_packs.diagnostics.len(),
                    max_diagnostics,
                    "{code}"
                );
                assert_eq!(
                    outcome.semantic_packs.suppressed_diagnostics.total(),
                    1 - max_diagnostics,
                    "{code}"
                );
                let failure = outcome.failure.as_ref().unwrap();
                assert_eq!(failure.code, code);
                let domain_failure = outcome
                    .canonical
                    .as_ref()
                    .and_then(|canonical| canonical.failure.as_deref())
                    .or_else(|| outcome.failure_message())
                    .unwrap()
                    .to_owned();
                analyzer.record_build_selection(&outcome).unwrap();
                let selection_error = analyzer.build_selection_error().unwrap();
                assert_eq!(selection_error, domain_failure, "{code}");
                if let Some((expected_domain, expected_selection)) = &baseline {
                    assert_eq!(
                        (&domain_failure, &selection_error),
                        (expected_domain, expected_selection),
                        "{code}"
                    );
                } else {
                    assert_eq!(
                        outcome.semantic_packs.diagnostics[0].message,
                        domain_failure
                    );
                    baseline = Some((domain_failure, selection_error));
                }
            }
        }
    }

    impl GoCommandRunner for FakeRunner {
        fn run(
            &self,
            _executable: &Path,
            root: &Path,
            _config: &GoDependencyDiscoveryConfig,
            invocation: &GoInvocation,
            _cancellation: Option<&CancellationToken>,
        ) -> Result<Vec<u8>, GoCommandError> {
            self.roots.borrow_mut().push(root.to_path_buf());
            self.invocations.borrow_mut().push(invocation.clone());
            self.outputs
                .borrow_mut()
                .pop_front()
                .unwrap()
                .map_err(|message| GoCommandError::ProcessFailure { message })
        }
    }

    fn config() -> GoAnalyzerConfig {
        GoAnalyzerConfig {
            dependency_discovery: GoDependencyDiscoveryConfig {
                mode: GoDependencyDiscoveryMode::FullProduction,
                go_executable: Some(PathBuf::from("configured-go")),
                workspace_patterns: vec!["./cmd/...".to_owned()],
                gopath: None,
                gomodcache: None,
                goos: Some("linux".to_owned()),
                goarch: Some("arm64".to_owned()),
                build_tags: vec!["integration".to_owned(), "safe".to_owned()],
                timeout: Duration::from_secs(7),
            },
        }
    }

    fn environment(root: &Path) -> Vec<u8> {
        serde_json::to_vec(&serde_json::json!({
            "GOROOT": root.join("goroot"),
            "GOPATH": root.join("gopath"),
            "GOMODCACHE": root.join("gopath/pkg/mod"),
            "GOVERSION": "go1.25.1",
            "GOWORK": "off",
            "GOOS": "darwin",
            "GOARCH": "arm64"
        }))
        .unwrap()
    }

    #[cfg(unix)]
    #[test]
    fn canonical_discovery_preserves_main_packages_imports_and_test_variants() {
        let temporary = tempfile::tempdir().unwrap();
        let root = temporary.path();
        std::fs::write(root.join("go.mod"), "module example.test/app\n").unwrap();
        let project = TestProject::new(root, Language::Go);
        let package = serde_json::json!({
            "ImportPath": "example.test/app [example.test/app.test]",
            "Name": "different_name",
            "Dir": root,
            "Module": { "Path": "example.test/app", "Main": true, "Dir": root,
                "GoMod": root.join("go.mod"),
                "Replace": { "Path": "../provider", "Dir": root.join("provider") } },
            "GoFiles": ["app.go", "app_test.go"],
            "IgnoredGoFiles": ["ignored_test.go"],
            "TestGoFiles": ["app_test.go"],
            "XTestGoFiles": ["external_test.go"],
            "Imports": ["example.test/provider [example.test/app.test]"],
            "ImportMap": {"example.test/provider": "example.test/provider [example.test/app.test]"},
            "ForTest": "example.test/app",
            "TestImports": ["testing"],
            "XTestImports": ["example.test/app"],
            "Incomplete": true,
            "Error": {"Err": "package failure", "Pos": "app.go:3:1", "ImportStack": ["example.test/app"]},
            "DepsErrors": [{"Err": "dependency failure", "ImportStack": ["example.test/app", "example.test/provider"]}]
        });
        for mode in [
            GoDependencyDiscoveryMode::FullProduction,
            GoDependencyDiscoveryMode::CuratedPackEvidence,
        ] {
            let mut config = config();
            config.dependency_discovery.mode = mode;
            let runner = FakeRunner::with_outputs([
                environment(root),
                serde_json::to_vec(&package).unwrap(),
            ]);
            let result = discover_with_runner(
                &config,
                &project,
                &DependencyPackLimits::default(),
                None,
                &runner,
            );
            let discovery = result.canonical.unwrap();
            assert_eq!(discovery.packages.len(), 1);
            let found = &discovery.packages[0];
            assert_eq!(
                found.import_path,
                "example.test/app [example.test/app.test]"
            );
            assert_eq!(found.name, "different_name");
            assert_eq!(found.for_test, "example.test/app");
            assert_eq!(found.import_map["example.test/provider"], found.imports[0]);
            assert_eq!(
                found.go_files,
                [PathBuf::from("app.go"), PathBuf::from("app_test.go")]
            );
            assert_eq!(found.test_go_files, [PathBuf::from("app_test.go")]);
            assert_eq!(found.x_test_go_files, [PathBuf::from("external_test.go")]);
            assert_eq!(found.test_imports, ["testing"]);
            assert_eq!(found.x_test_imports, ["example.test/app"]);
            assert!(found.module.as_ref().unwrap().main);
            assert_eq!(
                found.module.as_ref().unwrap().replace.as_ref().unwrap().dir,
                root.join("provider")
            );
            assert!(found.incomplete);
            assert_eq!(found.error.as_ref().unwrap().pos, "app.go:3:1");
            assert_eq!(
                found.error.as_ref().unwrap().import_stack,
                ["example.test/app"]
            );
            assert_eq!(found.deps_errors[0].err, "dependency failure");
            assert_eq!(discovery.build_configuration.goos, "linux");
            assert_eq!(discovery.build_configuration.goarch, "arm64");
            assert_eq!(discovery.environment.goversion, "go1.25.1");
            assert_eq!(discovery.build_configuration.tags, ["integration", "safe"]);
            assert_eq!(discovery.workspace_patterns, ["./cmd/..."]);
            assert!(!discovery.vendor);
            // Semantic pack filtering remains independent of native membership.
            assert!(result.semantic_packs.dependencies.is_empty());
            assert_eq!(runner.invocations.borrow().len(), 2);
        }
    }

    #[test]
    fn canonical_membership_survives_cgo_probe_failure() {
        let temporary = tempfile::tempdir().unwrap();
        let project = TestProject::new(temporary.path(), Language::Go);
        let package = serde_json::json!({
            "ImportPath": "example.test/app", "Name": "app", "Dir": temporary.path(),
            "GoFiles": ["app.go"], "IgnoredGoFiles": ["cgo.go"],
            "Module": {"Path": "example.test/app", "Main": true}
        });
        let runner = FakeRunner::with_outputs([
            environment(temporary.path()),
            serde_json::to_vec(&package).unwrap(),
        ]);
        runner
            .outputs
            .borrow_mut()
            .push_back(Err("probe unavailable".to_owned()));
        let result = discover_with_runner(
            &config(),
            &project,
            &DependencyPackLimits::default(),
            None,
            &runner,
        );
        let canonical = result.canonical.unwrap();
        assert_eq!(canonical.packages[0].go_files, [PathBuf::from("app.go")]);
        assert!(canonical.packages[0].cgo_files.is_empty());
        assert_eq!(
            canonical.packages[0].ignored_go_files,
            [PathBuf::from("cgo.go")]
        );
        assert!(!result.semantic_packs.complete);
        assert_eq!(
            result.semantic_packs.diagnostics[0].code,
            "go.cgo_probe_failed"
        );
    }

    #[test]
    fn discovery_uses_only_hardened_metadata_invocations() {
        let temporary = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(temporary.path().join("goroot/src")).unwrap();
        let project = TestProject::new(temporary.path(), Language::Go);
        let runner = FakeRunner::with_outputs([environment(temporary.path()), Vec::new()]);
        let outcome = resolve_with_runner(
            &config(),
            &project,
            &DependencyPackLimits::default(),
            None,
            &runner,
        );
        assert!(outcome.complete, "{:?}", outcome.diagnostics);
        let invocations = runner.invocations.borrow();
        assert_eq!(invocations.len(), 2);
        // The capture names no key: it is go's whole effective configuration.
        assert_eq!(invocations[0].args, ["env", "-json"].map(OsString::from));
        assert_eq!(invocations[1].args[0], "list");
        assert!(invocations[1].args.iter().any(|arg| arg == "-deps"));
        assert!(invocations[1].args.iter().any(|arg| arg == "-test"));
        assert!(invocations[1].args.iter().any(|arg| arg == "-mod=readonly"));
        assert!(
            invocations[1]
                .args
                .iter()
                .any(|arg| arg == "-tags=integration,safe")
        );
        let env: BTreeMap<_, _> = invocations[1].env.iter().cloned().collect();
        assert_eq!(env.get(OsStr::new("GIT_TERMINAL_PROMPT")).unwrap(), "0");
        assert_eq!(env.get(OsStr::new("GOTOOLCHAIN")).unwrap(), "local");
        assert_eq!(env.get(OsStr::new("GOPROXY")).unwrap(), "off");
        assert_eq!(env.get(OsStr::new("GOSUMDB")).unwrap(), "off");
        assert_eq!(env.get(OsStr::new("GOENV")).unwrap(), "off");
        assert_eq!(env.get(OsStr::new("GOFLAGS")).unwrap(), "-buildvcs=false");
        assert_eq!(env.get(OsStr::new("CGO_ENABLED")).unwrap(), "0");
        assert_eq!(env.get(OsStr::new("GOOS")).unwrap(), "linux");
        assert_eq!(env.get(OsStr::new("GOARCH")).unwrap(), "arm64");
    }

    #[test]
    #[hardwon("c854959b2829: dropping LOCALAPPDATA or GOCACHE broke Go discovery")]
    fn hardened_environment_preserves_host_go_cache_locations() {
        let env = reviewed_host_environment(|name| match name {
            "LOCALAPPDATA" => Some(OsString::from(r"C:\Users\runner\AppData\Local")),
            "GOCACHE" => Some(OsString::from(r"D:\go-build")),
            "UNREVIEWED_SECRET" => Some(OsString::from("must-not-pass")),
            _ => None,
        })
        .into_iter()
        .collect::<BTreeMap<_, _>>();

        assert_eq!(
            env.get(OsStr::new("LOCALAPPDATA")),
            Some(&OsString::from(r"C:\Users\runner\AppData\Local"))
        );
        assert_eq!(
            env.get(OsStr::new("GOCACHE")),
            Some(&OsString::from(r"D:\go-build"))
        );
        assert!(!env.contains_key(OsStr::new("UNREVIEWED_SECRET")));
    }

    #[cfg(target_os = "linux")]
    fn go_is_installed() -> bool {
        Command::new("go").arg("version").output().is_ok()
    }

    /// The environment discovery captures for `project`'s root domain through `go_executable`.
    #[cfg(target_os = "linux")]
    fn capture_environment(go_executable: &Path, project: &TestProject) -> GoEnvironment {
        let mut config = GoAnalyzerConfig::default();
        config.dependency_discovery.go_executable = Some(go_executable.to_path_buf());
        domain_environment(
            &config,
            project,
            &Default::default(),
            &CancellationToken::new(),
        )
        .unwrap()
        .0
    }

    #[cfg(target_os = "linux")]
    fn profile_of(environment: GoEnvironment) -> [u8; 32] {
        let config = GoAnalyzerConfig::default();
        let build_configuration = selected_build_configuration(
            &config.dependency_discovery,
            &environment.goos,
            &environment.goarch,
        );
        brokk_bifrost_store::analyzer::store::go_package_context::base_profile_digest(
            &GoPackageDiscovery {
                domain: Default::default(),
                input_digest: None,
                failure: None,
                packages: Vec::new(),
                environment,
                build_configuration,
                workspace_patterns: config.dependency_discovery.workspace_patterns,
                vendor: false,
            },
        )
    }

    #[cfg(target_os = "linux")]
    fn go_wrapper(directory: &Path, name: &str, script: &str) -> PathBuf {
        use std::os::unix::fs::PermissionsExt;
        let path = directory.join(name);
        std::fs::write(&path, format!("#!/bin/sh\n{script}\n")).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        path
    }

    /// `go env -json` reports a fresh temporary directory in GOGCCFLAGS and the
    /// checkout's go.mod in GOMOD. Two real captures from different checkouts
    /// and temporary directories must still give one profile digest.
    #[cfg(target_os = "linux")]
    #[test]
    #[hardwon(
        "#11607: review found a per-invocation go env field made the Go profile digest differ between two runs"
    )]
    fn two_real_go_env_captures_give_one_profile_digest() {
        if !go_is_installed() {
            return;
        }
        let temporary = tempfile::tempdir().unwrap();
        let mut digests = Vec::new();
        for name in ["first", "second"] {
            let root = temporary.path().join(name).join("project");
            let scratch = temporary.path().join(name).join("tmp");
            std::fs::create_dir_all(&root).unwrap();
            std::fs::create_dir_all(&scratch).unwrap();
            std::fs::write(
                root.join("go.mod"),
                format!("module example.com/{name}\n\ngo 1.21\n"),
            )
            .unwrap();
            let go = go_wrapper(
                temporary.path(),
                &format!("go-{name}"),
                &format!("TMPDIR={} exec go \"$@\"", scratch.display()),
            );
            let environment = capture_environment(&go, &TestProject::new(&root, Language::Go));
            // The two fields really differ between these captures.
            assert!(
                environment.settings["GOGCCFLAGS"].contains(scratch.to_str().unwrap()),
                "{:?}",
                environment.settings["GOGCCFLAGS"]
            );
            digests.push(profile_of(environment));
        }
        assert_eq!(digests[0], digests[1]);
    }

    /// Two captures of an unchanged environment give one profile, a toolchain
    /// that reports another default for a key the profile did not name before
    /// gives another, and a value that only the GOENV file sets reaches
    /// neither the capture nor `go list`, because discovery pins GOENV=off.
    #[cfg(target_os = "linux")]
    #[test]
    #[hardwon(
        "#11607: base_profile_digest pinned only GOTOOLCHAIN, so a toolchain default outside its short list left the profile unchanged"
    )]
    fn the_profile_follows_the_go_env_capture_discovery_runs_under() {
        if !go_is_installed() {
            return;
        }
        let temporary = tempfile::tempdir().unwrap();
        let root = temporary.path().join("project");
        std::fs::create_dir(&root).unwrap();
        std::fs::write(
            root.join("go.mod"),
            "module example.com/profile\n\ngo 1.21\n",
        )
        .unwrap();
        let project = TestProject::new(&root, Language::Go);
        let plain = Path::new("go");
        let baseline_environment = capture_environment(plain, &project);
        let baseline = profile_of(baseline_environment.clone());
        // `go env` reports a temporary directory in GOGCCFLAGS and the checkout
        // in GOMOD; neither may make two captures differ.
        assert_eq!(baseline, profile_of(capture_environment(plain, &project)));

        let other_default = go_wrapper(
            temporary.path(),
            "go-other-default",
            OTHER_TOOLCHAIN_GO_ENV_SCRIPT,
        );
        assert_ne!(
            baseline,
            profile_of(capture_environment(&other_default, &project))
        );

        // Control: with GOENV unpinned the file is honored, so the fixture
        // would show if discovery read it.
        let config_home = temporary.path().join("config");
        std::fs::create_dir_all(config_home.join("go")).unwrap();
        std::fs::write(
            config_home.join("go/env"),
            "GOPRIVATE=example.com/private\n",
        )
        .unwrap();
        let with_file = go_wrapper(
            temporary.path(),
            "go-with-goenv-file",
            &format!(
                "export XDG_CONFIG_HOME={}\nexec go \"$@\"",
                config_home.display()
            ),
        );
        let honored = Command::new(&with_file)
            .args(["env", "GOPRIVATE"])
            .env_remove("GOENV")
            .output()
            .unwrap();
        assert_eq!(
            String::from_utf8_lossy(&honored.stdout).trim(),
            "example.com/private"
        );
        let mut with_file_environment = capture_environment(&with_file, &project);
        assert_eq!(with_file_environment.settings["GOPRIVATE"], "");
        // Moving the configuration directory also moves the default telemetry
        // directory, which is only a location: keep the baseline's.
        with_file_environment.settings.insert(
            "GOTELEMETRYDIR".into(),
            baseline_environment.settings["GOTELEMETRYDIR"].clone(),
        );
        assert_eq!(baseline, profile_of(with_file_environment));
    }

    #[test]
    fn discovery_reports_cgo_and_package_errors_as_incomplete() {
        let temporary = tempfile::tempdir().unwrap();
        let goroot = temporary.path().join("goroot/src/net");
        std::fs::create_dir_all(&goroot).unwrap();
        std::fs::write(goroot.join("net.go"), "package net").unwrap();
        let packages = serde_json::json!({
            "ImportPath": "net",
            "Dir": goroot,
            "Standard": true,
            "Incomplete": true,
            "Error": {"Err": "missing local package"},
            "GoFiles": ["net.go"],
            "IgnoredGoFiles": ["cgo_unix.go"]
        })
        .to_string()
        .into_bytes();
        let cgo_packages = serde_json::json!({
            "ImportPath": "net",
            "Dir": temporary.path().join("goroot/src/net"),
            "Standard": true,
            "GoFiles": ["net.go"],
            "CgoFiles": ["cgo_unix.go"]
        })
        .to_string()
        .into_bytes();
        let runner =
            FakeRunner::with_outputs([environment(temporary.path()), packages, cgo_packages]);
        let project = TestProject::new(temporary.path(), Language::Go);
        let result = discover_with_runner(
            &config(),
            &project,
            &DependencyPackLimits::default(),
            None,
            &runner,
        );
        let primary = result.canonical.unwrap();
        assert!(primary.packages[0].cgo_files.is_empty());
        assert_eq!(
            primary.packages[0].ignored_go_files,
            [PathBuf::from("cgo_unix.go")]
        );
        let outcome = result.semantic_packs;
        assert!(!outcome.complete);
        assert!(
            outcome
                .diagnostics
                .iter()
                .any(|diagnostic| diagnostic.code == "go.package_incomplete")
        );
        assert!(
            outcome
                .diagnostics
                .iter()
                .any(|diagnostic| diagnostic.code == "go.cgo_unsupported")
        );
        let invocations = runner.invocations.borrow();
        assert_eq!(invocations.len(), 3);
        assert!(
            invocations[2]
                .env
                .iter()
                .any(|(key, value)| key == "CGO_ENABLED" && value == "1")
        );
    }

    #[test]
    fn discovery_preserves_vendor_mode_and_manifest_identity() {
        let temporary = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(temporary.path().join("goroot/src")).unwrap();
        let package_dir = temporary.path().join("vendor/example.com/dep/pkg");
        std::fs::create_dir_all(&package_dir).unwrap();
        std::fs::write(
            temporary.path().join("vendor/modules.txt"),
            "# example.com/dep v1.2.3\n## explicit\nexample.com/dep/pkg\n",
        )
        .unwrap();
        std::fs::write(package_dir.join("api.go"), "package pkg").unwrap();
        let packages = serde_json::json!({
            "ImportPath": "example.com/dep/pkg",
            "Dir": package_dir,
            "GoFiles": ["api.go"],
            "Module": {
                "Path": "example.com/dep",
                "Version": "v1.2.3",
                "Sum": "h1:vendor"
            }
        })
        .to_string()
        .into_bytes();
        let runner = FakeRunner::with_outputs([environment(temporary.path()), packages]);
        let project = TestProject::new(temporary.path(), Language::Go);
        let outcome = resolve_with_runner(
            &config(),
            &project,
            &DependencyPackLimits::default(),
            None,
            &runner,
        );
        assert!(outcome.complete, "{:?}", outcome.diagnostics);
        assert!(
            runner.invocations.borrow()[1]
                .args
                .iter()
                .any(|arg| arg == "-mod=vendor")
        );
        let dependency = &outcome.dependencies[0];
        assert!(dependency.id.starts_with("go:vendor:"));
        assert!(
            dependency
                .provenance
                .iter()
                .any(|entry| entry.key == "go.vendor" && entry.value.len() == 64)
        );
    }

    #[test]
    fn go_toolchain_versions_preserve_prerelease_identity() {
        assert_eq!(go_version("go1.26.1"), Some(Version::new(1, 26, 1)));
        assert_eq!(go_version("go1.27rc2").unwrap().to_string(), "1.27.0-rc.2");
        assert_eq!(
            go_version("go1.27beta1").unwrap().to_string(),
            "1.27.0-beta.1"
        );
        assert_eq!(go_version("devel go1.28-deadbeef"), None);
    }

    #[test]
    fn go_domains_use_structured_membership_and_isolated_invocations() {
        use brokk_bifrost_go::package_discovery::go_discovery_domains;
        let fixture = crate::inline_project::InlineTestProject::with_language(Language::Go)
            .file("go.mod", "module example.test/root\n")
            .file("go.work", "go 1.22\nuse ./shared\n")
            .file("shared/go.mod", "module example.test/shared\n")
            .file("nested/go.mod", "module example.test/nested\n")
            .file("team/go.work", "go 1.22\nuse (\n./a\n./b\n)\n")
            .file("team/a/go.mod", "module example.test/a\n")
            .file("team/b/go.mod", "module example.test/b\n")
            .file("vendor/ignored/go.mod", "module example.test/vendor\n")
            .file("testdata/ignored/go.mod", "module example.test/testdata\n")
            .file("_hidden/go.mod", "module example.test/hidden\n")
            .file(".hidden/go.mod", "module example.test/dot\n")
            .file("empty/go.mod", "")
            .build();
        let inputs = fixture
            .project_dyn()
            .all_files()
            .unwrap()
            .into_iter()
            .filter(|file| {
                file.rel_path()
                    .file_name()
                    .is_some_and(|name| name == "go.mod" || name == "go.work")
            })
            .map(|file| {
                (
                    file.rel_path().to_path_buf(),
                    fixture.project_dyn().read_source(&file).unwrap(),
                )
            })
            .collect::<Vec<_>>();
        let domains = go_discovery_domains(fixture.root(), &inputs).unwrap();
        assert_eq!(
            domains.len(),
            4,
            "root isolated, root workfile, nested, team workfile: {domains:?}"
        );
        let mut outcomes = Vec::new();
        for domain in &domains {
            let runner = FakeRunner::with_outputs([environment(fixture.root()), Vec::new()]);
            if domain.directory == "nested" {
                *runner.outputs.borrow_mut().back_mut().unwrap() = Err("offline domain".into());
            }
            let mut config = config();
            config.dependency_discovery.mode = GoDependencyDiscoveryMode::CuratedPackEvidence;
            let outcome = discover_domain_with_runner(
                &config,
                fixture.project_dyn().as_ref(),
                &DependencyPackLimits::default(),
                None,
                &runner,
                domain,
                None,
                None,
                None,
                None,
            );
            assert!(
                runner
                    .roots
                    .borrow()
                    .iter()
                    .all(|root| root == &fixture.root().join(&domain.directory))
            );
            let expected = if domain.gowork_path.is_empty() {
                OsString::from("off")
            } else {
                fixture.root().join(&domain.gowork_path).into_os_string()
            };
            assert!(
                runner.invocations.borrow()[0]
                    .env
                    .iter()
                    .any(|(key, value)| key == "GOWORK" && value == &expected)
            );
            if !domain.gowork_path.is_empty() {
                for (_, module) in &domain.modules {
                    assert!(
                        runner.invocations.borrow()[1]
                            .args
                            .contains(&OsString::from(format!("{module}/...")))
                    );
                }
            }
            outcomes.push((domain.directory.clone(), outcome.semantic_packs.complete));
        }
        assert!(
            outcomes
                .iter()
                .any(|(directory, complete)| directory == "nested" && !*complete)
        );
        assert_eq!(
            outcomes.iter().filter(|(_, complete)| *complete).count(),
            3,
            "a failed domain leaves sibling outcomes: {outcomes:?}"
        );
    }

    #[cfg(unix)]
    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
    )]
    fn installed_go_domain_lifecycle_reuses_placement_and_retries_incomplete_domains() {
        use crate::analyzer::go::dependency_packs::{
            GoReconciliationTrigger, reconcile_selected_go_domains,
        };
        use brokk_bifrost_analysis::analyzer::multi_analyzer::resolve_analyzer;
        use brokk_bifrost_analysis::analyzer::workspace::{
            DependencyPackEcosystem, WorkspaceAnalyzer,
        };
        use brokk_bifrost_core::analyzer::code_unit_index::CodeUnitIndex;
        use brokk_bifrost_core::analyzer::config::AnalyzerConfig;
        use std::collections::BTreeSet;
        use std::os::unix::fs::PermissionsExt;
        let Some(go) = std::env::split_paths(&std::env::var_os("PATH").unwrap_or_default())
            .map(|path| path.join("go"))
            .find(|path| path.is_file())
        else {
            return;
        };
        let fixture = crate::inline_project::InlineTestProject::with_language(Language::Go)
            .file("go.mod", "module example.test/root\n\ngo 1.22\n")
            .file(
                "root.go",
                "package root\nfunc Value() int {return 1}\nfunc caller(){_ = Value()}\n",
            )
            .file("nested/go.mod", "module example.test/nested\n\ngo 1.22\n")
            .file(
                "nested/nested.go",
                "package nested\nfunc Value() int {return 1}\n",
            )
            .build();
        let log = fixture.root().join("go-invocations");
        let quote = |path: &Path| format!("'{}'", path.to_string_lossy().replace('\'', "'\\''"));
        let wrapper = fixture.root().join("go-wrapper");
        // Discovery sanitizes its child environment. Preserve an explicitly
        // configured toolchain root when the selected Go executable is a
        // dereferenced shim outside that root.
        let configured_root = std::env::var_os("GOROOT")
            .map(|root| format!("export GOROOT={}\n", quote(Path::new(&root))))
            .unwrap_or_default();
        std::fs::write(&wrapper,format!("#!/bin/sh\n{configured_root}if [ \"$1\" = list ]; then pwd >> {}; if [ -f \"$PWD/fail-list\" ]; then echo forced-offline >&2; exit 1; fi; fi\nexec {} \"$@\"\n",quote(&log),quote(&go))).unwrap();
        std::fs::set_permissions(&wrapper, std::fs::Permissions::from_mode(0o755)).unwrap();
        let mut config = AnalyzerConfig::default();
        config.go.dependency_discovery.go_executable = Some(wrapper);
        config.go.dependency_discovery.timeout = Duration::from_secs(30);
        let database = tempfile::tempdir().unwrap();
        let store = std::sync::Arc::new(
            brokk_bifrost_store::analyzer::store::AnalyzerStore::open_persistent(
                &database.path().join("domains.db"),
            )
            .unwrap(),
        );
        let store_context =
            brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::store_context_from_shared_store(
                fixture.project_dyn().as_ref(),
                store,
                false,
            );
        let mut workspace = WorkspaceAnalyzer::build_with_store_context_for_test(
            fixture.project_dyn(),
            config.clone(),
            store_context,
        )
        .unwrap();
        let activate = |workspace: &WorkspaceAnalyzer| {
            workspace.resolve_dependency_discovery(
                DependencyPackEcosystem::Go,
                &config,
                &DependencyPackLimits::default(),
                &CancellationToken::new(),
            )
        };
        let prepare = |workspace: &WorkspaceAnalyzer| {
            let token = CancellationToken::new();
            let outcome = workspace
                .ensure_resolution_for_languages(&[Language::Go], &token, &token)
                .unwrap();
            assert!(
                matches!(
                    outcome,
                    brokk_bifrost_analysis::analyzer::ResolutionEnsureOutcome::Ready(_)
                ),
                "{outcome:?}"
            );
        };
        let clear = || std::fs::write(&log, "").unwrap();
        let runs = || {
            std::fs::read_to_string(&log)
                .unwrap()
                .lines()
                .map(PathBuf::from)
                .collect::<Vec<_>>()
        };
        assert_eq!(
            runs().len(),
            2,
            "construction discovers each initial module once"
        );
        clear();
        assert!(activate(&workspace).complete);
        assert_eq!(
            runs(),
            vec![fixture.root().to_path_buf()],
            "activation retries the root domain and reuses the complete sibling"
        );
        prepare(&workspace);
        let context = |workspace: &WorkspaceAnalyzer, directory: &str| {
            let conn = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
                workspace.store().unwrap().as_ref(),
            )
            .read_conn()
            .unwrap();
            conn.query_row("SELECT p.context_id,s.profile_digest,p.complete FROM go_context_selections s JOIN go_context_publications p USING(selection_id) WHERE s.domain_dir=?1 AND p.valid_until IS NULL AND s.profile_digest<>?2",
                rusqlite::params![directory,brokk_bifrost_store::analyzer::store::go_package_context::source_inventory_profile()],
                |row|Ok((row.get::<_,i64>(0)?,row.get::<_,Vec<u8>>(1)?,row.get::<_,bool>(2)?))).unwrap()
        };
        let root = context(&workspace, "");
        let nested = context(&workspace, "nested");
        assert_ne!(root.1, nested.1, "module domains have distinct profiles");
        clear();
        fixture
            .file("nested/nested.go")
            .write("package nested\nfunc Value() int {return 2}\n")
            .unwrap();
        workspace = workspace.update(&BTreeSet::from([fixture.file("nested/nested.go")]));
        assert_eq!(
            runs(),
            vec![fixture.root().join("nested")],
            "body edit reruns only its domain"
        );
        assert_eq!(
            context(&workspace, "nested").0,
            nested.0,
            "body edit cuts off placement publication"
        );
        prepare(&workspace);
        clear();
        fixture
            .file("nested/go.mod")
            .write("module example.test/nested2\n\ngo 1.22\n")
            .unwrap();
        workspace = workspace.update(&BTreeSet::from([fixture.file("nested/go.mod")]));
        assert_eq!(runs(), vec![fixture.root().join("nested")]);
        assert_ne!(
            context(&workspace, "nested").0,
            nested.0,
            "module identity change publishes placement"
        );
        prepare(&workspace);
        clear();
        let summary = |workspace: &WorkspaceAnalyzer| {
            let conn = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
                workspace.store().unwrap().as_ref(),
            )
            .read_conn()
            .unwrap();
            conn.query_row("SELECT versions.valid_from FROM resolution_unit_summary_versions versions JOIN resolution_unit_summaries summary USING(summary_id) WHERE versions.lang='go' AND versions.valid_until IS NULL AND versions.profile_digest=?1 LIMIT 1",[&root.1],|row|row.get::<_,i64>(0)).unwrap()
        };
        let previous = summary(&workspace);
        // The unit summary is keyed on member surface fingerprints (#11183), and
        // a Go summary cannot read return types, so a return-type edit reuses it.
        fixture
            .file("root.go")
            .write(
                "package root\nfunc Value() string {return \"new\"}\nfunc caller(){_ = Value()}\n",
            )
            .unwrap();
        workspace = workspace.update(&BTreeSet::from([fixture.file("root.go")]));
        assert_eq!(
            context(&workspace, "").0,
            root.0,
            "signature edit leaves placement unchanged"
        );
        prepare(&workspace);
        assert_eq!(
            summary(&workspace),
            previous,
            "a return-type edit keeps the surface and reuses the summary"
        );
        let source = "package root\nfunc Value() string {return \"new\"}\nfunc caller(){_ = Value()}\nfunc Added() int {return 0}\n";
        fixture.file("root.go").write(source).unwrap();
        workspace = workspace.update(&BTreeSet::from([fixture.file("root.go")]));
        assert_eq!(
            context(&workspace, "").0,
            root.0,
            "a new declaration leaves placement unchanged"
        );
        prepare(&workspace);
        assert!(
            summary(&workspace) > previous,
            "a surface edit rolls the summary version despite the placement cutoff"
        );
        let analyzer =
            resolve_analyzer::<crate::analyzer::GoAnalyzer>(workspace.analyzer()).unwrap();
        let value = analyzer
            .declarations(&fixture.file("root.go"))
            .into_iter()
            .find(|unit| unit.identifier() == "Value")
            .unwrap();
        assert!(
            analyzer
                .signature_metadata(&value)
                .iter()
                .any(|metadata| metadata.return_type_text() == Some("string")),
            "{:?}",
            analyzer.signature_metadata(&value)
        );
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&tree_sitter_go::LANGUAGE.into())
            .unwrap();
        let tree = parser.parse(source, None).unwrap();
        let mut pending = vec![tree.root_node()];
        let mut call = None;
        while let Some(node) = pending.pop() {
            if node.kind() == "call_expression" {
                call = node.child_by_field_name("function");
                break;
            }
            pending.extend(node.named_children(&mut node.walk()));
        }
        let call = call.unwrap();
        let site = brokk_bifrost_core::analyzer::usages::reference_site::ResolvedReferenceSite {
            path: "root.go".into(),
            text: "Value".into(),
            range: brokk_bifrost_core::analyzer::model::Range {
                start_byte: call.start_byte(),
                end_byte: call.end_byte(),
                start_line: call.start_position().row,
                end_line: call.end_position().row,
            },
            focus_start_byte: call.start_byte(),
            focus_end_byte: call.end_byte(),
        };
        let file = fixture.file("root.go");
        let answer = crate::analyzer::go::native_points::resolve_go_definition_bounded(
            brokk_bifrost_analysis::analyzer::languages::BoundedReceiverQuery {
                analyzer,
                file: &file,
                source,
                tree: Some(&tree),
                site: &site,
                budget: Default::default(),
                cancellation: None,
            },
            || {},
        );
        let brokk_bifrost_core::analyzer::usages::resolution_session::BoundedResolution::Complete {
            value: answer,
            ..
        } = answer
        else {
            panic!("definition request must complete");
        };
        assert_eq!(
            answer.definitions.len(),
            1,
            "usage must see the new definition: {answer:?}"
        );
        assert!(
            analyzer
                .signature_metadata(&answer.definitions[0])
                .iter()
                .any(|metadata| metadata.return_type_text() == Some("string")),
            "{:?}",
            analyzer.signature_metadata(&answer.definitions[0])
        );
        // A request bound before a same-revision replacement must not publish
        // its retained rows as a current or empty answer.
        let mut replacement = discover_go_packages(
            &config.go,
            fixture.project_dyn().as_ref(),
            &DependencyPackLimits::default(),
            None,
        )
        .canonical
        .unwrap();
        replacement.packages[0].incomplete = true;
        assert_eq!(
            brokk_bifrost_store::analyzer::store::go_package_context::profile_digest(&replacement)
                .as_slice(),
            root.1,
            "replacement must target the request's profile"
        );
        let store = workspace.store().unwrap();
        let snapshot = analyzer.selected_snapshot_for_test().unwrap();
        let cancellation = CancellationToken::new();
        let brokk_bifrost_store::analyzer::store::go_package_context::GoInputObservationOutcome::Ready(observation) = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(store.as_ref()).observe_go_context_inputs(&snapshot, fixture.project_dyn().as_ref(), &cancellation).unwrap() else { panic!("selected inputs") };
        let stale = crate::analyzer::go::native_points::resolve_go_definition_bounded(
            brokk_bifrost_analysis::analyzer::languages::BoundedReceiverQuery {
                analyzer,
                file: &file,
                source,
                tree: Some(&tree),
                site: &site,
                budget: Default::default(),
                cancellation: None,
            },
            || {
                let brokk_bifrost_store::analyzer::store::go_package_context::GoContextPublicationOutcome::Published(replaced) = store.publish_go_package_context(snapshot, fixture.root().to_path_buf(), None, &observation, &observation, replacement, &cancellation).unwrap() else {panic!("replacement must publish")};
                assert_ne!(
                    replaced.context_id, root.0,
                    "replacement must supersede the request's context"
                );
            },
        );
        let brokk_bifrost_core::analyzer::usages::resolution_session::BoundedResolution::Complete {
            value: stale,
            ..
        } = stale
        else {
            panic!("stale request completes with an honest status")
        };
        assert_eq!(stale.status, brokk_bifrost_analysis::analyzer::usages::get_definition::DefinitionLookupStatus::Unavailable, "{stale:?}");
        assert!(
            stale
                .diagnostics
                .iter()
                .any(|diagnostic| diagnostic.kind == "native_stale"),
            "{stale:?}"
        );
        std::fs::write(fixture.root().join("nested/fail-list"), "").unwrap();
        reconcile_selected_go_domains(
            &workspace,
            &config,
            &DependencyPackLimits::default(),
            &CancellationToken::new(),
            GoReconciliationTrigger::ExplicitRefresh,
        )
        .unwrap();
        assert!(
            !context(&workspace, "nested").2,
            "failed domain is published with source inventory"
        );
        std::fs::remove_file(fixture.root().join("nested/fail-list")).unwrap();
        clear();
        assert!(activate(&workspace).complete);
        assert!(
            context(&workspace, "nested").2,
            "next activation retries incomplete output at the SAME revision"
        );
        assert_eq!(
            runs().len(),
            2,
            "root activation plus incomplete sibling retry"
        );
        // A shared receiver request can bind files from several domains.
        // Superseding any of them invalidates even a zero-row result.
        {
            use crate::analyzer::go::native_points::{
                GoNativePointRequest, GoNativePointRequestOpen,
            };
            let analyzer =
                resolve_analyzer::<crate::analyzer::go::GoAnalyzer>(workspace.analyzer()).unwrap();
            let token = CancellationToken::new();
            let GoNativePointRequestOpen::Ready(mut request) =
                GoNativePointRequest::open(analyzer, None, &token).unwrap()
            else {
                panic!("shared point request opens");
            };
            let root_id = request.oracle_for_test("root.go").1;
            let (operation, nested_id) = request.oracle_for_test("nested/nested.go");
            assert_ne!(root_id, nested_id);
            let snapshot = analyzer.selected_snapshot_for_test().unwrap();
            brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(workspace.store().unwrap().as_ref()).conn.execute(move |conn| {
                assert_eq!(conn.execute("UPDATE go_context_publications SET valid_until=?2 WHERE context_id=?1 AND valid_until IS NULL", rusqlite::params![nested_id, snapshot.revision]).unwrap(), 1);
            });
            assert!(matches!(operation.finish_native(Vec::<()>::new(), &brokk_bifrost_resolution::resolution::model::ResolutionCompletion::Complete, &token).unwrap(), brokk_bifrost_store::analyzer::store::resolution_operation::SelectedResolutionOperationOutcome::Stale(_)), "all bound contexts must still certify the result");
        }
        std::fs::remove_file(fixture.file("go.mod").abs_path()).unwrap();
        workspace = workspace.update(&BTreeSet::from([fixture.file("go.mod")]));
        let no_root = activate(&workspace);
        assert!(
            !no_root.complete,
            "nested-only workspace has no semantic root domain"
        );
        assert!(
            no_root.diagnostics.iter().any(|diagnostic| matches!(
                diagnostic.code.as_str(),
                "go.list_failed" | "go.package_incomplete"
            )),
            "{no_root:?}"
        );
        assert!(
            context(&workspace, "nested").2,
            "nested source context still publishes without semantic root"
        );
    }
    #[test]
    fn installed_go_discovers_standard_library_offline() {
        if Command::new("go").arg("version").output().is_err() {
            return;
        }
        let temporary = tempfile::tempdir().unwrap();
        std::fs::write(
            temporary.path().join("go.mod"),
            "module example.com/bifrost-smoke\n\ngo 1.24\n",
        )
        .unwrap();
        std::fs::write(
            temporary.path().join("main.go"),
            "package main\nimport \"fmt\"\nfunc main() { fmt.Println(\"ok\") }\n",
        )
        .unwrap();
        let project = TestProject::new(temporary.path(), Language::Go);
        let mut config = config();
        config.dependency_discovery.go_executable = Some(PathBuf::from("go"));
        config.dependency_discovery.workspace_patterns = vec![".".to_owned()];
        config.dependency_discovery.goos = None;
        config.dependency_discovery.goarch = None;
        config.dependency_discovery.build_tags.clear();
        config.dependency_discovery.timeout = Duration::from_secs(30);
        let outcome = resolve_go_semantic_pack_dependencies(
            &config,
            &project,
            &DependencyPackLimits::default(),
            None,
        );
        assert!(outcome.complete, "{:?}", outcome.diagnostics);
        let standard_library = outcome
            .dependencies
            .iter()
            .find(|dependency| dependency.id.starts_with("go:stdlib:"))
            .expect("fmt dependency should produce a standard-library source set");
        let packages = standard_library
            .provenance
            .iter()
            .find(|entry| entry.key == "go.packages")
            .unwrap();
        assert!(packages.value.contains("\"import_path\":\"fmt\""));
    }

    #[test]
    #[hardwon(
        "#9255: default Go discovery omitted actual standard packages from artifact-free activation evidence"
    )]
    fn default_go_discovery_emits_one_artifact_free_stdlib_coordinate() {
        if Command::new("go").arg("version").output().is_err() {
            return;
        }
        let temporary = tempfile::tempdir().unwrap();
        std::fs::write(
            temporary.path().join("go.mod"),
            "module example.com/bifrost-curated-smoke\n\ngo 1.24\n",
        )
        .unwrap();
        std::fs::write(
            temporary.path().join("main.go"),
            "package main\nimport \"fmt\"\nfunc main() { fmt.Println(\"ok\") }\n",
        )
        .unwrap();
        let project = TestProject::new(temporary.path(), Language::Go);
        let config = GoAnalyzerConfig::default();
        assert_eq!(
            config.dependency_discovery.mode,
            GoDependencyDiscoveryMode::CuratedPackEvidence
        );
        let outcome = resolve_go_semantic_pack_dependencies(
            &config,
            &project,
            &DependencyPackLimits::default(),
            None,
        );
        assert!(outcome.complete, "{outcome:?}");
        assert_eq!(outcome.dependencies.len(), 1, "{outcome:?}");
        let dependency = &outcome.dependencies[0];
        assert!(dependency.id.starts_with("go:curated:stdlib:"));
        assert!(dependency.artifacts.is_empty());
        assert_eq!(dependency.evidence.ecosystem, "go-stdlib");
        assert_eq!(dependency.evidence.toolchain.as_ref().unwrap().name, "go");
        assert!(
            dependency
                .evidence
                .toolchain
                .as_ref()
                .unwrap()
                .version
                .is_some()
        );
        assert!(dependency.evidence.target.is_some());
        assert!(dependency.evidence.configuration.is_some());
    }

    #[test]
    fn curated_evidence_keeps_only_exact_reachable_modules_without_sources() {
        let temporary = tempfile::tempdir().unwrap();
        let project = TestProject::new(temporary.path(), Language::Go);
        let package_stream = format!(
            "{}\n{}\n{}\n{}\n",
            serde_json::json!({
                "ImportPath": "net",
                "Standard": true,
                "IgnoredGoFiles": ["cgo_linux.go"]
            }),
            serde_json::json!({
                "ImportPath": "example.com/main",
                "Module": { "Path": "example.com/main", "Main": true }
            }),
            serde_json::json!({
                "ImportPath": "github.com/stretchr/testify/require",
                "Module": {
                    "Path": "github.com/stretchr/testify",
                    "Version": "v1.11.1",
                    "Sum": "h1:reviewed"
                }
            }),
            serde_json::json!({
                "ImportPath": "github.com/stretchr/testify/assert",
                "Module": {
                    "Path": "github.com/stretchr/testify",
                    "Version": "v1.11.1",
                    "Sum": "h1:reviewed"
                }
            })
        )
        .into_bytes();
        let runner = FakeRunner::with_outputs([environment(temporary.path()), package_stream]);
        let mut config = config();
        config.dependency_discovery.mode = GoDependencyDiscoveryMode::CuratedPackEvidence;
        let outcome = resolve_with_runner(
            &config,
            &project,
            &DependencyPackLimits::default(),
            None,
            &runner,
        );

        assert!(outcome.complete, "{:?}", outcome.diagnostics);
        assert_eq!(runner.invocations.borrow().len(), 2);
        assert_eq!(outcome.dependencies.len(), 2);
        let dependency = outcome
            .dependencies
            .iter()
            .find(|dependency| dependency.id.starts_with("go:curated:github.com/"))
            .unwrap();
        assert_eq!(
            dependency.id,
            "go:curated:github.com/stretchr/testify@v1.11.1"
        );
        assert!(dependency.artifacts.is_empty());
        assert_eq!(
            dependency.evidence.module,
            Some(CatalogCoordinate {
                name: "github.com/stretchr/testify".to_owned(),
                version: Some(Version::new(1, 11, 1)),
            })
        );
        assert!(
            dependency
                .provenance
                .iter()
                .any(|fact| { fact.key == "module.sum" && fact.value == "h1:reviewed" })
        );
        let standard_library = outcome
            .dependencies
            .iter()
            .find(|dependency| dependency.id == "go:curated:stdlib:1.25.1")
            .unwrap();
        assert!(standard_library.artifacts.is_empty());
        assert_eq!(standard_library.evidence.ecosystem, "go-stdlib");
        assert_eq!(
            standard_library.evidence.toolchain,
            Some(CatalogCoordinate {
                name: "go".to_owned(),
                version: Some(Version::new(1, 25, 1)),
            })
        );
        assert_eq!(
            standard_library.evidence.target.as_deref(),
            Some("go-linux-arm64")
        );
        assert!(standard_library.evidence.configuration.is_some());
    }

    #[test]
    #[hardwon(
        "#9255: curated Go discovery skipped clean standard packages, leaving reviewed stdlib packs inactive"
    )]
    fn curated_standard_evidence_requires_clean_metadata_and_exact_go_version() {
        let temporary = tempfile::tempdir().unwrap();
        let project = TestProject::new(temporary.path(), Language::Go);
        let mut config = config();
        config.dependency_discovery.mode = GoDependencyDiscoveryMode::CuratedPackEvidence;
        for (standard_package, version, expected_standard) in [
            (
                serde_json::json!({"ImportPath": "net/http", "Standard": true}),
                "go1.25.1",
                true,
            ),
            (
                serde_json::json!({"ImportPath": "net/http", "Standard": true, "Incomplete": true}),
                "go1.25.1",
                false,
            ),
            (
                serde_json::json!({"ImportPath": "net/http", "Standard": true, "Error": {"Err": "unavailable"}}),
                "go1.25.1",
                false,
            ),
            (
                serde_json::json!({"ImportPath": "net/http", "Standard": true, "DepsErrors": [{"Err": "unavailable"}]}),
                "go1.25.1",
                false,
            ),
            (
                serde_json::json!({"ImportPath": "net/http", "Standard": true}),
                "unknown-go",
                false,
            ),
        ] {
            let mut environment: serde_json::Value =
                serde_json::from_slice(&environment(temporary.path())).unwrap();
            environment["GOVERSION"] = version.into();
            let package_stream = format!(
                "{}\n{}\n",
                standard_package,
                serde_json::json!({
                    "ImportPath": "example.com/broken",
                    "Error": {"Err": "missing module"},
                    "Module": {"Path": "example.com/broken", "Version": "v1.2.3"}
                })
            );
            let runner = FakeRunner::with_outputs([
                serde_json::to_vec(&environment).unwrap(),
                package_stream.into_bytes(),
            ]);
            let outcome = resolve_with_runner(
                &config,
                &project,
                &DependencyPackLimits::default(),
                None,
                &runner,
            );
            assert_eq!(
                outcome
                    .dependencies
                    .iter()
                    .filter(|dependency| dependency.evidence.ecosystem == "go-stdlib")
                    .count(),
                usize::from(expected_standard),
                "{standard_package:?}, {version}: {outcome:?}"
            );
            assert!(
                !outcome.complete
                    && outcome
                        .diagnostics
                        .iter()
                        .any(|diagnostic| diagnostic.code == "go.package_incomplete"),
                "{outcome:?}"
            );
            assert!(
                outcome
                    .dependencies
                    .iter()
                    .any(|dependency| dependency.id == "go:curated:example.com/broken@v1.2.3")
            );
        }
    }

    #[test]
    fn curated_evidence_reports_incomplete_workspace_packages() {
        let temporary = tempfile::tempdir().unwrap();
        let project = TestProject::new(temporary.path(), Language::Go);
        let package_stream = serde_json::to_vec(&serde_json::json!({
            "ImportPath": "example.com/main",
            "Incomplete": true,
            "Error": { "Err": "cannot find module providing package example.com/missing" },
            "Module": { "Path": "example.com/main", "Main": true }
        }))
        .unwrap();
        let runner = FakeRunner::with_outputs([environment(temporary.path()), package_stream]);
        let mut config = config();
        config.dependency_discovery.mode = GoDependencyDiscoveryMode::CuratedPackEvidence;
        let outcome = resolve_with_runner(
            &config,
            &project,
            &DependencyPackLimits::default(),
            None,
            &runner,
        );

        assert!(!outcome.complete);
        assert!(outcome.dependencies.is_empty());
        assert!(outcome.diagnostics.iter().any(|diagnostic| {
            diagnostic.code == "go.package_incomplete"
                && diagnostic.message.contains("example.com/missing")
        }));
    }

    #[test]
    fn discovery_groups_exact_module_and_standard_library_sources() {
        let temporary = tempfile::tempdir().unwrap();
        let goroot = temporary.path().join("goroot/src/fmt");
        let module = temporary
            .path()
            .join("gopath/pkg/mod/example.com/dep@v1.2.3/pkg");
        std::fs::create_dir_all(&goroot).unwrap();
        std::fs::create_dir_all(&module).unwrap();
        std::fs::write(goroot.join("print.go"), "package fmt").unwrap();
        std::fs::write(module.join("api.go"), "package pkg").unwrap();
        let package_stream = format!(
            "{}\n{}\n",
            serde_json::json!({
                "ImportPath": "fmt",
                "Dir": goroot,
                "Standard": true,
                "GoFiles": ["print.go"],
                "IgnoredGoFiles": ["export_test.go"]
            }),
            serde_json::json!({
                "ImportPath": "example.com/dep/pkg",
                "Dir": module,
                "GoFiles": ["api.go"],
                "Module": {
                    "Path": "example.com/dep",
                    "Version": "v1.2.3",
                    "Sum": "h1:exact",
                    "Dir": temporary.path().join("gopath/pkg/mod/example.com/dep@v1.2.3")
                }
            })
        )
        .into_bytes();
        let runner = FakeRunner::with_outputs([environment(temporary.path()), package_stream]);
        let project = TestProject::new(temporary.path(), Language::Go);
        let outcome = resolve_with_runner(
            &config(),
            &project,
            &DependencyPackLimits::default(),
            None,
            &runner,
        );
        assert!(outcome.complete, "{:?}", outcome.diagnostics);
        assert_eq!(outcome.dependencies.len(), 2);
        let module = outcome
            .dependencies
            .iter()
            .find(|dependency| dependency.id.contains("example.com/dep"))
            .unwrap();
        assert_eq!(
            module.evidence.module.as_ref().unwrap().version,
            Some(Version::new(1, 2, 3))
        );
        assert!(
            module
                .provenance
                .iter()
                .any(|fact| fact.key == "module.sum" && fact.value == "h1:exact")
        );
        let ResolvedDependencyArtifactInput::SourceSet { relative_paths, .. } =
            &module.artifacts[0].input
        else {
            panic!("expected source-set input");
        };
        assert_eq!(relative_paths, &[PathBuf::from("pkg/api.go")]);
    }

    #[test]
    fn discovery_tracks_workspace_metadata_and_local_replacements() {
        let temporary = tempfile::tempdir().unwrap();
        let main_root = temporary.path().join("main");
        let replacement_root = temporary.path().join("replacement");
        std::fs::create_dir_all(&main_root).unwrap();
        std::fs::create_dir_all(replacement_root.join("pkg")).unwrap();
        let go_mod = main_root.join("go.mod");
        std::fs::write(&go_mod, "module example.com/main\n").unwrap();
        std::fs::write(
            main_root.join("go.sum"),
            "example.com/dep v1.2.3 h1:first\n",
        )
        .unwrap();
        std::fs::write(replacement_root.join("pkg/api.go"), "package pkg").unwrap();
        let package_stream = || {
            format!(
                "{}\n{}\n",
                serde_json::json!({
                    "ImportPath": "example.com/main",
                    "Dir": main_root,
                    "GoFiles": ["main.go"],
                    "Module": {
                        "Path": "example.com/main",
                        "Main": true,
                        "GoMod": go_mod
                    }
                }),
                serde_json::json!({
                    "ImportPath": "example.com/dep/pkg",
                    "Dir": replacement_root.join("pkg"),
                    "GoFiles": ["api.go"],
                    "Module": {
                        "Path": "example.com/dep",
                        "Version": "v1.2.3",
                        "Sum": "h1:exact",
                        "Replace": {
                            "Path": "../replacement",
                            "Dir": replacement_root
                        }
                    }
                })
            )
            .into_bytes()
        };
        let discover = || {
            let runner =
                FakeRunner::with_outputs([environment(temporary.path()), package_stream()]);
            resolve_with_runner(
                &config(),
                &TestProject::new(temporary.path(), Language::Go),
                &DependencyPackLimits::default(),
                None,
                &runner,
            )
        };
        let first = discover();
        assert!(first.complete, "{:?}", first.diagnostics);
        let dependency = &first.dependencies[0];
        let workspace = dependency
            .provenance
            .iter()
            .find(|entry| entry.key == "go.workspace")
            .unwrap()
            .value
            .clone();
        assert!(dependency.provenance.iter().any(|entry| {
            entry.key == "module.replacement" && entry.value == "local:../replacement"
        }));
        let ResolvedDependencyArtifactInput::SourceSet { root, .. } =
            &dependency.artifacts[0].input
        else {
            panic!("expected replacement source set");
        };
        assert_eq!(root, &replacement_root);

        std::fs::write(
            main_root.join("go.sum"),
            "example.com/dep v1.2.3 h1:second\n",
        )
        .unwrap();
        let second = discover();
        assert!(second.complete, "{:?}", second.diagnostics);
        let changed_workspace = second.dependencies[0]
            .provenance
            .iter()
            .find(|entry| entry.key == "go.workspace")
            .unwrap();
        assert_ne!(workspace, changed_workspace.value);
    }

    #[cfg(unix)]
    fn write_executable_script(path: &Path, body: &str) {
        use std::os::unix::fs::PermissionsExt;
        std::fs::write(path, body).unwrap();
        let mut perms = std::fs::metadata(path).unwrap().permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(path, perms).unwrap();
    }

    #[cfg(unix)]
    static GO_RECEIPT_ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    #[cfg(unix)]
    struct EnvVarGuard {
        name: &'static str,
        previous: Option<OsString>,
    }

    #[cfg(unix)]
    impl EnvVarGuard {
        fn set(name: &'static str, value: impl AsRef<OsStr>) -> Self {
            let previous = std::env::var_os(name);
            // SAFETY: serialized by GO_RECEIPT_ENV_LOCK in tests.
            unsafe {
                std::env::set_var(name, value);
            }
            Self { name, previous }
        }
    }

    #[cfg(unix)]
    impl Drop for EnvVarGuard {
        fn drop(&mut self) {
            // SAFETY: serialized by GO_RECEIPT_ENV_LOCK in tests.
            unsafe {
                if let Some(prev) = &self.previous {
                    std::env::set_var(self.name, prev);
                } else {
                    std::env::remove_var(self.name);
                }
            }
        }
    }

    #[cfg(unix)]
    fn make_fake_goroot(base: &Path, version: &str) -> PathBuf {
        let goroot = base.join("goroot");
        std::fs::create_dir_all(goroot.join("src").join("fmt")).unwrap();
        std::fs::write(goroot.join("VERSION"), format!("{version}\n")).unwrap();
        std::fs::write(
            goroot.join("src").join("fmt").join("fmt.go"),
            "package fmt\n",
        )
        .unwrap();
        goroot
    }

    #[cfg(unix)]
    #[test]
    fn go_receipts_shim_unchanged_matches_and_version_change_invalidates() {
        let temp = tempfile::tempdir().unwrap();
        let goroot = make_fake_goroot(temp.path(), "go1.23.1");
        let gomodcache = temp.path().join("gomodcache");
        std::fs::create_dir_all(&gomodcache).unwrap();
        let workspace = temp.path().join("workspace");
        std::fs::create_dir_all(&workspace).unwrap();
        std::fs::write(
            workspace.join("go.mod"),
            "module example.com/app\n\ngo 1.23\n",
        )
        .unwrap();
        std::fs::write(workspace.join("main.go"), "package main\nfunc main() {}\n").unwrap();

        let version_file = temp.path().join("reported_version.txt");
        std::fs::write(&version_file, "go1.23.1").unwrap();
        let wrapper = temp.path().join("go-shim");
        write_executable_script(
            &wrapper,
            &format!(
                "#!/bin/sh\nif [ \"$1\" = \"env\" ]; then\n  ver=$(cat \"{}\")\n  printf '{{\"GOVERSION\":\"%s\",\"GOROOT\":\"{}\",\"GOPATH\":\"{}\",\"GOMODCACHE\":\"{}\",\"GOOS\":\"linux\",\"GOARCH\":\"amd64\",\"GOWORK\":\"off\"}}' \"$ver\"\nelse\n  printf '{{\"ImportPath\":\"example.com/app\",\"Name\":\"main\",\"Dir\":\"{}\",\"Module\":{{\"Path\":\"example.com/app\",\"Main\":true,\"Dir\":\"{}\",\"GoMod\":\"{}\"}},\"GoFiles\":[\"main.go\"]}}'\nfi\n",
                version_file.display(),
                goroot.display(),
                temp.path().display(),
                gomodcache.display(),
                workspace.display(),
                workspace.display(),
                workspace.join("go.mod").display(),
            ),
        );

        let project = TestProject::new(&workspace, Language::Go);
        let mut config = GoAnalyzerConfig::default();
        config.dependency_discovery.go_executable = Some(wrapper);
        config.dependency_discovery.mode = GoDependencyDiscoveryMode::CuratedPackEvidence;

        let (outcome, reads) = capture_external_discovery_reads(|| {
            discover_go_packages(&config, &project, &DependencyPackLimits::default(), None)
        });
        assert!(
            outcome.semantic_packs.complete,
            "{:?}",
            outcome.semantic_packs.diagnostics
        );
        assert!(
            reads.complete,
            "shim discovery should produce complete receipts"
        );
        assert!(
            reads.keys.iter().all(ExternalDiscoveryRead::still_matches),
            "unchanged shim setup must match"
        );

        // Switching the reported Go version must invalidate the toolchain observation.
        std::fs::write(&version_file, "go1.24.0").unwrap();
        assert!(
            !reads.keys.iter().all(ExternalDiscoveryRead::still_matches),
            "switching reported GOVERSION must invalidate receipts"
        );
    }

    #[cfg(unix)]
    #[test]
    fn go_receipts_path_shadowing_and_host_goflags_invalidate() {
        let _lock = GO_RECEIPT_ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let temp = tempfile::tempdir().unwrap();
        let bin_early = temp.path().join("bin-early");
        let bin_late = temp.path().join("bin-late");
        std::fs::create_dir_all(&bin_early).unwrap();
        std::fs::create_dir_all(&bin_late).unwrap();
        let goroot = make_fake_goroot(temp.path(), "go1.23.1");
        let gomodcache = temp.path().join("gomodcache");
        std::fs::create_dir_all(&gomodcache).unwrap();
        let workspace = temp.path().join("workspace");
        std::fs::create_dir_all(&workspace).unwrap();
        std::fs::write(
            workspace.join("go.mod"),
            "module example.com/app\n\ngo 1.23\n",
        )
        .unwrap();
        std::fs::write(workspace.join("main.go"), "package main\nfunc main() {}\n").unwrap();

        write_executable_script(
            &bin_late.join("go"),
            &format!(
                "#!/bin/sh\nif [ \"$1\" = \"env\" ]; then\n  printf '{{\"GOVERSION\":\"go1.23.1\",\"GOROOT\":\"{}\",\"GOPATH\":\"{}\",\"GOMODCACHE\":\"{}\",\"GOOS\":\"linux\",\"GOARCH\":\"amd64\",\"GOWORK\":\"off\"}}'\nelse\n  printf '{{\"ImportPath\":\"example.com/app\",\"Name\":\"main\",\"Dir\":\"{}\",\"Module\":{{\"Path\":\"example.com/app\",\"Main\":true,\"Dir\":\"{}\",\"GoMod\":\"{}\"}},\"GoFiles\":[\"main.go\"]}}'\nfi\n",
                goroot.display(),
                temp.path().display(),
                gomodcache.display(),
                workspace.display(),
                workspace.display(),
                workspace.join("go.mod").display(),
            ),
        );

        let _path_guard = EnvVarGuard::set(
            "PATH",
            format!("{}:{}", bin_early.display(), bin_late.display()),
        );
        let _goflags_guard = EnvVarGuard::set("GOFLAGS", "-mod=readonly");

        let project = TestProject::new(&workspace, Language::Go);
        let mut config = GoAnalyzerConfig::default();
        config.dependency_discovery.go_executable = None; // resolve bare "go" via PATH
        config.dependency_discovery.mode = GoDependencyDiscoveryMode::CuratedPackEvidence;

        let (_, reads) = capture_external_discovery_reads(|| {
            discover_go_packages(&config, &project, &DependencyPackLimits::default(), None)
        });
        assert!(reads.complete);
        assert!(reads.keys.iter().all(ExternalDiscoveryRead::still_matches));

        // Changing host GOFLAGS must invalidate.
        {
            let _changed_flags = EnvVarGuard::set("GOFLAGS", "-tags=integration");
            assert!(
                !reads.keys.iter().all(ExternalDiscoveryRead::still_matches),
                "changing host GOFLAGS must invalidate receipts"
            );
        }
        assert!(reads.keys.iter().all(ExternalDiscoveryRead::still_matches));

        // Dropping a higher-priority `go` earlier on PATH must invalidate.
        write_executable_script(&bin_early.join("go"), "#!/bin/sh\nexit 0\n");
        assert!(
            !reads.keys.iter().all(ExternalDiscoveryRead::still_matches),
            "dropping a higher-priority go earlier on PATH must invalidate receipts"
        );
    }

    #[cfg(unix)]
    #[test]
    fn go_receipts_gomodcache_populate_and_modify_invalidate() {
        let temp = tempfile::tempdir().unwrap();
        let goroot = make_fake_goroot(temp.path(), "go1.23.1");
        let gomodcache = temp.path().join("gomodcache");
        let workspace = temp.path().join("workspace");
        std::fs::create_dir_all(&workspace).unwrap();
        std::fs::write(
            workspace.join("go.mod"),
            "module example.com/app\n\ngo 1.23\n\nrequire example.com/Dep v1.0.0\n",
        )
        .unwrap();
        std::fs::write(workspace.join("main.go"), "package main\nfunc main() {}\n").unwrap();

        // Case A: failed go list with missing GOMODCACHE -> covered; populating GOMODCACHE invalidates.
        let fail_wrapper = temp.path().join("go-fail");
        write_executable_script(
            &fail_wrapper,
            &format!(
                "#!/bin/sh\nif [ \"$1\" = \"env\" ]; then\n  printf '{{\"GOVERSION\":\"go1.23.1\",\"GOROOT\":\"{}\",\"GOPATH\":\"{}\",\"GOMODCACHE\":\"{}\",\"GOOS\":\"linux\",\"GOARCH\":\"amd64\",\"GOWORK\":\"off\"}}'\nelse\n  echo 'go: module lookup disabled by GOPROXY=off' >&2\n  exit 1\nfi\n",
                goroot.display(),
                temp.path().display(),
                gomodcache.display(),
            ),
        );
        let project = TestProject::new(&workspace, Language::Go);
        let mut config = GoAnalyzerConfig::default();
        config.dependency_discovery.go_executable = Some(fail_wrapper);
        config.dependency_discovery.mode = GoDependencyDiscoveryMode::CuratedPackEvidence;

        let (_, fail_reads) = capture_external_discovery_reads(|| {
            discover_go_packages(&config, &project, &DependencyPackLimits::default(), None)
        });
        assert!(
            fail_reads.complete,
            "missing GOMODCACHE failure must be covered"
        );
        assert!(
            fail_reads
                .keys
                .iter()
                .all(ExternalDiscoveryRead::still_matches)
        );

        // Populating GOMODCACHE must invalidate the absent-cache receipt.
        let mod_dir = gomodcache.join("example.com").join("!dep@v1.0.0");
        std::fs::create_dir_all(&mod_dir).unwrap();
        std::fs::write(
            mod_dir.join("go.mod"),
            "module example.com/Dep\n\ngo 1.23\n",
        )
        .unwrap();
        std::fs::write(mod_dir.join("dep.go"), "package dep\nfunc Hi() {}\n").unwrap();
        assert!(
            !fail_reads
                .keys
                .iter()
                .all(ExternalDiscoveryRead::still_matches),
            "populating previously missing GOMODCACHE must invalidate"
        );

        // Case B: successful go list with cached module -> modifying cached file invalidates.
        let ok_wrapper = temp.path().join("go-ok");
        write_executable_script(
            &ok_wrapper,
            &format!(
                "#!/bin/sh\nif [ \"$1\" = \"env\" ]; then\n  printf '{{\"GOVERSION\":\"go1.23.1\",\"GOROOT\":\"{}\",\"GOPATH\":\"{}\",\"GOMODCACHE\":\"{}\",\"GOOS\":\"linux\",\"GOARCH\":\"amd64\",\"GOWORK\":\"off\"}}'\nelse\n  printf '{{\"ImportPath\":\"example.com/Dep\",\"Name\":\"dep\",\"Dir\":\"{}\",\"Module\":{{\"Path\":\"example.com/Dep\",\"Version\":\"v1.0.0\",\"Dir\":\"{}\",\"GoMod\":\"{}\"}},\"GoFiles\":[\"dep.go\"]}}'\nfi\n",
                goroot.display(),
                temp.path().display(),
                gomodcache.display(),
                mod_dir.display(),
                mod_dir.display(),
                mod_dir.join("go.mod").display(),
            ),
        );
        config.dependency_discovery.go_executable = Some(ok_wrapper);
        let (_, ok_reads) = capture_external_discovery_reads(|| {
            discover_go_packages(&config, &project, &DependencyPackLimits::default(), None)
        });
        assert!(ok_reads.complete);
        assert!(
            ok_reads
                .keys
                .iter()
                .all(ExternalDiscoveryRead::still_matches)
        );

        std::fs::write(mod_dir.join("dep.go"), "package dep\nfunc Hi() { _ = 1 }\n").unwrap();
        assert!(
            !ok_reads
                .keys
                .iter()
                .all(ExternalDiscoveryRead::still_matches),
            "modifying a cached GOMODCACHE file must invalidate"
        );
    }

    #[cfg(unix)]
    #[test]
    fn go_receipts_fail_closed_on_external_replace_legacy_gopath_and_shim_timeout() {
        let temp = tempfile::tempdir().unwrap();
        let goroot = make_fake_goroot(temp.path(), "go1.23.1");
        let gomodcache = temp.path().join("gomodcache");
        std::fs::create_dir_all(&gomodcache).unwrap();
        let workspace = temp.path().join("workspace");
        std::fs::create_dir_all(&workspace).unwrap();
        std::fs::write(
            workspace.join("go.mod"),
            "module example.com/app\n\ngo 1.23\n",
        )
        .unwrap();
        let outside = temp.path().join("outside-replace");
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(outside.join("go.mod"), "module example.com/ext\n").unwrap();
        std::fs::write(outside.join("ext.go"), "package ext\n").unwrap();

        let project = TestProject::new(&workspace, Language::Go);

        // 1. External replace outside project.root() and GOMODCACHE -> fail closed.
        let ext_replace_wrapper = temp.path().join("go-ext-replace");
        write_executable_script(
            &ext_replace_wrapper,
            &format!(
                "#!/bin/sh\nif [ \"$1\" = \"env\" ]; then\n  printf '{{\"GOVERSION\":\"go1.23.1\",\"GOROOT\":\"{}\",\"GOPATH\":\"{}\",\"GOMODCACHE\":\"{}\",\"GOOS\":\"linux\",\"GOARCH\":\"amd64\",\"GOWORK\":\"off\"}}'\nelse\n  printf '{{\"ImportPath\":\"example.com/ext\",\"Name\":\"ext\",\"Dir\":\"{}\",\"Module\":{{\"Path\":\"example.com/ext\",\"Replace\":{{\"Path\":\"../outside-replace\",\"Dir\":\"{}\",\"GoMod\":\"{}\"}}}},\"GoFiles\":[\"ext.go\"]}}'\nfi\n",
                goroot.display(),
                temp.path().display(),
                gomodcache.display(),
                outside.display(),
                outside.display(),
                outside.join("go.mod").display(),
            ),
        );
        let mut config = GoAnalyzerConfig::default();
        config.dependency_discovery.go_executable = Some(ext_replace_wrapper);
        config.dependency_discovery.mode = GoDependencyDiscoveryMode::CuratedPackEvidence;
        let (_, ext_reads) = capture_external_discovery_reads(|| {
            discover_go_packages(&config, &project, &DependencyPackLimits::default(), None)
        });
        assert!(
            !ext_reads.complete,
            "external local replace must fail closed"
        );

        // 2. Legacy GOPATH package (module: None) -> fail closed.
        let gopath_wrapper = temp.path().join("go-legacy-gopath");
        write_executable_script(
            &gopath_wrapper,
            &format!(
                "#!/bin/sh\nif [ \"$1\" = \"env\" ]; then\n  printf '{{\"GOVERSION\":\"go1.23.1\",\"GOROOT\":\"{}\",\"GOPATH\":\"{}\",\"GOMODCACHE\":\"{}\",\"GOOS\":\"linux\",\"GOARCH\":\"amd64\",\"GOWORK\":\"off\"}}'\nelse\n  printf '{{\"ImportPath\":\"example.com/legacy\",\"Name\":\"legacy\",\"Dir\":\"{}\",\"GoFiles\":[\"ext.go\"]}}'\nfi\n",
                goroot.display(),
                temp.path().display(),
                gomodcache.display(),
                outside.display(),
            ),
        );
        config.dependency_discovery.go_executable = Some(gopath_wrapper);
        let (_, gopath_reads) = capture_external_discovery_reads(|| {
            discover_go_packages(&config, &project, &DependencyPackLimits::default(), None)
        });
        assert!(
            !gopath_reads.complete,
            "legacy GOPATH package must fail closed"
        );

        // 3. Shim go env -json timeout/error -> still_matches() == false.
        let fail_flag = temp.path().join("fail_env.flag");
        let flaky_wrapper = temp.path().join("go-flaky-shim");
        write_executable_script(
            &flaky_wrapper,
            &format!(
                "#!/bin/sh\nif [ \"$1\" = \"env\" ]; then\n  if [ -f \"{}\" ]; then\n    sleep 2\n    exit 1\n  fi\n  printf '{{\"GOVERSION\":\"go1.23.1\",\"GOROOT\":\"{}\",\"GOPATH\":\"{}\",\"GOMODCACHE\":\"{}\",\"GOOS\":\"linux\",\"GOARCH\":\"amd64\",\"GOWORK\":\"off\"}}'\nelse\n  printf '{{\"ImportPath\":\"example.com/app\",\"Name\":\"main\",\"Dir\":\"{}\",\"Module\":{{\"Path\":\"example.com/app\",\"Main\":true,\"Dir\":\"{}\",\"GoMod\":\"{}\"}},\"GoFiles\":[]}}'\nfi\n",
                fail_flag.display(),
                goroot.display(),
                temp.path().display(),
                gomodcache.display(),
                workspace.display(),
                workspace.display(),
                workspace.join("go.mod").display(),
            ),
        );
        config.dependency_discovery.go_executable = Some(flaky_wrapper);
        config.dependency_discovery.timeout = Duration::from_millis(200);
        let (_, flaky_reads) = capture_external_discovery_reads(|| {
            discover_go_packages(&config, &project, &DependencyPackLimits::default(), None)
        });
        assert!(flaky_reads.complete);
        assert!(
            flaky_reads
                .keys
                .iter()
                .all(ExternalDiscoveryRead::still_matches)
        );

        std::fs::write(&fail_flag, "1").unwrap();
        assert!(
            !flaky_reads
                .keys
                .iter()
                .all(ExternalDiscoveryRead::still_matches),
            "shim timeout/error must fail closed (still_matches == false)"
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#19864: vendored and produced Go dependencies share one request cap"
    )]
    fn go_vendored_and_produced_share_dependency_limit() {
        use brokk_bifrost_analysis::analyzer::semantic_model::catalog::{
            CatalogOptions, SemanticPackCatalog,
        };
        use brokk_bifrost_analysis::analyzer::semantic_model::{
            DependencyResolver, SemanticModelReleaseSelection,
        };
        use brokk_bifrost_core::analyzer::config::AnalyzerConfig;
        let catalog = SemanticPackCatalog::open_ephemeral(CatalogOptions::default()).unwrap();
        let mut config = AnalyzerConfig::default();
        config.go.dependency_discovery.mode = GoDependencyDiscoveryMode::FullProduction;
        let vendored = ResolvedDependency {
            id: "vendored".into(),
            evidence: SemanticModelActivationEvidence {
                authored_block: None,
                language: "go".into(),
                ecosystem: "go-module".into(),
                package: None,
                module: None,
                toolchain: None,
                target: None,
                configuration: None,
                production_input_digest: None,
                verified_raw_artifacts: Vec::new(),
            },
            provenance: Vec::new(),
            artifacts: Vec::new(),
            scope: DependencyScope::Unknown,
            declared_by: None,
        };
        let mut produced = vendored.clone();
        produced.id = "produced".into();
        produced.artifacts.push(ResolvedDependencyArtifact::file(
            DependencyArtifactRole::Sources,
            ExternalArtifactKind::GoSourceSet,
            std::path::PathBuf::from("missing"),
        ));
        let limits = DependencyPackLimits {
            max_dependencies: 1,
            ..Default::default()
        };
        let outcome = crate::analyzer::go::dependency_packs::GoDependencyResolver.prepare(
            &config,
            &catalog,
            &[vendored, produced],
            &limits,
            None,
            &SemanticModelReleaseSelection::Unscoped,
        );
        assert_eq!(outcome.profile.dependencies_considered, 1, "{outcome:#?}");
        assert!(!outcome.complete, "{outcome:#?}");
        assert!(outcome.failures.is_empty(), "{outcome:#?}");
        assert_eq!(
            outcome
                .diagnostics
                .iter()
                .filter(|d| d.code == "limit.dependencies")
                .count(),
            1,
            "{outcome:#?}"
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#19864: vendored Go stale selector emits one diagnostic per request"
    )]
    fn go_vendored_stale_selector_reported_once() {
        use brokk_bifrost_analysis::analyzer::semantic_model::catalog::{
            CatalogOptions, GENERATED_PRODUCTION_CACHE_VERSION, GeneratedProductionKey,
            SemanticPackCatalog,
        };
        use brokk_bifrost_analysis::analyzer::semantic_model::dependency::{
            prepare_compatible_installed_semantic_packs_for_release,
            test_support::{CPYTHON_PACK, compiled_pack, install_fixture_pack},
        };
        use brokk_bifrost_analysis::analyzer::semantic_model::{
            DependencyResolver, SemanticModelReleaseSelection,
        };
        use brokk_bifrost_core::analyzer::config::AnalyzerConfig;

        let catalog = SemanticPackCatalog::open_ephemeral(CatalogOptions::default()).unwrap();
        let mut source: serde_json::Value = serde_json::from_str(CPYTHON_PACK).unwrap();
        source["language"] = "go".into();
        source["ecosystem"] = "go-module".into();
        source["compatibility"]["toolchains"] = serde_json::json!([]);
        source["shards"][0]["activation"] = serde_json::json!([
            {"module": {"name": "example.com/stale", "version": "=1.0.0"}}
        ]);
        let pack = compiled_pack(&source.to_string());
        install_fixture_pack(&catalog, &pack).unwrap();
        let digest = &pack.manifest.content_sha256;
        catalog.pin(digest, "retained-fixture").unwrap();
        let key = GeneratedProductionKey::new(
            "a".repeat(64),
            &pack.manifest.producer.name,
            &pack.manifest.producer.version,
            pack.manifest.schema_version,
        )
        .unwrap();
        let connection = rusqlite::Connection::open(catalog.root().join("catalog.db")).unwrap();
        connection.execute(
            "INSERT INTO catalog_generated_productions(production_digest,input_digest,producer_name,producer_version,schema_version,manifest_digest,created_at,generated_cache_version) VALUES(?1,?2,?3,?4,?5,?6,1,?7)",
            rusqlite::params![key.production_digest(),key.input_digest(),key.producer_name(),key.producer_version(),key.schema_version(),digest,GENERATED_PRODUCTION_CACHE_VERSION],
        ).unwrap();
        let vendored = ResolvedDependency {
            id: "vendored".into(),
            evidence: SemanticModelActivationEvidence {
                authored_block: None,
                language: "go".into(),
                ecosystem: "go-module".into(),
                package: None,
                module: Some(CatalogCoordinate {
                    name: "example.com/stale".into(),
                    version: Some(Version::new(1, 0, 0)),
                }),
                toolchain: None,
                target: None,
                configuration: None,
                production_input_digest: None,
                verified_raw_artifacts: Vec::new(),
            },
            provenance: Vec::new(),
            artifacts: Vec::new(),
            scope: DependencyScope::Unknown,
            declared_by: None,
        };
        let limits = DependencyPackLimits::default();
        let release = SemanticModelReleaseSelection::Unscoped;
        let reference = prepare_compatible_installed_semantic_packs_for_release(
            &catalog,
            std::slice::from_ref(&vendored),
            &limits,
            None,
            &release,
        );
        let stale_count = |outcome: &brokk_bifrost_analysis::analyzer::semantic_model::DependencyPackPreparationOutcome| {
            outcome.diagnostics.iter().filter(|d| d.code == "StaleGeneratedSelector").count()
        };
        assert_eq!(stale_count(&reference), 1, "{reference:#?}");
        let mut config = AnalyzerConfig::default();
        config.go.dependency_discovery.mode = GoDependencyDiscoveryMode::FullProduction;
        let outcome = crate::analyzer::go::dependency_packs::GoDependencyResolver.prepare(
            &config,
            &catalog,
            &[vendored],
            &limits,
            None,
            &release,
        );
        assert_eq!(outcome.profile.dependencies_considered, 1, "{outcome:#?}");
        assert_eq!(stale_count(&outcome), 1, "{outcome:#?}");
    }

    #[test]
    fn go_dependency_resolver_membership_candidate_classifies_go_and_rust_paths() {
        use brokk_bifrost_analysis::analyzer::semantic_model::DependencyResolver;
        let resolver = crate::analyzer::go::dependency_packs::GoDependencyResolver;
        assert!(!resolver.is_discovery_membership_candidate(Path::new("src/lib.rs")));
        assert!(!resolver.is_discovery_membership_candidate(Path::new("Cargo.toml")));
        assert!(resolver.is_discovery_membership_candidate(Path::new("main.go")));
        assert!(resolver.is_discovery_membership_candidate(Path::new("go.mod")));
        assert!(resolver.is_discovery_membership_candidate(Path::new("go.sum")));
        assert!(resolver.is_discovery_membership_candidate(Path::new("go.work")));
        assert!(resolver.is_discovery_membership_candidate(Path::new("go.work.sum")));
        assert!(resolver.is_discovery_membership_candidate(Path::new("vendor/modules.txt")));
        assert!(
            resolver.is_discovery_membership_candidate(Path::new("vendor/example.com/pkg/a.txt"))
        );
    }

    #[cfg(unix)]
    #[test]
    fn go_receipts_build_tags_change_forces_reactivation() {
        use brokk_bifrost_analysis::analyzer::semantic_model::catalog::SemanticPackCatalog;
        use brokk_bifrost_analysis::analyzer::semantic_model::{
            DependencyPackLimits, HostActivationContext, SemanticModelActivationRequest,
            SemanticModelRuntimeLimits,
        };
        use brokk_bifrost_analysis::analyzer::workspace::{
            DependencyPackEcosystem, DependencyPackWorkspaceContext, WorkspaceAnalyzer,
        };
        use brokk_bifrost_core::analyzer::config::AnalyzerConfig;
        use brokk_bifrost_core::cancellation::CancellationToken;
        use std::sync::Arc;

        let temp = tempfile::tempdir().unwrap();
        let goroot = make_fake_goroot(temp.path(), "go1.23.1");
        let gomodcache = temp.path().join("gomodcache");
        std::fs::create_dir_all(&gomodcache).unwrap();
        let workspace = temp.path().join("workspace");
        std::fs::create_dir_all(&workspace).unwrap();
        std::fs::write(
            workspace.join("go.mod"),
            "module example.com/tags\n\ngo 1.23\n",
        )
        .unwrap();
        std::fs::write(workspace.join("main.go"), "package main\nfunc main() {}\n").unwrap();

        let list_count_file = temp.path().join("go_list_calls.txt");
        let wrapper = temp.path().join("go-tags-wrapper");
        write_executable_script(
            &wrapper,
            &format!(
                "#!/bin/sh\nif [ \"$1\" = \"env\" ]; then\n  printf '{{\"GOVERSION\":\"go1.23.1\",\"GOROOT\":\"{}\",\"GOPATH\":\"{}\",\"GOMODCACHE\":\"{}\",\"GOOS\":\"linux\",\"GOARCH\":\"amd64\",\"GOWORK\":\"off\"}}'\nelse\n  printf 'call:%s\\n' \"$*\" >> \"{}\"\n  printf '{{\"ImportPath\":\"example.com/tags\",\"Name\":\"main\",\"Dir\":\"{}\",\"Module\":{{\"Path\":\"example.com/tags\",\"Main\":true,\"Dir\":\"{}\",\"GoMod\":\"{}\"}},\"GoFiles\":[\"main.go\"]}}'\nfi\n",
                goroot.display(),
                temp.path().display(),
                gomodcache.display(),
                list_count_file.display(),
                workspace.display(),
                workspace.display(),
                workspace.join("go.mod").display(),
            ),
        );

        let mut config = AnalyzerConfig::default();
        config.go.dependency_discovery.go_executable = Some(wrapper);
        config.go.dependency_discovery.mode = GoDependencyDiscoveryMode::CuratedPackEvidence;

        let project = Arc::new(TestProject::new(&workspace, Language::Go));
        let analyzer = WorkspaceAnalyzer::build_ephemeral_footgun(project, config.clone())
            .expect("ephemeral workspace");
        let catalog =
            SemanticPackCatalog::open_ephemeral(Default::default()).expect("ephemeral catalog");
        let activation = SemanticModelActivationRequest {
            release_selection: Default::default(),
            host_activation: HostActivationContext::library_none(),
            approximate_standard_libraries: Vec::new(),
            bifrost_version: semver::Version::parse(env!("CARGO_PKG_VERSION")).unwrap(),
            evidence: Vec::new(),
            controls: Vec::new(),
            limits: SemanticModelRuntimeLimits::default(),
        };
        let cancellation = CancellationToken::new();
        let ctx = DependencyPackWorkspaceContext {
            catalog: &catalog,
            persistence: None,
            activation: &activation,
            limits: DependencyPackLimits::default(),
            cancellation: &cancellation,
        };

        // Workspace construction runs the build-time ExplicitRefresh discovery
        // and captures it, so the first activation consumes that capture instead
        // of running go list again (#17206).
        let call_log = || std::fs::read_to_string(&list_count_file).unwrap_or_default();
        let calls_before = call_log().lines().count();
        assert_eq!(
            calls_before,
            1,
            "workspace construction must discover the domain once:\n{}",
            call_log()
        );
        let _ = analyzer.activate_dependency_packs(&config, &[DependencyPackEcosystem::Go], ctx);
        let calls_after_first = call_log().lines().count();
        assert_eq!(
            calls_after_first,
            calls_before,
            "first activation must consume the build discovery without another go list:\n{}",
            call_log()
        );

        // Unchanged config -> Tier 1 hit, no additional go list call.
        let _ = analyzer.activate_dependency_packs(&config, &[DependencyPackEcosystem::Go], ctx);
        let calls_after_second = call_log().lines().count();
        assert_eq!(
            calls_after_second,
            calls_after_first,
            "unchanged build_tags must reuse Go via Tier 1 without running go list:\n{}",
            call_log()
        );

        // Changing config.go.dependency_discovery.build_tags must re-activate.
        let mut tagged_config = config.clone();
        tagged_config.go.dependency_discovery.build_tags = vec!["integration".to_owned()];
        let _ =
            analyzer.activate_dependency_packs(&tagged_config, &[DependencyPackEcosystem::Go], ctx);
        let log_after_third = call_log();
        let calls_after_third = log_after_third.lines().count();
        assert_eq!(
            calls_after_third,
            calls_after_second + 1,
            "changing config.build_tags must re-run go list:\n{log_after_third}"
        );
        assert!(
            log_after_third.contains("-tags=integration"),
            "expected -tags=integration in go list args:\n{log_after_third}"
        );
    }

    #[cfg(unix)]
    #[test]
    #[hardwon(
        "#17206: review found a different activation limit consumed the build discovery and lost the limit.dependencies diagnostic"
    )]
    fn go_capture_with_different_limits_rediscovers_under_the_activation_limits() {
        use brokk_bifrost_analysis::analyzer::semantic_model::catalog::SemanticPackCatalog;
        use brokk_bifrost_analysis::analyzer::semantic_model::{
            DependencyPackLimits, HostActivationContext, SemanticModelActivationRequest,
            SemanticModelRuntimeLimits,
        };
        use brokk_bifrost_analysis::analyzer::workspace::{
            DependencyPackEcosystem, DependencyPackWorkspaceContext, WorkspaceAnalyzer,
        };
        use brokk_bifrost_core::analyzer::config::AnalyzerConfig;
        use brokk_bifrost_core::cancellation::CancellationToken;
        use std::sync::Arc;

        let temp = tempfile::tempdir().unwrap();
        let goroot = make_fake_goroot(temp.path(), "go1.23.1");
        let gomodcache = temp.path().join("gomodcache");
        let dep_dir = gomodcache.join("example.com").join("!dep@v1.0.0");
        std::fs::create_dir_all(&dep_dir).unwrap();
        std::fs::write(
            dep_dir.join("go.mod"),
            "module example.com/Dep\n\ngo 1.23\n",
        )
        .unwrap();
        std::fs::write(dep_dir.join("dep.go"), "package dep\nfunc Hi() {}\n").unwrap();
        let workspace = temp.path().join("workspace");
        std::fs::create_dir_all(&workspace).unwrap();
        std::fs::write(
            workspace.join("go.mod"),
            "module example.com/app\n\ngo 1.23\n",
        )
        .unwrap();
        std::fs::write(workspace.join("main.go"), "package main\nfunc main() {}\n").unwrap();

        let list_count_file = temp.path().join("go_list_calls.txt");
        let wrapper = temp.path().join("go-two-modules");
        write_executable_script(
            &wrapper,
            &format!(
                "#!/bin/sh\nif [ \"$1\" = \"env\" ]; then\n  printf '{{\"GOVERSION\":\"go1.23.1\",\"GOROOT\":\"{}\",\"GOPATH\":\"{}\",\"GOMODCACHE\":\"{}\",\"GOOS\":\"linux\",\"GOARCH\":\"amd64\",\"GOWORK\":\"off\"}}'\nelse\n  printf 'call:%s\\n' \"$*\" >> \"{}\"\n  printf '{{\"ImportPath\":\"example.com/app\",\"Name\":\"main\",\"Dir\":\"{}\",\"Module\":{{\"Path\":\"example.com/app\",\"Main\":true,\"Dir\":\"{}\",\"GoMod\":\"{}\"}},\"GoFiles\":[\"main.go\"]}}\\n'\n  printf '{{\"ImportPath\":\"example.com/Dep\",\"Name\":\"dep\",\"Dir\":\"{}\",\"Module\":{{\"Path\":\"example.com/Dep\",\"Version\":\"v1.0.0\",\"Dir\":\"{}\",\"GoMod\":\"{}\"}},\"GoFiles\":[\"dep.go\"]}}\\n'\nfi\n",
                goroot.display(),
                temp.path().display(),
                gomodcache.display(),
                list_count_file.display(),
                workspace.display(),
                workspace.display(),
                workspace.join("go.mod").display(),
                dep_dir.display(),
                dep_dir.display(),
                dep_dir.join("go.mod").display(),
            ),
        );

        let mut config = AnalyzerConfig::default();
        config.go.dependency_discovery.go_executable = Some(wrapper);
        config.go.dependency_discovery.mode = GoDependencyDiscoveryMode::CuratedPackEvidence;
        let project = Arc::new(TestProject::new(&workspace, Language::Go));
        let analyzer = WorkspaceAnalyzer::build_ephemeral_footgun(project, config.clone())
            .expect("ephemeral workspace");
        let call_log = || std::fs::read_to_string(&list_count_file).unwrap_or_default();
        let build_calls = call_log().lines().count();
        assert_eq!(
            build_calls,
            1,
            "the build must discover the single domain once:\n{}",
            call_log()
        );

        let catalog =
            SemanticPackCatalog::open_ephemeral(Default::default()).expect("ephemeral catalog");
        let activation = SemanticModelActivationRequest {
            release_selection: Default::default(),
            host_activation: HostActivationContext::library_none(),
            approximate_standard_libraries: Vec::new(),
            bifrost_version: semver::Version::parse(env!("CARGO_PKG_VERSION")).unwrap(),
            evidence: Vec::new(),
            controls: Vec::new(),
            limits: SemanticModelRuntimeLimits::default(),
        };
        let cancellation = CancellationToken::new();
        // The capture was discovered under the default dependency limit; an
        // activation that asks for a different limit must not consume it.
        let installed = analyzer.activate_installed_dependency_packs(
            &config,
            &[DependencyPackEcosystem::Go],
            DependencyPackWorkspaceContext {
                catalog: &catalog,
                persistence: None,
                activation: &activation,
                limits: DependencyPackLimits {
                    max_dependencies: 0,
                    ..Default::default()
                },
                cancellation: &cancellation,
            },
        );
        assert_eq!(
            installed.outcome.ecosystems.len(),
            1,
            "{:#?}",
            installed.outcome
        );
        let discovery = &installed.outcome.ecosystems[0].discovery;
        assert!(
            discovery
                .diagnostics
                .iter()
                .any(|diagnostic| diagnostic.code == "limit.dependencies"),
            "a different activation limit must rediscover under that limit: {discovery:#?}"
        );
        assert!(
            discovery.dependencies.is_empty(),
            "the activation limit must cap the dependencies: {discovery:#?}"
        );
        assert_eq!(
            call_log().lines().count(),
            build_calls + 1,
            "a mismatched limit must discard the build capture and run go list:\n{}",
            call_log()
        );
    }

    #[cfg(unix)]
    #[test]
    #[hardwon(
        "#17206: review found a build capture was consumed after the Go module cache changed, so first activation missed a new module"
    )]
    fn go_capture_checks_external_reads_before_first_activation() {
        use brokk_bifrost_analysis::analyzer::semantic_model::catalog::SemanticPackCatalog;
        use brokk_bifrost_analysis::analyzer::semantic_model::{
            DependencyPackLimits, HostActivationContext, SemanticModelActivationRequest,
            SemanticModelRuntimeLimits,
        };
        use brokk_bifrost_analysis::analyzer::workspace::{
            DependencyPackEcosystem, DependencyPackWorkspaceContext, WorkspaceAnalyzer,
        };
        use brokk_bifrost_core::analyzer::config::AnalyzerConfig;
        use brokk_bifrost_core::cancellation::CancellationToken;
        use std::sync::Arc;

        let temp = tempfile::tempdir().unwrap();
        let goroot = make_fake_goroot(temp.path(), "go1.23.1");
        let gomodcache = temp.path().join("gomodcache");
        let dep_dir = gomodcache.join("example.com").join("!dep@v1.0.0");
        std::fs::create_dir_all(&dep_dir).unwrap();
        std::fs::write(
            dep_dir.join("go.mod"),
            "module example.com/Dep\n\ngo 1.23\n",
        )
        .unwrap();
        std::fs::write(dep_dir.join("dep.go"), "package dep\nfunc Hi() {}\n").unwrap();
        let extra_dir = gomodcache.join("example.com").join("!extra@v1.0.0");
        let workspace = temp.path().join("workspace");
        std::fs::create_dir_all(&workspace).unwrap();
        std::fs::write(
            workspace.join("go.mod"),
            "module example.com/app\n\ngo 1.23\n\nrequire example.com/Dep v1.0.0\n",
        )
        .unwrap();
        std::fs::write(workspace.join("main.go"), "package main\nfunc main() {}\n").unwrap();

        let list_count_file = temp.path().join("go_list_calls.txt");
        let wrapper = temp.path().join("go-grows-modules");
        write_executable_script(
            &wrapper,
            &format!(
                "#!/bin/sh\nif [ \"$1\" = \"env\" ]; then\n  printf '{{\"GOVERSION\":\"go1.23.1\",\"GOROOT\":\"{}\",\"GOPATH\":\"{}\",\"GOMODCACHE\":\"{}\",\"GOOS\":\"linux\",\"GOARCH\":\"amd64\",\"GOWORK\":\"off\"}}'\nelse\n  printf 'call:%s\\n' \"$*\" >> \"{}\"\n  printf '{{\"ImportPath\":\"example.com/app\",\"Name\":\"main\",\"Dir\":\"{}\",\"Module\":{{\"Path\":\"example.com/app\",\"Main\":true,\"Dir\":\"{}\",\"GoMod\":\"{}\"}},\"GoFiles\":[\"main.go\"]}}\\n'\n  printf '{{\"ImportPath\":\"example.com/Dep\",\"Name\":\"dep\",\"Dir\":\"{}\",\"Module\":{{\"Path\":\"example.com/Dep\",\"Version\":\"v1.0.0\",\"Dir\":\"{}\",\"GoMod\":\"{}\"}},\"GoFiles\":[\"dep.go\"]}}\\n'\n  if [ -f \"{}/go.mod\" ]; then\n    printf '{{\"ImportPath\":\"example.com/Extra\",\"Name\":\"extra\",\"Dir\":\"{}\",\"Module\":{{\"Path\":\"example.com/Extra\",\"Version\":\"v1.0.0\",\"Dir\":\"{}\",\"GoMod\":\"{}/go.mod\"}},\"GoFiles\":[\"extra.go\"]}}\\n'\n  fi\nfi\n",
                goroot.display(),
                temp.path().display(),
                gomodcache.display(),
                list_count_file.display(),
                workspace.display(),
                workspace.display(),
                workspace.join("go.mod").display(),
                dep_dir.display(),
                dep_dir.display(),
                dep_dir.join("go.mod").display(),
                extra_dir.display(),
                extra_dir.display(),
                extra_dir.display(),
                extra_dir.display(),
            ),
        );

        let mut config = AnalyzerConfig::default();
        config.go.dependency_discovery.go_executable = Some(wrapper);
        config.go.dependency_discovery.mode = GoDependencyDiscoveryMode::CuratedPackEvidence;
        let project = Arc::new(TestProject::new(&workspace, Language::Go));
        let analyzer = WorkspaceAnalyzer::build_ephemeral_footgun(project, config.clone())
            .expect("ephemeral workspace");
        let call_log = || std::fs::read_to_string(&list_count_file).unwrap_or_default();
        let build_calls = call_log().lines().count();
        assert_eq!(
            build_calls,
            1,
            "the build must discover the single domain once:\n{}",
            call_log()
        );

        // The build recorded the cache files it read. Grow the cache with a new
        // module and rewrite a recorded file: a capture that ignored its
        // external reads would still be consumed and miss the new module.
        std::fs::create_dir_all(&extra_dir).unwrap();
        std::fs::write(
            extra_dir.join("go.mod"),
            "module example.com/Extra\n\ngo 1.23\n",
        )
        .unwrap();
        std::fs::write(
            extra_dir.join("extra.go"),
            "package extra\nfunc More() {}\n",
        )
        .unwrap();
        std::fs::write(
            dep_dir.join("go.mod"),
            "module example.com/Dep\n\ngo 1.23\n// touched\n",
        )
        .unwrap();

        let catalog =
            SemanticPackCatalog::open_ephemeral(Default::default()).expect("ephemeral catalog");
        let activation = SemanticModelActivationRequest {
            release_selection: Default::default(),
            host_activation: HostActivationContext::library_none(),
            approximate_standard_libraries: Vec::new(),
            bifrost_version: semver::Version::parse(env!("CARGO_PKG_VERSION")).unwrap(),
            evidence: Vec::new(),
            controls: Vec::new(),
            limits: SemanticModelRuntimeLimits::default(),
        };
        let cancellation = CancellationToken::new();
        let installed = analyzer.activate_installed_dependency_packs(
            &config,
            &[DependencyPackEcosystem::Go],
            DependencyPackWorkspaceContext {
                catalog: &catalog,
                persistence: None,
                activation: &activation,
                limits: DependencyPackLimits::default(),
                cancellation: &cancellation,
            },
        );
        assert_eq!(
            installed.outcome.ecosystems.len(),
            1,
            "{:#?}",
            installed.outcome
        );
        let discovery = &installed.outcome.ecosystems[0].discovery;
        assert!(
            discovery.dependencies.iter().any(|dependency| dependency
                .evidence
                .module
                .as_ref()
                .is_some_and(|module| module.name == "example.com/Extra")),
            "activation must rediscover and see the new module: {discovery:#?}"
        );
        assert_eq!(
            call_log().lines().count(),
            build_calls + 1,
            "a stale external read must discard the build capture and run go list:\n{}",
            call_log()
        );
        // #13912: the rerun still records the reads it made, so activation
        // publishes evidence from the discovery that did the work.
        let evidence = analyzer
            .analyzer()
            .peek_dependency_discovery_evidence(Language::Go)
            .expect("activation must publish Go discovery evidence");
        assert!(
            evidence.external_reads_complete && !evidence.external_reads.is_empty(),
            "the rerun must record complete external reads: {evidence:#?}"
        );
        assert!(
            evidence
                .external_reads
                .iter()
                .all(ExternalDiscoveryRead::still_matches),
            "the published evidence must describe the current cache: {evidence:#?}"
        );
    }

    #[cfg(unix)]
    #[test]
    #[hardwon(
        "#17206: review found a build capture was consumed after a workspace source changed, so activation skipped the live input observation"
    )]
    fn go_capture_checks_workspace_inputs_before_first_activation() {
        use brokk_bifrost_analysis::analyzer::semantic_model::catalog::SemanticPackCatalog;
        use brokk_bifrost_analysis::analyzer::semantic_model::{
            DependencyPackLimits, HostActivationContext, SemanticModelActivationRequest,
            SemanticModelRuntimeLimits,
        };
        use brokk_bifrost_analysis::analyzer::workspace::{
            DependencyPackEcosystem, DependencyPackWorkspaceContext, WorkspaceAnalyzer,
        };
        use brokk_bifrost_core::analyzer::config::AnalyzerConfig;
        use brokk_bifrost_core::cancellation::CancellationToken;
        use std::sync::Arc;

        let temp = tempfile::tempdir().unwrap();
        let goroot = make_fake_goroot(temp.path(), "go1.23.1");
        let gomodcache = temp.path().join("gomodcache");
        std::fs::create_dir_all(&gomodcache).unwrap();
        let workspace = temp.path().join("workspace");
        std::fs::create_dir_all(&workspace).unwrap();
        std::fs::write(
            workspace.join("go.mod"),
            "module example.com/app\n\ngo 1.23\n",
        )
        .unwrap();
        std::fs::write(workspace.join("main.go"), "package main\nfunc main() {}\n").unwrap();

        let list_count_file = temp.path().join("go_list_calls.txt");
        let wrapper = temp.path().join("go-root-package");
        write_executable_script(
            &wrapper,
            &format!(
                "#!/bin/sh\nif [ \"$1\" = \"env\" ]; then\n  printf '{{\"GOVERSION\":\"go1.23.1\",\"GOROOT\":\"{}\",\"GOPATH\":\"{}\",\"GOMODCACHE\":\"{}\",\"GOOS\":\"linux\",\"GOARCH\":\"amd64\",\"GOWORK\":\"off\"}}'\nelse\n  printf 'call:%s\\n' \"$*\" >> \"{}\"\n  printf '{{\"ImportPath\":\"example.com/app\",\"Name\":\"main\",\"Dir\":\"{}\",\"Module\":{{\"Path\":\"example.com/app\",\"Main\":true,\"Dir\":\"{}\",\"GoMod\":\"{}\"}},\"GoFiles\":[\"main.go\"]}}\\n'\nfi\n",
                goroot.display(),
                temp.path().display(),
                gomodcache.display(),
                list_count_file.display(),
                workspace.display(),
                workspace.display(),
                workspace.join("go.mod").display(),
            ),
        );

        let mut config = AnalyzerConfig::default();
        config.go.dependency_discovery.go_executable = Some(wrapper);
        config.go.dependency_discovery.mode = GoDependencyDiscoveryMode::CuratedPackEvidence;
        let project = Arc::new(TestProject::new(&workspace, Language::Go));
        let analyzer = WorkspaceAnalyzer::build_ephemeral_footgun(project, config.clone())
            .expect("ephemeral workspace");
        let call_log = || std::fs::read_to_string(&list_count_file).unwrap_or_default();
        let build_calls = call_log().lines().count();
        assert_eq!(
            build_calls,
            1,
            "the build must discover the single domain once:\n{}",
            call_log()
        );

        // A source edit with no update leaves the generation listing readable
        // and every external receipt matching; only verifying the captured
        // project reads can tell the capture apart from the live workspace.
        std::fs::write(
            workspace.join("main.go"),
            "package main\nfunc main() {}\n// edited on disk\n",
        )
        .unwrap();

        let catalog =
            SemanticPackCatalog::open_ephemeral(Default::default()).expect("ephemeral catalog");
        let activation = SemanticModelActivationRequest {
            release_selection: Default::default(),
            host_activation: HostActivationContext::library_none(),
            approximate_standard_libraries: Vec::new(),
            bifrost_version: semver::Version::parse(env!("CARGO_PKG_VERSION")).unwrap(),
            evidence: Vec::new(),
            controls: Vec::new(),
            limits: SemanticModelRuntimeLimits::default(),
        };
        let cancellation = CancellationToken::new();
        let installed = analyzer.activate_installed_dependency_packs(
            &config,
            &[DependencyPackEcosystem::Go],
            DependencyPackWorkspaceContext {
                catalog: &catalog,
                persistence: None,
                activation: &activation,
                limits: DependencyPackLimits::default(),
                cancellation: &cancellation,
            },
        );
        assert_eq!(
            installed.outcome.ecosystems.len(),
            1,
            "{:#?}",
            installed.outcome
        );
        let discovery = &installed.outcome.ecosystems[0].discovery;
        assert_eq!(
            call_log().lines().count(),
            build_calls + 1,
            "a changed workspace input must discard the build capture and run go list:\n{}",
            call_log()
        );
        assert!(
            !discovery.complete,
            "the fresh discovery must refuse the changed input: {discovery:#?}"
        );
        assert!(
            discovery
                .diagnostics
                .iter()
                .any(|diagnostic| diagnostic.code == "go.native_context_inputs_changed"),
            "the fresh discovery must report the changed input: {discovery:#?}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn go_receipts_stdlib_in_place_edit_invalidates_curated_mode_and_reconciled_sibling() {
        use brokk_bifrost_analysis::analyzer::semantic_model::catalog::SemanticPackCatalog;
        use brokk_bifrost_analysis::analyzer::semantic_model::{
            DependencyPackLimits, HostActivationContext, SemanticModelActivationRequest,
            SemanticModelRuntimeLimits,
        };
        use brokk_bifrost_analysis::analyzer::workspace::{
            DependencyPackEcosystem, DependencyPackWorkspaceContext, WorkspaceAnalyzer,
        };
        use brokk_bifrost_core::analyzer::config::AnalyzerConfig;
        use brokk_bifrost_core::cancellation::CancellationToken;
        use std::sync::Arc;

        let temp = tempfile::tempdir().unwrap();
        let goroot = make_fake_goroot(temp.path(), "go1.23.1");
        let fmt_dir = goroot.join("src").join("fmt");
        std::fs::create_dir_all(&fmt_dir).unwrap();
        let fmt_print = fmt_dir.join("print.go");
        std::fs::write(&fmt_print, "package fmt\nfunc Println() {}\n").unwrap();

        let gomodcache = temp.path().join("gomodcache");
        std::fs::create_dir_all(&gomodcache).unwrap();

        let workspace = temp.path().join("workspace");
        let sub_dir = workspace.join("sub");
        std::fs::create_dir_all(&sub_dir).unwrap();
        std::fs::write(
            workspace.join("go.mod"),
            "module example.com/root\n\ngo 1.23\n",
        )
        .unwrap();
        std::fs::write(workspace.join("main.go"), "package main\nfunc main() {}\n").unwrap();
        std::fs::write(
            sub_dir.join("go.mod"),
            "module example.com/sub\n\ngo 1.23\n",
        )
        .unwrap();
        std::fs::write(
            sub_dir.join("sub.go"),
            "package sub\nimport \"fmt\"\nfunc Use() { fmt.Println() }\n",
        )
        .unwrap();

        let list_log = temp.path().join("go_list_stdlib.log");
        let wrapper = temp.path().join("go-stdlib-wrapper");
        write_executable_script(
            &wrapper,
            &format!(
                "#!/bin/sh\nif [ \"$1\" = \"env\" ]; then\n  printf '{{\"GOVERSION\":\"go1.23.1\",\"GOROOT\":\"{}\",\"GOPATH\":\"{}\",\"GOMODCACHE\":\"{}\",\"GOOS\":\"linux\",\"GOARCH\":\"amd64\",\"GOWORK\":\"off\"}}'\nelse\n  printf 'dir:%s\\n' \"$PWD\" >> \"{}\"\n  case \"$PWD\" in\n    */sub)\n      printf '{{\"ImportPath\":\"example.com/sub\",\"Name\":\"sub\",\"Dir\":\"{}\",\"Module\":{{\"Path\":\"example.com/sub\",\"Main\":true,\"Dir\":\"{}\",\"GoMod\":\"{}\"}},\"GoFiles\":[\"sub.go\"],\"Imports\":[\"fmt\"]}}\\n{{\"ImportPath\":\"fmt\",\"Name\":\"fmt\",\"Dir\":\"{}\",\"Standard\":true,\"GoFiles\":[\"print.go\"]}}\\n'\n      ;;\n    *)\n      printf '{{\"ImportPath\":\"example.com/root\",\"Name\":\"main\",\"Dir\":\"{}\",\"Module\":{{\"Path\":\"example.com/root\",\"Main\":true,\"Dir\":\"{}\",\"GoMod\":\"{}\"}},\"GoFiles\":[\"main.go\"],\"Imports\":[\"fmt\"]}}\\n{{\"ImportPath\":\"fmt\",\"Name\":\"fmt\",\"Dir\":\"{}\",\"Standard\":true,\"GoFiles\":[\"print.go\"]}}\\n'\n      ;;\n  esac\nfi\n",
                goroot.display(),
                temp.path().display(),
                gomodcache.display(),
                list_log.display(),
                sub_dir.display(),
                sub_dir.display(),
                sub_dir.join("go.mod").display(),
                fmt_dir.display(),
                workspace.display(),
                workspace.display(),
                workspace.join("go.mod").display(),
                fmt_dir.display(),
            ),
        );

        // Part A: Direct CuratedPackEvidence discovery must record File receipts for
        // stdlib .go files so an in-place edit invalidates still_matches().
        let mut go_config = GoAnalyzerConfig::default();
        go_config.dependency_discovery.go_executable = Some(wrapper.clone());
        go_config.dependency_discovery.mode = GoDependencyDiscoveryMode::CuratedPackEvidence;
        let project_direct = TestProject::new(&workspace, Language::Go);
        let (_, direct_reads) = capture_external_discovery_reads(|| {
            discover_go_packages(
                &go_config,
                &project_direct,
                &DependencyPackLimits::default(),
                None,
            )
        });
        assert!(direct_reads.complete);
        assert!(
            direct_reads
                .keys
                .iter()
                .all(ExternalDiscoveryRead::still_matches),
            "stdlib receipts must match before edit"
        );

        std::fs::write(&fmt_print, "package fmt\nfunc Println(v any) {}\n").unwrap();
        assert!(
            !direct_reads
                .keys
                .iter()
                .all(ExternalDiscoveryRead::still_matches),
            "in-place edit to GOROOT/src/fmt/print.go must invalidate CuratedPackEvidence receipts"
        );

        // Part B: Multi-domain WorkspaceAnalyzer must re-run go list on the sibling
        // domain when GOROOT/src/fmt/print.go is edited in place.
        let config = AnalyzerConfig {
            go: go_config,
            ..Default::default()
        };
        let project = Arc::new(TestProject::new(&workspace, Language::Go));
        let analyzer = WorkspaceAnalyzer::build_ephemeral_footgun(project, config.clone())
            .expect("ephemeral workspace");
        let catalog =
            SemanticPackCatalog::open_ephemeral(Default::default()).expect("ephemeral catalog");
        let activation = SemanticModelActivationRequest {
            release_selection: Default::default(),
            host_activation: HostActivationContext::library_none(),
            approximate_standard_libraries: Vec::new(),
            bifrost_version: semver::Version::parse(env!("CARGO_PKG_VERSION")).unwrap(),
            evidence: Vec::new(),
            controls: Vec::new(),
            limits: SemanticModelRuntimeLimits::default(),
        };
        let cancellation = CancellationToken::new();
        let ctx = DependencyPackWorkspaceContext {
            catalog: &catalog,
            persistence: None,
            activation: &activation,
            limits: DependencyPackLimits::default(),
            cancellation: &cancellation,
        };

        let sub_calls = || {
            std::fs::read_to_string(&list_log)
                .unwrap_or_default()
                .lines()
                .filter(|line| line.ends_with("/sub"))
                .count()
        };

        let _ = analyzer.activate_dependency_packs(&config, &[DependencyPackEcosystem::Go], ctx);
        let sub_after_first = sub_calls();

        // Unchanged GOROOT -> Tier 1 hit, no sibling re-list.
        let _ = analyzer.activate_dependency_packs(&config, &[DependencyPackEcosystem::Go], ctx);
        assert_eq!(
            sub_calls(),
            sub_after_first,
            "unchanged stdlib must reuse sibling domain without re-running go list"
        );

        // Edit GOROOT/src/fmt/print.go in place -> must re-list sibling domain.
        std::fs::write(&fmt_print, "package fmt\nfunc Println(v ...any) {}\n").unwrap();
        let _ = analyzer.activate_dependency_packs(&config, &[DependencyPackEcosystem::Go], ctx);
        assert_eq!(
            sub_calls(),
            sub_after_first + 1,
            "in-place edit to GOROOT/src/fmt/print.go must re-run go list on sibling domain"
        );
    }

    #[cfg(unix)]
    #[test]
    fn go_receipts_gomodcache_edit_and_fresh_analyzer_reverify_sibling() {
        use brokk_bifrost_analysis::analyzer::semantic_model::catalog::SemanticPackCatalog;
        use brokk_bifrost_analysis::analyzer::semantic_model::{
            DependencyPackLimits, HostActivationContext, SemanticModelActivationRequest,
            SemanticModelRuntimeLimits,
        };
        use brokk_bifrost_analysis::analyzer::workspace::{
            DependencyPackEcosystem, DependencyPackWorkspaceContext, WorkspaceAnalyzer,
        };
        use brokk_bifrost_core::analyzer::config::AnalyzerConfig;
        use brokk_bifrost_core::cancellation::CancellationToken;
        use std::sync::Arc;

        let temp = tempfile::tempdir().unwrap();
        let goroot = make_fake_goroot(temp.path(), "go1.23.1");
        let gomodcache = temp.path().join("gomodcache");
        let dep_dir = gomodcache.join("example.com").join("dep@v1.0.0");
        std::fs::create_dir_all(&dep_dir).unwrap();
        std::fs::write(
            dep_dir.join("go.mod"),
            "module example.com/dep\n\ngo 1.23\n",
        )
        .unwrap();
        let dep_go = dep_dir.join("dep.go");
        std::fs::write(&dep_go, "package dep\nfunc Value() int { return 1 }\n").unwrap();

        let workspace = temp.path().join("workspace");
        let sub_dir = workspace.join("sub");
        std::fs::create_dir_all(&sub_dir).unwrap();
        std::fs::write(
            workspace.join("go.mod"),
            "module example.com/root\n\ngo 1.23\n",
        )
        .unwrap();
        std::fs::write(workspace.join("main.go"), "package main\nfunc main() {}\n").unwrap();
        std::fs::write(
            sub_dir.join("go.mod"),
            "module example.com/sub\n\ngo 1.23\n\nrequire example.com/dep v1.0.0\n",
        )
        .unwrap();
        std::fs::write(
            sub_dir.join("sub.go"),
            "package sub\nimport \"example.com/dep\"\nfunc Use() int { return dep.Value() }\n",
        )
        .unwrap();

        let list_log = temp.path().join("go_list_gomodcache.log");
        let wrapper = temp.path().join("go-gomodcache-wrapper");
        write_executable_script(
            &wrapper,
            &format!(
                "#!/bin/sh\nif [ \"$1\" = \"env\" ]; then\n  printf '{{\"GOVERSION\":\"go1.23.1\",\"GOROOT\":\"{}\",\"GOPATH\":\"{}\",\"GOMODCACHE\":\"{}\",\"GOOS\":\"linux\",\"GOARCH\":\"amd64\",\"GOWORK\":\"off\"}}'\nelse\n  printf 'dir:%s\\n' \"$PWD\" >> \"{}\"\n  case \"$PWD\" in\n    */sub)\n      printf '{{\"ImportPath\":\"example.com/sub\",\"Name\":\"sub\",\"Dir\":\"{}\",\"Module\":{{\"Path\":\"example.com/sub\",\"Main\":true,\"Dir\":\"{}\",\"GoMod\":\"{}\"}},\"GoFiles\":[\"sub.go\"],\"Imports\":[\"example.com/dep\"]}}\\n{{\"ImportPath\":\"example.com/dep\",\"Name\":\"dep\",\"Dir\":\"{}\",\"Module\":{{\"Path\":\"example.com/dep\",\"Version\":\"v1.0.0\",\"Dir\":\"{}\",\"GoMod\":\"{}\"}},\"GoFiles\":[\"dep.go\"]}}\\n'\n      ;;\n    *)\n      printf '{{\"ImportPath\":\"example.com/root\",\"Name\":\"main\",\"Dir\":\"{}\",\"Module\":{{\"Path\":\"example.com/root\",\"Main\":true,\"Dir\":\"{}\",\"GoMod\":\"{}\"}},\"GoFiles\":[\"main.go\"]}}\\n'\n      ;;\n  esac\nfi\n",
                goroot.display(),
                temp.path().display(),
                gomodcache.display(),
                list_log.display(),
                sub_dir.display(),
                sub_dir.display(),
                sub_dir.join("go.mod").display(),
                dep_dir.display(),
                dep_dir.display(),
                dep_dir.join("go.mod").display(),
                workspace.display(),
                workspace.display(),
                workspace.join("go.mod").display(),
            ),
        );

        let mut config = AnalyzerConfig::default();
        config.go.dependency_discovery.go_executable = Some(wrapper);
        config.go.dependency_discovery.mode = GoDependencyDiscoveryMode::CuratedPackEvidence;

        let store_path = temp.path().join("cache.sqlite");
        let store = Arc::new(
            brokk_bifrost_store::analyzer::store::AnalyzerStore::open_persistent(&store_path)
                .expect("open persistent store"),
        );
        let project: Arc<dyn Project> = Arc::new(TestProject::new(&workspace, Language::Go));
        let store_context =
            brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::store_context_from_shared_store(
                project.as_ref(),
                store.clone(),
                false,
            );
        let analyzer = WorkspaceAnalyzer::build_with_store_context_for_test(
            Arc::clone(&project),
            config.clone(),
            store_context,
        )
        .expect("workspace with persistent store");

        let catalog =
            SemanticPackCatalog::open_ephemeral(Default::default()).expect("ephemeral catalog");
        let activation = SemanticModelActivationRequest {
            release_selection: Default::default(),
            host_activation: HostActivationContext::library_none(),
            approximate_standard_libraries: Vec::new(),
            bifrost_version: semver::Version::parse(env!("CARGO_PKG_VERSION")).unwrap(),
            evidence: Vec::new(),
            controls: Vec::new(),
            limits: SemanticModelRuntimeLimits::default(),
        };
        let cancellation = CancellationToken::new();
        let ctx = DependencyPackWorkspaceContext {
            catalog: &catalog,
            persistence: None,
            activation: &activation,
            limits: DependencyPackLimits::default(),
            cancellation: &cancellation,
        };

        let sub_calls = || {
            std::fs::read_to_string(&list_log)
                .unwrap_or_default()
                .lines()
                .filter(|line| line.ends_with("/sub"))
                .count()
        };

        let _ = analyzer.activate_dependency_packs(&config, &[DependencyPackEcosystem::Go], ctx);
        let sub_after_first = sub_calls();

        // Unchanged GOMODCACHE -> Tier 1 hit, no sibling re-list.
        let _ = analyzer.activate_dependency_packs(&config, &[DependencyPackEcosystem::Go], ctx);
        assert_eq!(
            sub_calls(),
            sub_after_first,
            "unchanged GOMODCACHE must reuse sibling domain without re-running go list"
        );

        // Edit GOMODCACHE file -> must re-list sibling domain instead of reusing stale context.
        std::fs::write(&dep_go, "package dep\nfunc Value() int { return 2 }\n").unwrap();
        let _ = analyzer.activate_dependency_packs(&config, &[DependencyPackEcosystem::Go], ctx);
        let sub_after_edit = sub_calls();
        assert_eq!(
            sub_after_edit,
            sub_after_first + 1,
            "edit to GOMODCACHE file must re-run go list on sibling domain"
        );

        // Fresh WorkspaceAnalyzer against the same persisted SQLite store has empty
        // reconciled_context_receipts, so it must re-verify the sibling domain via go list
        // rather than blindly certifying persisted SQLite rows against current disk state.
        let fresh_store_context =
            brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::store_context_from_shared_store(
                project.as_ref(),
                store.clone(),
                false,
            );
        let fresh_analyzer = WorkspaceAnalyzer::build_with_store_context_for_test(
            Arc::clone(&project),
            config.clone(),
            fresh_store_context,
        )
        .expect("fresh workspace with persistent store");
        let _ =
            fresh_analyzer.activate_dependency_packs(&config, &[DependencyPackEcosystem::Go], ctx);
        assert!(
            sub_calls() > sub_after_edit,
            "fresh analyzer against persisted SQLite store must re-verify sibling domain via go list"
        );
    }

    #[cfg(unix)]
    #[test]
    fn go_receipts_missing_gomodcache_sibling_reconciles_on_source_change_when_module_appears() {
        use crate::analyzer::go::dependency_packs::{
            GoReconciliationTrigger, reconcile_selected_go_domains,
        };
        use brokk_bifrost_analysis::analyzer::workspace::WorkspaceAnalyzer;
        use brokk_bifrost_core::analyzer::config::AnalyzerConfig;
        use std::sync::Arc;

        let temp = tempfile::tempdir().unwrap();
        let goroot = make_fake_goroot(temp.path(), "go1.23.1");
        let gomodcache = temp.path().join("gomodcache");
        std::fs::create_dir_all(&gomodcache).unwrap();
        let mod_dir = gomodcache.join("example.org").join("dep@v1.0.0");

        let workspace = temp.path().join("workspace");
        let sub_dir = workspace.join("sub");
        std::fs::create_dir_all(&sub_dir).unwrap();
        std::fs::write(
            workspace.join("go.mod"),
            "module example.com/root\n\ngo 1.23\n",
        )
        .unwrap();
        std::fs::write(workspace.join("main.go"), "package main\nfunc main() {}\n").unwrap();
        std::fs::write(
            sub_dir.join("go.mod"),
            "module example.com/sub\n\ngo 1.23\n\nrequire example.org/dep v1.0.0\n",
        )
        .unwrap();
        std::fs::write(sub_dir.join("sub.go"), "package sub\nfunc S() {}\n").unwrap();

        let list_log = temp.path().join("list_calls.log");
        let wrapper = temp.path().join("go-missing-mod-wrapper");
        write_executable_script(
            &wrapper,
            &format!(
                "#!/bin/sh\nif [ \"$1\" = \"env\" ]; then\n  printf '{{\"GOVERSION\":\"go1.23.1\",\"GOROOT\":\"{}\",\"GOPATH\":\"{}\",\"GOMODCACHE\":\"{}\",\"GOOS\":\"linux\",\"GOARCH\":\"amd64\",\"GOWORK\":\"off\"}}'\n  exit 0\nfi\nprintf '%s\\n' \"$PWD\" >> \"{}\"\ncase \"$PWD\" in\n  */sub)\n    if [ ! -d \"{}\" ]; then\n      echo 'go: module lookup disabled by GOPROXY=off' >&2\n      exit 1\n    fi\n    printf '{{\"ImportPath\":\"example.com/sub\",\"Name\":\"sub\",\"Dir\":\"{}\",\"Module\":{{\"Path\":\"example.com/sub\",\"Main\":true,\"Dir\":\"{}\",\"GoMod\":\"{}\"}},\"GoFiles\":[\"sub.go\"]}}'\n    printf '{{\"ImportPath\":\"example.org/dep\",\"Name\":\"dep\",\"Dir\":\"{}\",\"Module\":{{\"Path\":\"example.org/dep\",\"Version\":\"v1.0.0\",\"Dir\":\"{}\",\"GoMod\":\"{}\"}},\"GoFiles\":[\"dep.go\"]}}'\n    ;;\n  *)\n    printf '{{\"ImportPath\":\"example.com/root\",\"Name\":\"main\",\"Dir\":\"{}\",\"Module\":{{\"Path\":\"example.com/root\",\"Main\":true,\"Dir\":\"{}\",\"GoMod\":\"{}\"}},\"GoFiles\":[\"main.go\"]}}'\n    ;;\nesac\n",
                goroot.display(),
                temp.path().display(),
                gomodcache.display(),
                list_log.display(),
                mod_dir.display(),
                sub_dir.display(),
                sub_dir.display(),
                sub_dir.join("go.mod").display(),
                mod_dir.display(),
                mod_dir.display(),
                mod_dir.join("go.mod").display(),
                workspace.display(),
                workspace.display(),
                workspace.join("go.mod").display(),
            ),
        );

        let mut config = AnalyzerConfig::default();
        config.go.dependency_discovery.go_executable = Some(wrapper);
        config.go.dependency_discovery.mode = GoDependencyDiscoveryMode::CuratedPackEvidence;

        let project = Arc::new(TestProject::new(&workspace, Language::Go));
        let analyzer = WorkspaceAnalyzer::build_ephemeral_footgun(project, config.clone())
            .expect("ephemeral workspace");
        let cancellation = CancellationToken::new();

        let sub_calls = || {
            std::fs::read_to_string(&list_log)
                .unwrap_or_default()
                .lines()
                .filter(|line| line.ends_with("/sub"))
                .count()
        };

        let sub_after_init = sub_calls();
        assert!(sub_after_init >= 1, "initial build must attempt sub domain");

        // While module is still absent, SourceChange reconciliation verifies the
        // cached absence receipts and reuses the incomplete sibling context.
        let _ = reconcile_selected_go_domains(
            &analyzer,
            &config,
            &DependencyPackLimits::default(),
            &cancellation,
            GoReconciliationTrigger::SourceChange,
        )
        .unwrap();
        assert_eq!(
            sub_calls(),
            sub_after_init,
            "unchanged absent GOMODCACHE should reuse verified incomplete sibling on SourceChange"
        );

        // Once the missing module appears in GOMODCACHE, the absence receipt
        // invalidates even though the persisted context had zero external provider rows.
        std::fs::create_dir_all(&mod_dir).unwrap();
        std::fs::write(
            mod_dir.join("go.mod"),
            "module example.org/dep\n\ngo 1.23\n",
        )
        .unwrap();
        std::fs::write(mod_dir.join("dep.go"), "package dep\nfunc D() {}\n").unwrap();

        let _ = reconcile_selected_go_domains(
            &analyzer,
            &config,
            &DependencyPackLimits::default(),
            &cancellation,
            GoReconciliationTrigger::SourceChange,
        )
        .unwrap();
        assert_eq!(
            sub_calls(),
            sub_after_init + 1,
            "appearing GOMODCACHE module must invalidate incomplete sibling on SourceChange"
        );
    }

    #[cfg(unix)]
    #[test]
    fn go_receipts_shim_in_place_list_edit_invalidates() {
        let temp = tempfile::tempdir().unwrap();
        let goroot = make_fake_goroot(temp.path(), "go1.23.1");
        let gomodcache = temp.path().join("gomodcache");
        std::fs::create_dir_all(&gomodcache).unwrap();
        let workspace = temp.path().join("workspace");
        std::fs::create_dir_all(&workspace).unwrap();
        std::fs::write(
            workspace.join("go.mod"),
            "module example.com/app\n\ngo 1.23\n",
        )
        .unwrap();
        std::fs::write(workspace.join("main.go"), "package main\nfunc main() {}\n").unwrap();

        let wrapper = temp.path().join("go-wrapper");
        let make_script = |list_pkg_name: &str| {
            format!(
                "#!/bin/sh\nif [ \"$1\" = \"env\" ]; then\n  printf '{{\"GOVERSION\":\"go1.23.1\",\"GOROOT\":\"{}\",\"GOPATH\":\"{}\",\"GOMODCACHE\":\"{}\",\"GOOS\":\"linux\",\"GOARCH\":\"amd64\",\"GOWORK\":\"off\"}}'\nelse\n  printf '{{\"ImportPath\":\"example.com/app\",\"Name\":\"{}\",\"Dir\":\"{}\",\"Module\":{{\"Path\":\"example.com/app\",\"Main\":true,\"Dir\":\"{}\",\"GoMod\":\"{}\"}},\"GoFiles\":[\"main.go\"]}}'\nfi\n",
                goroot.display(),
                temp.path().display(),
                gomodcache.display(),
                list_pkg_name,
                workspace.display(),
                workspace.display(),
                workspace.join("go.mod").display(),
            )
        };
        write_executable_script(&wrapper, &make_script("main"));

        let project = TestProject::new(&workspace, Language::Go);
        let mut config = GoAnalyzerConfig::default();
        config.dependency_discovery.go_executable = Some(wrapper.clone());
        config.dependency_discovery.mode = GoDependencyDiscoveryMode::CuratedPackEvidence;

        let (_, reads) = capture_external_discovery_reads(|| {
            discover_go_packages(&config, &project, &DependencyPackLimits::default(), None)
        });
        assert!(
            reads.complete,
            "wrapper discovery should produce verifiable receipts"
        );
        assert!(
            reads.keys.iter().all(ExternalDiscoveryRead::still_matches),
            "unchanged wrapper must match"
        );

        // Edit only the wrapper's `go list` branch while keeping `go env -json` identical.
        write_executable_script(&wrapper, &make_script("other"));
        assert!(
            !reads.keys.iter().all(ExternalDiscoveryRead::still_matches),
            "editing the wrapper script in place must invalidate even when go env -json is unchanged"
        );
    }

    #[cfg(unix)]
    #[test]
    fn go_receipts_unresolved_e_package_is_complete_and_invalidates_when_module_appears() {
        let temp = tempfile::tempdir().unwrap();
        let goroot = make_fake_goroot(temp.path(), "go1.23.1");
        let gomodcache = temp.path().join("gomodcache");
        std::fs::create_dir_all(&gomodcache).unwrap();
        let mod_dir = gomodcache.join("example.org").join("dep@v1.0.0");

        let workspace = temp.path().join("workspace");
        std::fs::create_dir_all(&workspace).unwrap();
        std::fs::write(
            workspace.join("go.mod"),
            "module example.com/app\n\ngo 1.23\n\nrequire example.org/dep v1.0.0\n",
        )
        .unwrap();
        std::fs::write(workspace.join("main.go"), "package main\nfunc main() {}\n").unwrap();

        let wrapper = temp.path().join("go-unresolved-e-wrapper");
        write_executable_script(
            &wrapper,
            &format!(
                "#!/bin/sh\nif [ \"$1\" = \"env\" ]; then\n  printf '{{\"GOVERSION\":\"go1.23.1\",\"GOROOT\":\"{}\",\"GOPATH\":\"{}\",\"GOMODCACHE\":\"{}\",\"GOOS\":\"linux\",\"GOARCH\":\"amd64\",\"GOWORK\":\"off\"}}'\nelse\n  printf '{{\"ImportPath\":\"example.com/app\",\"Name\":\"main\",\"Dir\":\"{}\",\"Module\":{{\"Path\":\"example.com/app\",\"Main\":true,\"Dir\":\"{}\",\"GoMod\":\"{}\"}},\"GoFiles\":[\"main.go\"],\"Imports\":[\"example.org/dep\"]}}'\n  printf '{{\"ImportPath\":\"example.org/dep\",\"Incomplete\":true,\"Error\":{{\"Err\":\"cannot find module providing package example.org/dep: import lookup disabled by -mod=readonly\"}}}}'\nfi\n",
                goroot.display(),
                temp.path().display(),
                gomodcache.display(),
                workspace.display(),
                workspace.display(),
                workspace.join("go.mod").display(),
            ),
        );

        let project = TestProject::new(&workspace, Language::Go);
        let mut config = GoAnalyzerConfig::default();
        config.dependency_discovery.go_executable = Some(wrapper);
        config.dependency_discovery.mode = GoDependencyDiscoveryMode::CuratedPackEvidence;

        let (_, reads) = capture_external_discovery_reads(|| {
            discover_go_packages(&config, &project, &DependencyPackLimits::default(), None)
        });
        assert!(
            reads.complete,
            "unresolved -e placeholder package must be certified via incomplete list receipts"
        );
        assert!(reads.keys.iter().all(ExternalDiscoveryRead::still_matches));

        std::fs::create_dir_all(&mod_dir).unwrap();
        std::fs::write(
            mod_dir.join("go.mod"),
            "module example.org/dep\n\ngo 1.23\n",
        )
        .unwrap();
        assert!(
            !reads.keys.iter().all(ExternalDiscoveryRead::still_matches),
            "appearing GOMODCACHE module must invalidate unresolved -e receipts"
        );
    }

    #[cfg(unix)]
    #[test]
    fn go_receipts_legacy_gopath_src_package_still_fails_closed() {
        let temp = tempfile::tempdir().unwrap();
        let goroot = make_fake_goroot(temp.path(), "go1.23.1");
        let gopath_pkg = temp.path().join("src").join("legacy.org").join("pkg");
        std::fs::create_dir_all(&gopath_pkg).unwrap();
        std::fs::write(gopath_pkg.join("legacy.go"), "package pkg\n").unwrap();

        let workspace = temp.path().join("workspace");
        std::fs::create_dir_all(&workspace).unwrap();
        std::fs::write(
            workspace.join("go.mod"),
            "module example.com/app\n\ngo 1.23\n",
        )
        .unwrap();
        std::fs::write(workspace.join("main.go"), "package main\nfunc main() {}\n").unwrap();

        let wrapper = temp.path().join("go-legacy-gopath-wrapper");
        write_executable_script(
            &wrapper,
            &format!(
                "#!/bin/sh\nif [ \"$1\" = \"env\" ]; then\n  printf '{{\"GOVERSION\":\"go1.23.1\",\"GOROOT\":\"{}\",\"GOPATH\":\"{}\",\"GOMODCACHE\":\"{}\",\"GOOS\":\"linux\",\"GOARCH\":\"amd64\",\"GOWORK\":\"off\"}}'\nelse\n  printf '{{\"ImportPath\":\"legacy.org/pkg\",\"Name\":\"pkg\",\"Dir\":\"{}\",\"GoFiles\":[\"legacy.go\"]}}'\nfi\n",
                goroot.display(),
                temp.path().display(),
                temp.path().join("gomodcache").display(),
                gopath_pkg.display(),
            ),
        );

        let project = TestProject::new(&workspace, Language::Go);
        let mut config = GoAnalyzerConfig::default();
        config.dependency_discovery.go_executable = Some(wrapper);
        config.dependency_discovery.mode = GoDependencyDiscoveryMode::CuratedPackEvidence;

        let (_, reads) = capture_external_discovery_reads(|| {
            discover_go_packages(&config, &project, &DependencyPackLimits::default(), None)
        });
        assert!(
            !reads.complete,
            "on-disk legacy GOPATH/src package without module metadata must fail closed"
        );
    }

    #[cfg(unix)]
    #[test]
    fn go_receipts_failed_go_mod_malformed_is_complete_while_unsupported_fails_closed() {
        let temp = tempfile::tempdir().unwrap();
        let goroot = make_fake_goroot(temp.path(), "go1.23.1");
        let gomodcache = temp.path().join("gomodcache");
        std::fs::create_dir_all(&gomodcache).unwrap();

        let wrapper = temp.path().join("go-fail-list-wrapper");
        write_executable_script(
            &wrapper,
            &format!(
                "#!/bin/sh\nif [ \"$1\" = \"env\" ]; then\n  printf '{{\"GOVERSION\":\"go1.23.1\",\"GOROOT\":\"{}\",\"GOPATH\":\"{}\",\"GOMODCACHE\":\"{}\",\"GOOS\":\"linux\",\"GOARCH\":\"amd64\",\"GOWORK\":\"off\"}}'\n  exit 0\nfi\necho 'go: errors parsing go.mod' >&2\nexit 1\n",
                goroot.display(),
                temp.path().display(),
                gomodcache.display(),
            ),
        );

        let run_case = |go_mod_body: &str, name: &str| {
            let ws = temp.path().join(name);
            std::fs::create_dir_all(&ws).unwrap();
            std::fs::write(ws.join("go.mod"), go_mod_body).unwrap();
            std::fs::write(ws.join("main.go"), "package main\nfunc main() {}\n").unwrap();
            let project = TestProject::new(&ws, Language::Go);
            let mut config = GoAnalyzerConfig::default();
            config.dependency_discovery.go_executable = Some(wrapper.clone());
            config.dependency_discovery.mode = GoDependencyDiscoveryMode::CuratedPackEvidence;
            let (_, reads) = capture_external_discovery_reads(|| {
                discover_go_packages(&config, &project, &DependencyPackLimits::default(), None)
            });
            reads.complete
        };

        assert!(
            run_case("module example.com/app\ninvalid_directive\n", "malformed"),
            "failed go.mod with Malformed-only issue must be complete"
        );
        assert!(
            !run_case("module example.com/app\nretract v1.0.0\n", "unsupported"),
            "failed go.mod with Unsupported issue must fail closed"
        );
    }

    #[cfg(unix)]
    #[test]
    fn go_receipts_reconciliation_cache_reuses_unchanged_and_rereads_changed_file() {
        let temp = tempfile::tempdir().unwrap();
        let file_path = temp.path().join("stdlib.go");
        std::fs::write(&file_path, b"package fmt\n").unwrap();
        // Set mtime in the past so FileIdentity is non-racy and cacheable.
        let past = std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_600_000_000);
        std::fs::File::options()
            .write(true)
            .open(&file_path)
            .unwrap()
            .set_modified(past)
            .unwrap();

        let cache = GoReconciliationReceiptCache::default();
        let (_, reads1) = capture_external_discovery_reads(|| {
            let mut count = 0usize;
            assert!(record_external_file_receipt(&file_path, &mut count, Some(&cache)).is_some());
            assert!(record_external_file_receipt(&file_path, &mut count, Some(&cache)).is_some());
            assert_eq!(count, 2);
            declare_external_discovery_reads_complete();
        });
        assert!(reads1.complete);
        assert_eq!(
            reads1.keys.len(),
            1,
            "duplicate file receipts must be deduplicated in reads.keys"
        );

        // Mutate the file and advance mtime: cache must re-read and produce a new digest.
        std::fs::write(&file_path, b"package fmt\n// changed\n").unwrap();
        let later = std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_600_000_100);
        std::fs::File::options()
            .write(true)
            .open(&file_path)
            .unwrap()
            .set_modified(later)
            .unwrap();

        let (_, reads2) = capture_external_discovery_reads(|| {
            let mut count = 0usize;
            assert!(record_external_file_receipt(&file_path, &mut count, Some(&cache)).is_some());
            declare_external_discovery_reads_complete();
        });
        assert!(reads2.complete);
        assert_eq!(reads2.keys.len(), 1);
        assert_ne!(
            reads1.keys[0], reads2.keys[0],
            "changed FileIdentity must bypass cache and re-read file"
        );
    }

    #[cfg(unix)]
    #[test]
    fn go_receipts_m1_reconcile_env_failed_fails_closed_and_absent_is_complete() {
        use crate::analyzer::go::dependency_packs::{
            GoReconciliationTrigger, reconcile_selected_go_domains,
        };
        use brokk_bifrost_analysis::analyzer::workspace::WorkspaceAnalyzer;
        use brokk_bifrost_core::analyzer::config::AnalyzerConfig;
        use std::sync::Arc;

        let temp = tempfile::tempdir().unwrap();
        let workspace = temp.path().join("workspace");
        std::fs::create_dir_all(&workspace).unwrap();
        std::fs::write(
            workspace.join("go.mod"),
            "module example.com/app\n\ngo 1.23\n",
        )
        .unwrap();
        std::fs::write(workspace.join("main.go"), "package main\nfunc main() {}\n").unwrap();

        // Case 1: failing go wrapper (`go.env_failed`) must remain fail-closed.
        let failing_wrapper = temp.path().join("go-fail-env");
        write_executable_script(
            &failing_wrapper,
            "#!/bin/sh\necho 'untrusted mise' >&2\nexit 1\n",
        );
        let mut fail_config = AnalyzerConfig::default();
        fail_config.go.dependency_discovery.go_executable = Some(failing_wrapper);
        fail_config.go.dependency_discovery.mode = GoDependencyDiscoveryMode::CuratedPackEvidence;

        let project = Arc::new(TestProject::new(&workspace, Language::Go));
        let analyzer = WorkspaceAnalyzer::build_ephemeral_footgun(project, fail_config.clone())
            .expect("ephemeral workspace");
        let cancellation = CancellationToken::new();
        let (outcome, reads) = capture_external_discovery_reads(|| {
            reconcile_selected_go_domains(
                &analyzer,
                &fail_config,
                &DependencyPackLimits::default(),
                &cancellation,
                GoReconciliationTrigger::DependencyActivation,
            )
            .unwrap()
        });
        assert!(
            outcome
                .diagnostics
                .iter()
                .any(|d| d.code == "go.env_failed"),
            "failing wrapper must report go.env_failed"
        );
        assert!(
            !reads.complete,
            "go.env_failed must remain fail-closed (reads.complete == false)"
        );

        // Case 2: absent go executable (`go.tool_not_installed`) must be complete.
        let absent_go = temp.path().join("no-such-go-binary");
        let mut absent_config = AnalyzerConfig::default();
        absent_config.go.dependency_discovery.go_executable = Some(absent_go);
        absent_config.go.dependency_discovery.mode = GoDependencyDiscoveryMode::CuratedPackEvidence;

        let project2 = Arc::new(TestProject::new(&workspace, Language::Go));
        let analyzer2 = WorkspaceAnalyzer::build_ephemeral_footgun(project2, absent_config.clone())
            .expect("ephemeral workspace");
        let (outcome2, reads2) = capture_external_discovery_reads(|| {
            reconcile_selected_go_domains(
                &analyzer2,
                &absent_config,
                &DependencyPackLimits::default(),
                &cancellation,
                GoReconciliationTrigger::DependencyActivation,
            )
            .unwrap()
        });
        assert!(
            outcome2
                .diagnostics
                .iter()
                .any(|d| d.code == "go.tool_not_installed"),
            "absent go must report go.tool_not_installed"
        );
        assert!(
            reads2.complete,
            "absent go tool must produce complete receipts (reads.complete == true)"
        );
    }

    #[cfg(unix)]
    #[test]
    #[hardwon(
        "#15363: a raw symlinked TMPDIR root made every go list workspace path look external"
    )]
    fn go_receipts_real_go_fixture_shapes_are_complete() {
        if !brokk_bifrost_core::analyzer::project::rerun_test_with_symlinked_tempdir(
            "analyzer::go::dependency_discovery::tests::go_receipts_real_go_fixture_shapes_are_complete",
            "BIFROST_ISSUE_15363_GO_RECEIPTS_CHILD",
        ) {
            return;
        }
        let go_exe = PathBuf::from("go");
        let go_available = std::process::Command::new(&go_exe)
            .arg("version")
            .output()
            .is_ok_and(|out| out.status.success());
        if !go_available {
            return;
        }

        let temp = tempfile::tempdir().unwrap();
        // Production project roots are canonical, while tempfile keeps the raw
        // TMPDIR spelling. macOS temp roots live under /var -> /private/var,
        // and `go list` reports the canonical spelling, so a raw fixture root
        // would make every workspace path look external.
        let temp_root = temp.path().canonicalize().unwrap();
        let run_fixture = |name: &str, setup: &dyn Fn(&Path)| {
            let ws = temp_root.join(name);
            std::fs::create_dir_all(&ws).unwrap();
            setup(&ws);
            let project = TestProject::new(&ws, Language::Go);
            let mut config = GoAnalyzerConfig::default();
            config.dependency_discovery.go_executable = Some(go_exe.clone());
            config.dependency_discovery.mode = GoDependencyDiscoveryMode::CuratedPackEvidence;
            let (outcome, reads) = capture_external_discovery_reads(|| {
                discover_go_packages(&config, &project, &DependencyPackLimits::default(), None)
            });
            assert!(
                reads.complete,
                "fixture shape `{name}` must have reads.complete == true (got keys={}, refusals={:?}, diagnostics={:?})",
                reads.keys.len(),
                reads
                    .keys
                    .iter()
                    .filter(|read| matches!(read, ExternalDiscoveryRead::Unverifiable(_)))
                    .collect::<Vec<_>>(),
                outcome.semantic_packs.diagnostics
            );
            assert!(
                reads.keys.iter().all(ExternalDiscoveryRead::still_matches),
                "fixture shape `{name}` receipts must still_matches()"
            );
            assert!(
                !outcome.semantic_packs.has_unrecorded_diagnostics(),
                "fixture shape `{name}` must not have unrecorded diagnostics: {:?}",
                outcome.semantic_packs.diagnostics
            );
        };

        // 1. positive-dial: module importing an uncached external package
        run_fixture("positive-dial", &|ws| {
            std::fs::write(
                ws.join("go.mod"),
                "module example.com/dial\n\ngo 1.23\n\nrequire example.invalid/missing v0.1.0\n",
            )
            .unwrap();
            std::fs::write(
                ws.join("main.go"),
                "package main\nimport _ \"example.invalid/missing\"\nfunc main() {}\n",
            )
            .unwrap();
        });

        // 2. vendored-model-only: vendor/modules.txt without vendored source dir (unresolved -e)
        run_fixture("vendored-model-only", &|ws| {
            std::fs::write(
                ws.join("go.mod"),
                "module example.com/vendored\n\ngo 1.23\n\nrequire example.org/v v1.0.0\n",
            )
            .unwrap();
            std::fs::create_dir_all(ws.join("vendor")).unwrap();
            std::fs::write(
                ws.join("vendor").join("modules.txt"),
                "# example.org/v v1.0.0\n## explicit; go 1.23\nexample.org/v\n",
            )
            .unwrap();
            std::fs::write(
                ws.join("main.go"),
                "package main\nimport _ \"example.org/v\"\nfunc main() {}\n",
            )
            .unwrap();
        });

        // 3. stale-vendor: inconsistent vendor/modules.txt
        run_fixture("stale-vendor", &|ws| {
            std::fs::write(
                ws.join("go.mod"),
                "module example.com/stale\n\ngo 1.23\n\nrequire example.org/v v1.2.0\n",
            )
            .unwrap();
            let vdir = ws.join("vendor").join("example.org").join("v");
            std::fs::create_dir_all(&vdir).unwrap();
            std::fs::write(
                ws.join("vendor").join("modules.txt"),
                "# example.org/v v1.0.0\n## explicit; go 1.23\nexample.org/v\n",
            )
            .unwrap();
            std::fs::write(vdir.join("v.go"), "package v\n").unwrap();
            std::fs::write(ws.join("main.go"), "package main\nfunc main() {}\n").unwrap();
        });

        // 4. files-only/workspace: go.work with submodules (unresolved ./... at workspace root)
        run_fixture("files-only-workspace", &|ws| {
            std::fs::write(
                ws.join("go.work"),
                "go 1.23\n\nuse (\n\t./app\n\t./tool\n)\n",
            )
            .unwrap();
            std::fs::create_dir_all(ws.join("app")).unwrap();
            std::fs::write(
                ws.join("app").join("go.mod"),
                "module example.com/app\n\ngo 1.23\n",
            )
            .unwrap();
            std::fs::write(
                ws.join("app").join("main.go"),
                "package main\nfunc main() {}\n",
            )
            .unwrap();
            std::fs::create_dir_all(ws.join("tool")).unwrap();
            std::fs::write(
                ws.join("tool").join("go.mod"),
                "module example.com/tool\n\ngo 1.23\n",
            )
            .unwrap();
            std::fs::write(
                ws.join("tool").join("main.go"),
                "package main\nfunc main() {}\n",
            )
            .unwrap();
        });

        // 5. go-graph-admission/vendor: vendored module with local packages
        run_fixture("go-graph-admission-vendor", &|ws| {
            std::fs::write(ws.join("go.mod"), "module example.com/graph\n\ngo 1.23\n").unwrap();
            std::fs::create_dir_all(ws.join("vendor")).unwrap();
            std::fs::write(ws.join("vendor").join("modules.txt"), "").unwrap();
            std::fs::write(ws.join("main.go"), "package main\nfunc main() {}\n").unwrap();
        });

        // 6. failed-domain/broken: go.mod with bare 0-arg invalid_directive
        run_fixture("failed-domain-broken", &|ws| {
            std::fs::write(
                ws.join("go.mod"),
                "module example.com/broken\n\ninvalid_directive\n",
            )
            .unwrap();
            std::fs::write(ws.join("main.go"), "package main\nfunc main() {}\n").unwrap();
        });

        // 7. with-test-file: triggers real `go list -test` synthesized `_testmain.go` in GOCACHE
        run_fixture("with-test-file", &|ws| {
            std::fs::write(
                ws.join("go.mod"),
                "module example.com/withtest\n\ngo 1.23\n",
            )
            .unwrap();
            std::fs::write(
                ws.join("app.go"),
                "package withtest\nfunc Add(a, b int) int { return a + b }\n",
            )
            .unwrap();
            std::fs::write(
                ws.join("app_test.go"),
                "package withtest\nimport \"testing\"\nfunc TestAdd(t *testing.T) { if Add(1, 2) != 3 { t.Fatal(\"bad\") } }\n",
            )
            .unwrap();
        });
    }

    #[cfg(unix)]
    #[test]
    fn go_receipts_delta4_synthesized_test_main_in_gocache_is_complete_and_non_gocache_fails_closed()
     {
        let temp = tempfile::tempdir().unwrap();
        let goroot = make_fake_goroot(temp.path(), "go1.23.1");
        let gocache = temp.path().join("gocache");
        std::fs::create_dir_all(&gocache).unwrap();
        let testmain = gocache.join("_testmain.go");
        std::fs::write(&testmain, "package main\nfunc main() {}\n").unwrap();

        let outside = temp.path().join("outside");
        std::fs::create_dir_all(&outside).unwrap();
        let outside_file = outside.join("leaked.go");
        std::fs::write(&outside_file, "package main\nfunc main() {}\n").unwrap();

        let workspace = temp.path().join("workspace");
        std::fs::create_dir_all(&workspace).unwrap();
        std::fs::write(
            workspace.join("go.mod"),
            "module example.com/app\n\ngo 1.23\n",
        )
        .unwrap();
        std::fs::write(workspace.join("app.go"), "package app\n").unwrap();

        let run_case = |label: &str, import_path: &str, pkg_name: &str, go_file: &Path| {
            let wrapper = temp.path().join(format!("go-delta4-{label}"));
            write_executable_script(
                &wrapper,
                &format!(
                    "#!/bin/sh\nif [ \"$1\" = \"env\" ]; then\n  printf '{{\"GOVERSION\":\"go1.23.1\",\"GOROOT\":\"{}\",\"GOPATH\":\"{}\",\"GOMODCACHE\":\"{}\",\"GOCACHE\":\"{}\",\"GOOS\":\"linux\",\"GOARCH\":\"amd64\",\"GOWORK\":\"off\"}}'\nelse\n  printf '{{\"ImportPath\":\"{}\",\"Name\":\"{}\",\"Dir\":\"{}\",\"Module\":{{\"Path\":\"example.com/app\",\"Main\":true,\"Dir\":\"{}\",\"GoMod\":\"{}\"}},\"GoFiles\":[\"{}\"]}}'\nfi\n",
                    goroot.display(),
                    temp.path().display(),
                    temp.path().join("gomodcache").display(),
                    gocache.display(),
                    import_path,
                    pkg_name,
                    workspace.display(),
                    workspace.display(),
                    workspace.join("go.mod").display(),
                    go_file.display(),
                ),
            );
            let project = TestProject::new(&workspace, Language::Go);
            let mut config = GoAnalyzerConfig::default();
            config.dependency_discovery.go_executable = Some(wrapper);
            config.dependency_discovery.mode = GoDependencyDiscoveryMode::CuratedPackEvidence;
            capture_external_discovery_reads(|| {
                discover_go_packages(&config, &project, &DependencyPackLimits::default(), None)
            })
        };

        // 1. Synthesized *.test main package with _testmain.go inside GOCACHE -> complete
        let (outcome, reads) = run_case("synth-gocache", "example.com/app.test", "main", &testmain);
        assert!(
            reads.complete,
            "synthesized *.test main with _testmain.go in GOCACHE must be complete"
        );
        assert!(reads.keys.iter().all(ExternalDiscoveryRead::still_matches));
        assert!(!outcome.semantic_packs.has_unrecorded_diagnostics());

        // 2. Synthesized *.test main package with non-GOCACHE absolute file -> fail closed
        let (_, reads_outside) = run_case(
            "synth-outside",
            "example.com/app.test",
            "main",
            &outside_file,
        );
        assert!(
            !reads_outside.complete,
            "non-GOCACHE absolute file in *.test main must still fail closed"
        );

        // 3. Non-.test package with a GOCACHE file -> fail closed
        let (_, reads_nontest) = run_case("nontest-gocache", "example.com/app", "app", &testmain);
        assert!(
            !reads_nontest.complete,
            "non-.test package with a GOCACHE file must still fail closed"
        );
    }

    #[cfg(unix)]
    #[test]
    fn go_receipts_delta5_diagnostic_basis_matches_receipt_certification() {
        use brokk_bifrost_analysis::analyzer::semantic_model::DiagnosticBasis;

        let temp = tempfile::tempdir().unwrap();
        let goroot = make_fake_goroot(temp.path(), "go1.23.1");

        let run_list_failed = |go_mod_contents: &str, name: &str| {
            let ws = temp.path().join(name);
            std::fs::create_dir_all(&ws).unwrap();
            std::fs::write(ws.join("go.mod"), go_mod_contents).unwrap();
            std::fs::write(ws.join("main.go"), "package main\nfunc main() {}\n").unwrap();
            let wrapper = temp.path().join(format!("go-delta5-{name}"));
            write_executable_script(
                &wrapper,
                &format!(
                    "#!/bin/sh\nif [ \"$1\" = \"env\" ]; then\n  printf '{{\"GOVERSION\":\"go1.23.1\",\"GOROOT\":\"{}\",\"GOPATH\":\"{}\",\"GOMODCACHE\":\"{}\",\"GOOS\":\"linux\",\"GOARCH\":\"amd64\",\"GOWORK\":\"off\"}}'\nelse\n  echo 'go: errors parsing go.mod' >&2\n  exit 1\nfi\n",
                    goroot.display(),
                    temp.path().display(),
                    temp.path().join("gomodcache").display(),
                ),
            );
            let project = TestProject::new(&ws, Language::Go);
            let mut config = GoAnalyzerConfig::default();
            config.dependency_discovery.go_executable = Some(wrapper);
            config.dependency_discovery.mode = GoDependencyDiscoveryMode::CuratedPackEvidence;
            capture_external_discovery_reads(|| {
                discover_go_packages(&config, &project, &DependencyPackLimits::default(), None)
            })
        };

        // 1. Malformed go.mod -> go.list_failed has DiagnosticBasis::RecordedReads
        let (malformed_outcome, malformed_reads) =
            run_list_failed("module example.com/app\ninvalid_directive\n", "malformed");
        assert!(malformed_reads.complete);
        assert!(
            !malformed_outcome
                .semantic_packs
                .has_unrecorded_diagnostics()
        );
        let malformed_diag = malformed_outcome
            .semantic_packs
            .diagnostics
            .iter()
            .find(|d| d.code == "go.list_failed")
            .expect("go.list_failed diagnostic");
        assert_eq!(malformed_diag.basis(), DiagnosticBasis::RecordedReads);

        // 2. Unsupported go.mod (retract v1.0.0) -> go.list_failed has DiagnosticBasis::Unrecorded
        let (unsupported_outcome, unsupported_reads) =
            run_list_failed("module example.com/app\nretract v1.0.0\n", "unsupported");
        assert!(!unsupported_reads.complete);
        assert!(
            unsupported_outcome
                .semantic_packs
                .has_unrecorded_diagnostics()
        );
        let unsupported_diag = unsupported_outcome
            .semantic_packs
            .diagnostics
            .iter()
            .find(|d| d.code == "go.list_failed")
            .expect("go.list_failed diagnostic");
        assert_eq!(unsupported_diag.basis(), DiagnosticBasis::Unrecorded);

        // 3. go.env_failed -> always DiagnosticBasis::Unrecorded
        let ws_env = temp.path().join("env-failed");
        std::fs::create_dir_all(&ws_env).unwrap();
        std::fs::write(ws_env.join("go.mod"), "module example.com/app\n\ngo 1.23\n").unwrap();
        let failing_wrapper = temp.path().join("go-delta5-env-fail");
        write_executable_script(
            &failing_wrapper,
            "#!/bin/sh\necho 'env failed' >&2\nexit 1\n",
        );
        let project_env = TestProject::new(&ws_env, Language::Go);
        let mut env_config = GoAnalyzerConfig::default();
        env_config.dependency_discovery.go_executable = Some(failing_wrapper);
        env_config.dependency_discovery.mode = GoDependencyDiscoveryMode::CuratedPackEvidence;
        let (env_outcome, env_reads) = capture_external_discovery_reads(|| {
            discover_go_packages(
                &env_config,
                &project_env,
                &DependencyPackLimits::default(),
                None,
            )
        });
        assert!(!env_reads.complete);
        assert!(env_outcome.semantic_packs.has_unrecorded_diagnostics());
        let env_diag = env_outcome
            .semantic_packs
            .diagnostics
            .iter()
            .find(|d| d.code == "go.env_failed")
            .expect("go.env_failed diagnostic");
        assert_eq!(env_diag.basis(), DiagnosticBasis::Unrecorded);
    }

    #[cfg(unix)]
    #[test]
    fn go_receipts_transient_go_list_failures_fail_closed_while_missing_module_decl_certifies() {
        use brokk_bifrost_analysis::analyzer::semantic_model::DiagnosticBasis;

        let temp = tempfile::tempdir().unwrap();
        let goroot = make_fake_goroot(temp.path(), "go1.23.1");

        // 1. Timeout on `go list` (even with a malformed go.mod!) must fail closed.
        let ws_timeout = temp.path().join("timeout");
        std::fs::create_dir_all(&ws_timeout).unwrap();
        std::fs::write(
            ws_timeout.join("go.mod"),
            "module example.com/app\ninvalid_directive\n",
        )
        .unwrap();
        let timeout_wrapper = temp.path().join("go-timeout-wrapper");
        write_executable_script(
            &timeout_wrapper,
            &format!(
                "#!/bin/sh\nif [ \"$1\" = \"env\" ]; then\n  printf '{{\"GOVERSION\":\"go1.23.1\",\"GOROOT\":\"{}\",\"GOPATH\":\"{}\",\"GOMODCACHE\":\"{}\",\"GOOS\":\"linux\",\"GOARCH\":\"amd64\",\"GOWORK\":\"off\"}}'\nelse\n  sleep 2\nfi\n",
                goroot.display(),
                temp.path().display(),
                temp.path().join("gomodcache").display(),
            ),
        );
        let project_timeout = TestProject::new(&ws_timeout, Language::Go);
        let mut timeout_config = GoAnalyzerConfig::default();
        timeout_config.dependency_discovery.go_executable = Some(timeout_wrapper);
        timeout_config.dependency_discovery.mode = GoDependencyDiscoveryMode::CuratedPackEvidence;
        timeout_config.dependency_discovery.timeout = Duration::from_millis(200);
        let (timeout_outcome, timeout_reads) = capture_external_discovery_reads(|| {
            discover_go_packages(
                &timeout_config,
                &project_timeout,
                &DependencyPackLimits::default(),
                None,
            )
        });
        assert!(
            !timeout_reads.complete,
            "timed-out go list must never be certified complete"
        );
        assert!(timeout_outcome.semantic_packs.has_unrecorded_diagnostics());
        let timeout_diag = timeout_outcome
            .semantic_packs
            .diagnostics
            .iter()
            .find(|d| d.code == "go.list_failed")
            .expect("go.list_failed diagnostic");
        assert_eq!(timeout_diag.basis(), DiagnosticBasis::Unrecorded);

        // 2. Unexplained non-zero exit on a valid non-vendored go.mod with no external targets
        // must fail closed (recorded files do not explain the failure).
        let ws_unexplained = temp.path().join("unexplained");
        std::fs::create_dir_all(&ws_unexplained).unwrap();
        std::fs::write(
            ws_unexplained.join("go.mod"),
            "module example.com/app\n\ngo 1.23\n",
        )
        .unwrap();
        std::fs::write(
            ws_unexplained.join("main.go"),
            "package main\nfunc main() {}\n",
        )
        .unwrap();
        let fail_wrapper = temp.path().join("go-unexplained-fail");
        write_executable_script(
            &fail_wrapper,
            &format!(
                "#!/bin/sh\nif [ \"$1\" = \"env\" ]; then\n  printf '{{\"GOVERSION\":\"go1.23.1\",\"GOROOT\":\"{}\",\"GOPATH\":\"{}\",\"GOMODCACHE\":\"{}\",\"GOOS\":\"linux\",\"GOARCH\":\"amd64\",\"GOWORK\":\"off\"}}'\nelse\n  echo 'transient gocache io error' >&2\n  exit 1\nfi\n",
                goroot.display(),
                temp.path().display(),
                temp.path().join("gomodcache").display(),
            ),
        );
        let project_unexplained = TestProject::new(&ws_unexplained, Language::Go);
        let mut unexplained_config = GoAnalyzerConfig::default();
        unexplained_config.dependency_discovery.go_executable = Some(fail_wrapper.clone());
        unexplained_config.dependency_discovery.mode =
            GoDependencyDiscoveryMode::CuratedPackEvidence;
        let (unexplained_outcome, unexplained_reads) = capture_external_discovery_reads(|| {
            discover_go_packages(
                &unexplained_config,
                &project_unexplained,
                &DependencyPackLimits::default(),
                None,
            )
        });
        assert!(
            !unexplained_reads.complete,
            "unexplained non-zero go list on a valid go.mod must fail closed"
        );
        assert!(
            unexplained_outcome
                .semantic_packs
                .has_unrecorded_diagnostics()
        );
        let unexplained_diag = unexplained_outcome
            .semantic_packs
            .diagnostics
            .iter()
            .find(|d| d.code == "go.list_failed")
            .expect("go.list_failed diagnostic");
        assert_eq!(unexplained_diag.basis(), DiagnosticBasis::Unrecorded);

        // 3. Transient `gocache io error` must ALSO fail closed even when the
        // workspace happens to have a malformed go.mod, a vendor/ directory,
        // missing external requires in GOMODCACHE, or an empty go.mod.
        for (label, go_mod_body, create_vendor) in [
            (
                "transient-malformed",
                "module example.com/app\ninvalid_directive\n",
                false,
            ),
            (
                "transient-vendored",
                "module example.com/app\n\ngo 1.23\n",
                true,
            ),
            (
                "transient-missing-modcache",
                "module example.com/app\n\ngo 1.23\n\nrequire example.invalid/missing v0.1.0\n",
                false,
            ),
            ("transient-empty-mod", "", false),
        ] {
            let ws = temp.path().join(label);
            std::fs::create_dir_all(&ws).unwrap();
            std::fs::write(ws.join("go.mod"), go_mod_body).unwrap();
            std::fs::write(ws.join("main.go"), "package main\nfunc main() {}\n").unwrap();
            if create_vendor {
                std::fs::create_dir_all(ws.join("vendor")).unwrap();
                std::fs::write(ws.join("vendor").join("modules.txt"), "").unwrap();
            }
            let project = TestProject::new(&ws, Language::Go);
            let mut config = GoAnalyzerConfig::default();
            config.dependency_discovery.go_executable = Some(fail_wrapper.clone());
            config.dependency_discovery.mode = GoDependencyDiscoveryMode::CuratedPackEvidence;
            let (outcome, reads) = capture_external_discovery_reads(|| {
                discover_go_packages(&config, &project, &DependencyPackLimits::default(), None)
            });
            assert!(
                !reads.complete,
                "transient gocache error on `{label}` must fail closed"
            );
            assert!(outcome.semantic_packs.has_unrecorded_diagnostics());
            let diag = outcome
                .semantic_packs
                .diagnostics
                .iter()
                .find(|d| d.code == "go.list_failed")
                .expect("go.list_failed diagnostic");
            assert_eq!(diag.basis(), DiagnosticBasis::Unrecorded);
        }

        // 4. Empty go.mod with matching Go stderr IS certified.
        let missing_decl_wrapper = temp.path().join("go-missing-module-decl");
        write_executable_script(
            &missing_decl_wrapper,
            &format!(
                "#!/bin/sh\nif [ \"$1\" = \"env\" ]; then\n  printf '{{\"GOVERSION\":\"go1.23.1\",\"GOROOT\":\"{}\",\"GOPATH\":\"{}\",\"GOMODCACHE\":\"{}\",\"GOOS\":\"linux\",\"GOARCH\":\"amd64\",\"GOWORK\":\"off\"}}'\nelse\n  echo 'go: error reading go.mod: missing module declaration.' >&2\n  exit 1\nfi\n",
                goroot.display(),
                temp.path().display(),
                temp.path().join("gomodcache").display(),
            ),
        );
        let ws_empty = temp.path().join("empty-mod");
        std::fs::create_dir_all(&ws_empty).unwrap();
        std::fs::write(ws_empty.join("go.mod"), "").unwrap();
        let project_empty = TestProject::new(&ws_empty, Language::Go);
        let mut empty_config = GoAnalyzerConfig::default();
        empty_config.dependency_discovery.go_executable = Some(missing_decl_wrapper);
        empty_config.dependency_discovery.mode = GoDependencyDiscoveryMode::CuratedPackEvidence;
        let (empty_outcome, empty_reads) = capture_external_discovery_reads(|| {
            discover_go_packages(
                &empty_config,
                &project_empty,
                &DependencyPackLimits::default(),
                None,
            )
        });
        assert!(
            empty_reads.complete,
            "missing module declaration in go.mod with matching Go stderr must certify"
        );
        assert!(!empty_outcome.semantic_packs.has_unrecorded_diagnostics());
        let empty_diag = empty_outcome
            .semantic_packs
            .diagnostics
            .iter()
            .find(|d| d.code == "go.list_failed")
            .expect("go.list_failed diagnostic");
        assert_eq!(empty_diag.basis(), DiagnosticBasis::RecordedReads);

        // 5. Vendored workspace with matching `inconsistent vendoring` stderr IS certified.
        let inconsistent_vendor_wrapper = temp.path().join("go-inconsistent-vendor");
        write_executable_script(
            &inconsistent_vendor_wrapper,
            &format!(
                "#!/bin/sh\nif [ \"$1\" = \"env\" ]; then\n  printf '{{\"GOVERSION\":\"go1.23.1\",\"GOROOT\":\"{}\",\"GOPATH\":\"{}\",\"GOMODCACHE\":\"{}\",\"GOOS\":\"linux\",\"GOARCH\":\"amd64\",\"GOWORK\":\"off\"}}'\nelse\n  echo 'go: inconsistent vendoring in /workspace' >&2\n  exit 1\nfi\n",
                goroot.display(),
                temp.path().display(),
                temp.path().join("gomodcache").display(),
            ),
        );
        let ws_vendor = temp.path().join("inconsistent-vendor");
        std::fs::create_dir_all(ws_vendor.join("vendor")).unwrap();
        std::fs::write(
            ws_vendor.join("go.mod"),
            "module example.com/app\n\ngo 1.23\n",
        )
        .unwrap();
        std::fs::write(ws_vendor.join("vendor").join("modules.txt"), "").unwrap();
        std::fs::write(ws_vendor.join("main.go"), "package main\nfunc main() {}\n").unwrap();
        let project_vendor = TestProject::new(&ws_vendor, Language::Go);
        let mut vendor_config = GoAnalyzerConfig::default();
        vendor_config.dependency_discovery.go_executable = Some(inconsistent_vendor_wrapper);
        vendor_config.dependency_discovery.mode = GoDependencyDiscoveryMode::CuratedPackEvidence;
        let (vendor_outcome, vendor_reads) = capture_external_discovery_reads(|| {
            discover_go_packages(
                &vendor_config,
                &project_vendor,
                &DependencyPackLimits::default(),
                None,
            )
        });
        assert!(
            vendor_reads.complete,
            "inconsistent vendoring with matching Go stderr must certify"
        );
        assert!(!vendor_outcome.semantic_packs.has_unrecorded_diagnostics());
        let vendor_diag = vendor_outcome
            .semantic_packs
            .diagnostics
            .iter()
            .find(|d| d.code == "go.list_failed")
            .expect("go.list_failed diagnostic");
        assert_eq!(vendor_diag.basis(), DiagnosticBasis::RecordedReads);
    }

    #[cfg(unix)]
    #[test]
    fn go_receipts_incomplete_package_transient_errors_fail_closed() {
        use brokk_bifrost_analysis::analyzer::semantic_model::DiagnosticBasis;

        let temp = tempfile::tempdir().unwrap();
        let goroot = make_fake_goroot(temp.path(), "go1.23.1");

        let run_pkg_json = |label: &str, pkg_json: &str| {
            let ws = temp.path().join(label);
            std::fs::create_dir_all(&ws).unwrap();
            std::fs::write(ws.join("go.mod"), "module example.com/app\n\ngo 1.23\n").unwrap();
            std::fs::write(ws.join("main.go"), "package main\nfunc main() {}\n").unwrap();
            let wrapper = temp.path().join(format!("go-incomplete-{label}"));
            let rendered_json = pkg_json
                .replace("__WS__", &ws.display().to_string())
                .replace("__GOMOD__", &ws.join("go.mod").display().to_string());
            write_executable_script(
                &wrapper,
                &format!(
                    "#!/bin/sh\nif [ \"$1\" = \"env\" ]; then\n  printf '{{\"GOVERSION\":\"go1.23.1\",\"GOROOT\":\"{}\",\"GOPATH\":\"{}\",\"GOMODCACHE\":\"{}\",\"GOOS\":\"linux\",\"GOARCH\":\"amd64\",\"GOWORK\":\"off\"}}'\nelse\n  printf '%s' '{}'\nfi\n",
                    goroot.display(),
                    temp.path().display(),
                    temp.path().join("gomodcache").display(),
                    rendered_json,
                ),
            );
            let project = TestProject::new(&ws, Language::Go);
            let mut config = GoAnalyzerConfig::default();
            config.dependency_discovery.go_executable = Some(wrapper);
            config.dependency_discovery.mode = GoDependencyDiscoveryMode::CuratedPackEvidence;
            capture_external_discovery_reads(|| {
                discover_go_packages(&config, &project, &DependencyPackLimits::default(), None)
            })
        };

        // 1. Transient filesystem error in package `Error` -> fail closed + Unrecorded.
        let (err_outcome, err_reads) = run_pkg_json(
            "pkg-err-perm",
            r#"{"ImportPath":"example.com/app","Name":"main","Dir":"__WS__","Module":{"Path":"example.com/app","Main":true,"Dir":"__WS__","GoMod":"__GOMOD__"},"GoFiles":["main.go"],"Incomplete":true,"Error":{"Err":"open __WS__/main.go: permission denied"}}"#,
        );
        assert!(
            !err_reads.complete,
            "transient permission error in go list -e Error must fail closed"
        );
        assert!(err_outcome.semantic_packs.has_unrecorded_diagnostics());
        let err_diag = err_outcome
            .semantic_packs
            .diagnostics
            .iter()
            .find(|d| d.code == "go.package_incomplete")
            .expect("go.package_incomplete diagnostic");
        assert_eq!(err_diag.basis(), DiagnosticBasis::Unrecorded);

        // 2. Transient I/O error in `DepsErrors` -> fail closed + Unrecorded.
        let (dep_outcome, dep_reads) = run_pkg_json(
            "deps-err-io",
            r#"{"ImportPath":"example.com/app","Name":"main","Dir":"__WS__","Module":{"Path":"example.com/app","Main":true,"Dir":"__WS__","GoMod":"__GOMOD__"},"GoFiles":["main.go"],"Incomplete":true,"DepsErrors":[{"Err":"read /gomodcache/dep.go: input/output error"}]}"#,
        );
        assert!(
            !dep_reads.complete,
            "transient io error in go list -e DepsErrors must fail closed"
        );
        assert!(dep_outcome.semantic_packs.has_unrecorded_diagnostics());
        let dep_diag = dep_outcome
            .semantic_packs
            .diagnostics
            .iter()
            .find(|d| d.code == "go.package_incomplete")
            .expect("go.package_incomplete diagnostic");
        assert_eq!(dep_diag.basis(), DiagnosticBasis::Unrecorded);

        // 3. `Incomplete: true` with no Error or DepsErrors -> fail closed + Unrecorded.
        let (empty_outcome, empty_reads) = run_pkg_json(
            "incomplete-no-err",
            r#"{"ImportPath":"example.com/app","Name":"main","Dir":"__WS__","Module":{"Path":"example.com/app","Main":true,"Dir":"__WS__","GoMod":"__GOMOD__"},"GoFiles":["main.go"],"Incomplete":true}"#,
        );
        assert!(
            !empty_reads.complete,
            "unexplained Incomplete:true without error message must fail closed"
        );
        assert!(empty_outcome.semantic_packs.has_unrecorded_diagnostics());
        let empty_diag = empty_outcome
            .semantic_packs
            .diagnostics
            .iter()
            .find(|d| d.code == "go.package_incomplete")
            .expect("go.package_incomplete diagnostic");
        assert_eq!(empty_diag.basis(), DiagnosticBasis::Unrecorded);

        // 4. Missing stdlib package (`is not in std`) -> fail closed + Unrecorded
        // because the absent GOROOT/src/<import> path is not recorded.
        let (std_outcome, std_reads) = run_pkg_json(
            "missing-std-pkg",
            r#"{"ImportPath":"missingstd","Incomplete":true,"Error":{"Err":"package missingstd is not in std (/goroot/src/missingstd)"}}"#,
        );
        assert!(
            !std_reads.complete,
            "untracked `is not in std` package error must fail closed"
        );
        assert!(std_outcome.semantic_packs.has_unrecorded_diagnostics());
        let std_diag = std_outcome
            .semantic_packs
            .diagnostics
            .iter()
            .find(|d| d.code == "go.package_incomplete")
            .expect("go.package_incomplete diagnostic");
        assert_eq!(std_diag.basis(), DiagnosticBasis::Unrecorded);

        // 5. `errors parsing go.mod` from a dependency/unrecorded go.mod while
        // the workspace go.mod itself is syntactically valid -> fail closed.
        let ws_dep_parse = temp.path().join("dep-gomod-parse");
        std::fs::create_dir_all(&ws_dep_parse).unwrap();
        std::fs::write(
            ws_dep_parse.join("go.mod"),
            "module example.com/app\n\ngo 1.23\n",
        )
        .unwrap();
        std::fs::write(
            ws_dep_parse.join("main.go"),
            "package main\nfunc main() {}\n",
        )
        .unwrap();
        let dep_parse_wrapper = temp.path().join("go-dep-gomod-parse");
        write_executable_script(
            &dep_parse_wrapper,
            &format!(
                "#!/bin/sh\nif [ \"$1\" = \"env\" ]; then\n  printf '{{\"GOVERSION\":\"go1.23.1\",\"GOROOT\":\"{}\",\"GOPATH\":\"{}\",\"GOMODCACHE\":\"{}\",\"GOOS\":\"linux\",\"GOARCH\":\"amd64\",\"GOWORK\":\"off\"}}'\nelse\n  echo 'go: errors parsing go.mod: /external/dep/go.mod:1: syntax error' >&2\n  exit 1\nfi\n",
                goroot.display(),
                temp.path().display(),
                temp.path().join("gomodcache").display(),
            ),
        );
        let project_dep_parse = TestProject::new(&ws_dep_parse, Language::Go);
        let mut dep_parse_config = GoAnalyzerConfig::default();
        dep_parse_config.dependency_discovery.go_executable = Some(dep_parse_wrapper);
        dep_parse_config.dependency_discovery.mode = GoDependencyDiscoveryMode::CuratedPackEvidence;
        let (dep_parse_outcome, dep_parse_reads) = capture_external_discovery_reads(|| {
            discover_go_packages(
                &dep_parse_config,
                &project_dep_parse,
                &DependencyPackLimits::default(),
                None,
            )
        });
        assert!(
            !dep_parse_reads.complete,
            "errors parsing go.mod without a Malformed workspace go.mod must fail closed"
        );
        assert!(
            dep_parse_outcome
                .semantic_packs
                .has_unrecorded_diagnostics()
        );
        let dep_parse_diag = dep_parse_outcome
            .semantic_packs
            .diagnostics
            .iter()
            .find(|d| d.code == "go.list_failed")
            .expect("go.list_failed diagnostic");
        assert_eq!(dep_parse_diag.basis(), DiagnosticBasis::Unrecorded);
    }

    #[test]
    fn go_embed_directives_parse_go_string_forms_and_ignore_non_directives() {
        let source = concat!(
            "package pkg\n",
            "\n",
            "//go:embed assets/index.html templates/*.html\n",
            "//go:embed all:static\n",
            "//go:embed \"my assets/a.txt\" `raw/file.txt`\n",
            "//go:embed \"quote\\\"file.txt\" \"back\\\\slash.txt\"\n",
            "//go:embed \"hex-\\xc3\\xa9.txt\" \"octal-\\303\\251.txt\"\n",
            "//go:embed ./nested/data.json ./\n",
            "//go:embed .\n",
            "//go:embed crlf.txt\r\n",
            "//go:embed ../escape.txt /absolute.txt a/../b\n",
            "//go:embed\n",
            " //go:embed indented.txt\n",
            "\t//go:embed tab-indented.txt\n",
            "var value = 1 //go:embed trailing-code.txt\n",
            "// go:embed spaced.txt\n",
            "//go:embedx no_space.txt\n",
            "var _ = \"//go:embed in_string.txt\"\n",
            "const raw = `\n//go:embed inside_raw_string.txt\n`\n",
            "/*\n//go:embed inside_block_comment.txt\n*/\n",
        );
        assert_eq!(
            parse_go_embed_directives(source),
            vec![
                "assets/index.html",
                "templates/*.html",
                "static",
                "my assets/a.txt",
                "raw/file.txt",
                "quote\"file.txt",
                "back\\slash.txt",
                "hex-é.txt",
                "octal-é.txt",
                "nested/data.json",
                ".",
                ".",
                "crlf.txt",
                "indented.txt",
                "tab-indented.txt",
            ]
        );
    }

    #[test]
    fn go_embed_patterns_match_go_path_globs_and_directories() {
        let cases: &[(&str, &str, bool)] = &[
            ("assets/index.html", "assets/index.html", true),
            ("assets/index.html", "assets/index.htm", false),
            ("templates/*.html", "templates/home.html", true),
            ("templates/*.html", "templates/home.tmpl", false),
            ("templates/*.html", "templates/nested/home.html", false),
            ("assets", "assets/index.html", true),
            ("assets", "assets/nested/index.html", true),
            ("assets", "other/index.html", false),
            ("static", "static/sub/app.css", true),
            ("static/*", "static/sub/app.css", true),
            ("static/*", "static/app.css", true),
            ("static/*.css", "static/sub/app.css", false),
            ("my assets/a.txt", "my assets/a.txt", true),
            ("raw/file.txt", "raw/file.txt", true),
            (".", "notes.txt", true),
            (".", "nested/notes.txt", true),
            (".", "", false),
            ("?", "a", true),
            ("?", "ab", false),
            ("[a-c].txt", "b.txt", true),
            ("[^a-c].txt", "b.txt", false),
            ("[^a-c].txt", "d.txt", true),
            ("\\*.txt", "*.txt", true),
            ("*.txt", "a/b.txt", false),
        ];
        for (pattern, sub_rel, expected) in cases {
            assert_eq!(
                go_embed_pattern_matches(pattern, sub_rel),
                *expected,
                "pattern {pattern:?} against {sub_rel:?}"
            );
        }
    }

    #[test]
    #[hardwon("#16342: //go:embed assets were dropped from staged Go workspaces")]
    fn stage_tree_go_inputs_stages_go_embed_assets() {
        let fixture: [(&str, &[u8]); 7] = [
            ("go.mod", b"module example.test/embed\n\ngo 1.22\n"),
            (
                "pkg/embed.go",
                b"package pkg\n\nimport _ \"embed\"\n\n//go:embed assets/index.html\nvar index string\n\n//go:embed templates/*.tmpl\nvar templates embed.FS\n\n//go:embed all:static\nvar static embed.FS\n",
            ),
            ("pkg/assets/index.html", b"<html>embedded</html>\n"),
            ("pkg/templates/home.tmpl", b"hello {{.Name}}\n"),
            ("pkg/static/sub/app.css", b"body { color: red; }\n"),
            ("README.md", b"# unrelated\n"),
            ("pkg/notes.txt", b"not embedded\n"),
        ];
        let temporary = tempfile::tempdir().unwrap();
        let root = temporary.path();
        for (path, bytes) in fixture {
            let path = root.join(path);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(&path, bytes).unwrap();
        }
        let repository = git2::Repository::init(root).unwrap();
        let mut index = repository.index().unwrap();
        for (path, _) in fixture {
            index.add_path(Path::new(path)).unwrap();
        }
        let tree = repository.find_tree(index.write_tree().unwrap()).unwrap();
        let signature = git2::Signature::now("Tester", "tester@example.com").unwrap();
        repository
            .commit(Some("HEAD"), &signature, &signature, "fixture", &tree, &[])
            .unwrap();
        let export = brokk_bifrost_analysis::revision_input::export_revision(root, "HEAD").unwrap();
        let staging = stage_tree_go_inputs(&*export.project(), None)
            .unwrap()
            .expect("a tree-backed project is staged");
        let staged = |path: &str| std::fs::read(staging.root().join(path)).unwrap();
        assert_eq!(staged("go.mod"), fixture[0].1);
        assert_eq!(staged("pkg/embed.go"), fixture[1].1);
        assert_eq!(staged("pkg/assets/index.html"), fixture[2].1);
        assert_eq!(staged("pkg/templates/home.tmpl"), fixture[3].1);
        assert_eq!(staged("pkg/static/sub/app.css"), fixture[4].1);
        assert!(!staging.root().join("README.md").exists());
        assert!(!staging.root().join("pkg/notes.txt").exists());
        drop(staging);

        let cancellation = CancellationToken::new();
        let staged_directory = Arc::new(std::sync::Mutex::new(None));
        let hook_directory = Arc::clone(&staged_directory);
        let hook_cancellation = cancellation.clone();
        on_go_staging_file_copied(move |directory| {
            *hook_directory.lock().unwrap() = Some(directory.to_path_buf());
            hook_cancellation.cancel();
        });
        let result = stage_tree_go_inputs(&*export.project(), Some(&cancellation));
        let error = match result {
            Err(error) => error,
            Ok(_) => panic!("cancellation after staging starts aborts discovery"),
        };
        assert!(error.contains("cancelled"), "{error}");
        assert!(!staged_directory.lock().unwrap().as_ref().unwrap().exists());
    }
}

#[cfg(test)]
mod go_build_cache_tests {
    use super::*;
    use brokk_bifrost_test_macros::hardwon;

    fn test_cache_dir(path: &Path, roots: &[PathBuf], create: bool) -> bool {
        if create
            && (go_cache_candidate_status(path, roots, None).is_none()
                || std::fs::create_dir_all(path).is_err())
        {
            return false;
        }
        existing_go_cache_dir_usable(path, roots, None)
    }

    #[test]
    #[hardwon("#21652: Go cache selection must not depend on the age of source files")]
    fn go_build_cache_candidate_priority_and_workspace_boundary() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("workspace");
        let explicit = temp.path().join("explicit");
        let home = temp.path().join("home");
        let fallback = temp.path().join("fallback");
        let env = |name: &str| match name {
            "GOCACHE" => Some(explicit.as_os_str().to_owned()),
            "HOME" => Some(home.as_os_str().to_owned()),
            _ => None,
        };
        let candidates = go_cache_candidates(env, Some(fallback.clone()));
        assert_eq!(candidates, vec![explicit.clone(), fallback.clone()]);
        assert_eq!(
            choose_go_cache(&candidates, std::slice::from_ref(&root), |_| true),
            Some(explicit)
        );
        assert_eq!(
            choose_go_cache(&candidates, std::slice::from_ref(&root), |p| p == fallback),
            Some(fallback.clone())
        );
        let defaults = go_cache_candidates(
            |name| matches!(name, "HOME" | "LOCALAPPDATA").then(|| home.as_os_str().to_owned()),
            Some(fallback.clone()),
        );
        assert_eq!(defaults.len(), 2);
        assert_eq!(
            choose_go_cache(&defaults, std::slice::from_ref(&root), |p| p == fallback),
            Some(fallback.clone())
        );
        assert!(
            go_cache_candidates(
                |name| (name == "GOCACHE").then(|| OsString::from("off")),
                Some(fallback.clone())
            )
            .is_empty()
        );
        assert_eq!(
            choose_go_cache(
                &[
                    PathBuf::from("relative"),
                    root.join("cache"),
                    fallback.clone()
                ],
                &[root],
                |_| true
            ),
            Some(fallback)
        );
        assert!(choose_go_cache(&defaults, &[], |_| false).is_none());
    }

    #[test]
    #[hardwon("#21652: removed cache directories must invalidate a captured Go discovery")]
    fn go_build_cache_probe_does_not_recreate_missing_directories() {
        let temp = tempfile::tempdir().unwrap();
        let cache = temp.path().join("cache");
        assert!(test_cache_dir(&cache, &[], true));
        assert!(test_cache_dir(&cache, &[], false));
        std::fs::remove_dir(&cache).unwrap();
        assert!(!test_cache_dir(&cache, &[], false));
        assert!(!cache.exists());
    }
    #[test]
    #[hardwon("#21652: cache observations must invalidate when the selected cache disappears")]
    fn go_build_cache_observation_invalidates_on_removal() {
        const MARK: &str = "BIFROST_21652_OBSERVATION_CHILD";
        if std::env::var_os(MARK).is_none() {
            let temp = tempfile::tempdir().unwrap();
            let status = std::process::Command::new(std::env::current_exe().unwrap())
                .arg("--exact")
                .arg("analyzer::go::dependency_discovery::go_build_cache_tests::go_build_cache_observation_invalidates_on_removal")
                .env(MARK, "1")
                .env("GOCACHE", temp.path().join("go-cache"))
                .env("BIFROST_CACHE_ROOT", temp.path().join("fallback"))
                .status().unwrap();
            assert!(status.success());
            return;
        }
        let candidates = go_cache_candidates(
            |name| std::env::var_os(name),
            brokk_bifrost_core::gitblob::machine_cache_dir().map(|p| p.join("go-build")),
        );
        let selected = choose_go_cache(&candidates, &[], |p| test_cache_dir(p, &[], true));
        let observation = GoBuildCacheObservation {
            candidates,
            roots: Vec::new(),
            staged: false,
            selected: selected.clone(),
        };
        assert!(observation.still_matches());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let path = selected.as_ref().unwrap();
            let bucket = path.join("ff");
            std::fs::create_dir(&bucket).unwrap();
            std::fs::set_permissions(&bucket, std::fs::Permissions::from_mode(0o555)).unwrap();
            if tempfile::NamedTempFile::new_in(&bucket).is_err() {
                assert!(!observation.still_matches());
            }
            std::fs::set_permissions(&bucket, std::fs::Permissions::from_mode(0o755)).unwrap();
            std::fs::remove_dir(bucket).unwrap();
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o555)).unwrap();
            let unwritable = !test_cache_dir(path, &[], false);
            let invalidated = !observation.still_matches();
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
            if unwritable {
                assert!(invalidated);
            }
            assert!(observation.still_matches());
        }
        let higher = selected.unwrap();
        std::fs::remove_dir(&higher).unwrap();
        assert!(!observation.still_matches());
        let fallback = observation.candidates[1].clone();
        std::fs::create_dir_all(&fallback).unwrap();
        let fallback_observation = GoBuildCacheObservation {
            candidates: observation.candidates.clone(),
            roots: Vec::new(),
            staged: false,
            selected: Some(fallback),
        };
        assert!(!fallback_observation.still_matches());
        assert!(
            !higher.exists(),
            "verification must not create a missing directory"
        );
    }

    #[test]
    #[hardwon("#21652: a wrapper cannot redirect Go to an untrusted workspace cache")]
    fn go_build_cache_rejects_reported_workspace_override() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("root");
        let selected = temp.path().join("selected");
        std::fs::create_dir(&root).unwrap();
        std::fs::create_dir(&selected).unwrap();
        let mut env: GoEnvironment = serde_json::from_value(serde_json::json!({
            "GOROOT": "/", "GOPATH": "/", "GOMODCACHE": "/", "GOVERSION": "go1.26", "GOWORK": "off", "GOOS": "linux", "GOARCH": "amd64", "GOCACHE": root.join("cache")
        })).unwrap();
        assert!(!verify_reported_go_cache(
            &mut env,
            &selected,
            std::slice::from_ref(&root),
            None
        ));
    }
    #[test]
    #[hardwon("#21652: aged Go packages and test packages must discover consistently")]
    fn go_build_cache_real_go_aged_packages() {
        if std::process::Command::new("go")
            .arg("version")
            .output()
            .is_err()
        {
            return;
        }
        use brokk_bifrost_core::analyzer::{model::Language, project::TestProject};
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        std::fs::create_dir(root.join("plain")).unwrap();
        std::fs::create_dir(root.join("tested")).unwrap();
        for (path, content) in [
            ("go.mod", "module example.test/cache\n\ngo 1.22\n"),
            ("plain/plain.go", "package plain\nfunc F() {}\n"),
            ("tested/tested.go", "package tested\nfunc F() {}\n"),
            (
                "tested/tested_test.go",
                "package tested\nimport \"testing\"\nfunc TestF(t *testing.T) {}\n",
            ),
        ] {
            let path = root.join(path);
            std::fs::write(&path, content).unwrap();
            let time = std::time::SystemTime::now() - std::time::Duration::from_secs(10);
            std::fs::File::options()
                .write(true)
                .open(&path)
                .unwrap()
                .set_times(std::fs::FileTimes::new().set_modified(time))
                .unwrap();
        }
        let project = TestProject::new(&root, Language::Go);
        let available = select_go_build_cache(std::slice::from_ref(&root), None).is_some();
        let run = || {
            discover_go_packages(
                &GoAnalyzerConfig::default(),
                &project,
                &DependencyPackLimits::default(),
                None,
            )
        };
        let first = run();
        let second = run();
        assert_eq!(
            first.semantic_packs.complete,
            second.semantic_packs.complete
        );
        assert_eq!(first.canonical.is_some(), second.canonical.is_some());
        let packages = |outcome: &GoDiscoveryOutcome| {
            outcome.canonical.as_ref().map(|canonical| {
                canonical
                    .packages
                    .iter()
                    .map(|package| {
                        (
                            package.import_path.clone(),
                            package.go_files.clone(),
                            package.test_go_files.clone(),
                        )
                    })
                    .collect::<Vec<_>>()
            })
        };
        assert_eq!(packages(&first), packages(&second));
        assert_eq!(
            first
                .semantic_packs
                .diagnostics
                .iter()
                .map(|d| &d.code)
                .collect::<Vec<_>>(),
            second
                .semantic_packs
                .diagnostics
                .iter()
                .map(|d| &d.code)
                .collect::<Vec<_>>()
        );
        if !available {
            assert!(!first.semantic_packs.complete);
            assert_eq!(
                first.semantic_packs.diagnostics[0].code,
                "go.cache_unavailable"
            );
        } else {
            assert!(
                first.semantic_packs.complete,
                "{:?}",
                first.semantic_packs.diagnostics
            );
            assert!(
                first.canonical.is_some(),
                "{:?}",
                first.semantic_packs.diagnostics
            );
        }
    }

    #[cfg(unix)]
    #[test]
    #[hardwon("#21652: Go shims must receive the selected fallback cache")]
    fn go_build_cache_wrapper_pins_fallback() {
        use brokk_bifrost_core::analyzer::{model::Language, project::TestProject};
        use std::os::unix::fs::PermissionsExt;
        const CHILD: &str = "BIFROST_21652_WRAPPER_CHILD";
        if std::env::var_os(CHILD).is_none() {
            let tmp = tempfile::tempdir().unwrap();
            let status = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "analyzer::go::dependency_discovery::go_build_cache_tests::go_build_cache_wrapper_pins_fallback"])
                .env(CHILD, tmp.path())
                .env("GOCACHE", tmp.path().join("workspace/blocked"))
                .env("BIFROST_CACHE_ROOT", tmp.path().join("fallback"))
                .status().unwrap();
            assert!(status.success());
            return;
        }
        let root = PathBuf::from(std::env::var_os(CHILD).unwrap());
        let workspace = root.join("workspace");
        let goroot = root.join("goroot");
        let log = root.join("calls");
        std::fs::create_dir_all(&workspace).unwrap();
        let blocked = workspace.join("blocked");
        std::fs::create_dir(&blocked).unwrap();
        std::fs::set_permissions(&blocked, std::fs::Permissions::from_mode(0o555)).unwrap();
        std::fs::create_dir_all(goroot.join("src")).unwrap();
        std::fs::write(goroot.join("VERSION"), "go1.26.0\n").unwrap();
        std::fs::write(
            workspace.join("go.mod"),
            "module example.test/shim\n\ngo 1.22\n",
        )
        .unwrap();
        let json = serde_json::json!({"GOROOT": goroot, "GOPATH": root, "GOMODCACHE": root, "GOVERSION": "go1.26.0", "GOWORK": "off", "GOOS": "linux", "GOARCH": "amd64", "GOCACHE": "%s"}).to_string();
        let shim = root.join("go-shim");
        let script = format!(
            r#"#!/bin/sh
printf '%s\n' "$GOCACHE" >> '{}'
if [ "$1" = env ]; then printf '{}' "$GOCACHE"; fi
if [ "$1" = list ] && [ "$GOCACHE" = '{}' ]; then printf '%s' '{{"ImportPath":"example.test/shim","Incomplete":true}}'; fi
"#,
            log.display(),
            json,
            blocked.display()
        );
        std::fs::write(&shim, script).unwrap();
        std::fs::set_permissions(&shim, std::fs::Permissions::from_mode(0o755)).unwrap();
        let project = TestProject::new(&workspace, Language::Go);
        let mut config = GoAnalyzerConfig::default();
        config.dependency_discovery.go_executable = Some(shim.clone());
        let run =
            || discover_go_packages(&config, &project, &DependencyPackLimits::default(), None);
        let first = run();
        let second = run();
        assert_eq!(
            first.semantic_packs.complete,
            second.semantic_packs.complete
        );
        assert!(
            first.canonical.is_some(),
            "{:?}",
            first.semantic_packs.diagnostics
        );
        let expected = brokk_bifrost_core::gitblob::machine_cache_dir()
            .unwrap()
            .join("go-build");
        let calls = std::fs::read_to_string(log).unwrap();
        assert!(calls.lines().count() >= 4);
        assert!(calls.lines().all(|line| Path::new(line) == expected));
        assert!(first.semantic_packs.complete);
        let redirected = json.replace("%s", &blocked.to_string_lossy());
        std::fs::write(
            &shim,
            format!(
                "#!/bin/sh\nif [ \"$1\" = env ]; then printf '%s' '{}'; fi\n",
                redirected
            ),
        )
        .unwrap();
        let refused = run();
        assert_eq!(
            refused.semantic_packs.diagnostics[0].code,
            "go.cache_unavailable"
        );
        let missing = root.join("missing-reported-cache");
        let redirected = json.replace("%s", &missing.to_string_lossy());
        std::fs::write(
            &shim,
            format!(
                "#!/bin/sh\nif [ \"$1\" = env ]; then printf '%s' '{}'; fi\n",
                redirected
            ),
        )
        .unwrap();
        let refused = run();
        assert_eq!(
            refused.semantic_packs.diagnostics[0].code,
            "go.cache_unavailable"
        );
        assert!(!missing.exists());
        std::fs::write(
            &shim,
            format!(
                r#"#!/bin/sh
if [ "$1" = env ]; then printf '{}' "$GOCACHE"; exit 0; fi
if [ "$1" = list ]; then echo "go: open $GOCACHE/ab/x-d: no space left on device" >&2; exit 1; fi
"#,
                json
            ),
        )
        .unwrap();
        let failed = run();
        assert!(!failed.semantic_packs.complete);
        assert!(
            failed
                .semantic_packs
                .diagnostics
                .iter()
                .any(|d| d.code == "go.list_failed")
        );
        std::fs::set_permissions(&blocked, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    #[cfg(unix)]
    #[test]
    #[hardwon("#21652: Go cache bucket links must not direct probe writes into the workspace")]
    fn go_build_cache_bucket_symlink_respects_workspace_boundary() {
        use std::os::unix::fs::symlink;
        let temp = tempfile::tempdir().unwrap();
        let workspace = temp.path().join("workspace");
        let cache = temp.path().join("cache");
        let safe_bucket = temp.path().join("safe-bucket");
        std::fs::create_dir(&workspace).unwrap();
        std::fs::create_dir(&cache).unwrap();
        std::fs::create_dir(&safe_bucket).unwrap();
        symlink(&safe_bucket, cache.join("00")).unwrap();
        assert!(!test_cache_dir(
            &cache,
            std::slice::from_ref(&workspace),
            false
        ));
        let fallback = temp.path().join("fallback");
        assert_eq!(
            choose_go_cache(
                &[cache.clone(), fallback.clone()],
                std::slice::from_ref(&workspace),
                |p| test_cache_dir(p, std::slice::from_ref(&workspace), true)
            ),
            Some(fallback)
        );
        std::fs::remove_file(cache.join("00")).unwrap();
        symlink(&workspace, cache.join("00")).unwrap();
        assert!(!test_cache_dir(
            &cache,
            std::slice::from_ref(&workspace),
            false
        ));
        assert_eq!(std::fs::read_dir(workspace).unwrap().count(), 0);
    }
    #[cfg(unix)]
    #[test]
    #[hardwon("#21652: resolve symlinks before parent components in cache paths")]
    fn go_build_cache_symlink_parent_cannot_enter_workspace() {
        use std::os::unix::fs::symlink;
        let temp = tempfile::tempdir().unwrap();
        let workspace = temp.path().join("workspace");
        let sub = workspace.join("sub");
        let outside = temp.path().join("outside");
        std::fs::create_dir_all(&sub).unwrap();
        std::fs::create_dir(&outside).unwrap();
        symlink(&sub, outside.join("link")).unwrap();
        let path = outside.join("link/../cache");
        assert!(!test_cache_dir(
            &path,
            std::slice::from_ref(&workspace),
            true
        ));
        assert!(!workspace.join("cache").exists());
    }

    #[cfg(unix)]
    #[test]
    #[hardwon("#21652: every existing cache bucket must be safe and writable")]
    fn go_build_cache_all_buckets_checked() {
        use std::os::unix::fs::{PermissionsExt, symlink};
        let temp = tempfile::tempdir().unwrap();
        let cache = temp.path().join("cache");
        let workspace = temp.path().join("workspace");
        std::fs::create_dir(&cache).unwrap();
        std::fs::create_dir(&workspace).unwrap();
        std::fs::create_dir(cache.join("00")).unwrap();
        std::fs::create_dir(cache.join("ff")).unwrap();
        symlink(&workspace, cache.join("ab")).unwrap();
        assert!(!test_cache_dir(
            &cache,
            std::slice::from_ref(&workspace),
            false
        ));
        std::fs::remove_file(cache.join("ab")).unwrap();
        std::fs::set_permissions(cache.join("ff"), std::fs::Permissions::from_mode(0o555)).unwrap();
        let denied = tempfile::NamedTempFile::new_in(cache.join("ff")).is_err();
        if denied {
            assert!(!test_cache_dir(&cache, &[], false));
            assert_eq!(
                choose_go_cache(std::slice::from_ref(&cache), &[], |p| {
                    test_cache_dir(p, &[], false)
                }),
                None
            );
            let observed = ReportedGoBuildCacheObservation {
                path: cache.clone(),
                roots: vec![],
                staged: false,
            };
            assert!(!observed.still_matches());
        }
        std::fs::set_permissions(cache.join("ff"), std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(test_cache_dir(&cache, &[], false));
    }

    #[cfg(unix)]
    #[test]
    #[hardwon("#21652: UTF-8 cache selection preserves Go testmain receipts")]
    fn go_build_cache_real_go_utf8_selection() {
        use brokk_bifrost_analysis::analyzer::dependency_support::capture_external_discovery_reads;
        use brokk_bifrost_core::analyzer::{model::Language, project::TestProject};
        use std::os::unix::ffi::OsStringExt;
        const CHILD: &str = "BIFROST_21652_UTF8_CHILD";
        if std::process::Command::new("go")
            .arg("version")
            .output()
            .is_err()
        {
            return;
        }
        if std::env::var_os(CHILD).is_none() {
            let temp = tempfile::tempdir().unwrap();
            for mode in ["fallback", "unavailable", "replacement"] {
                let cache = if mode == "replacement" {
                    temp.path().join("cache-\u{fffd}")
                } else {
                    temp.path().join(OsString::from_vec(vec![b'c', 0xff]))
                };
                let fallback = if mode == "unavailable" {
                    temp.path().join(OsString::from_vec(vec![b'f', 0xff]))
                } else {
                    temp.path().join("fallback")
                };
                let status = std::process::Command::new(std::env::current_exe().unwrap())
                    .args(["--exact", "analyzer::go::dependency_discovery::go_build_cache_tests::go_build_cache_real_go_utf8_selection"])
                    .env(CHILD, mode).env("GOCACHE", &cache).env("BIFROST_CACHE_ROOT", &fallback)
                    .env_remove("XDG_CACHE_HOME")
                    .status().unwrap();
                assert!(status.success(), "{mode}: {status}");
                if mode != "replacement" {
                    assert!(!cache.exists());
                }
            }
            return;
        }
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        std::fs::write(
            root.join("go.mod"),
            "module example.test/cache\n\ngo 1.22\n",
        )
        .unwrap();
        std::fs::write(root.join("app.go"), "package app\nfunc F() {}\n").unwrap();
        std::fs::write(
            root.join("app_test.go"),
            "package app\nimport \"testing\"\nfunc TestF(t *testing.T) {}\n",
        )
        .unwrap();
        let project = TestProject::new(&root, Language::Go);
        let (outcome, reads) = capture_external_discovery_reads(|| {
            discover_go_packages(
                &GoAnalyzerConfig::default(),
                &project,
                &DependencyPackLimits::default(),
                None,
            )
        });
        let mode = std::env::var(CHILD).unwrap();
        if mode == "unavailable" {
            assert_eq!(
                outcome.semantic_packs.diagnostics[0].code,
                "go.cache_unavailable"
            );
        } else {
            assert!(
                outcome.semantic_packs.complete,
                "{:?}",
                outcome.semantic_packs.diagnostics
            );
            assert!(reads.complete);
            let canonical = outcome.canonical.unwrap();
            let expected = if mode == "replacement" {
                PathBuf::from(std::env::var_os("GOCACHE").unwrap())
            } else {
                brokk_bifrost_core::gitblob::machine_cache_dir()
                    .unwrap()
                    .join("go-build")
            };
            assert_eq!(
                canonical.environment.settings.get("GOCACHE").map(Path::new),
                Some(expected.as_path())
            );
            assert!(
                canonical
                    .packages
                    .iter()
                    .any(|p| p.import_path == "example.test/cache"
                        && p.test_go_files.iter().any(|f| f.ends_with("app_test.go")))
            );
            assert!(canonical.packages.iter().all(|p| !(p.name == "main"
                && p.import_path == "example.test/cache.test")
                && !p.go_files.iter().any(|f| f.ends_with("_testmain.go"))));
        }
    }
    #[test]
    #[hardwon("#21652: a Go wrapper must not create its reported cache")]
    fn go_build_cache_rejects_missing_reported_override() {
        let temp = tempfile::tempdir().unwrap();
        let selected = temp.path().join("selected");
        let missing = temp.path().join("missing");
        std::fs::create_dir(&selected).unwrap();
        let mut env: GoEnvironment = serde_json::from_value(serde_json::json!({
            "GOROOT": "/", "GOPATH": "/", "GOMODCACHE": "/", "GOVERSION": "go1.26", "GOWORK": "off", "GOOS": "linux", "GOARCH": "amd64", "GOCACHE": missing
        })).unwrap();
        assert!(!verify_reported_go_cache(&mut env, &selected, &[], None));
        assert!(!missing.exists());
    }

    #[test]
    #[hardwon("#21652: cache inputs must not overlap workspace or traverse parent directories")]
    fn go_build_cache_rejects_overlap_and_parent_before_creating() {
        let temp = tempfile::tempdir().unwrap();
        let workspace = temp.path().join("workspace");
        std::fs::create_dir(&workspace).unwrap();
        let traversal = workspace.join("new/../../cache");
        assert!(!test_cache_dir(
            &traversal,
            std::slice::from_ref(&workspace),
            true
        ));
        assert!(!workspace.join("new").exists());
        assert!(!test_cache_dir(
            temp.path(),
            std::slice::from_ref(&workspace),
            true
        ));
    }

    #[test]
    #[hardwon("#21652: host Go environment omits XDG cache home")]
    fn go_build_cache_reviewed_environment_omits_xdg() {
        let env = reviewed_host_environment(|_| Some(OsString::from("value")));
        assert!(!env.iter().any(|(key, _)| key == "XDG_CACHE_HOME"));
        assert!(env.iter().any(|(key, _)| key == "HOME"));
        assert!(
            go_cache_candidates(
                |name| matches!(name, "HOME" | "LOCALAPPDATA").then(OsString::new),
                None
            )
            .is_empty()
        );
    }

    #[cfg(unix)]
    #[test]
    #[hardwon("#21652: Go cache control files cannot redirect reads into a workspace")]
    fn go_build_cache_rejects_dangling_control_symlink() {
        use std::os::unix::fs::symlink;
        let temp = tempfile::tempdir().unwrap();
        let workspace = temp.path().join("workspace");
        let cache = temp.path().join("cache");
        std::fs::create_dir(&workspace).unwrap();
        std::fs::create_dir(&cache).unwrap();
        symlink(workspace.join("missing"), cache.join("README")).unwrap();
        assert!(!test_cache_dir(&cache, &[workspace], false));
    }

    #[cfg(unix)]
    #[test]
    #[hardwon("#21652: read-only missing preferred cache must retain warm fallback")]
    fn go_build_cache_readonly_home_retains_warm_observation() {
        use std::os::unix::fs::PermissionsExt;
        const CHILD: &str = "BIFROST_21652_READONLY_HOME_CHILD";
        if std::env::var_os(CHILD).is_none() {
            let temp = tempfile::tempdir().unwrap();
            let home = temp.path().join("home");
            let fallback = temp.path().join("fallback");
            std::fs::create_dir(&home).unwrap();
            std::fs::create_dir(&fallback).unwrap();
            std::fs::set_permissions(&home, std::fs::Permissions::from_mode(0o555)).unwrap();
            let status = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "analyzer::go::dependency_discovery::go_build_cache_tests::go_build_cache_readonly_home_retains_warm_observation"])
                .env(CHILD, "1").env("HOME", &home).env("BIFROST_CACHE_ROOT", &fallback)
                .env_remove("GOCACHE").env_remove("XDG_CACHE_HOME").status().unwrap();
            std::fs::set_permissions(&home, std::fs::Permissions::from_mode(0o755)).unwrap();
            assert!(status.success(), "{status}");
            return;
        }
        let home = PathBuf::from(std::env::var_os("HOME").unwrap());
        let candidates = go_cache_candidates(
            |name| std::env::var_os(name),
            brokk_bifrost_core::gitblob::machine_cache_dir().map(|p| p.join("go-build")),
        );
        let preferred = candidates[0].clone();
        let selected = choose_go_cache(&candidates, &[], |path| test_cache_dir(path, &[], true));
        if !dir_accepts_new_entries(&home) {
            assert_eq!(selected.as_ref(), candidates.get(1));
            let observation = GoBuildCacheObservation {
                candidates,
                roots: vec![],
                staged: false,
                selected,
            };
            let fallback = observation.selected.as_ref().unwrap();
            let before = std::fs::read_dir(fallback).unwrap().count();
            assert!(observation.still_matches());
            assert_eq!(std::fs::read_dir(fallback).unwrap().count(), before);
            assert!(!preferred.exists());
            assert!(std::fs::read_dir(&home).unwrap().next().is_none());
            std::fs::set_permissions(&home, std::fs::Permissions::from_mode(0o755)).unwrap();
            assert!(!observation.still_matches());
            assert!(!preferred.exists(), "verification must not create a cache");
            assert!(std::fs::read_dir(&home).unwrap().next().is_none());
        }
    }

    #[cfg(unix)]
    #[test]
    #[hardwon("#21652: cold and warm cache selection share a non-writing eligibility predicate")]
    fn go_build_cache_selection_symmetry_matrix() {
        use std::os::unix::fs::{PermissionsExt, symlink};
        const CHILD: &str = "BIFROST_21652_MATRIX_CHILD";
        if std::env::var_os(CHILD).is_none() {
            for mode in ["existing", "missing", "readonly", "bucket", "symlink"] {
                let tmp = tempfile::tempdir().unwrap();
                let status = std::process::Command::new(std::env::current_exe().unwrap())
                    .args(["--exact", "analyzer::go::dependency_discovery::go_build_cache_tests::go_build_cache_selection_symmetry_matrix"])
                    .env(CHILD, mode).env("GOCACHE", tmp.path().join("parent/cache"))
                    .env("BIFROST_CACHE_ROOT", tmp.path().join("fallback"))
                    .status().unwrap();
                assert!(status.success(), "{mode}: {status}");
            }
            return;
        }
        let mode = std::env::var(CHILD).unwrap();
        let cache = PathBuf::from(std::env::var_os("GOCACHE").unwrap());
        let parent = cache.parent().unwrap();
        std::fs::create_dir_all(parent).unwrap();
        if matches!(mode.as_str(), "existing" | "bucket" | "symlink") {
            std::fs::create_dir(&cache).unwrap();
        }
        if mode == "readonly" {
            std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o555)).unwrap();
        }
        if mode == "bucket" {
            std::fs::create_dir(cache.join("ff")).unwrap();
            std::fs::set_permissions(cache.join("ff"), std::fs::Permissions::from_mode(0o555))
                .unwrap();
        }
        if mode == "symlink" {
            symlink(parent, cache.join("00")).unwrap();
        }
        let candidates = go_cache_candidates(
            |name| std::env::var_os(name),
            brokk_bifrost_core::gitblob::machine_cache_dir().map(|p| p.join("go-build")),
        );
        let selected = select_go_build_cache(&[], None).unwrap();
        let observation = GoBuildCacheObservation {
            candidates,
            roots: vec![],
            staged: false,
            selected: Some(selected.clone()),
        };
        let before = std::fs::read_dir(&selected).unwrap().count();
        assert!(observation.still_matches(), "{mode}");
        assert_eq!(std::fs::read_dir(&selected).unwrap().count(), before);
        if mode == "readonly" && !dir_accepts_new_entries(parent) {
            assert!(!cache.exists());
        }
        if mode == "symlink" {
            assert_ne!(selected, cache);
        }
        if mode == "bucket" && !is_bucket_dir_writable(&cache.join("ff")) {
            assert_ne!(selected, cache);
        }
        std::fs::remove_dir_all(&selected).unwrap();
        assert!(!observation.still_matches());
        assert!(!selected.exists());
        if mode == "readonly" {
            std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        if mode == "bucket" && cache.join("ff").exists() {
            std::fs::set_permissions(cache.join("ff"), std::fs::Permissions::from_mode(0o755))
                .unwrap();
        }
    }

    #[cfg(unix)]
    #[test]
    #[hardwon("#21652: a staging parent inside the preferred Go cache must replay its exclusion")]
    fn go_build_cache_tmpdir_equal_gocache_retains_warm_observation() {
        use brokk_bifrost_analysis::analyzer::dependency_support::capture_external_discovery_reads;
        const CHILD: &str = "BIFROST_21652_TMPDIR_CHILD";
        if std::env::var_os(CHILD).is_none() {
            let tmp = tempfile::tempdir().unwrap();
            let shared = tmp.path().join("shared");
            std::fs::create_dir(&shared).unwrap();
            let status = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "analyzer::go::dependency_discovery::go_build_cache_tests::go_build_cache_tmpdir_equal_gocache_retains_warm_observation"])
                .env(CHILD, tmp.path()).env("TMPDIR", &shared).env("GOCACHE", &shared)
                .env("BIFROST_CACHE_ROOT", tmp.path().join("fallback"))
                .env_remove("XDG_CACHE_HOME").status().unwrap();
            assert!(status.success(), "{status}");
            return;
        }
        let root = PathBuf::from(std::env::var_os(CHILD).unwrap());
        let stable = vec![root.join("project"), root.join("host")];
        let stage1 = tempfile::Builder::new()
            .prefix("bifrost-go-workspace-")
            .tempdir()
            .unwrap();
        let (selected1, reads1) = capture_external_discovery_reads(|| {
            select_go_build_cache(&stable, Some(stage1.path()))
        });
        assert_eq!(selected1, Some(root.join("fallback/go-build")));
        drop(stage1);
        assert!(reads1.keys.iter().all(ExternalDiscoveryRead::still_matches));
        let stage2 = tempfile::Builder::new()
            .prefix("bifrost-go-workspace-")
            .tempdir()
            .unwrap();
        let (selected2, reads2) = capture_external_discovery_reads(|| {
            select_go_build_cache(&stable, Some(stage2.path()))
        });
        assert_eq!(selected1, selected2);
        assert_eq!(reads1.keys, reads2.keys);
        let candidates = go_cache_candidates(
            |name| std::env::var_os(name),
            brokk_bifrost_core::gitblob::machine_cache_dir().map(|p| p.join("go-build")),
        );
        let observation = GoBuildCacheObservation {
            candidates,
            roots: stable,
            staged: false,
            selected: selected1,
        };
        assert!(!observation.still_matches());
    }

    #[test]
    #[hardwon("#21652: ephemeral staging roots must not change warm cache receipts")]
    fn go_build_cache_staging_roots_do_not_enter_receipts() {
        use brokk_bifrost_analysis::analyzer::dependency_support::capture_external_discovery_reads;
        const CHILD: &str = "BIFROST_21652_STAGE_CHILD";
        if std::env::var_os(CHILD).is_none() {
            let temp = tempfile::tempdir().unwrap();
            let status = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "analyzer::go::dependency_discovery::go_build_cache_tests::go_build_cache_staging_roots_do_not_enter_receipts"])
                .env(CHILD, temp.path()).env("GOCACHE", temp.path().join("cache"))
                .env("BIFROST_CACHE_ROOT", temp.path().join("fallback")).env_remove("XDG_CACHE_HOME").status().unwrap();
            assert!(status.success());
            return;
        }
        let temp = PathBuf::from(std::env::var_os(CHILD).unwrap());
        let project = temp.join("project");
        let host = temp.join("host");
        let stage1 = temp.join("stage-one");
        let stage2 = temp.join("stage-two");
        for dir in [&project, &host, &stage1, &stage2] {
            std::fs::create_dir(dir).unwrap();
        }
        let stable = vec![project, host];
        let roots1 = [stable.clone(), vec![stage1.clone()]].concat();
        let (selected1, reads1) =
            capture_external_discovery_reads(|| select_go_build_cache(&stable, Some(&stage1)));
        let (selected2, reads2) =
            capture_external_discovery_reads(|| select_go_build_cache(&stable, Some(&stage2)));
        assert_eq!(selected1, selected2);
        assert!(selected1.is_some());
        assert_eq!(reads1.keys, reads2.keys);
        assert!(reads1.keys.iter().all(ExternalDiscoveryRead::still_matches));
        assert!(!test_cache_dir(&stage1.join("nested"), &roots1, true));
        assert!(!test_cache_dir(temp.as_path(), &roots1, false));
        assert!(!stage1.join("nested").exists());
    }

    #[cfg(unix)]
    #[test]
    #[hardwon("#21652: rejected non-Unicode cache candidates do not invalidate reuse")]
    fn go_build_cache_non_unicode_candidate_does_not_invalidate() {
        use std::os::unix::ffi::OsStringExt;
        const CHILD: &str = "BIFROST_21652_NONUNICODE_OBSERVATION";
        if std::env::var_os(CHILD).is_none() {
            let temp = tempfile::tempdir().unwrap();
            let cache = temp.path().join(OsString::from_vec(vec![b'c', 0xff]));
            let status = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "analyzer::go::dependency_discovery::go_build_cache_tests::go_build_cache_non_unicode_candidate_does_not_invalidate"])
                .env(CHILD, "1").env("GOCACHE", &cache).env("BIFROST_CACHE_ROOT", temp.path().join("fallback"))
                .env_remove("XDG_CACHE_HOME").status().unwrap();
            assert!(status.success());
            assert!(!cache.exists());
            return;
        }
        let candidates = go_cache_candidates(
            |name| std::env::var_os(name),
            brokk_bifrost_core::gitblob::machine_cache_dir().map(|p| p.join("go-build")),
        );
        let selected = choose_go_cache(&candidates, &[], |p| test_cache_dir(p, &[], true));
        assert!(selected.is_some());
        let observation = GoBuildCacheObservation {
            candidates,
            roots: vec![],
            staged: false,
            selected,
        };
        assert!(observation.still_matches());
    }
}

#[cfg(test)]
mod vendor_missing_receipt_tests {
    use super::*;
    use brokk_bifrost_analysis::analyzer::dependency_support::capture_external_discovery_reads;
    use brokk_bifrost_core::analyzer::{model::Language, project::TestProject};
    use brokk_bifrost_test_macros::hardwon;

    fn package(import_path: &str, stack: &[&str], dependency: bool) -> GoPackage {
        let error = GoPackageError {
            err: "no required module provides package example.org/v".into(),
            import_stack: stack.iter().map(|s| (*s).to_owned()).collect(),
            pos: String::new(),
        };
        GoPackage {
            import_path: import_path.into(),
            incomplete: true,
            error: (!dependency).then(|| error.clone()),
            deps_errors: if dependency { vec![error] } else { vec![] },
            ..Default::default()
        }
    }

    fn missing_dep_and_importer(
        missing_import: &str,
        importer_stack: &[&str],
        importer_dir: &Path,
    ) -> [GoPackage; 2] {
        let error = GoPackageError {
            err: format!(
                "cannot find module providing package {missing_import}: import lookup disabled by -mod=vendor"
            ),
            import_stack: importer_stack.iter().map(|s| (*s).to_owned()).collect(),
            pos: "main.go:2:8".into(),
        };
        let missing = GoPackage {
            import_path: missing_import.into(),
            incomplete: true,
            error: Some(error.clone()),
            ..Default::default()
        };
        let importer = GoPackage {
            import_path: importer_stack
                .last()
                .copied()
                .unwrap_or("example.com/app")
                .into(),
            dir: importer_dir.to_path_buf(),
            incomplete: true,
            deps_errors: vec![error],
            ..Default::default()
        };
        [missing, importer]
    }

    #[test]
    #[hardwon(
        "#22094: missing vendored packages require absence of the missing package itself, not its importer"
    )]
    fn missing_vendor_package_receipts_require_actual_absence() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().canonicalize().unwrap();
        let project = TestProject::new(&root, Language::Go);
        let dir = root.join("vendor/example.org/v");
        std::fs::create_dir_all(dir.parent().unwrap()).unwrap();
        // Real `go list -deps -json -e -mod=vendor` omits `example.org/v` from
        // `ImportStack`, leaving the importer `example.com/app` at the tail.
        let pkgs = missing_dep_and_importer("example.org/v", &["example.com/app"], &root);
        let (ok, reads) = capture_external_discovery_reads(|| {
            let ok = record_missing_vendor_package_receipts(&project, &root, &root, &pkgs);
            brokk_bifrost_analysis::analyzer::dependency_support::declare_external_discovery_reads_complete();
            ok
        });
        assert!(ok && reads.complete);
        assert!(reads.keys.iter().all(ExternalDiscoveryRead::still_matches));
        std::fs::create_dir(&dir).unwrap();
        assert!(reads.keys.iter().any(|r| !r.still_matches()));
        let (ok, reads) = capture_external_discovery_reads(|| {
            record_missing_vendor_package_receipts(&project, &root, &root, &pkgs)
        });
        assert!(!ok && !reads.complete);
        assert!(reads.keys.iter().any(|r| matches!(
            r,
            ExternalDiscoveryRead::Unverifiable(UnverifiableDiscoveryRead::ProcessOutput)
        )));
        std::fs::remove_dir(&dir).unwrap();
        std::fs::write(&dir, "not a directory").unwrap();
        assert!(!record_missing_vendor_package_receipts(
            &project, &root, &root, &pkgs,
        ));
        #[cfg(unix)]
        {
            std::fs::remove_file(&dir).unwrap();
            std::os::unix::fs::symlink(root.join("missing-target"), &dir).unwrap();
            assert!(!record_missing_vendor_package_receipts(
                &project, &root, &root, &pkgs,
            ));
        }
    }

    #[cfg(unix)]
    #[test]
    #[hardwon(
        "#22094: a successful go list can hide a vendor cache failure even with importer-only ImportStack"
    )]
    fn fake_go_vendor_missing_package_fails_closed() {
        use brokk_bifrost_core::analyzer::config::{GoAnalyzerConfig, GoDependencyDiscoveryMode};
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().canonicalize().unwrap();
        std::fs::create_dir_all(root.join("vendor/example.org/v")).unwrap();
        std::fs::write(
            root.join("go.mod"),
            "module example.com/app\n\ngo 1.23\n\nrequire example.org/v v1.0.0\n",
        )
        .unwrap();
        std::fs::write(
            root.join("vendor/modules.txt"),
            "# example.org/v v1.0.0\n## explicit; go 1.23\nexample.org/v\n",
        )
        .unwrap();
        std::fs::write(
            root.join("main.go"),
            "package main\nimport _ \"example.org/v\"\nfunc main() {}\n",
        )
        .unwrap();
        std::fs::write(root.join("vendor/example.org/v/v.go"), "package v\n").unwrap();
        let shim = root.join("go-shim");
        // Emit the real `go list -deps -json -e -mod=vendor` shape: the missing
        // package carries `Error` with `ImportStack` ending at the importer,
        // and the importer repeats that error in `DepsErrors`.
        let script = format!(
            r##"#!/bin/sh
if [ "$1" = env ]; then
  printf '{{"GOVERSION":"go1.23.1","GOROOT":"{}","GOPATH":"{}","GOMODCACHE":"{}","GOOS":"linux","GOARCH":"amd64","GOWORK":"off"}}'
else
  printf '%s\n%s\n' \
    '{{"ImportPath":"example.org/v","DepOnly":true,"Incomplete":true,"Error":{{"ImportStack":["example.com/app"],"Pos":"main.go:2:8","Err":"cannot find module providing package example.org/v: import lookup disabled by -mod=vendor"}}}}' \
    '{{"Dir":"{}","ImportPath":"example.com/app","Name":"main","Module":{{"Path":"example.com/app","Main":true,"Dir":"{}","GoMod":"{}/go.mod"}},"Incomplete":true,"GoFiles":["main.go"],"Imports":["example.org/v"],"Deps":["example.org/v"],"DepsErrors":[{{"ImportStack":["example.com/app"],"Pos":"main.go:2:8","Err":"cannot find module providing package example.org/v: import lookup disabled by -mod=vendor"}}]}}'
fi
"##,
            root.display(),
            root.display(),
            root.join("gomodcache").display(),
            root.display(),
            root.display(),
            root.display()
        );
        std::fs::write(&shim, script).unwrap();
        std::fs::set_permissions(&shim, std::fs::Permissions::from_mode(0o755)).unwrap();
        let project = TestProject::new(&root, Language::Go);
        let mut config = GoAnalyzerConfig::default();
        config.dependency_discovery.go_executable = Some(shim);
        config.dependency_discovery.mode = GoDependencyDiscoveryMode::CuratedPackEvidence;
        let (outcome, reads) = capture_external_discovery_reads(|| {
            discover_go_packages(&config, &project, &DependencyPackLimits::default(), None)
        });
        assert!(outcome.canonical.is_some(), "fake go list must be parsed");
        assert!(!reads.complete);
        assert!(reads.keys.iter().any(|r| matches!(
            r,
            ExternalDiscoveryRead::Unverifiable(UnverifiableDiscoveryRead::ProcessOutput)
        )));
    }

    #[test]
    #[hardwon(
        "#22094: unbound DepsErrors, conflicting bindings, and untrusted import paths fail closed"
    )]
    fn missing_vendor_package_receipts_reject_unbound_and_untrusted_paths() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().canonicalize().unwrap();
        let project = TestProject::new(&root, Language::Go);

        // Importer `DepsErrors` without a matching missing-package record must
        // refuse certification instead of probing `vendor/<importer>`.
        let [_, unbound_importer] =
            missing_dep_and_importer("example.org/v", &["example.com/app"], &root);
        let (ok, reads) = capture_external_discovery_reads(|| {
            record_missing_vendor_package_receipts(&project, &root, &root, &[unbound_importer])
        });
        assert!(!ok && !reads.complete);

        // Two distinct missing-package records carrying identical error tuples
        // are ambiguous and must fail closed.
        let shared_error = GoPackageError {
            err: "no required module provides package example.org/v".into(),
            import_stack: vec!["example.com/app".into()],
            pos: "main.go:2:8".into(),
        };
        let conflict = [
            GoPackage {
                import_path: "example.org/a".into(),
                incomplete: true,
                error: Some(shared_error.clone()),
                ..Default::default()
            },
            GoPackage {
                import_path: "example.org/b".into(),
                incomplete: true,
                error: Some(shared_error),
                ..Default::default()
            },
        ];
        let (ok, reads) = capture_external_discovery_reads(|| {
            record_missing_vendor_package_receipts(&project, &root, &root, &conflict)
        });
        assert!(!ok && !reads.complete);

        let mut workspace_pkg_error = package("example.com/app", &["example.com/app"], false);
        workspace_pkg_error.dir = root.clone();
        for pkg in [
            package("", &["example.com/app"], false),
            package("app", &["example.com/app"], true),
            workspace_pkg_error,
            package("../escape", &["example.com/app"], false),
            package("a//b", &["example.com/app"], false),
            package("/absolute", &["example.com/app"], false),
            package("a\\b", &["example.com/app"], false),
            package("C:foo", &["example.com/app"], false),
            package("example.org/v [test]", &["example.com/app"], false),
        ] {
            let (ok, reads) = capture_external_discovery_reads(|| {
                record_missing_vendor_package_receipts(&project, &root, &root, &[pkg])
            });
            assert!(!ok && !reads.complete);
        }
    }
}

#[cfg(test)]
mod execution_boundary_tests {
    use super::*;
    use brokk_bifrost_analysis::analyzer::dependency_support::{
        capture_external_discovery_reads, declare_external_discovery_reads_complete,
    };
    use brokk_bifrost_core::analyzer::{
        config::GoAnalyzerConfig, model::Language, project::TestProject,
    };
    use brokk_bifrost_test_macros::hardwon;
    use std::{cell::RefCell, collections::VecDeque};

    struct Runner(RefCell<VecDeque<GoCommandOutput>>);
    impl GoCommandRunner for Runner {
        fn run(
            &self,
            _: &Path,
            _: &Path,
            _: &GoDependencyDiscoveryConfig,
            _: &GoInvocation,
            _: Option<&CancellationToken>,
        ) -> Result<Vec<u8>, GoCommandError> {
            panic!("environment is already supplied")
        }
        fn run_with_stderr(
            &self,
            _: &Path,
            _: &Path,
            _: &GoDependencyDiscoveryConfig,
            _: &GoInvocation,
            _: Option<&CancellationToken>,
        ) -> Result<GoCommandOutput, GoCommandError> {
            Ok(self
                .0
                .borrow_mut()
                .pop_front()
                .expect("unexpected invocation"))
        }
    }

    fn run_case(
        primary_stderr: &[u8],
        cgo_stderr: &[u8],
        cgo_error: Option<&str>,
    ) -> (
        GoDiscoveryOutcome,
        brokk_bifrost_analysis::analyzer::dependency_support::ExternalDiscoveryReads,
    ) {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        std::fs::write(root.join("go.mod"), "module example.test/app\n").unwrap();
        std::fs::create_dir_all(root.join("goroot/src/net")).unwrap();
        std::fs::write(root.join("goroot/src/net/app.go"), "package net\n").unwrap();
        std::fs::write(
            root.join("goroot/src/net/cgo.go"),
            "package net\nimport \"C\"\n",
        )
        .unwrap();
        let project = TestProject::new(&root, Language::Go);
        let selected =
            select_go_build_cache(&[root.clone(), root.clone()], None).expect("usable cache");
        let environment: GoEnvironment = serde_json::from_value(serde_json::json!({"GOROOT": root.join("goroot"), "GOPATH": root.join("gopath"), "GOMODCACHE": root.join("gomodcache"), "GOVERSION":"go1.25.1", "GOWORK":"off", "GOOS":"linux", "GOARCH":"amd64", "GOCACHE":selected})).unwrap();
        let primary = serde_json::json!({"ImportPath":"net", "Name":"net", "Standard":true, "Dir":root.join("goroot/src/net"), "GoFiles":["app.go"], "IgnoredGoFiles":["cgo.go"]});
        let mut cgo = primary.clone();
        cgo["IgnoredGoFiles"] = serde_json::json!([]);
        cgo["CgoFiles"] = serde_json::json!(["cgo.go"]);
        if let Some(error) = cgo_error {
            cgo["Incomplete"] = serde_json::json!(true);
            cgo["Error"] = serde_json::json!({"Err":error});
        }
        let runner = Runner(RefCell::new(VecDeque::from([
            GoCommandOutput {
                stdout: serde_json::to_vec(&primary).unwrap(),
                stderr: primary_stderr.to_vec(),
            },
            GoCommandOutput {
                stdout: serde_json::to_vec(&cgo).unwrap(),
                stderr: cgo_stderr.to_vec(),
            },
        ])));
        let mut config = GoAnalyzerConfig::default();
        config.dependency_discovery.mode = GoDependencyDiscoveryMode::FullProduction;
        let (outcome, reads) = capture_external_discovery_reads(|| {
            let result = discover_domain_with_runner(
                &config,
                &project,
                &DependencyPackLimits::default(),
                None,
                &runner,
                &Default::default(),
                Some((environment, true)),
                None,
                None,
                None,
            );
            declare_external_discovery_reads_complete();
            result
        });
        (outcome, reads)
    }

    #[test]
    #[hardwon("#22094: successful Go lists with stderr must not certify discovery")]
    fn primary_and_cgo_stderr_refuse_carry() {
        for (primary, cgo, code) in [
            (
                b"go: vendor warning".as_slice(),
                b"".as_slice(),
                "go.list_unverified_stderr",
            ),
            (
                b"".as_slice(),
                b"cache warning".as_slice(),
                "go.cgo_probe_unverified_stderr",
            ),
        ] {
            let (outcome, reads) = run_case(primary, cgo, None);
            if !primary.is_empty() {
                assert!(outcome.canonical.is_none());
                assert_eq!(outcome.failure_message(), Some("go: vendor warning"));
            }
            assert!(!reads.complete);
            assert!(reads.keys.iter().any(|r| matches!(
                r,
                ExternalDiscoveryRead::Unverifiable(UnverifiableDiscoveryRead::ProcessOutput)
            )));
            assert!(
                outcome
                    .semantic_packs
                    .diagnostics
                    .iter()
                    .any(|d| d.code == code)
            );
        }
    }

    #[test]
    #[hardwon("#22094: cgo list failures cannot certify an incomplete surface")]
    fn cgo_incomplete_refuses_and_healthy_cgo_is_retained() {
        let (bad, reads) = run_case(b"", b"", Some("open /cache/a5/index-d: permission denied"));
        assert!(!reads.complete);
        assert!(
            bad.semantic_packs
                .diagnostics
                .iter()
                .any(|d| d.code == "go.cgo_probe_incomplete")
        );
        let (good, reads) = run_case(b"", b"", None);
        assert!(reads.complete, "{:?}", reads.keys);
        assert!(
            good.semantic_packs
                .diagnostics
                .iter()
                .any(|d| d.code == "go.cgo_unsupported")
        );
    }

    #[cfg(unix)]
    #[test]
    #[hardwon("#22094: successful system Go commands must retain stderr")]
    fn system_runner_captures_successful_stderr() {
        let invocation = GoInvocation {
            args: vec!["-c".into(), "printf output; printf warning >&2".into()],
            env: vec![],
            stdout_limit: 100,
            description: "stderr probe",
        };
        let output = SystemGoCommandRunner
            .run_with_stderr(
                Path::new("/bin/sh"),
                Path::new("/"),
                &GoDependencyDiscoveryConfig::default(),
                &invocation,
                None,
            )
            .unwrap();
        assert_eq!(output.stdout, b"output");
        assert_eq!(output.stderr, b"warning");
    }
}

#[cfg(test)]
thread_local! {
    static CGO_RECEIPT_COUNT_FOR_TEST: std::cell::Cell<Option<usize>> = const { std::cell::Cell::new(None) };
}

#[cfg(test)]
mod shared_cgo_receipt_tests {
    use super::*;
    use brokk_bifrost_analysis::analyzer::dependency_support::{
        capture_external_discovery_reads, declare_external_discovery_reads_complete,
    };
    use brokk_bifrost_core::analyzer::{
        config::GoAnalyzerConfig, model::Language, project::TestProject,
    };
    use brokk_bifrost_test_macros::hardwon;
    use std::{cell::RefCell, collections::VecDeque};

    struct Runner(RefCell<VecDeque<Vec<u8>>>);
    impl GoCommandRunner for Runner {
        fn run(
            &self,
            _: &Path,
            _: &Path,
            _: &GoDependencyDiscoveryConfig,
            _: &GoInvocation,
            _: Option<&CancellationToken>,
        ) -> Result<Vec<u8>, GoCommandError> {
            Ok(self
                .0
                .borrow_mut()
                .pop_front()
                .expect("unexpected invocation"))
        }
    }

    #[test]
    #[hardwon("#22094: shared cgo inputs must consume the external receipt budget once")]
    fn cgo_shared_external_files_are_charged_once() {
        let workspace = tempfile::tempdir().unwrap();
        let external = tempfile::tempdir().unwrap();
        let root = workspace.path().canonicalize().unwrap();
        let goroot = external.path().canonicalize().unwrap();
        let pkg_dir = goroot.join("src/net");
        std::fs::create_dir_all(&pkg_dir).unwrap();
        std::fs::write(root.join("go.mod"), "module example.test/app\n").unwrap();
        let files: Vec<String> = (0..6).map(|i| format!("file{i}.go")).collect();
        for file in &files {
            std::fs::write(pkg_dir.join(file), "package net\n").unwrap();
        }
        let project = TestProject::new(&root, Language::Go);
        let selected =
            select_go_build_cache(&[root.clone(), root.clone()], None).expect("usable cache");
        let environment: GoEnvironment = serde_json::from_value(serde_json::json!({"GOROOT":goroot, "GOPATH":root.join("gopath"), "GOMODCACHE":root.join("gomodcache"), "GOVERSION":"go1.25.1", "GOWORK":"off", "GOOS":"linux", "GOARCH":"amd64", "GOCACHE":selected})).unwrap();
        let primary = serde_json::json!({"ImportPath":"net", "Name":"net", "Standard":true, "Dir":pkg_dir, "GoFiles":&files[..4], "IgnoredGoFiles":[&files[4]]});
        let mut cgo = primary.clone();
        cgo["IgnoredGoFiles"] = serde_json::json!([]);
        cgo["CgoFiles"] = serde_json::json!([&files[4]]);
        cgo["GoFiles"] = serde_json::json!([&files[0], &files[1], &files[2], &files[3], &files[5]]);
        let runner = Runner(RefCell::new(VecDeque::from([
            serde_json::to_vec(&primary).unwrap(),
            serde_json::to_vec(&cgo).unwrap(),
        ])));
        let mut config = GoAnalyzerConfig::default();
        config.dependency_discovery.mode = GoDependencyDiscoveryMode::FullProduction;
        CGO_RECEIPT_COUNT_FOR_TEST.with(|count| count.set(None));
        let (result, reads) = capture_external_discovery_reads(|| {
            let result = discover_domain_with_runner(
                &config,
                &project,
                &DependencyPackLimits::default(),
                None,
                &runner,
                &Default::default(),
                Some((environment, true)),
                None,
                None,
                None,
            );
            declare_external_discovery_reads_complete();
            result
        });
        assert!(runner.0.borrow().is_empty(), "both lists must run");
        assert!(reads.complete, "{:?}", reads.keys);
        assert!(reads.keys.iter().all(ExternalDiscoveryRead::still_matches));
        assert_eq!(
            CGO_RECEIPT_COUNT_FOR_TEST.with(|count| count.get()),
            Some(6)
        );
        assert_eq!(reads.keys.iter().filter(|read| matches!(read, ExternalDiscoveryRead::File { absolute_path, .. } if absolute_path.starts_with(&pkg_dir))).count(), 6);
        std::fs::write(pkg_dir.join(&files[5]), "package net\n// changed\n").unwrap();
        assert!(reads.keys.iter().any(|read| matches!(read, ExternalDiscoveryRead::File { absolute_path, .. } if absolute_path == &pkg_dir.join(&files[5])) && !read.still_matches()));
        assert!(
            result
                .semantic_packs
                .diagnostics
                .iter()
                .any(|d| d.code == "go.cgo_unsupported")
        );
    }
}

#[cfg(test)]
mod benign_stderr_tests {
    use super::*;
    use brokk_bifrost_test_macros::hardwon;

    #[test]
    #[hardwon("#22094: only warnings for requested empty Go patterns are benign")]
    fn empty_pattern_warnings_are_invocation_bound() {
        let patterns = vec!["./...".to_owned()];
        assert!(go_list_stderr_is_benign(b"", &patterns));
        assert!(go_list_stderr_is_benign(
            b"go: warning: \"./...\" matched no packages\n",
            &patterns
        ));
        assert!(go_list_stderr_is_benign(
            b"go: warning: \"./...\" matched no packages\r\n",
            &patterns
        ));
        for stderr in [
            b"  \n".as_slice(),
            b"go: warning: \"./other/...\" matched no packages\n",
            b"go: warning: \"./...\" matched no packages\ngo: vendor warning\n",
            b"go: warning: \"./...\" matched no packages\n\n",
            b"\xff",
        ] {
            assert!(!go_list_stderr_is_benign(stderr, &patterns), "{stderr:?}");
        }
        let work_patterns = vec!["./m1/...".to_owned(), "./m2/...".to_owned()];
        assert!(go_list_stderr_is_benign(
            b"go: warning: \"./m1/...\" matched no packages\n",
            &work_patterns
        ));
        assert!(!go_list_stderr_is_benign(
            b"go: warning: \"./...\" matched no packages\n",
            &work_patterns
        ));
    }

    #[cfg(unix)]
    #[test]
    #[hardwon("#22094: unverified Go stderr must publish incomplete and retry on refresh")]
    #[allow(
        clippy::disallowed_methods,
        reason = "#12820: inspect publication state in a diagnostic test"
    )]
    fn stderr_failure_reconciles_incomplete_and_retries() {
        use crate::analyzer::go::dependency_packs::{
            GoReconciliationTrigger, reconcile_selected_go_domains,
        };
        use brokk_bifrost_analysis::analyzer::dependency_support::capture_external_discovery_reads;
        use brokk_bifrost_analysis::analyzer::semantic_model::DiagnosticBasis;
        use brokk_bifrost_analysis::analyzer::workspace::WorkspaceAnalyzer;
        use brokk_bifrost_core::analyzer::{
            config::{AnalyzerConfig, GoDependencyDiscoveryMode},
            model::Language,
            project::TestProject,
        };
        use std::{os::unix::fs::PermissionsExt, sync::Arc};
        let temp = tempfile::tempdir().unwrap();
        let base = temp.path().canonicalize().unwrap();
        let root = base.join("workspace");
        let goroot = base.join("goroot");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::create_dir_all(goroot.join("src")).unwrap();
        std::fs::write(goroot.join("VERSION"), "go1.23.1\n").unwrap();
        std::fs::write(root.join("go.mod"), "module example.test/app\n\ngo 1.23\n").unwrap();
        std::fs::write(root.join("main.go"), "package main\nfunc main() {}\n").unwrap();
        let warning = base.join("warn");
        std::fs::write(&warning, "1").unwrap();
        let shim = base.join("go-shim");
        let script = format!(
            r##"#!/bin/sh
if [ "$1" = env ]; then
  printf '{{"GOVERSION":"go1.23.1","GOROOT":"{}","GOPATH":"{}","GOMODCACHE":"{}","GOOS":"linux","GOARCH":"amd64","GOWORK":"off"}}'
else
  printf '{{"ImportPath":"example.test/app","Name":"main","Dir":"{}","Module":{{"Path":"example.test/app","Main":true,"Dir":"{}","GoMod":"{}"}},"GoFiles":["main.go"]}}'
  if [ -f '{}' ]; then printf 'distinctive warning\n' >&2; fi
fi
"##,
            goroot.display(),
            base.display(),
            base.join("gomodcache").display(),
            root.display(),
            root.display(),
            root.join("go.mod").display(),
            warning.display()
        );
        std::fs::write(&shim, script).unwrap();
        std::fs::set_permissions(&shim, std::fs::Permissions::from_mode(0o755)).unwrap();
        let mut config = AnalyzerConfig::default();
        config.go.dependency_discovery.go_executable = Some(shim);
        config.go.dependency_discovery.mode = GoDependencyDiscoveryMode::CuratedPackEvidence;
        let project = Arc::new(TestProject::new(&root, Language::Go));
        let workspace =
            WorkspaceAnalyzer::build_ephemeral_footgun(project, config.clone()).unwrap();
        let cancellation = CancellationToken::new();
        let refresh = || {
            capture_external_discovery_reads(|| {
                reconcile_selected_go_domains(
                    &workspace,
                    &config,
                    &DependencyPackLimits::default(),
                    &cancellation,
                    GoReconciliationTrigger::ExplicitRefresh,
                )
                .unwrap()
            })
        };
        let (failed, reads) = refresh();
        assert!(!failed.complete && !failed.cancelled);
        assert!(!reads.complete);
        assert!(
            failed
                .diagnostics
                .iter()
                .any(|d| d.code == "go.list_unverified_stderr"
                    && d.message == "distinctive warning"
                    && d.basis() == DiagnosticBasis::Unrecorded),
            "{:?}",
            failed.diagnostics
        );
        let conn = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
            workspace.store().unwrap().as_ref(),
        )
        .read_conn()
        .unwrap();
        let incomplete: i64 = conn.query_row("SELECT count(*) FROM go_context_publications p JOIN go_context_selections s USING(selection_id) WHERE p.valid_until IS NULL AND s.domain_dir='' AND p.complete=0 AND s.profile_digest<>?1", rusqlite::params![brokk_bifrost_store::analyzer::store::go_package_context::source_inventory_profile()], |r| r.get(0)).unwrap();
        assert!(
            incomplete > 0,
            "failed context must be published incomplete"
        );
        drop(conn);
        std::fs::remove_file(&warning).unwrap();
        let (recovered, _) = refresh();
        assert!(
            recovered.complete && !recovered.cancelled,
            "{:?}",
            recovered.diagnostics
        );
    }
}
