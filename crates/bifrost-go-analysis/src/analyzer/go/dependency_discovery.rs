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
use brokk_bifrost_core::analyzer::project::Project;
use brokk_bifrost_core::content_digest::{
    FILE_TIMESTAMP_GRANULARITY, FileIdentity, metadata_change_identity, open_regular_file,
};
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

use brokk_bifrost_semantic::analyzer::semantic_model::producer::ExternalArtifactKind;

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

use brokk_bifrost_analysis::analyzer::store::go_package_context::GoOverlaySnapshot;

const MAX_GO_ENV_STDOUT_BYTES: usize = 1024 * 1024;
const MAX_GO_LIST_STDOUT_BYTES: usize = 64 * 1024 * 1024;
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

#[derive(Debug, Clone)]
struct GoInvocation {
    args: Vec<OsString>,
    env: Vec<(OsString, OsString)>,
    stdout_limit: usize,
    description: &'static str,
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
            return Ok(output.stdout);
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

/// All replacement bytes and the Go mapping die together on every return,
/// including cancellation during a bounded process. Nothing is written beside
/// a workspace source file, even when that source does not exist on disk yet.
struct GoOverlayDirectory {
    directory: tempfile::TempDir,
}

impl GoOverlayDirectory {
    fn write(root: &Path, overlays: &GoOverlaySnapshot) -> std::io::Result<Option<Self>> {
        if overlays.files.is_empty() {
            return Ok(None);
        }
        let directory = tempfile::Builder::new()
            .prefix("bifrost-go-overlay-")
            .tempdir()?;
        let mut replacements = BTreeMap::new();
        for (ordinal, file) in overlays.files.iter().enumerate() {
            let destination = directory.path().join(format!("{ordinal}.go"));
            std::fs::write(&destination, &file.bytes)?;
            // Paths are native absolute paths. Portable API renderers must not
            // normalize the path spelling consumed by the host Go tool.
            replacements.insert(root.join(&file.path), destination);
        }
        let mapping = serde_json::to_vec(&serde_json::json!({"Replace": replacements}))?;
        std::fs::write(directory.path().join("overlay.json"), mapping)?;
        Ok(Some(Self { directory }))
    }
}

/// Canonical source membership and the independently filtered semantic product.
/// None means discovery was disabled or failed before decoding primary records.
#[derive(Debug)]
pub struct GoDiscoveryOutcome {
    pub canonical: Option<GoPackageDiscovery>,
    pub semantic_packs: DependencyDiscoveryOutcome,
}

impl From<DependencyDiscoveryOutcome> for GoDiscoveryOutcome {
    fn from(semantic_packs: DependencyDiscoveryOutcome) -> Self {
        Self {
            canonical: None,
            semantic_packs,
        }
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
    overlays: Option<&GoOverlaySnapshot>,
    observed_tool: Option<&FoundHostTool>,
    receipt_cache: Option<&GoReconciliationReceiptCache>,
    observed_workspace_go_sources: Option<
        &brokk_bifrost_analysis::analyzer::store::go_package_context::GoInputObservation,
    >,
) -> GoDiscoveryOutcome {
    let root = project.root().join(&domain.directory);
    let discovery = &config.dependency_discovery;
    if discovery.mode == GoDependencyDiscoveryMode::Disabled {
        return DependencyDiscoveryOutcome::complete(Vec::new()).into();
    }
    if let Err(error) = validate_config(discovery) {
        refuse_with(UnverifiableDiscoveryRead::ProcessOutput);
        return failed_outcome("go.config_invalid", error, cancellation, limits).into();
    }
    if cancellation.is_some_and(CancellationToken::is_cancelled) {
        refuse_with(UnverifiableDiscoveryRead::ProcessOutput);
        return cancelled_outcome().into();
    }
    let executable = discovery
        .go_executable
        .as_deref()
        .unwrap_or_else(|| Path::new("go"));
    let mut base_env = hardened_environment(discovery);
    let gowork = if domain.gowork_path.is_empty() {
        OsString::from("off")
    } else {
        project.root().join(&domain.gowork_path).into_os_string()
    };
    set_env(&mut base_env, "GOWORK", &gowork);
    let env_invocation = go_env_invocation(base_env, "Go environment discovery");
    let mut ext_receipt_count = 0usize;
    let (environment, toolchain_certified) = if let Some(environment) = environment {
        environment
    } else {
        let env_bytes =
            match runner.run(executable, &root, discovery, &env_invocation, cancellation) {
                Ok(bytes) => bytes,
                Err(error) => {
                    refuse_with(UnverifiableDiscoveryRead::ProcessOutput);
                    return failed_outcome("go.env_failed", error.message(), cancellation, limits)
                        .into();
                }
            };
        let environment: GoEnvironment = match serde_json::from_slice(&env_bytes) {
            Ok(environment) => environment,
            Err(error) => {
                refuse_with(UnverifiableDiscoveryRead::ProcessOutput);
                return failed_outcome(
                    "go.env_invalid_json",
                    format!("Go environment discovery returned invalid JSON: {error}"),
                    cancellation,
                    limits,
                )
                .into();
            }
        };
        let toolchain_certified = if let Some(found) = observed_tool {
            record_go_toolchain_observation(
                found,
                &root,
                &gowork,
                &env_invocation,
                discovery,
                &environment,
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
        )
        .into();
    }
    let captured;
    let overlays = if let Some(overlays) = overlays {
        overlays
    } else {
        captured = match GoOverlaySnapshot::capture(project) {
            Ok(overlays) => overlays,
            Err(error) => {
                refuse_with(UnverifiableDiscoveryRead::ProcessOutput);
                return failed_outcome(
                    "go.overlay_capture_failed",
                    error.to_string(),
                    cancellation,
                    limits,
                )
                .into();
            }
        };
        &captured
    };
    // The environment query already supplies the toolchain identity; never
    // probe support by executing a failing list command on older toolchains.
    if !overlays.files.is_empty()
        && go_version(&environment.goversion)
            .is_some_and(|version| version < Version::new(1, 16, 0))
    {
        refuse_with(UnverifiableDiscoveryRead::ProcessOutput);
        return failed_outcome(
            "go.overlay_unsupported_toolchain",
            format!(
                "Go {} does not support -overlay (requires Go 1.16 or newer)",
                environment.goversion
            ),
            cancellation,
            limits,
        )
        .into();
    }
    let overlay = match GoOverlayDirectory::write(project.root(), overlays) {
        Ok(overlay) => overlay,
        Err(error) => {
            refuse_with(UnverifiableDiscoveryRead::ProcessOutput);
            return failed_outcome(
                "go.overlay_write_failed",
                error.to_string(),
                cancellation,
                limits,
            )
            .into();
        }
    };
    let vendor_modules_txt = root.join("vendor").join("modules.txt");
    let vendor = vendor_modules_txt.is_file();
    let base_certified =
        toolchain_certified && record_workspace_file_or_absent(project, &vendor_modules_txt);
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
    if let Some(overlay) = &overlay {
        let mut argument = OsString::from("-overlay=");
        argument.push(overlay.directory.path().join("overlay.json"));
        list_args.push(argument);
    }
    if !build_configuration.tags.is_empty() {
        list_args.push(OsString::from(format!(
            "-tags={}",
            build_configuration.tags.join(",")
        )));
    }
    if domain.gowork_path.is_empty() {
        list_args.extend(discovery.workspace_patterns.iter().map(OsString::from));
    } else {
        list_args.extend(
            domain
                .modules
                .iter()
                .map(|(_, module)| OsString::from(format!("{module}/..."))),
        );
    }
    let list_invocation = GoInvocation {
        args: list_args,
        env: target_environment(
            discovery,
            &environment,
            &build_configuration.goos,
            &build_configuration.goarch,
        ),
        stdout_limit: MAX_GO_LIST_STDOUT_BYTES,
        description: "Go package discovery",
    };
    let package_bytes =
        match runner.run(executable, &root, discovery, &list_invocation, cancellation) {
            Ok(bytes) => bytes,
            Err(error) => {
                if cancellation.is_some_and(CancellationToken::is_cancelled) {
                    refuse_with(UnverifiableDiscoveryRead::ProcessOutput);
                    return failed_outcome("go.list_failed", error.message(), cancellation, limits)
                        .into();
                }
                let exited_normally = error.exited_normally();
                let message = error.message();
                let receipts_certified = if exited_normally {
                    base_certified
                        && record_failed_or_incomplete_list_receipts(
                            project,
                            domain,
                            &root,
                            &environment,
                            vendor,
                            Some(&message),
                            observed_workspace_go_sources,
                        )
                } else {
                    refuse_with(UnverifiableDiscoveryRead::ProcessOutput);
                    false
                };
                let semantic_packs = failed_outcome_with_basis(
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
                        dir: root.clone(),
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
                    })
                    .collect();
                return GoDiscoveryOutcome {
                    canonical: Some(GoPackageDiscovery {
                        domain: domain.clone(),
                        input_digest: None,
                        failure: None,
                        packages,
                        environment: environment.clone(),
                        build_configuration: build_configuration.clone(),
                        workspace_patterns: discovery.workspace_patterns.clone(),
                        vendor,
                    }),
                    semantic_packs,
                };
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
            return failed_outcome("go.list_invalid_json", error, cancellation, limits).into();
        }
    };
    let mut receipts_certified = base_certified
        && record_package_receipts(
            project,
            domain,
            &root,
            &environment,
            &packages,
            vendor,
            discovery.mode,
            &mut ext_receipt_count,
            receipt_cache,
        );
    if packages.iter().any(|package| {
        package.incomplete || package.error.is_some() || !package.deps_errors.is_empty()
    }) {
        if !go_list_incomplete_packages_certified(&packages) {
            refuse_with(UnverifiableDiscoveryRead::ProcessOutput);
            receipts_certified = false;
        } else {
            receipts_certified &= record_failed_or_incomplete_list_receipts(
                project,
                domain,
                &root,
                &environment,
                vendor,
                None,
                observed_workspace_go_sources,
            );
        }
    }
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
    let finish = |semantic_packs| GoDiscoveryOutcome {
        canonical: Some(canonical),
        semantic_packs,
    };
    if !domain.directory.is_empty() {
        return finish(DependencyDiscoveryOutcome::complete(Vec::new()));
    }
    if discovery.mode == GoDependencyDiscoveryMode::CuratedPackEvidence {
        return finish(build_curated_pack_evidence_outcome(
            packages,
            &environment,
            &build_configuration.goos,
            &build_configuration.goarch,
            discovery,
            vendor,
            limits,
            receipts_certified,
        ));
    }
    debug_assert_eq!(discovery.mode, GoDependencyDiscoveryMode::FullProduction);
    if packages.iter().any(|package| {
        package.cgo_files.is_empty()
            && package.ignored_go_files.iter().any(|path| {
                !path
                    .file_name()
                    .and_then(OsStr::to_str)
                    .is_some_and(|name| name.ends_with("_test.go"))
            })
    }) {
        let mut cgo_invocation = list_invocation;
        set_env(&mut cgo_invocation.env, "CGO_ENABLED", OsStr::new("1"));
        cgo_invocation.description = "Go cgo surface discovery";
        let cgo_bytes =
            match runner.run(executable, &root, discovery, &cgo_invocation, cancellation) {
                Ok(bytes) => bytes,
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
        let cgo_packages = match parse_package_stream(&cgo_bytes) {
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
        receipts_certified &= record_package_receipts(
            project,
            domain,
            &root,
            &environment,
            &packages,
            vendor,
            discovery.mode,
            &mut ext_receipt_count,
            receipt_cache,
        );
    }
    finish(build_outcome(
        project,
        packages,
        &environment,
        &root,
        &build_configuration.goos,
        &build_configuration.goarch,
        discovery,
        vendor,
        limits,
        receipts_certified,
    ))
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

fn target_environment(
    config: &GoDependencyDiscoveryConfig,
    environment: &GoEnvironment,
    goos: &str,
    goarch: &str,
) -> Vec<(OsString, OsString)> {
    let mut env = hardened_environment(config);
    set_env(&mut env, "GOOS", OsStr::new(goos));
    set_env(&mut env, "GOARCH", OsStr::new(goarch));
    set_env(&mut env, "GOWORK", OsStr::new(&environment.gowork));
    set_env(&mut env, "GOROOT", environment.goroot.as_os_str());
    set_env(&mut env, "GOPATH", environment.gopath.as_os_str());
    set_env(&mut env, "GOMODCACHE", environment.gomodcache.as_os_str());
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
        let package_record = match validate_package(&package, &root) {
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

fn validate_package(package: &GoPackage, root: &Path) -> Result<DiscoveredGoPackage, String> {
    let canonical_root = root
        .canonicalize()
        .map_err(|error| format!("cannot resolve source root {}: {error}", root.display()))?;
    let canonical_directory = package.dir.canonicalize().map_err(|error| {
        format!(
            "cannot resolve package directory {}: {error}",
            package.dir.display()
        )
    })?;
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
        let canonical_file = path.canonicalize().map_err(|error| {
            format!(
                "cannot resolve selected Go file {}: {error}",
                path.display()
            )
        })?;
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
        if sum.is_file() {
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
        if sum.is_file() {
            metadata.insert(
                format!("module:{}:go.sum", module.path),
                file_identity_in_project(project, &sum)?,
            );
        }
    }
    if metadata.is_empty() {
        for name in ["go.mod", "go.sum"] {
            let path = project_root.join(name);
            if path.is_file() {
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

fn file_identity_in_project(project: &dyn Project, path: &Path) -> Result<String, String> {
    if let Ok(rel) = path.strip_prefix(project.root()) {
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
) -> DependencyDiscoveryOutcome {
    failed_outcome_with_basis(code, message, cancellation, limits, false)
}

fn failed_outcome_with_basis(
    code: &str,
    message: String,
    cancellation: Option<&CancellationToken>,
    limits: &DependencyPackLimits,
    recorded_reads: bool,
) -> DependencyDiscoveryOutcome {
    if cancellation.is_some_and(CancellationToken::is_cancelled) {
        return cancelled_outcome();
    }
    DependencyDiscoveryOutcome {
        incomplete_reason: None,
        dependencies: Vec::new(),
        diagnostics: vec![error_diagnostic_with_basis(
            code,
            None,
            message,
            limits,
            recorded_reads,
        )],
        suppressed_diagnostics: SuppressedDiagnostics::default(),
        complete: false,
        cancelled: false,
        profile: DependencyDiscoveryProfile::default(),
    }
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
    let files = match project.all_files_shared() {
        Ok(files) => files,
        Err(error) => {
            outcome.complete = false;
            outcome.diagnostics.push(error_diagnostic(
                "go.vendor_files",
                None,
                error.to_string(),
                limits,
            ));
            return;
        }
    };
    let mut snapshots = Vec::new();
    // A build file that was not read leaves no row and no gap, so it must
    // also withhold the toolchain floor: it could declare a lower `go` line.
    let mut unread_build_file = false;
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
                outcome.diagnostics.push(error_diagnostic(
                    "go.vendor_evidence_incomplete",
                    None,
                    format!(
                        "{} exceeds the {}-byte evidence limit; vendored module activation may omit modules",
                        file.rel_path().display(),
                        evidence_limits.max_file_bytes
                    ),
                    limits,
                ));
            }
            Err(error) => {
                unread_build_file = true;
                outcome.complete = false;
                outcome.diagnostics.push(error_diagnostic(
                    "go.vendor_files",
                    None,
                    format!("{}: {error}", file.rel_path().display()),
                    limits,
                ));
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
            outcome.diagnostics.push(error_diagnostic(
                "go.vendor_evidence_incomplete",
                None,
                format!(
                    "{}: {}; vendored module activation may omit modules",
                    gap.build_file.display(),
                    gap.message
                ),
                limits,
            ));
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
    let mut env = hardened_environment(config);
    let gowork = if domain.gowork_path.is_empty() {
        OsString::from("off")
    } else {
        project.root().join(&domain.gowork_path).into_os_string()
    };
    set_env(&mut env, "GOWORK", &gowork);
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
    let root = project.root().join(&domain.directory);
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
    let environment: GoEnvironment = match serde_json::from_slice(&bytes) {
        Ok(environment) => environment,
        Err(error) => {
            refuse_with(UnverifiableDiscoveryRead::ProcessOutput);
            return Err(format!("invalid Go environment: {error}"));
        }
    };
    let mut ext_receipt_count = 0usize;
    let toolchain_certified = if let Some(found) = found.as_ref() {
        record_go_toolchain_observation(
            found,
            &root,
            &gowork,
            &env_invocation,
            config,
            &environment,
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
    overlays: &GoOverlaySnapshot,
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
        Some(overlays),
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
    let Ok(rel) = abs_path.strip_prefix(project.root()) else {
        refuse_with(UnverifiableDiscoveryRead::ExternalCacheWalk);
        return false;
    };
    let project_file = ProjectFile::new(project.root().to_path_buf(), rel.to_path_buf());
    match project.read_source_snapshot(&project_file) {
        Ok(_) => true,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            report_external_discovery_read(ExternalDiscoveryRead::AbsentFile {
                absolute_path: abs_path.to_path_buf(),
            });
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
                if ancestor.starts_with(project.root()) {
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
fn record_package_receipts(
    project: &dyn Project,
    domain: &brokk_bifrost_go::package_discovery::GoDiscoveryDomain,
    root: &Path,
    environment: &GoEnvironment,
    packages: &[GoPackage],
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
        let gowork = project.root().join(&domain.gowork_path);
        let gowork_sum = gowork.with_extension("work.sum");
        if !record_workspace_file_or_absent(project, &gowork)
            || !record_workspace_file_or_absent(project, &gowork_sum)
        {
            return false;
        }
    } else if !go_mod.is_file() && !record_ancestor_go_mod_absences(root, project) {
        return false;
    }

    let Ok(canonical_project_root) = project.root().canonicalize() else {
        refuse_with(UnverifiableDiscoveryRead::ExternalCacheWalk);
        return false;
    };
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
            && let Some(vendor_root) = canonical_vendor_root.as_ref()
            && package
                .dir
                .canonicalize()
                .is_ok_and(|canonical_dir| canonical_dir.starts_with(vendor_root))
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
        let Ok(canonical_eff_dir) = effective.dir.canonicalize() else {
            refuse_with(UnverifiableDiscoveryRead::ExternalCacheWalk);
            return false;
        };
        if canonical_eff_dir.starts_with(&canonical_project_root) {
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
        } else if canonical_gomodcache
            .as_ref()
            .is_some_and(|mc| canonical_eff_dir.starts_with(mc))
        {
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
    let rel = abs_path.strip_prefix(project.root()).ok()?;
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

    let Ok(canonical_project_root) = project.root().canonicalize() else {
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
        let gowork_abs = project.root().join(&domain.gowork_path);
        if !gowork_abs.starts_with(project.root()) {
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
            mod_paths.push(project.root().join(dir).join("go.mod"));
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
        if root.strip_prefix(project.root()).is_err() {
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
    let Ok(rel_root) = root.strip_prefix(project.root()) else {
        refuse_with(UnverifiableDiscoveryRead::ExternalCacheWalk);
        return false;
    };
    let Ok(files) = project.all_files_shared() else {
        refuse_with(UnverifiableDiscoveryRead::ExternalCacheWalk);
        return false;
    };
    for file in files.iter() {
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

    #[test]
    fn go_overlay_discovery_cancellation_removes_only_request_files() {
        let fixture = crate::inline_project::InlineTestProject::with_language(Language::Go)
            .file("main.go", "package main\nfunc main(){}\n")
            .build();
        let overlay =
            brokk_bifrost_core::analyzer::project::OverlayProject::new(fixture.project_dyn());
        overlay.set(
            fixture.file("main.go").abs_path(),
            "package main\nfunc main(){ println(1) }\n".into(),
        );
        overlay.set(fixture.file("new.go").abs_path(), "package main\n".into());
        struct CancelRunner {
            directory: RefCell<Option<PathBuf>>,
            runs: std::cell::Cell<usize>,
        }
        impl GoCommandRunner for CancelRunner {
            fn run(
                &self,
                _executable: &Path,
                root: &Path,
                _config: &GoDependencyDiscoveryConfig,
                invocation: &GoInvocation,
                cancellation: Option<&CancellationToken>,
            ) -> Result<Vec<u8>, GoCommandError> {
                self.runs.set(self.runs.get() + 1);
                if invocation.args[0] == "env" {
                    return Ok(environment(root));
                }
                let argument = invocation
                    .args
                    .iter()
                    .find_map(|arg| arg.to_str().and_then(|arg| arg.strip_prefix("-overlay=")))
                    .unwrap();
                let mapping: serde_json::Value =
                    serde_json::from_slice(&std::fs::read(argument).unwrap()).unwrap();
                let directory = Path::new(argument).parent().unwrap();
                assert!(!directory.starts_with(root));
                let replacements = mapping["Replace"].as_object().unwrap();
                assert_eq!(replacements.len(), 2);
                for (source, replacement) in replacements {
                    assert!(Path::new(source).is_absolute());
                    let replacement = Path::new(replacement.as_str().unwrap());
                    assert!(replacement.starts_with(directory));
                    assert!(replacement.is_file());
                }
                assert_eq!(
                    std::fs::read_to_string(root.join("main.go")).unwrap(),
                    "package main\nfunc main(){}\n"
                );
                assert!(!root.join("new.go").exists());
                *self.directory.borrow_mut() = Some(directory.to_path_buf());
                cancellation.unwrap().cancel();
                Err(GoCommandError::ProcessFailure {
                    message: "cancelled during discovery".into(),
                })
            }
        }
        let runner = CancelRunner {
            directory: RefCell::new(None),
            runs: std::cell::Cell::new(0),
        };
        let cancellation = CancellationToken::new();
        let result = discover_with_runner(
            &config(),
            &overlay,
            &Default::default(),
            Some(&cancellation),
            &runner,
        );
        assert!(!result.semantic_packs.complete);
        assert_eq!(runner.runs.get(), 2, "overlay adds no tool invocations");
        let directory = runner.directory.borrow();
        assert!(
            !directory.as_ref().unwrap().exists(),
            "drop removes overlay after cancellation"
        );
    }

    #[test]
    fn go_overlay_rejects_old_toolchain_without_list() {
        let fixture = crate::inline_project::InlineTestProject::with_language(Language::Go)
            .file("main.go", "package main\n")
            .build();
        let overlay =
            brokk_bifrost_core::analyzer::project::OverlayProject::new(fixture.project_dyn());
        overlay.set(
            fixture.file("main.go").abs_path(),
            "package main\nfunc main(){}\n".into(),
        );
        let mut env: serde_json::Value =
            serde_json::from_slice(&environment(fixture.root())).unwrap();
        for version in ["go1.15", "go1.15.15"] {
            env["GOVERSION"] = version.into();
            let runner = FakeRunner::with_outputs([serde_json::to_vec(&env).unwrap()]);
            let outcome =
                discover_with_runner(&config(), &overlay, &Default::default(), None, &runner);
            assert!(!outcome.semantic_packs.complete);
            assert!(
                outcome
                    .semantic_packs
                    .diagnostics
                    .iter()
                    .any(|diagnostic| diagnostic.code == "go.overlay_unsupported_toolchain"),
                "{outcome:?}"
            );
            assert_eq!(runner.invocations.borrow().len(), 1);
        }
    }

    #[cfg(unix)]
    #[test]
    #[hardwon(
        "#13570: GC erased origin membership needed for body-only saves and overlays (#7154)"
    )]
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
    )]
    fn installed_go_overlay_membership_discovery_and_unchanged_save_reuse() {
        use brokk_bifrost_analysis::analyzer::workspace::{
            DependencyPackEcosystem, WorkspaceAnalyzer,
        };
        use brokk_bifrost_core::analyzer::config::AnalyzerConfig;
        use brokk_bifrost_core::analyzer::project::OverlayProject;
        use std::collections::BTreeSet;
        use std::os::unix::fs::PermissionsExt;
        use std::sync::Arc;
        let go = if let Some(go) = std::env::var_os("BIFROST_GC_GO_CHILD_TOOL") {
            assert!(
                Command::new("go").arg("version").output().is_err(),
                "the regression child must have no Go launcher on PATH"
            );
            PathBuf::from(go)
        } else {
            let Ok(output) = Command::new("go").args(["env", "GOROOT"]).output() else {
                return;
            };
            if !output.status.success() {
                return;
            }
            let go = PathBuf::from(String::from_utf8(output.stdout).unwrap().trim()).join("bin/go");
            let filtered = tempfile::tempdir().unwrap();
            let mut search = Vec::new();
            for (index, directory) in
                std::env::split_paths(&std::env::var_os("PATH").unwrap_or_default()).enumerate()
            {
                if !directory.join("go").is_file() {
                    search.push(directory);
                    continue;
                }
                let clean = filtered.path().join(index.to_string());
                std::fs::create_dir(&clean).unwrap();
                for entry in std::fs::read_dir(directory.canonicalize().unwrap()).unwrap() {
                    let entry = entry.unwrap();
                    if entry.file_name() != "go" {
                        std::os::unix::fs::symlink(entry.path(), clean.join(entry.file_name()))
                            .unwrap();
                    }
                }
                search.push(clean);
            }
            let result = Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "analyzer::go::dependency_discovery::tests::installed_go_overlay_membership_discovery_and_unchanged_save_reuse", "--nocapture"])
                .env("BIFROST_GC_GO_CHILD_TOOL", &go)
                .env("PATH", std::env::join_paths(search).unwrap())
                .output().unwrap();
            assert!(result.status.success(), "{result:?}");
            assert!(
                String::from_utf8_lossy(&result.stdout).contains("1 passed; 0 failed"),
                "{result:?}"
            );
            return;
        };
        let fixture = crate::inline_project::InlineTestProject::with_language(Language::Go)
            .file("go.mod", "module example.test/overlay\n\ngo 1.22\n")
            .file("consumer.go", "package overlay\nfunc Run(){}\n")
            .file("new/new.go", "package new\nfunc New(){}\n")
            .with_git()
            .build();
        let log = fixture.root().join("go-runs");
        let quote = |path: &Path| format!("'{}'", path.to_string_lossy().replace('\'', "'\\''"));
        let wrapper = fixture.root().join("go-wrapper");
        let blocked = fixture.root().join("go-list-unavailable");
        std::fs::write(
            &wrapper,
            format!(
                "#!/bin/sh\nif [ \"$1\" = list ]; then echo list >> {}; if [ -e {} ]; then exit 127; fi; fi\nexec {} \"$@\"\n",
                quote(&log),
                quote(&blocked),
                quote(&go)
            ),
        )
        .unwrap();
        std::fs::set_permissions(&wrapper, std::fs::Permissions::from_mode(0o755)).unwrap();
        let overlay = Arc::new(OverlayProject::new(fixture.project_dyn()));
        let mut config = AnalyzerConfig::default();
        config.go.dependency_discovery.mode = GoDependencyDiscoveryMode::CuratedPackEvidence;
        config.go.dependency_discovery.go_executable = Some(wrapper);
        let mut workspace = WorkspaceAnalyzer::build_persisted_without_automatic_gc(
            overlay.clone(),
            config.clone(),
        )
        .unwrap();
        let outcome = workspace.resolve_dependency_discovery(
            DependencyPackEcosystem::Go,
            &config,
            &Default::default(),
            &CancellationToken::new(),
        );
        assert!(outcome.complete, "{outcome:?}");
        let runs = || {
            std::fs::read_to_string(&log)
                .unwrap_or_default()
                .lines()
                .count()
        };
        let context = |workspace: &WorkspaceAnalyzer| {
            let conn = workspace.store().unwrap().read_conn().unwrap();
            conn.query_row("SELECT p.context_id FROM go_context_publications p JOIN go_context_selections s USING(selection_id) WHERE s.profile_digest<>?1 AND p.valid_until IS NULL",[brokk_bifrost_analysis::analyzer::store::go_package_context::source_inventory_profile()],|row|row.get::<_,i64>(0)).unwrap()
        };
        let publications = |workspace: &WorkspaceAnalyzer| {
            let conn = workspace.store().unwrap().read_conn().unwrap();
            conn.query_row("SELECT count(*) FROM go_context_publications p JOIN go_context_selections s USING(selection_id) WHERE s.profile_digest<>?1",[brokk_bifrost_analysis::analyzer::store::go_package_context::source_inventory_profile()],|row|row.get::<_,i64>(0)).unwrap()
        };
        // Equal-output saves move the input key without moving valid_from.
        // A later body overlay must still compare the recorded membership.
        fixture
            .file("consumer.go")
            .write("package overlay\nfunc Run(){println(0)}\n")
            .unwrap();
        workspace = workspace.update(&BTreeSet::from([fixture.file("consumer.go")]));
        let original = context(&workspace);
        let db = workspace.persisted_store_path().unwrap();
        let repo = git2::Repository::open(fixture.root()).unwrap();
        let collected = brokk_bifrost_core::cache_gc::force_gc(&db, &repo, fixture.root()).unwrap();
        assert!(collected.ran);
        let go_analyzer = brokk_bifrost_analysis::analyzer::resolve_analyzer::<
            crate::analyzer::go::GoAnalyzer,
        >(workspace.analyzer())
        .unwrap();
        let snapshot = go_analyzer.selected_snapshot_for_test().unwrap();
        let store = workspace.store().unwrap();
        let inventory = store.selected_go_context(&snapshot,
            &brokk_bifrost_analysis::analyzer::store::go_package_context::source_inventory_profile()).unwrap().unwrap();
        assert!(
            store
                .go_source_inventory_membership_unchanged(
                    &snapshot,
                    &inventory,
                    fixture.root(),
                    &["consumer.go".to_owned()],
                    &CancellationToken::new()
                )
                .unwrap(),
            "a live context keeps the origin file versions that certify membership"
        );
        let scans = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counted = Arc::clone(&scans);
        let conn = store.read_conn().unwrap();
        let subscription = brokk_bifrost_core::cache_db::sql_profile::subscribe_test_statements(
            &conn,
            Arc::new(move |sql| {
                if sql.starts_with("SELECT f.file_version_id,f.rel_path,f.blob_oid,a.package_name")
                    && sql.ends_with(" ORDER BY f.rel_path")
                {
                    counted.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                }
            }),
        );
        drop(conn);
        fixture
            .file("consumer.go")
            .write("package overlay\nfunc Run(){println(7)}\n")
            .unwrap();
        workspace = workspace.update(&BTreeSet::from([fixture.file("consumer.go")]));
        assert_eq!(
            scans.load(std::sync::atomic::Ordering::Relaxed),
            0,
            "a second body-only edit must keep its proof without a whole inventory scan"
        );
        drop(subscription);
        // Disk saves reconcile discovery inputs separately. The overlay must
        // reuse its live context even with discovery unavailable.
        std::fs::write(&blocked, "list is unavailable for the overlay").unwrap();
        let before = runs();
        let before_publications = publications(&workspace);
        let consumer = fixture.file("consumer.go");
        overlay.set(
            consumer.abs_path(),
            "package overlay\nfunc Run(){println(1)}\n".into(),
        );
        workspace = workspace.update(&BTreeSet::from([consumer.clone()]));
        assert_eq!(runs(), before, "body-only overlay runs no discovery");
        assert_eq!(context(&workspace), original);
        assert_eq!(
            publications(&workspace),
            before_publications,
            "body-only overlay publishes nothing"
        );
        std::fs::remove_file(&blocked).unwrap();
        let edited =
            "package overlay\nimport \"example.test/overlay/new\"\nfunc Run(){new.New()}\n";
        overlay.set(consumer.abs_path(), edited.into());
        let provider = fixture.file("new/new.go");
        overlay.set(
            provider.abs_path(),
            "package new\nfunc New(){println(2)}\n".into(),
        );
        workspace = workspace.update(&BTreeSet::from([consumer.clone(), provider]));
        assert_eq!(
            runs(),
            before + 1,
            "one existing discovery invocation per changed domain"
        );
        assert_eq!(
            publications(&workspace),
            before_publications + 1,
            "one tool context published for import edit"
        );
        let imported = context(&workspace);
        assert_ne!(imported, original);
        overlay.set(
            consumer.abs_path(),
            edited.replace("new.New()", "new.New();println(3)"),
        );
        workspace = workspace.update(&BTreeSet::from([consumer.clone()]));
        assert_eq!(
            runs(),
            before + 1,
            "a body edit after an unsaved import also reuses placement"
        );
        assert_eq!(publications(&workspace), before_publications + 1);
        overlay.set(consumer.abs_path(), edited.into());
        workspace = workspace.update(&BTreeSet::from([consumer.clone()]));
        assert_eq!(runs(), before + 1);
        consumer.write(edited).unwrap();
        overlay.clear(&consumer.abs_path());
        workspace = workspace.update(&BTreeSet::from([consumer.clone()]));
        assert_eq!(runs(), before + 1, "unchanged save does no discovery");
        assert_eq!(context(&workspace), imported);
        let snapshot = {
            let conn = workspace.store().unwrap().read_conn().unwrap();
            conn.query_row("SELECT workspace_id,generation,revision FROM workspace_heads WHERE lang='go'",[],|row|Ok(brokk_bifrost_analysis::analyzer::store::WorkspaceSnapshotId {
                workspace_id:brokk_bifrost_analysis::analyzer::store::WorkspaceId::for_root(fixture.root()),lang:"go".into(),
                generation:brokk_bifrost_analysis::analyzer::store::GenerationId::from_persisted(row.get(1)?),revision:row.get(2)? })).unwrap()
        };
        let observe = |workspace: &WorkspaceAnalyzer| {
            workspace
                .store()
                .unwrap()
                .observe_go_context_inputs(
                    &snapshot,
                    workspace.analyzer().project(),
                    &CancellationToken::new(),
                )
                .unwrap()
        };
        let observed = observe(&workspace);
        std::fs::File::open(consumer.abs_path())
            .unwrap()
            .set_times(
                std::fs::FileTimes::new()
                    .set_modified(std::time::SystemTime::now() + Duration::from_secs(60)),
            )
            .unwrap();
        assert!(
            matches!((observed,observe(&workspace)),(brokk_bifrost_analysis::analyzer::store::go_package_context::GoInputObservationOutcome::Ready(before),brokk_bifrost_analysis::analyzer::store::go_package_context::GoInputObservationOutcome::Ready(after)) if before==after),
            "mtime does not participate in observation"
        );
        workspace = workspace.update(&BTreeSet::from([consumer]));
        assert_eq!(
            runs(),
            before + 1,
            "equal-byte mtime touch does no discovery"
        );
        assert_eq!(context(&workspace), imported);
        let added = fixture.file("added.go");
        overlay.set(
            added.abs_path(),
            "package overlay\nimport \"example.test/overlay/new\"\nfunc Added(){new.New()}\n"
                .into(),
        );
        workspace = workspace.update(&BTreeSet::from([added]));
        assert_eq!(runs(), before + 2, "missing predecessor triggers discovery");
        assert_eq!(publications(&workspace), before_publications + 2);
        let conn = workspace.store().unwrap().read_conn().unwrap();
        assert!(conn.query_row("SELECT EXISTS(SELECT 1 FROM go_package_files f JOIN go_package_instances p USING(package_id) WHERE f.rel_path='added.go' AND p.context_id=?1)",[context(&workspace)],|row|row.get::<_,bool>(0)).unwrap(),"Go must list the new unsaved file");
        drop(conn);
        let mut latest = snapshot.clone();
        latest.revision = workspace
            .store()
            .unwrap()
            .read_conn()
            .unwrap()
            .query_row(
                "SELECT revision FROM workspace_heads WHERE lang='go'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        let captured = GoOverlaySnapshot::capture(workspace.analyzer().project()).unwrap();
        let store = workspace.store().unwrap();
        assert!(matches!(store.observe_go_context_inputs_with_overlay(&latest,workspace.analyzer().project(),&CancellationToken::new(),&captured).unwrap(),brokk_bifrost_analysis::analyzer::store::go_package_context::GoInputObservationOutcome::Ready(_)));
        overlay.set(
            fixture.file("added.go").abs_path(),
            "package overlay\nfunc Added(){}\n".into(),
        );
        assert!(matches!(store.observe_go_context_inputs_with_overlay(&latest,workspace.analyzer().project(),&CancellationToken::new(),&captured).unwrap(),brokk_bifrost_analysis::analyzer::store::go_package_context::GoInputObservationOutcome::InputsChanged(_)),"a newer buffer cannot validate a captured discovery");
        assert!(overlay.clear(&fixture.file("added.go").abs_path()));
        assert!(!fixture.file("added.go").abs_path().exists());
        assert!(
            matches!(
                store.observe_go_context_inputs_with_overlay(
                    &latest,
                    workspace.analyzer().project(),
                    &CancellationToken::new(),
                    &captured,
                ).unwrap(),
                brokk_bifrost_analysis::analyzer::store::go_package_context::GoInputObservationOutcome::InputsChanged(
                    brokk_bifrost_analysis::analyzer::store::go_package_context::GoInputChange::Missing { path, .. }
                ) if path == "added.go"
            ),
            "closing a new unsaved file must refuse publication without an I/O error"
        );
    }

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
        brokk_bifrost_analysis::analyzer::store::go_package_context::base_profile_digest(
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
        std::fs::write(&wrapper,format!("#!/bin/sh\nif [ \"$1\" = list ]; then pwd >> {}; if [ -f \"$PWD/fail-list\" ]; then echo forced-offline >&2; exit 1; fi; fi\nexec {} \"$@\"\n",quote(&log),quote(&go))).unwrap();
        std::fs::set_permissions(&wrapper, std::fs::Permissions::from_mode(0o755)).unwrap();
        let mut config = AnalyzerConfig::default();
        config.go.dependency_discovery.go_executable = Some(wrapper);
        config.go.dependency_discovery.timeout = Duration::from_secs(30);
        let database = tempfile::tempdir().unwrap();
        let store = std::sync::Arc::new(
            brokk_bifrost_analysis::analyzer::store::AnalyzerStore::open_persistent(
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
        let context = |workspace: &WorkspaceAnalyzer, directory: &str| {
            let conn = workspace.store().unwrap().read_conn().unwrap();
            conn.query_row("SELECT p.context_id,s.profile_digest,p.complete FROM go_context_selections s JOIN go_context_publications p USING(selection_id) WHERE s.domain_dir=?1 AND p.valid_until IS NULL AND s.profile_digest<>?2",
                rusqlite::params![directory,brokk_bifrost_analysis::analyzer::store::go_package_context::source_inventory_profile()],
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
        clear();
        let summary = |workspace: &WorkspaceAnalyzer| {
            let conn = workspace.store().unwrap().read_conn().unwrap();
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
            brokk_bifrost_analysis::analyzer::store::go_package_context::profile_digest(
                &replacement
            )
            .as_slice(),
            root.1,
            "replacement must target the request's profile"
        );
        let store = workspace.store().unwrap();
        let snapshot = analyzer.selected_snapshot_for_test().unwrap();
        let cancellation = CancellationToken::new();
        let brokk_bifrost_analysis::analyzer::store::go_package_context::GoInputObservationOutcome::Ready(observation) = store.observe_go_context_inputs(&snapshot, fixture.project_dyn().as_ref(), &cancellation).unwrap() else { panic!("selected inputs") };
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
                let brokk_bifrost_analysis::analyzer::store::go_package_context::GoContextPublicationOutcome::Published(replaced) = store.publish_go_package_context(snapshot, fixture.root().to_path_buf(), None, &observation, &observation, replacement, &cancellation).unwrap() else {panic!("replacement must publish")};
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
            workspace.store().unwrap().conn.execute(move |conn| {
                assert_eq!(conn.execute("UPDATE go_context_publications SET valid_until=?2 WHERE context_id=?1 AND valid_until IS NULL", rusqlite::params![nested_id, snapshot.revision]).unwrap(), 1);
            });
            assert!(matches!(operation.finish_native(Vec::<()>::new(), &brokk_bifrost_analysis::analyzer::resolution::model::ResolutionCompletion::Complete, &token).unwrap(), brokk_bifrost_analysis::analyzer::store::resolution_operation::SelectedResolutionOperationOutcome::Stale(_)), "all bound contexts must still certify the result");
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

        // Workspace construction may already have listed the module. Count only
        // the invocations `activate_dependency_packs` adds.
        let call_log = || std::fs::read_to_string(&list_count_file).unwrap_or_default();
        let calls_before = call_log().lines().count();
        let _ = analyzer.activate_dependency_packs(&config, &[DependencyPackEcosystem::Go], ctx);
        let calls_after_first = call_log().lines().count();
        assert_eq!(
            calls_after_first,
            calls_before + 1,
            "first activation must run go list once (before {calls_before}):\n{}",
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
            brokk_bifrost_analysis::analyzer::store::AnalyzerStore::open_persistent(&store_path)
                .expect("open persistent store"),
        );
        let project: Arc<dyn Project> = Arc::new(TestProject::new(&workspace, Language::Go));
        let store_context =
            brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::store_context_from_shared_store(
                project.as_ref(),
                Arc::clone(&store),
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
                Arc::clone(&store),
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
}
