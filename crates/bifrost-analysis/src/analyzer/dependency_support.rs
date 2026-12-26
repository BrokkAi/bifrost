use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, Read};
use std::marker::PhantomData;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use crate::CancellationToken;
use crate::analyzer::semantic_model::ExternalDiscoveryRead;
use crate::analyzer::semantic_model::{
    ArtifactProducerLimits, BoundedProducerDiagnostics, DependencyPackDiagnostic,
    DependencyPackDiagnosticFields, DependencyPackDiagnosticSeverity, DependencyPackLimits,
    DependencyPackProduction, DependencyProvenance, ExactArtifact, Locator, ProducerDiagnostic,
    ProducerDiagnosticSeverity, SuppressedDiagnostics, read_exact_artifact_while,
};

/// Package names paired with their sorted distinct raw lock versions.
pub type AmbiguousPackageVersions = Vec<(String, Vec<String>)>;

/// Attach activation-only ambiguity to all matching package evidence rows.
pub fn block_ambiguous_packages(
    rows: &mut [crate::analyzer::semantic_model::ResolvedDependency],
    ecosystem: &str,
    ambiguous: &[(String, Vec<String>)],
) {
    use brokk_bifrost_semantic_model::analyzer::semantic_model::runtime::AuthoredActivationBlock;
    let mut packages = std::collections::HashMap::new();
    for (name, versions) in ambiguous {
        packages.entry(name.as_str()).or_insert(versions);
    }
    for row in rows {
        if row.evidence.ecosystem != ecosystem {
            continue;
        }
        if let Some(package) = &row.evidence.package
            && let Some(versions) = packages.get(package.name.as_str())
        {
            row.evidence.authored_block = Some(AuthoredActivationBlock::ambiguous_locked_versions(
                (*versions).clone(),
            ));
        }
    }
}

/// All observed raw versions count, including non-activating observations.
pub fn ambiguous_package_versions<P: AsRef<str>, V: AsRef<str>, R>(
    observations: &[(P, V, Option<R>)],
) -> AmbiguousPackageVersions {
    let mut packages = BTreeMap::<&str, BTreeSet<&str>>::new();
    for (package, version, _) in observations {
        packages
            .entry(package.as_ref())
            .or_default()
            .insert(version.as_ref());
    }
    packages
        .into_iter()
        .filter_map(|(package, versions)| {
            (versions.len() >= 2).then(|| {
                (
                    package.to_owned(),
                    versions.into_iter().map(str::to_owned).collect(),
                )
            })
        })
        .collect()
}

/// What workspace-wide activation decides for one package.
#[derive(Debug, PartialEq, Eq)]
pub enum PackageVersionActivation<V, R> {
    /// Every observation names this one version, with activating rows in observation order.
    Unique { version: V, rows: Vec<R> },
    /// More than one distinct version, sorted and deduplicated; nothing activates.
    Ambiguous(Vec<V>),
}

/// Group activation observations across the workspace. One version's models would
/// apply to code loading another, so callers report
/// `<ecosystem>.lockfile.ambiguous_activation` for ambiguous packages. `None`
/// observations block activation but do not themselves activate a row. Packages
/// without activating rows are omitted; packages are returned in ascending order.
pub fn workspace_version_activations<P: Ord, V: Ord, R>(
    observations: impl IntoIterator<Item = (P, V, Option<R>)>,
) -> Vec<(P, PackageVersionActivation<V, R>)> {
    let mut packages = BTreeMap::<P, (BTreeSet<V>, Vec<R>)>::new();
    for (package, version, row) in observations {
        let (versions, rows) = packages.entry(package).or_default();
        versions.insert(version);
        if let Some(row) = row {
            rows.push(row);
        }
    }
    packages
        .into_iter()
        .filter_map(|(package, (versions, rows))| {
            if rows.is_empty() {
                return None;
            }
            let mut versions = versions.into_iter().collect::<Vec<_>>();
            let result = if versions.len() == 1 {
                PackageVersionActivation::Unique {
                    version: versions
                        .pop()
                        .expect("a package with activating rows has a version"),
                    rows,
                }
            } else {
                PackageVersionActivation::Ambiguous(versions)
            };
            Some((package, result))
        })
        .collect()
}

#[cfg(test)]
mod version_activation_tests {
    use super::{PackageVersionActivation::*, workspace_version_activations};

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#19791: non-activating lock observations must block raw version splits"
    )]
    fn raw_ambiguity_includes_nonactivating_observations() {
        let observations = [
            ("rack", "7.0.8", Some(())),
            ("rack", "7.0.8.1", None),
            ("npm", "1.0.0", Some(())),
            ("npm", "non-semver", None),
            ("pre", "1.0.0.rc1", None),
            ("pre", "1.0.0", None),
        ];
        let result = super::ambiguous_package_versions(&observations);
        assert_eq!(
            result,
            vec![
                ("npm".into(), vec!["1.0.0".into(), "non-semver".into()]),
                ("pre".into(), vec!["1.0.0".into(), "1.0.0.rc1".into()]),
                ("rack".into(), vec!["7.0.8".into(), "7.0.8.1".into()])
            ]
        );
    }

    #[test]
    fn groups_versions_and_preserves_activating_order() {
        let observations = [
            ("z", 1, Some("first")),
            ("a", 3, Some("a")),
            ("z", 1, None),
            ("z", 1, Some("second")),
            ("b", 3, Some("b")),
            ("b", 1, None),
            ("b", 3, None),
            ("c", 1, None),
            ("c", 2, None),
            ("d", 2, Some("d")),
            ("d", 1, Some("e")),
            ("d", 2, None),
        ];
        assert_eq!(
            workspace_version_activations(observations),
            vec![
                (
                    "a",
                    Unique {
                        version: 3,
                        rows: vec!["a"]
                    }
                ),
                ("b", Ambiguous(vec![1, 3])),
                ("d", Ambiguous(vec![1, 2])),
                (
                    "z",
                    Unique {
                        version: 1,
                        rows: vec!["first", "second"]
                    }
                ),
            ]
        );
    }
}

#[derive(Debug, Clone, Default)]
pub struct ExternalDiscoveryReads {
    pub keys: Vec<ExternalDiscoveryRead>,
    pub complete: bool,
    refused: bool,
}

impl ExternalDiscoveryReads {
    /// Mark the capture incomplete because the project-read ledger saw reads it
    /// could not name.
    pub fn refuse_unbounded_project_reads(&mut self) {
        self.refused = true;
        self.complete = false;
    }

    pub fn is_refused(&self) -> bool {
        self.refused
    }
}

thread_local! {
    static EXTERNAL_DISCOVERY_CAPTURE: RefCell<ExternalDiscoveryCapture> = const { RefCell::new(ExternalDiscoveryCapture { reads: None }) };
}

/// The external reads one discovery records. A capture is request scoped, not
/// thread scoped: a worker that serves the discovery installs a handle taken
/// on the capturing thread, as `ReadAttribution::for_request` transports
/// project reads. Reads reported on a thread with no installed handle belong
/// to no discovery and are dropped.
///
/// Each worker installs its own [`fork`](Self::fork) and the capturing thread
/// [`merge`](Self::merge)s the forks in a fixed order after joining them, so
/// the recorded order, and the identity hashed from it, does not depend on
/// which worker finished first.
#[derive(Clone, Default)]
pub struct ExternalDiscoveryCapture {
    reads: Option<Arc<Mutex<ExternalDiscoveryReads>>>,
}

/// Restores the previous capture on the installing thread.
pub struct ExternalDiscoveryCaptureGuard {
    previous: ExternalDiscoveryCapture,
    // Like MutexGuard: must drop on the thread that installed it.
    _thread: PhantomData<std::sync::MutexGuard<'static, ()>>,
}

impl Drop for ExternalDiscoveryCaptureGuard {
    fn drop(&mut self) {
        let previous = std::mem::take(&mut self.previous);
        EXTERNAL_DISCOVERY_CAPTURE.with(|slot| *slot.borrow_mut() = previous);
    }
}

impl ExternalDiscoveryCapture {
    /// The capture of the discovery running on this thread. Outside a
    /// capture the handle is inert: installing it and reporting through it
    /// record nothing, exactly as a report outside a capture records nothing.
    pub fn current() -> Self {
        EXTERNAL_DISCOVERY_CAPTURE.with(|slot| slot.borrow().clone())
    }

    /// An empty capture whose reads join this one at [`merge`](Self::merge).
    pub fn fork(&self) -> Self {
        Self {
            reads: self.reads.as_ref().map(|_| Arc::default()),
        }
    }

    /// A new recording capture, even when the current thread is not inside
    /// [`capture_external_discovery_reads`].
    pub fn new_recording() -> Self {
        Self {
            reads: Some(Arc::default()),
        }
    }

    /// Clone the reads recorded so far in this capture, if it is recording.
    pub fn snapshot(&self) -> Option<ExternalDiscoveryReads> {
        self.reads.as_ref().map(|reads| {
            let mut snapshot = lock(reads).clone();
            dedup_external_discovery_reads(&mut snapshot.keys);
            snapshot
        })
    }

    /// Append a joined worker's reads, and its refusal, to this capture. A
    /// worker cannot declare the discovery complete; only the capturing
    /// thread can.
    pub fn merge(&self, fork: Self) {
        let (Some(reads), Some(fork)) = (&self.reads, fork.reads) else {
            return;
        };
        let fork = std::mem::take(&mut *lock(&fork));
        debug_assert!(
            !fork.complete,
            "a worker declared external discovery reads complete"
        );
        let mut reads = lock(reads);
        reads.keys.extend(fork.keys);
        dedup_external_discovery_reads(&mut reads.keys);
        if fork.refused {
            reads.refused = true;
            reads.complete = false;
        }
    }

    /// Route this thread's reports to this capture until the guard drops.
    pub fn install(&self) -> ExternalDiscoveryCaptureGuard {
        let previous = EXTERNAL_DISCOVERY_CAPTURE
            .with(|slot| std::mem::replace(&mut *slot.borrow_mut(), self.clone()));
        ExternalDiscoveryCaptureGuard {
            previous,
            _thread: PhantomData,
        }
    }

    fn with_reads(&self, f: impl FnOnce(&mut ExternalDiscoveryReads)) {
        if let Some(reads) = &self.reads {
            f(&mut lock(reads));
        }
    }
}

fn lock(
    reads: &Mutex<ExternalDiscoveryReads>,
) -> std::sync::MutexGuard<'_, ExternalDiscoveryReads> {
    // Reads are append-only; a panicking worker leaves them consistent.
    reads
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn with_current_reads(f: impl FnOnce(&mut ExternalDiscoveryReads)) {
    // Clone out of the slot: a report must never hold the slot borrowed while
    // it takes the reads lock.
    ExternalDiscoveryCapture::current().with_reads(f);
}

pub fn capture_external_discovery_reads<T>(f: impl FnOnce() -> T) -> (T, ExternalDiscoveryReads) {
    assert!(
        ExternalDiscoveryCapture::current().reads.is_none(),
        "nested external discovery capture"
    );
    let capture = ExternalDiscoveryCapture {
        reads: Some(Arc::default()),
    };
    let result = {
        let _installed = capture.install();
        f()
    };
    let mut reads = std::mem::take(&mut *lock(
        capture.reads.as_ref().expect("capture was just created"),
    ));
    dedup_external_discovery_reads(&mut reads.keys);
    (result, reads)
}

#[derive(PartialEq, Eq, Hash)]
enum ExternalDiscoveryReadDedupKey {
    AbsentFile(PathBuf),
    ContainedAbsentFile(PathBuf, PathBuf, bool),
    ContainedFile(
        PathBuf,
        PathBuf,
        crate::analyzer::semantic::ids::StableDigest,
        u64,
    ),
    File(PathBuf, crate::analyzer::semantic::ids::StableDigest, u64),
    PathObservation(
        PathBuf,
        crate::analyzer::semantic_model::PathObservationOp,
        crate::analyzer::semantic::ids::StableDigest,
    ),
    Observed(crate::analyzer::semantic::ids::StableDigest),
    OverBudgetFile(PathBuf, u64),
    Environment(Box<str>, Option<std::ffi::OsString>, Option<PathBuf>),
    Unverifiable(crate::analyzer::semantic_model::UnverifiableDiscoveryRead),
}

impl ExternalDiscoveryReadDedupKey {
    fn from_read(read: &ExternalDiscoveryRead) -> Self {
        match read {
            ExternalDiscoveryRead::ContainedAbsentFile {
                root,
                rel_path,
                nofollow,
                ..
            } => Self::ContainedAbsentFile(root.clone(), rel_path.clone(), *nofollow),
            ExternalDiscoveryRead::ContainedFile {
                root,
                rel_path,
                content,
                size,
                ..
            } => Self::ContainedFile(root.clone(), rel_path.clone(), *content, *size),
            ExternalDiscoveryRead::AbsentFile { absolute_path } => {
                Self::AbsentFile(absolute_path.clone())
            }
            ExternalDiscoveryRead::File {
                absolute_path,
                content,
                size,
                ..
            } => Self::File(absolute_path.clone(), *content, *size),
            ExternalDiscoveryRead::PathObservation {
                absolute_path,
                op,
                digest,
            } => Self::PathObservation(absolute_path.clone(), *op, *digest),
            ExternalDiscoveryRead::Observed { identity, .. } => Self::Observed(*identity),
            ExternalDiscoveryRead::OverBudgetFile {
                absolute_path,
                size,
            } => Self::OverBudgetFile(absolute_path.clone(), *size),
            ExternalDiscoveryRead::Environment {
                name,
                value,
                working_directory,
            } => Self::Environment(name.clone(), value.clone(), working_directory.clone()),
            ExternalDiscoveryRead::Unverifiable(kind) => Self::Unverifiable(*kind),
        }
    }
}

pub fn dedup_external_discovery_reads(keys: &mut Vec<ExternalDiscoveryRead>) {
    let mut seen = std::collections::HashSet::with_capacity(keys.len());
    keys.retain(|read| seen.insert(ExternalDiscoveryReadDedupKey::from_read(read)));
}

pub fn report_external_discovery_read(read: ExternalDiscoveryRead) {
    with_current_reads(|reads| reads.keys.push(read));
}

pub fn declare_external_discovery_reads_complete() {
    with_current_reads(|reads| reads.complete = !reads.refused);
}

/// Records the observation of `path` that `digest` summarizes. An unreadable
/// observation, or a relative path whose meaning depends on the process
/// directory, cannot be reproduced from a fixed input and refuses carry.
pub fn report_path_observation(
    path: &Path,
    op: crate::analyzer::semantic_model::PathObservationOp,
    digest: &io::Result<crate::analyzer::semantic::ids::StableDigest>,
) {
    match digest {
        Ok(digest) if path.is_absolute() => {
            report_external_discovery_read(ExternalDiscoveryRead::PathObservation {
                absolute_path: path.to_path_buf(),
                op,
                digest: *digest,
            })
        }
        _ => refuse_external_discovery_reads(),
    }
}

/// Looks up a host tool that discovery would execute, with stat calls only
/// (see [`observe_host_tool`](crate::analyzer::semantic_model::observe_host_tool)),
/// against this process's PATH, which a child that inherits PATH searches.
/// Both absent and present lookups report their receipts (PATH, earlier absent
/// candidates, and for present tools the resolved candidate's canonical path
/// outside /proc and /dev). An unknown answer refuses the external reads.
pub fn observe_host_tool_for_discovery(
    executable: &Path,
) -> crate::analyzer::semantic_model::HostToolLookup {
    use crate::analyzer::semantic_model::HostToolLookup;
    let path_var = std::env::var_os("PATH");
    let lookup =
        crate::analyzer::semantic_model::observe_host_tool(executable, path_var.as_deref());
    match &lookup {
        HostToolLookup::Absent(missing) => {
            for receipt in missing.receipts() {
                report_external_discovery_read(receipt.clone());
            }
        }
        HostToolLookup::Present(found) => {
            for receipt in found.receipts() {
                report_external_discovery_read(receipt.clone());
            }
        }
        HostToolLookup::Unknown => refuse_external_discovery_reads(),
    }
    lookup
}

pub fn refuse_external_discovery_reads() {
    with_current_reads(|reads| {
        reads.refused = true;
        reads.complete = false;
    });
}

/// Read an external file under the existing artifact budget and record its bytes.
pub fn read_external_evidence_file_with_budget(
    ecosystem: &str,
    path: &Path,
    limits: &DependencyPackLimits,
    evidence_bytes_read: &mut u64,
    cancellation: Option<&CancellationToken>,
) -> Result<ExactArtifact, DependencyPackDiagnostic> {
    let result =
        read_evidence_file_with_budget(ecosystem, path, limits, evidence_bytes_read, cancellation);
    match &result {
        Ok(artifact) => {
            report_external_discovery_read(ExternalDiscoveryRead::file(path, artifact.bytes()))
        }
        Err(diagnostic)
            if diagnostic.code == "limit.artifact_bytes"
                || diagnostic.code == "limit.total_artifact_bytes" =>
        {
            if let Ok(metadata) = std::fs::metadata(path) {
                report_external_discovery_read(ExternalDiscoveryRead::OverBudgetFile {
                    absolute_path: path.to_path_buf(),
                    size: metadata.len(),
                });
            } else {
                refuse_external_discovery_reads();
            }
        }
        Err(diagnostic) if diagnostic.code == "artifact.metadata" && !path.exists() => {
            report_external_discovery_read(ExternalDiscoveryRead::AbsentFile {
                absolute_path: path.to_path_buf(),
            });
        }
        Err(_) => refuse_external_discovery_reads(),
    }
    result
}

#[derive(Debug)]
#[doc(hidden)]
pub enum BoundedReadError {
    Io(io::Error),
    LimitExceeded,
}

#[doc(hidden)]
pub fn read_bounded_bytes(reader: impl Read, max_bytes: u64) -> Result<Vec<u8>, BoundedReadError> {
    let mut bytes = Vec::new();
    reader
        .take(max_bytes.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(BoundedReadError::Io)?;
    if bytes.len() as u64 > max_bytes {
        return Err(BoundedReadError::LimitExceeded);
    }
    Ok(bytes)
}

pub fn resolve_dependency_path(root: &Path, path: &Path) -> PathBuf {
    if path.is_absolute() {
        path.to_path_buf()
    } else {
        root.join(path)
    }
}

/// Host filesystem root for external build/dependency inputs of `project`.
///
/// A live-disk project (`host_external_context()` is `None`) uses `project.root()`.
/// A tree-backed project uses its explicit `HostExternalContext::host_root`, or
/// returns `None` when hostless so callers never probe the synthetic `project.root()`.
#[doc(hidden)]
pub fn host_external_root(project: &dyn crate::analyzer::Project) -> Option<&Path> {
    match project.host_external_context() {
        None => Some(project.root()),
        Some(host) => host.host_root.as_deref(),
    }
}

/// Resolve an external dependency/artifact path for `project`.
///
/// Relative paths resolve against [`host_external_root`], returning `None` for
/// hostless tree projects. Absolute paths are returned as-is except when a
/// hostless tree project is given a path beneath its own synthetic root.
#[doc(hidden)]
pub fn resolve_host_external_path(
    project: &dyn crate::analyzer::Project,
    path: &Path,
) -> Option<PathBuf> {
    if path.is_absolute() {
        if project
            .host_external_context()
            .is_some_and(|ctx| ctx.host_root.is_none())
            && path.starts_with(project.root())
        {
            return None;
        }
        Some(path.to_path_buf())
    } else {
        host_external_root(project).map(|root| root.join(path))
    }
}

#[doc(hidden)]
pub fn dependency_provenance_entry(key: &str, value: impl ToString) -> DependencyProvenance {
    DependencyProvenance {
        key: key.to_owned(),
        value: value.to_string(),
    }
}

pub(crate) fn dependency_producer_diagnostic(
    path: &Path,
    producer: ProducerDiagnostic,
) -> DependencyPackDiagnostic {
    DependencyPackDiagnostic::new(DependencyPackDiagnosticFields {
        severity: match producer.severity {
            ProducerDiagnosticSeverity::Warning => DependencyPackDiagnosticSeverity::Warning,
            ProducerDiagnosticSeverity::Error => DependencyPackDiagnosticSeverity::Error,
        },
        code: producer.code,
        dependency_id: None,
        location: Some(path.to_string_lossy().into_owned()),
        message: producer.message,
    })
}

#[doc(hidden)]
pub fn dependency_diagnostic(
    code: &str,
    path: Option<&Path>,
    message: impl Into<String>,
) -> DependencyPackDiagnostic {
    DependencyPackDiagnostic::new(dependency_error_fields(code, path, message))
}

/// [`dependency_diagnostic`] for an emission site that meets the precondition
/// of [`DependencyPackDiagnostic::recorded_reads`]. State at the call site why
/// every input consulted before it is recorded.
#[doc(hidden)]
pub fn recorded_reads_diagnostic(
    code: &str,
    path: Option<&Path>,
    message: impl Into<String>,
) -> DependencyPackDiagnostic {
    DependencyPackDiagnostic::recorded_reads(dependency_error_fields(code, path, message))
}

fn dependency_error_fields(
    code: &str,
    path: Option<&Path>,
    message: impl Into<String>,
) -> DependencyPackDiagnosticFields {
    DependencyPackDiagnosticFields {
        severity: DependencyPackDiagnosticSeverity::Error,
        code: code.to_owned(),
        dependency_id: None,
        location: path.map(|value| value.to_string_lossy().into_owned()),
        message: message.into(),
    }
}

#[doc(hidden)]
pub fn require_non_empty_evidence_field(
    ecosystem: &str,
    code: &str,
    field: &str,
    value: &str,
) -> Result<(), DependencyPackDiagnostic> {
    if value.trim().is_empty() {
        return Err(dependency_diagnostic(
            code,
            None,
            format!("{ecosystem} dependency evidence field {field} must not be empty"),
        ));
    }
    Ok(())
}

#[doc(hidden)]
pub fn cancelled_dependency_evidence_diagnostic(
    ecosystem: &str,
    code: &str,
    path: Option<&Path>,
) -> DependencyPackDiagnostic {
    dependency_diagnostic(
        code,
        path,
        format!("{ecosystem} dependency evidence decoding was cancelled"),
    )
}

#[doc(hidden)]
pub fn read_evidence_file_with_budget(
    ecosystem: &str,
    path: &Path,
    limits: &DependencyPackLimits,
    evidence_bytes_read: &mut u64,
    cancellation: Option<&CancellationToken>,
) -> Result<ExactArtifact, DependencyPackDiagnostic> {
    let remaining = limits
        .max_total_artifact_bytes
        .saturating_sub(*evidence_bytes_read);
    if remaining == 0 {
        return Err(dependency_diagnostic(
            "limit.total_artifact_bytes",
            Some(path),
            format!(
                "{ecosystem} dependency evidence exceeds the {} byte aggregate limit",
                limits.max_total_artifact_bytes
            ),
        ));
    }
    let producer_limits = ArtifactProducerLimits {
        max_artifact_bytes: limits.producer.max_artifact_bytes.min(remaining),
        ..limits.producer
    };
    let artifact = read_exact_artifact_while(path, &producer_limits, || {
        cancellation.is_some_and(CancellationToken::is_cancelled)
    })
    .map_err(|producer| {
        let mut diagnostic = dependency_producer_diagnostic(path, producer);
        if diagnostic.code == "limit.artifact_bytes"
            && remaining < limits.producer.max_artifact_bytes
        {
            diagnostic.code = "limit.total_artifact_bytes".to_owned();
            diagnostic.message = format!(
                "{ecosystem} dependency evidence exceeds the {} byte aggregate limit",
                limits.max_total_artifact_bytes
            );
        }
        diagnostic
    })?;
    *evidence_bytes_read = evidence_bytes_read.saturating_add(artifact.bytes().len() as u64);
    Ok(artifact)
}

/// Diagnostic codes and wording for [`read_workspace_or_external_lockfile`].
#[doc(hidden)]
pub struct WorkspaceLockfileCodes<'a> {
    pub ecosystem: &'a str,
    pub path_escapes: &'a str,
    pub read: &'a str,
    pub cancelled: &'a str,
}

/// Read a configured lockfile and return its bytes and lower-hex SHA-256.
///
/// A workspace lockfile in a tree-backed project must come from the selected
/// revision, so it is read through the project under the shared artifact budget.
/// Any other path is read from disk by `read_external`, which owns the
/// ecosystem's external-read recording.
#[doc(hidden)]
pub fn read_workspace_or_external_lockfile(
    project: &dyn crate::analyzer::Project,
    path: &Path,
    limits: &DependencyPackLimits,
    used: &mut u64,
    cancellation: Option<&CancellationToken>,
    codes: &WorkspaceLockfileCodes<'_>,
    read_external: impl FnOnce(&mut u64) -> Result<ExactArtifact, DependencyPackDiagnostic>,
) -> Result<(Vec<u8>, String), DependencyPackDiagnostic> {
    if project.host_external_context().is_some()
        && let Ok(relative) = path.strip_prefix(project.root())
    {
        if relative.components().any(|component| {
            matches!(
                component,
                std::path::Component::ParentDir
                    | std::path::Component::RootDir
                    | std::path::Component::Prefix(_)
            )
        }) {
            return Err(dependency_diagnostic(
                codes.path_escapes,
                Some(path),
                "workspace lockfile path escapes the project",
            ));
        }
        if brokk_bifrost_core::cancellation::optional_is_cancelled(cancellation) {
            return Err(cancelled_dependency_evidence_diagnostic(
                codes.ecosystem,
                codes.cancelled,
                Some(path),
            ));
        }
        let remaining = limits.max_total_artifact_bytes.saturating_sub(*used);
        if remaining == 0 {
            return Err(dependency_diagnostic(
                "limit.total_artifact_bytes",
                Some(path),
                "lockfile evidence exceeds the aggregate byte limit",
            ));
        }
        let cap = remaining.min(limits.producer.max_artifact_bytes);
        let bytes = read_project_bounded_bytes(project, relative, cap)
            .map_err(|message| dependency_diagnostic(codes.read, Some(path), message))?
            .ok_or_else(|| {
                dependency_diagnostic(codes.read, Some(path), "workspace lockfile is absent")
            })?;
        *used = used.saturating_add(bytes.len() as u64);
        let digest = brokk_bifrost_core::analyzer::canonical_hash::lower_hex_string(
            &brokk_bifrost_core::analyzer::canonical_hash::sha256_bytes(&bytes),
        );
        return Ok((bytes, digest));
    }
    let artifact = read_external(used)?;
    Ok((artifact.bytes().to_vec(), artifact.sha256().to_owned()))
}

/// Resolve the configured paths of ecosystem `evidence` for `project`.
///
/// `paths` yields the lockfile path and every other configured path, in the
/// order they are checked. The lockfile path resolves against the project root.
/// The other paths resolve against the project root for a live-disk project and
/// against the host root for a tree-backed project; one with no host root
/// refuses external discovery reads and fails with `unavailable_code`.
#[doc(hidden)]
pub fn rebase_evidence_paths<E: Clone>(
    project: &dyn crate::analyzer::Project,
    evidence: &E,
    unavailable_code: &str,
    paths: impl for<'a> Fn(&'a mut E) -> (&'a mut PathBuf, Vec<&'a mut PathBuf>),
) -> Result<E, DependencyPackDiagnostic> {
    let mut resolved = evidence.clone();
    let (lockfile, others) = paths(&mut resolved);
    *lockfile = resolve_dependency_path(project.root(), lockfile);
    for path in others {
        *path = if project.host_external_context().is_none() {
            resolve_dependency_path(project.root(), path)
        } else {
            let relative = path.strip_prefix(project.root()).unwrap_or(path);
            resolve_host_external_path(project, relative).ok_or_else(|| {
                refuse_external_discovery_reads();
                dependency_diagnostic(
                    unavailable_code,
                    Some(relative),
                    "external dependency inputs are unavailable without a host root",
                )
            })?
        };
    }
    Ok(resolved)
}

#[doc(hidden)]
pub fn append_producer_diagnostics(
    bounded: &mut BoundedProducerDiagnostics,
    diagnostics: Vec<ProducerDiagnostic>,
) {
    bounded.absorb(diagnostics);
}

#[doc(hidden)]
pub fn failed_dependency_pack_production(code: &str, message: &str) -> DependencyPackProduction {
    DependencyPackProduction {
        loss_report: Default::default(),
        pack: None,
        diagnostics: vec![ProducerDiagnostic {
            severity: ProducerDiagnosticSeverity::Error,
            source_entry: None,
            code: code.to_owned(),
            location: None,
            declaration: None,
            message: message.to_owned(),
        }],
        suppressed_diagnostics: SuppressedDiagnostics::default(),
    }
}

#[doc(hidden)]
pub fn dependency_locator_path(locator: &Locator) -> &str {
    match locator {
        Locator::Source { path, .. }
        | Locator::Artifact { path, .. }
        | Locator::Interchange { path, .. } => path,
    }
}

#[doc(hidden)]
pub fn read_bounded_declaration_file(
    path: &Path,
    max_bytes: u64,
) -> Result<Option<String>, String> {
    let result = (|| {
        let file = match brokk_bifrost_core::content_digest::open_regular_file(path) {
            Ok(file) => file,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                report_external_discovery_read(ExternalDiscoveryRead::AbsentFile {
                    absolute_path: path.to_path_buf(),
                });
                return Ok(None);
            }
            Err(error) => return Err(format!("could not inspect declaration file: {error}")),
        };
        let metadata = file
            .metadata()
            .map_err(|error| format!("could not inspect declaration file: {error}"))?;
        if !metadata.is_file() || metadata.len() > max_bytes {
            return Err(format!(
                "declaration file is not a regular file within {max_bytes} bytes"
            ));
        }
        let mut bytes = Vec::new();
        file.take(max_bytes.saturating_add(1))
            .read_to_end(&mut bytes)
            .map_err(|error| format!("could not read declaration file: {error}"))?;
        if bytes.len() as u64 > max_bytes {
            return Err(format!(
                "declaration file is not a regular file within {max_bytes} bytes"
            ));
        }
        report_external_discovery_read(ExternalDiscoveryRead::file(path, &bytes));
        String::from_utf8(bytes)
            .map(Some)
            .map_err(|error| format!("could not read declaration file: {error}"))
    })();
    if result.is_err() {
        refuse_external_discovery_reads();
    }
    result
}

/// Read a bounded workspace-relative declaration file from `project`.
///
/// Live-disk reads are contained beneath `project.root()` and bounded on the open handle.
/// For tree-backed projects, reads directly from the pinned tree via `Project`
/// without touching ambient disk.
#[doc(hidden)]
pub fn read_project_bounded_declaration_file(
    project: &dyn crate::analyzer::Project,
    rel_path: &Path,
    max_bytes: u64,
) -> Result<Option<String>, String> {
    let result = (|| {
        if project.host_external_context().is_some() {
            return match read_project_bounded_bytes_inner(project, rel_path, max_bytes)? {
                None => Ok(None),
                Some(bytes) => String::from_utf8(bytes)
                    .map(Some)
                    .map_err(|error| format!("could not read declaration file: {error}")),
            };
        }
        let root_path = project.root();
        let root = brokk_bifrost_core::contained_read::ContainedRoot::open(root_path)
            .map_err(|error| format!("could not inspect declaration file: {error}"))?;
        let file = match root.open_file(rel_path) {
            Ok(file) => file,
            Err(error)
                if error.kind() == io::ErrorKind::NotFound
                    && brokk_bifrost_core::contained_read::refusal(&error).is_none()
                    && !brokk_bifrost_core::contained_read::NonRegularFile::is(&error) =>
            {
                report_external_discovery_read(ExternalDiscoveryRead::contained_absent_file(
                    root_path, rel_path, false,
                ));
                return Ok(None);
            }
            Err(error) => return Err(format!("could not inspect declaration file: {error}")),
        };
        let metadata = file
            .metadata()
            .map_err(|error| format!("could not inspect declaration file: {error}"))?;
        if metadata.len() > max_bytes {
            return Err(format!(
                "declaration file is not a regular file within {max_bytes} bytes"
            ));
        }
        let bytes = read_bounded_bytes(file, max_bytes).map_err(|error| match error {
            BoundedReadError::LimitExceeded => {
                format!("declaration file is not a regular file within {max_bytes} bytes")
            }
            BoundedReadError::Io(error) => format!("could not read declaration file: {error}"),
        })?;
        report_external_discovery_read(ExternalDiscoveryRead::contained_file(
            root_path, rel_path, &bytes,
        ));
        String::from_utf8(bytes)
            .map(Some)
            .map_err(|error| format!("could not read declaration file: {error}"))
    })();
    if result.is_err() {
        refuse_external_discovery_reads();
    }
    result
}

/// Read bounded raw bytes of a workspace-relative file from a tree-backed `project`.
///
/// Returns `Ok(None)` when the path is proven absent in the tree, `Ok(Some(bytes))`
/// when a regular file fits within `max_bytes`, and `Err` (marking external reads
/// refused) when oversized, non-regular, refused, or unreadable.
#[doc(hidden)]
pub fn read_project_bounded_bytes(
    project: &dyn crate::analyzer::Project,
    rel_path: &Path,
    max_bytes: u64,
) -> Result<Option<Vec<u8>>, String> {
    let result = read_project_bounded_bytes_inner(project, rel_path, max_bytes);
    if result.is_err() {
        refuse_external_discovery_reads();
    }
    result
}

fn read_project_bounded_bytes_inner(
    project: &dyn crate::analyzer::Project,
    rel_path: &Path,
    max_bytes: u64,
) -> Result<Option<Vec<u8>>, String> {
    use brokk_bifrost_core::analyzer::project_reads::WorkspacePathKind;
    let (file, kind) = project.lookup_literal(rel_path);
    match kind {
        WorkspacePathKind::Absent => Ok(None),
        WorkspacePathKind::File => {
            let file = file.expect("File observation names the file");
            let limit = usize::try_from(max_bytes).unwrap_or(usize::MAX);
            let snapshot = match project.read_file_snapshot_limited(&file, limit) {
                Ok(Some(snapshot)) => snapshot,
                Ok(None) => {
                    return Err(format!(
                        "declaration file is not a regular file within {max_bytes} bytes"
                    ));
                }
                Err(error) => return Err(format!("could not read declaration file: {error}")),
            };
            // The raw read must keep refusing the binary content the text probe refused.
            if brokk_bifrost_core::analyzer::project::is_nul_binary_source(snapshot.bytes()) {
                return Err(format!(
                    "could not read declaration file: {}",
                    brokk_bifrost_core::analyzer::project::BinarySourceRejection
                ));
            }
            let bytes = snapshot.bytes().to_vec();
            Ok(Some(bytes))
        }
        WorkspacePathKind::Directory
        | WorkspacePathKind::Other
        | WorkspacePathKind::Refused
        | WorkspacePathKind::Indeterminate => Err(format!(
            "declaration file is not a regular file within {max_bytes} bytes"
        )),
    }
}

/// Read the project files a files-only dependency producer interprets.
///
/// Every file for which `is_input` holds is read as one immutable snapshot,
/// within the pack limits' file count and byte budget. A listing or read
/// failure, a breached limit and cancellation are pushed onto `diagnostics`
/// under `code_prefix` (`rust`, `ruby`) and the shared `limit.*` codes, with
/// `ecosystem` naming the build tool in each message. Returns the snapshots,
/// the bytes they hold, and whether acquisition was cancelled. Matching
/// listing omissions are reported using `dir_may_contain` for directory scope;
/// `NotSelected` remains the caller's subset
/// domain (#20958 tracks subset census semantics).
#[doc(hidden)]
#[allow(clippy::too_many_arguments)]
pub fn select_dependency_input_snapshots(
    project: &dyn crate::analyzer::Project,
    ecosystem: &str,
    code_prefix: &str,
    dir_may_contain: impl Fn(&Path) -> bool,
    is_input: impl Fn(&Path) -> bool,
    limits: &DependencyPackLimits,
    cancellation: Option<&CancellationToken>,
    diagnostics: &mut crate::analyzer::semantic_model::BoundedDependencyDiagnostics,
) -> (
    Vec<(
        brokk_bifrost_core::analyzer::model::ProjectFile,
        brokk_bifrost_core::analyzer::project::ProjectSourceSnapshot,
    )>,
    u64,
    bool,
) {
    select_dependency_input_snapshots_with_path_limits(
        project,
        ecosystem,
        code_prefix,
        dir_may_contain,
        is_input,
        limits,
        cancellation,
        diagnostics,
        |_| None,
        |_, _| {},
    )
}

#[doc(hidden)]
#[allow(clippy::too_many_arguments)]
pub fn select_dependency_input_snapshots_with_path_limits(
    project: &dyn crate::analyzer::Project,
    ecosystem: &str,
    code_prefix: &str,
    dir_may_contain: impl Fn(&Path) -> bool,
    is_input: impl Fn(&Path) -> bool,
    limits: &DependencyPackLimits,
    cancellation: Option<&CancellationToken>,
    diagnostics: &mut crate::analyzer::semantic_model::BoundedDependencyDiagnostics,
    path_max_bytes: impl Fn(&Path) -> Option<u64>,
    mut on_path_cap_rejected: impl FnMut(
        &brokk_bifrost_core::analyzer::model::ProjectFile,
        &mut crate::analyzer::semantic_model::BoundedDependencyDiagnostics,
    ),
) -> (
    Vec<(
        brokk_bifrost_core::analyzer::model::ProjectFile,
        brokk_bifrost_core::analyzer::project::ProjectSourceSnapshot,
    )>,
    u64,
    bool,
) {
    let mut selected = Vec::new();
    let mut bytes = 0_u64;
    let listing = match project.all_files_with_omissions() {
        Ok(files) => files,
        Err(error) => {
            diagnostics.push(dependency_diagnostic(
                &format!("{code_prefix}.files.list"),
                None,
                error.to_string(),
            ));
            return (selected, bytes, false);
        }
    };
    let mut matcher =
        brokk_bifrost_core::analyzer::project::ListingOmissionMatcher::new(listing.omissions());
    let sorted_omissions;
    let omissions: Vec<&brokk_bifrost_core::analyzer::project::WorkspaceFileOmission> =
        if matcher.has_directory_links() {
            let mut refs: Vec<_> = listing.omissions().iter().collect();
            refs.sort_unstable();
            sorted_omissions = true;
            refs
        } else {
            sorted_omissions = false;
            listing.omissions().iter().collect()
        };
    let mut matching_omissions = Vec::new();
    for omission in omissions {
        if cancellation.is_some_and(CancellationToken::is_cancelled) {
            diagnostics.push(dependency_diagnostic(
                &format!("{code_prefix}.evidence.cancelled"),
                None,
                format!("{ecosystem} file acquisition cancelled"),
            ));
            return (selected, bytes, true);
        }
        if !matcher.omission_may_hide(omission, &dir_may_contain, &is_input) {
            continue;
        }
        // A live listing records admitted files as both files and rows:
        // contained regular-file symlinks, and non-UTF-8 names read by raw
        // `OsStr` path. Neither row describes an omitted input.
        if matches!(
            omission.reason,
            brokk_bifrost_core::analyzer::project::WorkspaceFileOmissionReason::Symlink
                | brokk_bifrost_core::analyzer::project::WorkspaceFileOmissionReason::NonUtf8Name
        ) && listing
            .files()
            .contains(&brokk_bifrost_core::analyzer::model::ProjectFile::new(
                project.root().to_path_buf(),
                omission.path.clone(),
            ))
        {
            continue;
        }
        matching_omissions.push(omission);
    }
    if !sorted_omissions {
        // Some project implementations return parallel-walk rows in arrival order.
        matching_omissions.sort_unstable();
    }
    for omission in matching_omissions {
        diagnostics.push(dependency_diagnostic(
            &format!("{code_prefix}.files.omitted"),
            (!omission.path.as_os_str().is_empty()).then_some(omission.path.as_path()),
            format!("{ecosystem} input may be omitted: {:?}", omission.reason),
        ));
    }
    for file in listing
        .files()
        .iter()
        .filter(|file| is_input(file.rel_path()))
    {
        if cancellation.is_some_and(CancellationToken::is_cancelled) {
            diagnostics.push(dependency_diagnostic(
                &format!("{code_prefix}.evidence.cancelled"),
                None,
                format!("{ecosystem} file acquisition cancelled"),
            ));
            return (selected, bytes, true);
        }
        if selected.len() >= limits.max_source_files_per_artifact {
            diagnostics.push(dependency_diagnostic(
                "limit.dependency_input_files",
                None,
                format!("{ecosystem} file count exceeds the dependency evidence limit"),
            ));
            break;
        }
        let remaining = limits.max_total_artifact_bytes.saturating_sub(bytes);
        let discovery_cap = remaining.min(limits.producer.max_artifact_bytes);
        if discovery_cap == 0 {
            diagnostics.push(dependency_diagnostic(
                "limit.total_artifact_bytes",
                Some(file.rel_path()),
                format!("{ecosystem} evidence byte budget exhausted"),
            ));
            break;
        }
        let path_cap = path_max_bytes(file.rel_path());
        let cap = path_cap.map_or(discovery_cap, |cap| cap.min(discovery_cap));
        match project.read_source_snapshot_limited(file, cap.min(usize::MAX as u64) as usize) {
            Ok(Some(snapshot)) => {
                bytes += snapshot.source().len() as u64;
                selected.push((file.clone(), snapshot));
            }
            Ok(None) if path_cap.is_some_and(|cap| cap <= discovery_cap) => {
                on_path_cap_rejected(file, diagnostics);
            }
            Ok(None) => diagnostics.push(dependency_diagnostic(
                "limit.artifact_bytes",
                Some(file.rel_path()),
                format!("selected {ecosystem} snapshot exceeds its byte limit"),
            )),
            Err(error) => diagnostics.push(dependency_diagnostic(
                &format!("{code_prefix}.files.read"),
                Some(file.rel_path()),
                error.to_string(),
            )),
        }
    }
    (selected, bytes, false)
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;
    use std::io::{self, Cursor, Read};
    use std::path::Path;

    use super::{
        BoundedReadError, ExternalDiscoveryCapture, ExternalDiscoveryReads,
        capture_external_discovery_reads, declare_external_discovery_reads_complete,
        dependency_producer_diagnostic, read_bounded_bytes, read_bounded_declaration_file,
        refuse_external_discovery_reads, report_external_discovery_read,
        require_non_empty_evidence_field,
    };
    use crate::analyzer::semantic_model::ExternalDiscoveryRead;
    use brokk_bifrost_test_macros::hardwon;

    #[test]
    #[hardwon("#20912: dependency snapshot selection silently missed omitted inputs")]
    fn dependency_snapshot_omissions_respect_certified_entries() {
        use crate::analyzer::semantic_model::{BoundedDependencyDiagnostics, DependencyPackLimits};
        use brokk_bifrost_core::analyzer::project::{
            FileSetProject, WorkspaceFileOmission, WorkspaceFileOmissionReason as R,
        };
        use std::{path::PathBuf, sync::Arc};
        let dir = tempfile::tempdir().unwrap();
        let cases: Vec<(R, &str, Option<Vec<&str>>, bool)> = vec![
            (
                R::SymlinkToDirectory,
                "link",
                Some(vec!["README.md", "Cargo.toml"]),
                true,
            ),
            (
                R::SymlinkToDirectory,
                "link",
                Some(vec!["README.md"]),
                false,
            ),
            (R::SymlinkToDirectory, "link", None, true),
            (R::NotSupplied, "Cargo.toml", None, true),
            (R::NotSupplied, "README.md", None, false),
            (R::DanglingSymlink, "Cargo.toml", None, true),
            (R::DanglingSymlink, "README.md", None, false),
            (R::NotSelected, "", None, false),
        ];
        for (reason, path, entries, expected) in cases {
            let row = WorkspaceFileOmission {
                path: PathBuf::from(path),
                reason,
                link_target: (reason == R::SymlinkToDirectory && entries.is_some())
                    .then(|| PathBuf::from("target")),
                bounded: None,
                directory_entries: entries
                    .map(|e| Arc::from(e.into_iter().map(PathBuf::from).collect::<Vec<_>>())),
            };
            let project =
                FileSetProject::from_listing(dir.path(), Vec::<PathBuf>::new(), vec![row]);
            let limits = DependencyPackLimits::default();
            let mut diagnostics = BoundedDependencyDiagnostics::new(&limits);
            let (selected, bytes, cancelled) = super::select_dependency_input_snapshots(
                &project,
                "Cargo",
                "rust",
                |_| true,
                |p| p.file_name().is_some_and(|n| n == "Cargo.toml"),
                &limits,
                None,
                &mut diagnostics,
            );
            assert!(selected.is_empty());
            assert_eq!(bytes, 0);
            assert!(!cancelled);
            assert_eq!(
                diagnostics.diagnostics.len(),
                usize::from(expected),
                "{reason:?} {path}"
            );
            if expected {
                assert_eq!(diagnostics.diagnostics[0].code, "rust.files.omitted");
            }
        }
    }

    #[test]
    #[hardwon("#20912: admitted file symlink rows must not report omitted inputs")]
    fn dependency_snapshot_admitted_symlink_is_not_omitted() {
        use crate::analyzer::semantic_model::{BoundedDependencyDiagnostics, DependencyPackLimits};
        use brokk_bifrost_core::analyzer::project::{
            FileSetProject, WorkspaceFileOmission, WorkspaceFileOmissionReason,
        };
        use std::path::PathBuf;
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("Cargo.toml"), "[package]\n").unwrap();
        let row = WorkspaceFileOmission {
            path: PathBuf::from("Cargo.toml"),
            reason: WorkspaceFileOmissionReason::Symlink,
            link_target: None,
            bounded: None,
            directory_entries: None,
        };
        let project =
            FileSetProject::from_listing(dir.path(), [PathBuf::from("Cargo.toml")], vec![row]);
        let limits = DependencyPackLimits::default();
        let mut diagnostics = BoundedDependencyDiagnostics::new(&limits);
        let (selected, _, cancelled) = super::select_dependency_input_snapshots(
            &project,
            "Cargo",
            "rust",
            |_| true,
            |p| p == Path::new("Cargo.toml"),
            &limits,
            None,
            &mut diagnostics,
        );
        assert!(!cancelled);
        assert_eq!(selected.len(), 1);
        assert!(diagnostics.diagnostics.is_empty());
    }

    // APFS refuses a file name that is not valid UTF-8, so macOS cannot build this fixture.
    #[cfg(target_os = "linux")]
    #[test]
    #[hardwon("#20912: admitted non-UTF-8 files were mistaken for omitted inputs")]
    fn dependency_snapshot_admitted_non_utf8_is_not_omitted() {
        use crate::analyzer::semantic_model::{BoundedDependencyDiagnostics, DependencyPackLimits};
        use brokk_bifrost_core::analyzer::project::{
            FileSetProject, WorkspaceFileOmission, WorkspaceFileOmissionReason,
        };
        use std::ffi::OsString;
        use std::os::unix::ffi::OsStringExt;
        use std::path::PathBuf;

        let dir = tempfile::tempdir().unwrap();
        let path = PathBuf::from(OsString::from_vec(b"extra\xff.gemspec".to_vec()));
        std::fs::write(dir.path().join(&path), "Gem::Specification.new\n").unwrap();
        let row = WorkspaceFileOmission {
            path: path.clone(),
            reason: WorkspaceFileOmissionReason::NonUtf8Name,
            link_target: None,
            bounded: None,
            directory_entries: None,
        };
        for admitted in [false, true] {
            let files = admitted.then(|| path.clone());
            let project = FileSetProject::from_listing(dir.path(), files, vec![row.clone()]);
            let limits = DependencyPackLimits::default();
            let mut diagnostics = BoundedDependencyDiagnostics::new(&limits);
            let (selected, bytes, cancelled) = super::select_dependency_input_snapshots(
                &project,
                "Bundler",
                "ruby",
                |_| true,
                |candidate| {
                    candidate
                        .extension()
                        .is_some_and(|extension| extension == "gemspec")
                },
                &limits,
                None,
                &mut diagnostics,
            );
            assert!(!cancelled);
            assert_eq!(selected.len(), usize::from(admitted), "admitted={admitted}");
            assert_eq!(bytes > 0, admitted, "admitted={admitted}");
            assert_eq!(
                diagnostics
                    .diagnostics
                    .iter()
                    .any(|diagnostic| diagnostic.code == "ruby.files.omitted"),
                !admitted,
                "admitted={admitted}"
            );
        }
    }

    #[test]
    #[hardwon("#20912: certified links retain special entries and excluded directory scope")]
    fn dependency_snapshot_scoped_special_omissions() {
        use crate::analyzer::semantic_model::{BoundedDependencyDiagnostics, DependencyPackLimits};
        use brokk_bifrost_core::analyzer::project::{
            FileSetProject, WorkspaceFileOmission, WorkspaceFileOmissionReason as R,
        };
        use std::{path::PathBuf, sync::Arc};
        let dir = tempfile::tempdir().unwrap();
        let make =
            |path: &str, reason: R, target: Option<&str>, certified: bool| WorkspaceFileOmission {
                path: PathBuf::from(path),
                reason,
                link_target: target.map(PathBuf::from),
                bounded: None,
                directory_entries: certified.then(|| Arc::from([PathBuf::from("README.md")])),
            };
        let scope = |p: &Path| !p.components().any(|c| c.as_os_str() == "node_modules");
        for (rows, expected) in [
            (
                vec![make("node_modules/ext", R::SymlinkToDirectory, None, false)],
                0,
            ),
            (
                vec![
                    make(
                        "app",
                        R::SymlinkToDirectory,
                        Some("node_modules/vendor"),
                        true,
                    ),
                    make(
                        "node_modules/vendor/package-lock.json",
                        R::DanglingSymlink,
                        None,
                        false,
                    ),
                ],
                1,
            ),
        ] {
            let project = FileSetProject::from_listing(dir.path(), Vec::<PathBuf>::new(), rows);
            let limits = DependencyPackLimits::default();
            let mut diagnostics = BoundedDependencyDiagnostics::new(&limits);
            let (_, _, cancelled) = super::select_dependency_input_snapshots(
                &project,
                "npm",
                "npm",
                scope,
                |p| scope(p) && p.file_name().is_some_and(|n| n == "package-lock.json"),
                &limits,
                None,
                &mut diagnostics,
            );
            assert!(!cancelled);
            assert_eq!(diagnostics.diagnostics.len(), expected);
            if expected == 1 {
                assert_eq!(diagnostics.diagnostics[0].code, "npm.files.omitted");
            }
        }
    }

    #[test]
    fn bounded_reads_accept_exact_and_zero_limits() {
        for limit in [0, 4] {
            for length in 0..=5 {
                let bytes = vec![b'x'; length];
                let result = read_bounded_bytes(Cursor::new(&bytes), limit);
                if length as u64 <= limit {
                    assert_eq!(result.unwrap(), bytes);
                } else {
                    assert!(matches!(result, Err(BoundedReadError::LimitExceeded)));
                }
            }
        }
    }

    #[test]
    fn evidence_reads_respect_artifact_and_remaining_budgets() {
        use crate::analyzer::semantic_model::DependencyPackLimits;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("artifact");
        std::fs::write(&path, b"1234").unwrap();
        for (artifact_limit, total_limit, code) in [
            (3, 10, "limit.artifact_bytes"),
            (10, 7, "limit.total_artifact_bytes"),
        ] {
            let mut limits = DependencyPackLimits {
                max_total_artifact_bytes: total_limit,
                ..Default::default()
            };
            limits.producer.max_artifact_bytes = artifact_limit;
            let mut used = if artifact_limit == 3 { 0 } else { 4 };
            let before = used;
            let error =
                super::read_evidence_file_with_budget("fixture", &path, &limits, &mut used, None)
                    .unwrap_err();
            assert_eq!(error.code, code);
            assert_eq!(used, before);
        }
        let limits = DependencyPackLimits {
            max_total_artifact_bytes: 7,
            ..Default::default()
        };
        let mut used = 0;
        let accepted =
            super::read_evidence_file_with_budget("fixture", &path, &limits, &mut used, None)
                .unwrap();
        assert_eq!(accepted.bytes(), b"1234");
        assert_eq!(used, 4);
        assert_eq!(
            super::read_evidence_file_with_budget("fixture", &path, &limits, &mut used, None)
                .unwrap_err()
                .code,
            "limit.total_artifact_bytes"
        );
        assert_eq!(used, 4);
    }

    #[cfg(target_os = "linux")]
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "d92b993f1ef4: declaration files with underreported metadata escaped the byte cap"
    )]
    fn declaration_read_bounds_streams_with_underreported_metadata() {
        let path = Path::new("/proc/version");
        assert_eq!(std::fs::metadata(path).unwrap().len(), 0);
        assert!(
            read_bounded_declaration_file(path, 1)
                .unwrap_err()
                .contains("within 1 bytes")
        );
    }

    struct CountingReader<'a> {
        inner: Cursor<&'a [u8]>,
        bytes_read: &'a Cell<usize>,
    }

    impl Read for CountingReader<'_> {
        fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
            let bytes_read = self.inner.read(buffer)?;
            self.bytes_read
                .set(self.bytes_read.get().saturating_add(bytes_read));
            Ok(bytes_read)
        }
    }

    #[test]
    fn dependency_evidence_boundaries_and_severities_are_preserved() {
        use crate::analyzer::semantic_model::{
            DependencyPackDiagnosticSeverity, ProducerDiagnostic, ProducerDiagnosticSeverity,
        };
        assert!(require_non_empty_evidence_field("maven", "bad", "coordinate", "   ").is_err());
        assert!(require_non_empty_evidence_field("maven", "bad", "coordinate", "x").is_ok());
        for (producer_severity, expected) in [
            (
                ProducerDiagnosticSeverity::Warning,
                DependencyPackDiagnosticSeverity::Warning,
            ),
            (
                ProducerDiagnosticSeverity::Error,
                DependencyPackDiagnosticSeverity::Error,
            ),
        ] {
            let diagnostic = dependency_producer_diagnostic(
                Path::new("pom.xml"),
                ProducerDiagnostic {
                    severity: producer_severity,
                    code: "x".into(),
                    location: None,
                    source_entry: None,
                    declaration: None,
                    message: "x".into(),
                },
            );
            assert_eq!(diagnostic.severity, expected);
        }
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("decl");
        std::fs::write(&path, b"1234").unwrap();
        assert_eq!(
            read_bounded_declaration_file(&path, 4).unwrap().as_deref(),
            Some("1234")
        );
        assert!(read_bounded_declaration_file(&path, 3).is_err());
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#4271: Python metadata reads could exceed their configured byte limit"
    )]
    fn bounded_reader_stops_after_one_byte_over_limit() {
        let bytes_read = Cell::new(0);
        let reader = CountingReader {
            inner: Cursor::new(b"metadata"),
            bytes_read: &bytes_read,
        };

        assert!(matches!(
            read_bounded_bytes(reader, 3),
            Err(BoundedReadError::LimitExceeded)
        ));
        assert_eq!(bytes_read.get(), 4);
    }

    #[hardwon(
        "#13517: Go reads reported on a scoped domain worker never reached the discovery capture"
    )]
    #[test]
    fn worker_reads_reach_the_capture_in_fork_order() {
        let read = |name: &str| ExternalDiscoveryRead::Environment {
            name: name.into(),
            value: None,
            working_directory: None,
        };
        let names = |reads: &ExternalDiscoveryReads| {
            reads
                .keys
                .iter()
                .map(|key| match key {
                    ExternalDiscoveryRead::Environment { name, .. } => name.to_string(),
                    other => panic!("unexpected read {other:?}"),
                })
                .collect::<Vec<_>>()
        };
        let barrier = std::sync::Barrier::new(2);
        let ((), reads) = capture_external_discovery_reads(|| {
            report_external_discovery_read(read("first"));
            let capture = ExternalDiscoveryCapture::current();
            let forks = [capture.fork(), capture.fork()];
            std::thread::scope(|scope| {
                // The second worker reports before the first can: completion
                // order must not decide the recorded order.
                for (index, fork) in forks.iter().enumerate() {
                    let barrier = &barrier;
                    scope.spawn(move || {
                        let _installed = fork.install();
                        if index == 0 {
                            barrier.wait();
                        }
                        report_external_discovery_read(read(["worker0", "worker1"][index]));
                        if index == 1 {
                            barrier.wait();
                            refuse_external_discovery_reads();
                        }
                    });
                }
                // A worker that installs nothing reports to no discovery.
                scope.spawn(|| report_external_discovery_read(read("dropped")));
            });
            for fork in forks {
                capture.merge(fork);
            }
            declare_external_discovery_reads_complete();
            report_external_discovery_read(read("last"));
        });
        assert_eq!(names(&reads), ["first", "worker0", "worker1", "last"]);
        assert!(
            !reads.complete,
            "a worker refusal must survive the parent's later completion declaration"
        );
    }

    #[test]
    fn capture_handle_is_inert_outside_a_capture_and_restores_the_previous_one() {
        let outside = ExternalDiscoveryCapture::current();
        let _installed = outside.install();
        report_external_discovery_read(ExternalDiscoveryRead::AbsentFile {
            absolute_path: "/nowhere".into(),
        });
        outside.merge(outside.fork());
        let ((), reads) = capture_external_discovery_reads(|| {
            let inner = ExternalDiscoveryCapture::current();
            drop(inner.install());
            report_external_discovery_read(ExternalDiscoveryRead::AbsentFile {
                absolute_path: "/kept".into(),
            });
        });
        assert_eq!(reads.keys.len(), 1);
    }

    #[test]
    fn dedup_external_discovery_reads_preserves_first_seen_order_across_all_variants() {
        use super::dedup_external_discovery_reads;
        use crate::analyzer::semantic::ids::StableDigest;
        use crate::analyzer::semantic_model::{
            ExternalObservation, ExternalVerifier, PathObservationOp, UnverifiableDiscoveryRead,
        };
        use std::sync::Arc;

        struct AlwaysMatch;
        impl ExternalObservation for AlwaysMatch {
            fn still_matches(&self) -> bool {
                true
            }
        }

        // Discovery keys need absolute paths; `/a.go` has no drive on Windows.
        let root = std::env::temp_dir();
        let file_a = ExternalDiscoveryRead::file(&root.join("a.go"), b"package a");
        let file_b = ExternalDiscoveryRead::file(&root.join("b.go"), b"package b");
        let absent = ExternalDiscoveryRead::AbsentFile {
            absolute_path: root.join("missing"),
        };
        let path_obs = ExternalDiscoveryRead::PathObservation {
            absolute_path: root.join("dir"),
            op: PathObservationOp::ListNames,
            digest: StableDigest::sha256(b"entries"),
        };
        let observed = ExternalDiscoveryRead::Observed {
            identity: StableDigest::sha256(b"obs"),
            verifier: ExternalVerifier(Arc::new(AlwaysMatch)),
        };
        let over_budget = ExternalDiscoveryRead::OverBudgetFile {
            absolute_path: root.join("huge"),
            size: 999,
        };
        let env = ExternalDiscoveryRead::Environment {
            name: "GOOS".into(),
            value: Some("linux".into()),
            working_directory: None,
        };
        let unverifiable =
            ExternalDiscoveryRead::Unverifiable(UnverifiableDiscoveryRead::ExternalCacheWalk);

        let mut keys = vec![
            file_a.clone(),
            absent.clone(),
            file_a.clone(),
            path_obs.clone(),
            observed.clone(),
            over_budget.clone(),
            env.clone(),
            unverifiable.clone(),
            file_b.clone(),
            absent.clone(),
            path_obs.clone(),
            observed.clone(),
            over_budget.clone(),
            env.clone(),
            unverifiable.clone(),
            file_b.clone(),
        ];
        dedup_external_discovery_reads(&mut keys);
        assert_eq!(
            keys,
            vec![
                file_a,
                absent,
                path_obs,
                observed,
                over_budget,
                env,
                unverifiable,
                file_b,
            ]
        );
    }

    #[test]
    #[hardwon(
        "#21893: a bounded dependency read took a text probe and then an unbounded raw second read"
    )]
    fn bounded_project_bytes_take_one_bounded_raw_read() {
        use super::read_project_bounded_bytes;
        use crate::analyzer::{FilesystemProject, Language, Project, ProjectFile};
        use brokk_bifrost_core::analyzer::project::ProjectFileSnapshot;
        use brokk_bifrost_core::analyzer::project_reads::WorkspacePathKind;
        use std::collections::BTreeSet;
        use std::sync::atomic::{AtomicUsize, Ordering};

        struct Counting {
            delegate: FilesystemProject,
            bounded: AtomicUsize,
            other: AtomicUsize,
        }
        impl Project for Counting {
            fn root(&self) -> &Path {
                self.delegate.root()
            }
            fn analyzer_languages(&self) -> BTreeSet<Language> {
                self.delegate.analyzer_languages()
            }
            fn all_files(&self) -> io::Result<BTreeSet<ProjectFile>> {
                self.delegate.all_files()
            }
            fn analyzable_files(&self, language: Language) -> io::Result<BTreeSet<ProjectFile>> {
                self.delegate.analyzable_files(language)
            }
            fn file_by_rel_path(&self, rel_path: &Path) -> Option<ProjectFile> {
                self.delegate.file_by_rel_path(rel_path)
            }
            fn lookup_literal(&self, rel_path: &Path) -> (Option<ProjectFile>, WorkspacePathKind) {
                self.delegate.lookup_literal(rel_path)
            }
            fn read_file_snapshot_limited(
                &self,
                file: &ProjectFile,
                max_bytes: usize,
            ) -> io::Result<Option<ProjectFileSnapshot>> {
                self.bounded.fetch_add(1, Ordering::Relaxed);
                self.delegate.read_file_snapshot_limited(file, max_bytes)
            }
            fn read_file_snapshot(&self, file: &ProjectFile) -> io::Result<ProjectFileSnapshot> {
                self.other.fetch_add(1, Ordering::Relaxed);
                self.delegate.read_file_snapshot(file)
            }
            fn read_source_limited(
                &self,
                file: &ProjectFile,
                max_bytes: usize,
            ) -> io::Result<Option<String>> {
                self.other.fetch_add(1, Ordering::Relaxed);
                self.delegate.read_source_limited(file, max_bytes)
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        std::fs::write(root.join("valid"), b"declare\n").unwrap();
        std::fs::write(root.join("lossy"), [0xff, b'a']).unwrap();
        std::fs::write(root.join("binary"), [0xff, 0x00, b'a']).unwrap();
        let project = Counting {
            delegate: FilesystemProject::new(&root).unwrap(),
            bounded: AtomicUsize::new(0),
            other: AtomicUsize::new(0),
        };
        let read =
            |name: &str, max: u64| read_project_bounded_bytes(&project, Path::new(name), max);
        assert_eq!(read("valid", 100).unwrap().unwrap(), b"declare\n");
        assert_eq!(read("lossy", 100).unwrap().unwrap(), [0xff, b'a']);
        assert_eq!(
            read("binary", 100).unwrap_err(),
            "could not read declaration file: source contains NUL bytes"
        );
        assert_eq!(
            read("valid", 3).unwrap_err(),
            "declaration file is not a regular file within 3 bytes"
        );
        assert_eq!(read("absent", 100).unwrap(), None);
        assert_eq!(
            project.bounded.load(Ordering::Relaxed),
            4,
            "one raw read per file"
        );
        assert_eq!(
            project.other.load(Ordering::Relaxed),
            0,
            "no text probe or second read"
        );
    }
}

#[cfg(all(test, unix))]
mod contained_declaration_regression {
    use super::*;
    use crate::analyzer::FilesystemProject;

    #[test]
    #[brokk_bifrost_test_macros::hardwon("#22318: live declarations use a contained bounded open")]
    fn contained_declaration_receipts() {
        let dir = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        std::fs::write(root.join("inside"), b"value").unwrap();
        std::fs::write(outside.path().join("external"), b"value").unwrap();
        std::os::unix::fs::symlink("inside", root.join("inner-link")).unwrap();
        std::os::unix::fs::symlink(outside.path().join("external"), root.join("outer-link"))
            .unwrap();
        let project = FilesystemProject::new(&root).unwrap();
        let read = |path: &str, cap| {
            capture_external_discovery_reads(|| {
                read_project_bounded_declaration_file(&project, Path::new(path), cap)
            })
        };
        let (result, capture) = read("inner-link", 10);
        assert_eq!(result.unwrap().as_deref(), Some("value"));
        assert!(capture.keys[0].still_matches());
        let (result, capture) = read("missing", 10);
        assert_eq!(result.unwrap(), None);
        assert!(capture.keys[0].still_matches());
        for (name, cap) in [("outer-link", 10), ("inside", 2), (".", 10)] {
            let (result, capture) = read(name, cap);
            assert!(result.is_err(), "{name}");
            assert!(capture.is_refused(), "{name}");
        }
        let (_, capture) = read("inside", 10);
        std::fs::remove_file(root.join("inside")).unwrap();
        std::os::unix::fs::symlink(outside.path().join("external"), root.join("inside")).unwrap();
        assert!(!capture.keys[0].still_matches());
    }
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#22318: invalid declaration bytes retain their receipt before refusal"
    )]
    fn invalid_utf8_declaration_records_raw_bytes() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        std::fs::write(root.join("pin"), [0xff]).unwrap();
        let project = FilesystemProject::new(&root).unwrap();
        let (result, capture) = capture_external_discovery_reads(|| {
            read_project_bounded_declaration_file(&project, Path::new("pin"), 100)
        });
        assert!(result.is_err());
        assert!(capture.is_refused());
        assert_eq!(
            capture.keys,
            vec![ExternalDiscoveryRead::contained_file(
                &root,
                Path::new("pin"),
                &[0xff]
            )]
        );
    }
}

#[cfg(test)]
mod tree_declaration_refusal_regression {
    use super::*;
    use crate::analyzer::{FilesystemProject, Language, Project, ProjectFile};
    use brokk_bifrost_core::analyzer::project_reads::WorkspacePathKind;
    use brokk_bifrost_core::analyzer::tree_identity::HostExternalContext;
    use std::collections::BTreeSet;

    struct RefusedTree {
        delegate: FilesystemProject,
        context: HostExternalContext,
    }
    impl Project for RefusedTree {
        fn root(&self) -> &Path {
            self.delegate.root()
        }
        fn host_external_context(&self) -> Option<&HostExternalContext> {
            Some(&self.context)
        }
        fn analyzer_languages(&self) -> BTreeSet<Language> {
            self.delegate.analyzer_languages()
        }
        fn all_files(&self) -> io::Result<BTreeSet<ProjectFile>> {
            self.delegate.all_files()
        }
        fn analyzable_files(&self, language: Language) -> io::Result<BTreeSet<ProjectFile>> {
            self.delegate.analyzable_files(language)
        }
        fn file_by_rel_path(&self, rel_path: &Path) -> Option<ProjectFile> {
            self.delegate.file_by_rel_path(rel_path)
        }
        fn lookup_literal(&self, _: &Path) -> (Option<ProjectFile>, WorkspacePathKind) {
            (None, WorkspacePathKind::Refused)
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#22318: tree-backed declaration refusal marks discovery incomplete"
    )]
    fn tree_declaration_error_marks_capture_refused() {
        let dir = tempfile::tempdir().unwrap();
        let project = RefusedTree {
            delegate: FilesystemProject::new(dir.path()).unwrap(),
            context: HostExternalContext::default(),
        };
        let (result, reads) = capture_external_discovery_reads(|| {
            read_project_bounded_declaration_file(&project, Path::new("pin"), 100)
        });
        assert!(result.is_err());
        assert!(reads.is_refused());
    }
}
