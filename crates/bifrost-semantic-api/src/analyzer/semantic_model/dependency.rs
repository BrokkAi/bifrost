use std::path::PathBuf;

/// Terminal preparation outcomes only. Cancellation and unattempted work are
/// deliberately absent: neither establishes a dependency-scoped failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DependencyPreparationFailureCause {
    Rejected,
    PackUnavailable,
    ProducerFailed,
}

/// The operation a coordinate resolution applied to a path.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum JvmProbeOperation {
    Canonicalize,
    List,
    File,
}

/// A path that resolving one coordinate looked for and did not find. Only
/// absence is recorded here: a probe that failed for another reason is an
/// unreadable probe, which never makes a gap replayable. The path is a host
/// path and never reaches rendered output.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct JvmAbsentProbe {
    pub path: PathBuf,
    pub operation: JvmProbeOperation,
}

/// In-process reasons for incomplete JVM dependency coverage.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum JvmDependencyGapCause {
    MissingRevisionBuildAuthority,
    PreparationFailure(DependencyPreparationFailureCause),
    PartialCoverage,
    /// No exact local artifact exists for the declared coordinate. The probes
    /// are the absences that selection observed while looking for it. For
    /// unchanged inputs the same probes find the same absences, so the gap is
    /// deterministic, unlike an unreadable probe.
    Unresolved(Vec<JvmAbsentProbe>),
    /// The workspace file listing omitted these paths (workspace-relative),
    /// and each could hide a dependency manifest. No declared dependency owns
    /// the gap: a hidden manifest could add a candidate to any name, so every
    /// answer that reads the selection carries it. It is not fixed for
    /// unchanged inputs, because the omission may be repaired.
    ListingOmitted(Vec<PathBuf>),
    /// Dependency discovery stopped early, at `dependency_limit` when the
    /// limit is what stopped it. This and the causes below leave unknown which
    /// dependencies exist. They are never replayable, and like any dependency
    /// they cannot supply a `java.*` type, so a proven JDK answer survives them.
    DiscoveryIncomplete {
        dependency_limit: Option<usize>,
    },
    /// A workspace manifest (workspace-relative) that discovery could not read
    /// in full, so it may declare dependencies the selection does not have.
    PartialManifest(PathBuf),
    /// A workspace pom (workspace-relative) whose content could not be read at
    /// all. Unlike a partial manifest it may hold a platform override, which
    /// can change `java.*` types, so no answer is proven through it.
    UnparsedPom(PathBuf),
    /// The build visibly overrides the JDK platform and its selection is
    /// incomplete, so an unselected artifact may replace a `java.*` type.
    PlatformOverride,
    /// A selected artifact could not be read. `path` is a host path; only its
    /// file name reaches rendered output. `code` is the reader's diagnostic.
    ArtifactUnread {
        path: PathBuf,
        code: String,
    },
    /// A resolution probe failed for a reason other than absence. The path is
    /// a host path; only its file name reaches rendered output.
    UnreadableProbe(PathBuf),
}

/// A dependency whose content is unknown to a JVM selection.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct JvmDependencyGap {
    pub dependency_id: String,
    pub cause: JvmDependencyGapCause,
    /// The pack whose installed shard is partial, for `PartialCoverage`. A
    /// declaration that pack provides is exact for its own type lookups, so a
    /// reader tells the provider's own gap from another dependency's.
    pub partial_pack_id: Option<String>,
    /// Manifest semantic digest of the partial pack, used for discharge identity.
    pub partial_pack_digest: Option<String>,
}

impl JvmDependencyGap {
    pub fn missing_revision_build_authority() -> Self {
        Self {
            dependency_id: "revision build authority".into(),
            cause: JvmDependencyGapCause::MissingRevisionBuildAuthority,
            partial_pack_id: None,
            partial_pack_digest: None,
        }
    }

    pub fn unresolved(dependency_id: String, probes: Vec<JvmAbsentProbe>) -> Self {
        Self {
            dependency_id,
            cause: JvmDependencyGapCause::Unresolved(probes),
            partial_pack_id: None,
            partial_pack_digest: None,
        }
    }

    /// The gap for a listing that omitted manifest-capable `paths`. It names
    /// no dependency, so `dependency_id` is the listing itself.
    pub fn listing_omitted(paths: Vec<PathBuf>) -> Self {
        Self {
            dependency_id: "workspace file listing".into(),
            cause: JvmDependencyGapCause::ListingOmitted(paths),
            partial_pack_id: None,
            partial_pack_digest: None,
        }
    }

    /// The gap for a selection failure that names no single dependency.
    pub fn unattributed(cause: JvmDependencyGapCause) -> Self {
        let dependency_id = match &cause {
            JvmDependencyGapCause::DiscoveryIncomplete { .. } => "dependency discovery",
            JvmDependencyGapCause::PartialManifest(_) | JvmDependencyGapCause::UnparsedPom(_) => {
                "workspace manifest"
            }
            JvmDependencyGapCause::PlatformOverride => "build platform override",
            JvmDependencyGapCause::ArtifactUnread { .. } => "dependency artifact",
            JvmDependencyGapCause::UnreadableProbe(_) => "dependency resolution probe",
            other => unreachable!("{other:?} names its own dependency or listing"),
        };
        Self {
            dependency_id: dependency_id.into(),
            cause,
            partial_pack_id: None,
            partial_pack_digest: None,
        }
    }

    /// Whether the gap could also hide a platform override or the build itself,
    /// so that even a `java.*` answer is unproven and every answer carries it.
    /// Other gaps only hide dependencies, which cannot supply a `java.*` type.
    pub fn is_selection_wide(&self) -> bool {
        matches!(
            self.cause,
            JvmDependencyGapCause::MissingRevisionBuildAuthority
                | JvmDependencyGapCause::ListingOmitted(_)
                | JvmDependencyGapCause::UnparsedPom(_)
                | JvmDependencyGapCause::PlatformOverride
        )
    }

    /// Whether what this gap hides could change the meaning of a `java.*` type.
    pub fn may_change_jdk_types(&self) -> bool {
        matches!(
            self.cause,
            JvmDependencyGapCause::UnparsedPom(_) | JvmDependencyGapCause::PlatformOverride
        )
    }

    /// Whether the set of dependencies itself is unknown, as opposed to the
    /// content of one dependency the selection names.
    pub fn hides_dependencies(&self) -> bool {
        self.may_change_jdk_types()
            || matches!(
                self.cause,
                JvmDependencyGapCause::DiscoveryIncomplete { .. }
                    | JvmDependencyGapCause::PartialManifest(_)
                    | JvmDependencyGapCause::ArtifactUnread { .. }
                    | JvmDependencyGapCause::UnreadableProbe(_)
            )
    }

    pub fn message(&self) -> String {
        let slash_path = |path: &PathBuf| {
            path.components()
                .map(|component| component.as_os_str().to_string_lossy())
                .collect::<Vec<_>>()
                .join("/")
        };
        let file_name = |path: &PathBuf| {
            path.file_name()
                .map_or_else(String::new, |name| name.to_string_lossy().into_owned())
        };
        match &self.cause {
            JvmDependencyGapCause::DiscoveryIncomplete {
                dependency_limit: Some(limit),
            } => format!("JVM dependency discovery stopped at its limit of {limit} dependencies"),
            JvmDependencyGapCause::DiscoveryIncomplete {
                dependency_limit: None,
            } => "JVM dependency discovery did not finish".into(),
            JvmDependencyGapCause::PartialManifest(path) => format!(
                "the build manifest {} could not be read in full, so it may declare more dependencies",
                slash_path(path)
            ),
            JvmDependencyGapCause::UnparsedPom(path) => format!(
                "the build manifest {} could not be parsed, so it may declare more dependencies or a platform override",
                slash_path(path)
            ),
            JvmDependencyGapCause::PlatformOverride => {
                "the build overrides the JDK platform and its dependency selection is incomplete"
                    .into()
            }
            JvmDependencyGapCause::ArtifactUnread { path, code } => format!(
                "dependency artifact {} could not be read: {code}",
                file_name(path)
            ),
            JvmDependencyGapCause::UnreadableProbe(path) => format!(
                "dependency resolution could not inspect {}",
                file_name(path)
            ),
            JvmDependencyGapCause::MissingRevisionBuildAuthority => "the full revision build authority is unavailable; dependency selection remains limited to selected revision files (#12427)".into(),
            JvmDependencyGapCause::ListingOmitted(paths) => {
                // Slash-joined components keep the note identical on every host.
                // An empty path is a listing that cannot say which part it left out.
                let mut names: Vec<String> = paths
                    .iter()
                    .map(|path| {
                        if path.as_os_str().is_empty() {
                            return "(unlisted part of the workspace)".to_owned();
                        }
                        path.components()
                            .map(|component| component.as_os_str().to_string_lossy())
                            .collect::<Vec<_>>()
                            .join("/")
                    })
                    .collect();
                names.sort();
                format!(
                    "the workspace file listing omitted paths that may hold dependency manifests: {}",
                    names.join(", ")
                )
            }
            JvmDependencyGapCause::Unresolved(_) => format!(
                "exact local artifact was not found for {}",
                self.dependency_id
            ),
            JvmDependencyGapCause::PartialCoverage => {
                format!("dependency {} has partial coverage", self.dependency_id)
            }
            JvmDependencyGapCause::PreparationFailure(_) => format!(
                "dependency {} preparation failed: {}",
                self.dependency_id,
                self.cause_label()
            ),
        }
    }

    pub fn cause_label(&self) -> &'static str {
        match &self.cause {
            JvmDependencyGapCause::MissingRevisionBuildAuthority => {
                "missing-revision-build-authority"
            }
            JvmDependencyGapCause::Unresolved(_) => "unresolved",
            JvmDependencyGapCause::ListingOmitted(_) => "listing-omitted",
            JvmDependencyGapCause::DiscoveryIncomplete { .. } => "discovery-incomplete",
            JvmDependencyGapCause::PartialManifest(_) => "partial-manifest",
            JvmDependencyGapCause::UnparsedPom(_) => "unparsed-pom",
            JvmDependencyGapCause::PlatformOverride => "platform-override",
            JvmDependencyGapCause::ArtifactUnread { .. } => "artifact-unread",
            JvmDependencyGapCause::UnreadableProbe(_) => "unreadable-probe",
            JvmDependencyGapCause::PartialCoverage => "partial-coverage",
            JvmDependencyGapCause::PreparationFailure(
                DependencyPreparationFailureCause::Rejected,
            ) => "rejected",
            JvmDependencyGapCause::PreparationFailure(
                DependencyPreparationFailureCause::PackUnavailable,
            ) => "pack-unavailable",
            JvmDependencyGapCause::PreparationFailure(
                DependencyPreparationFailureCause::ProducerFailed,
            ) => "producer-failed",
        }
    }
}

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, serde::Serialize, serde::Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum DependencyArtifactRole {
    Metadata,
    Declarations,
    Binary,
    Sources,
    Reference,
    Runtime,
}

impl DependencyArtifactRole {
    #[doc(hidden)]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Metadata => "metadata",
            Self::Declarations => "declarations",
            Self::Binary => "binary",
            Self::Sources => "sources",
            Self::Reference => "reference",
            Self::Runtime => "runtime",
        }
    }
}
