//! Inert external-input questions. Milestone 2 binds answers to a request.
use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::Path;
use std::sync::Arc;

use super::project::ProjectViewStamp;

use super::canonical_hash::CanonicalHasher;
use super::config::{JvmAnalyzerConfig, JvmDependencyDiscoveryMode};

/// Change this when the JVM selection algorithm changes. It enters both
/// question digests; see `.agents/docs/cache-identity-levers.md`.
///
/// v2 (#11607): a dependency selection recorded for an aggregate evaluation is
/// verified by recomputing it from the coordinates its manifests declared, so
/// the recorded answers of v1 name no such tree part.
///
/// v3 (#13266): JDK discovery also resolves `java` on `PATH` while `JAVA_HOME`
/// is unset, so the same configuration selects a JDK it did not before.
///
/// v4 (#13459): a JDK `release` file whose `JAVA_VERSION` has vendor elements
/// beyond the fourth is accepted instead of rejected, so an unchanged release
/// file selects a JDK it did not before.
///
/// v5 (#13851): the dependency selection reads up to the dependency-pack
/// preparation bound instead of the first 128 artifacts, so a workspace with
/// more than 128 dependency jars selects jars it left unread before.
///
/// v6 (#15484): Maven discovery resolves a dependency's version through the
/// workspace parent chain's properties and `dependencyManagement`, so an
/// unchanged module pom that took its versions from its parent selects
/// coordinates it reported as a partial manifest before.
/// v7 (#17167): discovery reads sbt Scala toolchain declarations.
/// v8 (#17416): a verified artifact-free selection also supplies its release identity.
/// v9 is reserved by #12428/#19991; v10 (#21028/#20965) certifies descriptor-only multi-release JARs.
/// v11 (#20964 PR A): binary-authoritative pair selection.
/// v12 (#20912 PR 5): JVM manifest omission checks use ListingOmissionMatcher so certified directory symlinks with no JVM build inputs no longer fail discovery or selection.
/// v13 (#21927): non-JDK archives carry source identities for warm reuse.
pub const JVM_SELECTION_CODE_DOMAIN: &[u8] = b"bifrost-jvm-external-selection-code:v13";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExternalSelectionQuestionKind {
    Dependencies,
    Jdk,
    RustToolchain,
}

impl ExternalSelectionQuestionKind {
    /// Which tree content the answer depends on. Dependency selection reads
    /// workspace manifests (the coordinates it declares) and then resolves them
    /// in the environment. The JDK question reads only JDK discovery, never
    /// workspace manifests, dependency artifacts or build tools (see
    /// `verify_jdk`), so its answer is a function of configuration and
    /// environment. Rust toolchains also depend on workspace selector files;
    /// without a recorded tree basis they are tree-dependent.
    pub const fn class(&self) -> super::reuse_verdict::SelectionClass {
        match self {
            Self::Dependencies => super::reuse_verdict::SelectionClass::Split,
            Self::RustToolchain => super::reuse_verdict::SelectionClass::TreeDependent,
            Self::Jdk => super::reuse_verdict::SelectionClass::EnvironmentOnly,
        }
    }
}

/// One dependency the manifests declared, with the properties of its
/// declaration (#11607). The coordinate and these properties are the tree part
/// of a JVM dependency selection: what resolving them finds is the environment
/// part. `scope` is the dependency scope's stable label.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct JvmDependencyBasisEntry {
    pub group_id: String,
    pub artifact_id: String,
    pub version: String,
    pub scope: String,
    pub declared_by: Option<String>,
}

/// The tree part of a JVM dependency selection: every coordinate the manifests
/// declared, sorted, and whether the build model overrides the platform. It is
/// recorded beside the read so that replay can resolve the same coordinates
/// under the head's roots without reading a manifest.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct JvmDependencyBasis {
    pub entries: Vec<JvmDependencyBasisEntry>,
    pub platform_override: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExternalSelectionQuestion {
    pub kind: ExternalSelectionQuestionKind,
    pub digest: [u8; 32],
    /// A question can be replayed only when all its inputs can be certified.
    pub uncertified: bool,
}

/// The project view changed during capture or before an answer could be handed out.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SelectionRefused {
    Stale,
    /// The listing the request pinned (from the last `update_paths`) names a
    /// file the disk no longer holds, so retrying the request cannot succeed:
    /// only a later `update_paths` refreshes the listing. Never retried.
    StaleMembership,
    Cancelled,
}

/// One retry allowance shared by all selection fills in an asking operation.
#[derive(Default)]
pub struct SelectionRetry(Cell<u8>);

impl SelectionRetry {
    pub fn retry(&self) -> bool {
        if self.0.get() == 0 {
            self.0.set(1);
            true
        } else {
            false
        }
    }
}

/// A request-owned answer. The payload contains the selection's typed, byte-free
/// records; the producing authority owns its interpretation. No workspace-wide
/// index is retained by this type.
pub struct VerifiedSelection {
    pub question_digest: [u8; 32],
    pub answer_digest: [u8; 32],
    pub view_stamp: Option<ProjectViewStamp>,
    /// Provenance: a later run can ask the authority again and compare. It says
    /// nothing about what the selection covers or whether it is complete.
    pub verified: bool,
    /// `complete && verified`: the selection can prove absence and a later run
    /// can compare it.
    pub certified: bool,
    /// The only basis for proving absence.
    pub complete: bool,
    /// Every reason the selection is incomplete is a gap that is fixed for
    /// unchanged inputs (a pack's fixed partial coverage, or a declared
    /// coordinate with no local artifact, or a parsed partial manifest).
    /// False when any reason may clear
    /// on the next attempt, or when no reason is named.
    pub only_replayable_gaps: bool,
    pub records: Arc<dyn std::any::Any + Send + Sync>,
}

impl VerifiedSelection {
    /// The only reuse predicate. Whether a later run can verify this selection
    /// and nothing about it can change for unchanged inputs. This is a reuse
    /// question, not an absence one: `complete` alone proves absence.
    pub fn replayable(&self) -> bool {
        self.verified && (self.complete || self.only_replayable_gaps)
    }
}

impl std::fmt::Debug for VerifiedSelection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VerifiedSelection")
            .field("question_digest", &self.question_digest)
            .field("answer_digest", &self.answer_digest)
            .field("view_stamp", &self.view_stamp)
            .field("verified", &self.verified)
            .field("certified", &self.certified)
            .field("complete", &self.complete)
            .field("only_replayable_gaps", &self.only_replayable_gaps)
            .finish_non_exhaustive()
    }
}

/// The request-bound answer method is added with the Milestone 2 fill.
pub trait ExternalSelectionAuthority: Send + Sync {
    fn questions(&self) -> Vec<ExternalSelectionQuestion>;

    fn answer(
        &self,
        request: &super::outer_request::OuterRequest,
        question: &ExternalSelectionQuestion,
        retry: &SelectionRetry,
        cancellation: &crate::cancellation::CancellationToken,
    ) -> Result<Arc<VerifiedSelection>, SelectionRefused>;

    /// Whether an already verified JVM dependency selection contains no
    /// external artifacts. Unknown never proves that production was unneeded.
    fn jvm_dependency_artifacts_empty(
        &self,
        _question: &ExternalSelectionQuestion,
        _selection: &VerifiedSelection,
    ) -> Option<bool> {
        None
    }

    /// The tree part of a `Split` question: what this authority's project
    /// declares, recorded beside an aggregate evaluation's read (#11607). It is
    /// returned only when resolving it again reproduces `answer`, so a tree part
    /// that cannot stand for the answer is never recorded.
    fn basis(
        &self,
        _question: &ExternalSelectionQuestion,
        _answer: [u8; 32],
    ) -> Option<JvmDependencyBasis>;

    /// The answer of a `Split` question when its tree part is `basis` and the
    /// environment is this authority's, read from no workspace manifest. `None`
    /// when the answer is incomplete or cannot be certified.
    fn answer_under_basis(
        &self,
        _question: &ExternalSelectionQuestion,
        _basis: &JvmDependencyBasis,
    ) -> Option<[u8; 32]>;
}

/// Collect one current question per digest across language delegates.
pub fn questions(
    authorities: &[&dyn ExternalSelectionAuthority],
) -> Vec<ExternalSelectionQuestion> {
    let mut seen = std::collections::HashSet::new();
    authorities
        .iter()
        .flat_map(|authority| authority.questions())
        .filter(|question| seen.insert(question.digest))
        .collect()
}

fn path(hash: &mut CanonicalHasher, value: &Path) {
    hash.value(value.as_os_str().as_encoded_bytes());
}
fn paths(hash: &mut CanonicalHasher, name: &str, values: &[std::path::PathBuf]) {
    hash.sequence(name, values, |hash, value| path(hash, value));
}
fn boolean(hash: &mut CanonicalHasher, value: bool) {
    hash.value(&[u8::from(value)]);
}

impl ExternalSelectionQuestion {
    pub fn for_jvm(config: &JvmAnalyzerConfig) -> Vec<Self> {
        let mut dependencies =
            CanonicalHasher::new(b"bifrost-external-selection-question:dependencies:v1");
        dependencies.value(JVM_SELECTION_CODE_DOMAIN);
        // #11968: scope is part of the receipt, including for existing defaults.
        boolean(&mut dependencies, config.without_project_build);
        let external = &config.external_dependencies;
        dependencies.sequence(
            "artifact_paths",
            &external.artifact_paths,
            |hash, artifact| {
                path(hash, &artifact.artifact_path);
                boolean(hash, artifact.source_artifact_path.is_some());
                if let Some(source) = &artifact.source_artifact_path {
                    path(hash, source);
                }
                boolean(hash, artifact.coordinate.is_some());
                if let Some(coordinate) = &artifact.coordinate {
                    hash.value(coordinate.group_id.as_bytes());
                    hash.value(coordinate.artifact_id.as_bytes());
                    hash.value(coordinate.version.as_bytes());
                }
                hash.value(&[artifact.origin as u8]);
            },
        );
        dependencies.sequence("coordinates", &external.coordinates, |hash, coordinate| {
            hash.value(coordinate.group_id.as_bytes());
            hash.value(coordinate.artifact_id.as_bytes());
            hash.value(coordinate.version.as_bytes());
        });
        paths(
            &mut dependencies,
            "repository_roots",
            &external.repository_roots,
        );
        paths(
            &mut dependencies,
            "gradle_cache_roots",
            &external.gradle_cache_roots,
        );
        let discovery = &config.dependency_discovery;
        dependencies.value(&[discovery.mode as u8]);
        boolean(&mut dependencies, discovery.maven_executable.is_some());
        if let Some(executable) = &discovery.maven_executable {
            path(&mut dependencies, executable);
        }
        boolean(&mut dependencies, discovery.gradle_executable.is_some());
        if let Some(executable) = &discovery.gradle_executable {
            path(&mut dependencies, executable);
        }
        dependencies.value(&discovery.timeout.as_secs().to_be_bytes());
        dependencies.value(&discovery.timeout.subsec_nanos().to_be_bytes());
        // Logical defaults, not the environment values resolved by a request.
        if external.repository_roots.is_empty() {
            dependencies.value(b"HOME|USERPROFILE:.m2/repository");
        }
        if external.gradle_cache_roots.is_empty() {
            dependencies.value(b"GRADLE_USER_HOME:caches/modules-2/files-2.1|HOME|USERPROFILE:.gradle/caches/modules-2/files-2.1");
        }
        dependencies.value(b"COURSIER_CACHE|XDG_CACHE_HOME|HOME|LOCALAPPDATA:coursier/v1/https/repo1.maven.org/maven2");
        dependencies.value(b"IVY_HOME|HOME:.ivy2/cache");
        let uncertified = discovery.mode == JvmDependencyDiscoveryMode::OfflineBuildTools
            || !external.artifact_paths.is_empty()
            || external
                .repository_roots
                .iter()
                .any(|root| root.is_relative());
        let mut jdk = CanonicalHasher::new(b"bifrost-external-selection-question:jdk:v1");
        jdk.value(JVM_SELECTION_CODE_DOMAIN);
        let standard = &config.standard_library_discovery;
        paths(&mut jdk, "jdk_homes", &standard.jdk_homes);
        jdk.sequence(
            "source_toolchains",
            &standard.source_toolchains,
            |hash, binding| {
                path(hash, binding.source_root());
                path(hash, binding.jdk_home());
            },
        );
        boolean(&mut jdk, standard.discover_java_home);
        if standard.discover_java_home {
            jdk.value(b"JAVA_HOME|PATH");
        }
        vec![
            Self {
                kind: ExternalSelectionQuestionKind::Dependencies,
                digest: dependencies.finish(),
                uncertified,
            },
            Self {
                kind: ExternalSelectionQuestionKind::Jdk,
                digest: jdk.finish(),
                uncertified: false,
            },
        ]
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analyzer::config::{JvmExternalArtifact, JvmMavenCoordinate};
    use std::path::PathBuf;

    struct Java(JvmAnalyzerConfig);
    impl ExternalSelectionAuthority for Java {
        fn basis(
            &self,
            _question: &crate::analyzer::external_selection::ExternalSelectionQuestion,
            _answer: [u8; 32],
        ) -> Option<crate::analyzer::external_selection::JvmDependencyBasis> {
            None
        }
        fn answer_under_basis(
            &self,
            _question: &crate::analyzer::external_selection::ExternalSelectionQuestion,
            _basis: &crate::analyzer::external_selection::JvmDependencyBasis,
        ) -> Option<[u8; 32]> {
            None
        }

        fn answer(
            &self,
            _request: &super::super::outer_request::OuterRequest,
            _question: &ExternalSelectionQuestion,
            _retry: &SelectionRetry,
            _cancellation: &crate::cancellation::CancellationToken,
        ) -> Result<Arc<VerifiedSelection>, SelectionRefused> {
            unreachable!("question factory test has no answer")
        }
        fn questions(&self) -> Vec<ExternalSelectionQuestion> {
            ExternalSelectionQuestion::for_jvm(&self.0)
        }
    }

    #[test]
    fn equal_jvm_configs_deduplicate_and_ignore_environment() {
        let java = Java(JvmAnalyzerConfig::default());
        let kotlin = Java(java.0.clone());
        let scala = Java(java.0.clone());
        let three: [&dyn ExternalSelectionAuthority; 3] = [&java, &kotlin, &scala];
        assert_eq!(questions(&three).len(), 2);
        // The factory takes configuration only. A checkout root or environment
        // value cannot enter without becoming a named argument.
        let before = questions(&three);
        let after = ExternalSelectionQuestion::for_jvm(&JvmAnalyzerConfig::default());
        assert_eq!(before, after);
    }

    #[test]
    fn unsupported_dependency_inputs_are_uncertified() {
        let base = JvmAnalyzerConfig::default();
        let mut cases = Vec::new();
        let mut build_tool = base.clone();
        build_tool.dependency_discovery.mode = JvmDependencyDiscoveryMode::OfflineBuildTools;
        cases.push(build_tool);
        let mut explicit = base.clone();
        explicit
            .external_dependencies
            .artifact_paths
            .push(JvmExternalArtifact {
                artifact_path: PathBuf::from("/tmp/a.jar"),
                ..Default::default()
            });
        cases.push(explicit);
        let mut relative_root = base.clone();
        relative_root
            .external_dependencies
            .repository_roots
            .push(PathBuf::from("repo"));
        cases.push(relative_root);
        let mut gradle = base.clone();
        gradle
            .external_dependencies
            .gradle_cache_roots
            .push(PathBuf::from("/tmp/gradle"));
        gradle
            .external_dependencies
            .coordinates
            .push(JvmMavenCoordinate::new("g", "a", "1"));
        assert!(
            !ExternalSelectionQuestion::for_jvm(&gradle)[0].uncertified,
            "Gradle listing is an answer-time property"
        );
        for config in cases {
            assert!(
                ExternalSelectionQuestion::for_jvm(&config)[0].uncertified,
                "{config:?}"
            );
        }
    }
}

/// Workspace-owned, bounded external-toolchain verification records. Payloads
/// retain typed selections and their metadata observations outside the evictable
/// content digest region. Callers must validate their observation before reuse.
#[derive(Default)]
pub struct ToolchainVerifications {
    state: std::sync::Mutex<ToolchainVerificationState>,
    /// Serializes library verification; callers recheck the record after locking.
    verification: std::sync::Mutex<()>,
}

/// Result of trying to publish an exact JDK source alias.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum JdkAliasRefreshOutcome {
    Registered,
    ReadOnly,
    DeterministicRefusal,
    NoAlias,
    AliasWriteFailed,
    ActivationFailed,
    SnapshotInstallFailed,
}

#[derive(Clone, Copy, Debug)]
enum JdkAliasRetry {
    Retryable(u8),
    Suppressed,
}

impl JdkAliasRetry {
    fn exhausted(self) -> bool {
        match self {
            Self::Retryable(attempts) => attempts >= JDK_ALIAS_RETRY_LIMIT,
            Self::Suppressed => true,
        }
    }
}

// Give transient failures a chance to recover without restarting activation
// on every request when the same verified inputs keep failing.
const JDK_ALIAS_RETRY_LIMIT: u8 = 3;

struct ToolchainRecord {
    question: [u8; 32],
    value: Arc<dyn std::any::Any + Send + Sync>,
    /// Limited to the aliases of this record's verified selection.
    alias_retries: BTreeMap<String, JdkAliasRetry>,
}

enum ToolchainWake {
    Stale,
    Aliases([u8; 32], BTreeSet<String>),
}

#[derive(Default)]
struct ToolchainRefreshRequest {
    stale: bool,
    aliases: BTreeMap<[u8; 32], BTreeSet<String>>,
}

impl ToolchainRefreshRequest {
    fn add(&mut self, wake: ToolchainWake) {
        match wake {
            ToolchainWake::Stale => self.stale = true,
            ToolchainWake::Aliases(question, aliases) => {
                self.aliases.entry(question).or_default().extend(aliases);
            }
        }
    }

    fn is_empty(&self) -> bool {
        !self.stale && self.aliases.is_empty()
    }
}

#[derive(Default)]
struct PendingToolchainRefresh {
    started: bool,
    request: ToolchainRefreshRequest,
    follow_up: ToolchainRefreshRequest,
}

impl PendingToolchainRefresh {
    fn forget_aliases(&mut self, question: &[u8; 32]) {
        self.request.aliases.remove(question);
        self.follow_up.aliases.remove(question);
    }
}

#[derive(Default)]
struct ToolchainVerificationState {
    records: VecDeque<ToolchainRecord>,
    refresh: Option<Arc<dyn Fn() + Send + Sync>>,
    pending: Option<PendingToolchainRefresh>,
}

impl ToolchainVerificationState {
    /// The current request can still absorb wakes until its activation starts.
    /// Afterward, collect one follow-up for work that its selection may miss.
    fn reserve_refresh(&mut self, wake: ToolchainWake) -> Option<Arc<dyn Fn() + Send + Sync>> {
        let callback = self.refresh.as_ref()?;
        let dispatch = self.pending.is_none();
        let pending = self.pending.get_or_insert_with(Default::default);
        if pending.started {
            pending.follow_up.add(wake);
        } else {
            pending.request.add(wake);
        }
        dispatch.then(|| Arc::clone(callback))
    }
}

impl ToolchainVerifications {
    /// Configuration-sized retention, including historical JAVA_HOME choices.
    const ENTRY_LIMIT: usize = 8;

    pub fn get<T: std::any::Any + Send + Sync>(&self, key: &[u8; 32]) -> Option<Arc<T>> {
        self.state
            .lock()
            .expect("toolchain verification state poisoned")
            .records
            .iter()
            .find(|record| &record.question == key)
            .and_then(|record| Arc::clone(&record.value).downcast().ok())
    }

    /// Publish only after full verification. Equivalent observations can
    /// replace racy records on each request and retain the alias retry limit.
    pub fn replace<T: std::any::Any + Send + Sync>(
        &self,
        key: [u8; 32],
        value: Arc<T>,
        same_inputs: impl FnOnce(&T, &T) -> bool,
    ) {
        let mut state = self
            .state
            .lock()
            .expect("toolchain verification state poisoned");
        let previous = state
            .records
            .iter()
            .position(|record| record.question == key)
            .and_then(|index| state.records.remove(index));
        let alias_retries = if let Some(previous) = previous
            && previous
                .value
                .downcast_ref::<T>()
                .is_some_and(|old| same_inputs(old, &value))
        {
            previous.alias_retries
        } else {
            if let Some(pending) = &mut state.pending {
                pending.forget_aliases(&key);
            }
            BTreeMap::new()
        };
        state.records.push_back(ToolchainRecord {
            question: key,
            value,
            alias_retries,
        });
        while state.records.len() > Self::ENTRY_LIMIT {
            let evicted = state.records.pop_front().expect("entry limit exceeded");
            if let Some(pending) = &mut state.pending {
                pending.forget_aliases(&evicted.question);
            }
        }
    }

    /// The callback must only wake background work; it must not acquire service
    /// workspace locks or perform verification on the calling request thread.
    pub fn set_refresh_callback(&self, callback: Arc<dyn Fn() + Send + Sync>) {
        self.state
            .lock()
            .expect("toolchain verification state poisoned")
            .refresh = Some(callback);
    }

    /// Returns false for library callers without an executor. A stale signal
    /// received after activation starts is retained for one follow-up wake.
    pub fn signal_stale(&self) -> bool {
        let callback = {
            let mut state = self
                .state
                .lock()
                .expect("toolchain verification state poisoned");
            if state.refresh.is_none() {
                return false;
            }
            state.reserve_refresh(ToolchainWake::Stale)
        };
        if let Some(wake) = callback {
            wake();
        }
        true
    }

    /// Request a refresh for unresolved aliases with attempts remaining.
    /// A catalog hit discharges the retry state for that identity.
    pub fn observe_jdk_aliases<T: std::any::Any + Send + Sync>(
        &self,
        question: [u8; 32],
        aliases: &[(String, bool)],
        matches_record: impl FnOnce(&T) -> bool,
    ) {
        let wake = {
            let mut state = self
                .state
                .lock()
                .expect("toolchain verification state poisoned");
            if state.refresh.is_none() {
                return;
            }
            let Some(record) = state
                .records
                .iter_mut()
                .find(|record| record.question == question)
            else {
                return;
            };
            if !record.value.downcast_ref::<T>().is_some_and(matches_record) {
                return;
            }
            let mut missing = BTreeSet::new();
            for (alias, resolved) in aliases {
                if *resolved {
                    record.alias_retries.remove(alias);
                } else if !record
                    .alias_retries
                    .get(alias)
                    .is_some_and(|retry| retry.exhausted())
                {
                    missing.insert(alias.clone());
                }
            }
            if missing.is_empty() {
                return;
            }
            state.reserve_refresh(ToolchainWake::Aliases(question, missing))
        };
        if let Some(wake) = wake {
            wake();
        }
    }

    /// Mark an actual activation attempt, after the host accepts the wake.
    pub fn refresh_started(&self) {
        if let Some(pending) = &mut self
            .state
            .lock()
            .expect("toolchain verification state poisoned")
            .pending
        {
            pending.started = true;
        }
    }

    /// Release the wake without counting it as an attempt.
    pub fn refresh_finished(&self) {
        self.finish_refresh(|_| None);
    }

    /// Retiring sessions have no worker for an owed follow-up wake.
    pub fn abandon_refresh(&self) {
        self.state
            .lock()
            .expect("toolchain verification state poisoned")
            .pending = None;
    }

    /// Complete an activation attempt. Apply only the outcomes for aliases
    /// that were requested and whose verification inputs still match.
    pub fn refresh_completed(&self, mut outcome: impl FnMut(&str) -> JdkAliasRefreshOutcome) {
        self.finish_refresh(|alias| Some(outcome(alias)));
    }

    fn finish_refresh(&self, mut outcome: impl FnMut(&str) -> Option<JdkAliasRefreshOutcome>) {
        let (wake, suppressed) = {
            let mut state = self
                .state
                .lock()
                .expect("toolchain verification state poisoned");
            let Some(mut pending) = state.pending.take() else {
                return;
            };
            let mut suppressed = BTreeSet::new();
            if pending.started {
                for (question, aliases) in pending.request.aliases {
                    let Some(record) = state
                        .records
                        .iter_mut()
                        .find(|record| record.question == question)
                    else {
                        continue;
                    };
                    let mut entered_suppression = false;
                    for alias in aliases {
                        match outcome(&alias) {
                            None => {}
                            Some(JdkAliasRefreshOutcome::Registered) => {
                                record.alias_retries.remove(&alias);
                                if let Some(follow_up) =
                                    pending.follow_up.aliases.get_mut(&question)
                                {
                                    follow_up.remove(&alias);
                                }
                            }
                            Some(
                                JdkAliasRefreshOutcome::ReadOnly
                                | JdkAliasRefreshOutcome::DeterministicRefusal
                                | JdkAliasRefreshOutcome::NoAlias,
                            ) => {
                                entered_suppression |= record
                                    .alias_retries
                                    .insert(alias, JdkAliasRetry::Suppressed)
                                    .is_none_or(|retry| !retry.exhausted());
                            }
                            Some(
                                JdkAliasRefreshOutcome::AliasWriteFailed
                                | JdkAliasRefreshOutcome::ActivationFailed
                                | JdkAliasRefreshOutcome::SnapshotInstallFailed,
                            ) => {
                                let retry = record
                                    .alias_retries
                                    .entry(alias)
                                    .or_insert(JdkAliasRetry::Retryable(0));
                                if let JdkAliasRetry::Retryable(attempts) = retry {
                                    *attempts += 1;
                                    entered_suppression |= *attempts == JDK_ALIAS_RETRY_LIMIT;
                                }
                            }
                        }
                    }
                    if entered_suppression {
                        suppressed.extend(
                            record
                                .alias_retries
                                .iter()
                                .filter(|(_, retry)| retry.exhausted())
                                .map(|(alias, _)| alias.clone()),
                        );
                    }
                }
            }
            // Outcome processing can settle or exhaust aliases that were
            // observed again while the writer was working on them.
            pending.follow_up.aliases.retain(|question, aliases| {
                let Some(record) = state
                    .records
                    .iter()
                    .find(|record| record.question == *question)
                else {
                    return false;
                };
                aliases.retain(|alias| {
                    !record
                        .alias_retries
                        .get(alias)
                        .is_some_and(|retry| retry.exhausted())
                });
                !aliases.is_empty()
            });
            let wake = if pending.follow_up.is_empty() {
                None
            } else {
                state.pending = Some(PendingToolchainRefresh {
                    request: pending.follow_up,
                    ..Default::default()
                });
                state.refresh.clone()
            };
            (wake, suppressed)
        };
        if !suppressed.is_empty() {
            eprintln!("JDK alias refresh suppressed for these verification inputs: {suppressed:?}");
        }
        if let Some(wake) = wake {
            wake();
        }
    }

    pub fn lock_verification(&self) -> std::sync::MutexGuard<'_, ()> {
        self.verification
            .lock()
            .expect("toolchain verification poisoned")
    }
}

#[cfg(test)]
mod toolchain_verification_tests {
    use super::{JdkAliasRefreshOutcome, ToolchainVerifications};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[test]
    fn stale_signals_coalesce_and_failed_work_can_retry() {
        let records = ToolchainVerifications::default();
        assert!(!records.signal_stale());
        let scheduled = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&scheduled);
        records.set_refresh_callback(Arc::new(move || {
            counter.fetch_add(1, Ordering::SeqCst);
        }));
        std::thread::scope(|scope| {
            let workers: Vec<_> = (0..16)
                .map(|_| scope.spawn(|| assert!(records.signal_stale())))
                .collect();
            for worker in workers {
                worker.join().unwrap();
            }
        });
        assert_eq!(scheduled.load(Ordering::SeqCst), 1);
        records.refresh_finished();
        assert!(records.signal_stale());
        assert_eq!(scheduled.load(Ordering::SeqCst), 2);
        records.replace([1; 32], Arc::new(42usize), PartialEq::eq);
        assert!(records.signal_stale());
        assert_eq!(scheduled.load(Ordering::SeqCst), 2);
        records.refresh_finished();
        assert!(records.signal_stale());
        assert_eq!(scheduled.load(Ordering::SeqCst), 3);

        records.refresh_finished();
        let aliases = [("alias".to_owned(), false)];
        let observe_missing = || records.observe_jdk_aliases([1; 32], &aliases, |_: &usize| true);
        observe_missing();
        records.refresh_started();
        records.refresh_completed(|_| JdkAliasRefreshOutcome::ReadOnly);
        assert_eq!(scheduled.load(Ordering::SeqCst), 4);
        records.replace([1; 32], Arc::new(42usize), PartialEq::eq);
        observe_missing();
        assert_eq!(scheduled.load(Ordering::SeqCst), 4);
        records.replace([1; 32], Arc::new(43usize), PartialEq::eq);
        observe_missing();
        assert_eq!(scheduled.load(Ordering::SeqCst), 5);
    }

    #[test]
    fn stale_signal_after_in_flight_verification_queues_one_follow_up() {
        let records = ToolchainVerifications::default();
        let scheduled = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&scheduled);
        records.set_refresh_callback(Arc::new(move || {
            counter.fetch_add(1, Ordering::SeqCst);
        }));

        assert!(records.signal_stale());
        records.refresh_started();
        records.replace([1; 32], Arc::new(42usize), PartialEq::eq);
        for _ in 0..3 {
            assert!(records.signal_stale());
        }
        assert_eq!(scheduled.load(Ordering::SeqCst), 1);
        records.refresh_finished();
        assert_eq!(scheduled.load(Ordering::SeqCst), 2);

        // The queued follow-up coalesces signals until it starts.
        assert!(records.signal_stale());
        records.refresh_started();
        records.refresh_completed(|_| JdkAliasRefreshOutcome::NoAlias);
        assert_eq!(scheduled.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn replacing_an_entry_preserves_bounded_oldest_eviction() {
        let records = ToolchainVerifications::default();
        for key in 0..8 {
            records.replace([key; 32], Arc::new(key), PartialEq::eq);
        }
        records.replace([0; 32], Arc::new(99u8), PartialEq::eq);
        records.replace([8; 32], Arc::new(8u8), PartialEq::eq);
        assert_eq!(*records.get::<u8>(&[0; 32]).unwrap(), 99);
        assert!(records.get::<u8>(&[1; 32]).is_none());
        assert!(records.get::<usize>(&[0; 32]).is_none());
    }
}
