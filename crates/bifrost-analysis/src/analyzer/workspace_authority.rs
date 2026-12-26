//! Every workspace authority read names its inputs, including memo hits.
use super::read_ledger::{
    FactSubject, LookupKind, MetadataPathState, ReadKey, WorkspaceFactFamily,
    workspace_metadata_read_path,
};
use super::{IAnalyzer, Language, read_attribution_records_reads};
use crate::analyzer::semantic::ids::StableDigest;

/// The complete certificate for an authority answer.
pub enum AuthorityInputs<'a> {
    SourceOf(&'a [Language]),
    SourceAndFiles {
        languages: &'a [Language],
        /// Non-source inputs, including absent candidate paths.
        files: Arc<[ReadKey]>,
    },
    Fact {
        language: Language,
        subject: FactSubject,
        answer: StableDigest,
    },
    Unnamed,
}

use brokk_bifrost_core::analyzer::memo_attribution::{
    AuthorityRecorder, CapturedMemoReads, MemoAttribution, MemoCapability,
};
pub use brokk_bifrost_core::analyzer::memo_attribution::{
    CaptureIdentity, CaptureScopedMemo, PendingMemo, ReplayingMemo, ReplayingMemoEntry,
};
use std::sync::Arc;

pub type WorkspaceAuthorityMemo<M> =
    brokk_bifrost_core::analyzer::memo_attribution::WorkspaceAuthorityMemo<M, WorkspaceFactFamily>;

#[derive(Clone)]
pub enum PinnedInputProbe {
    Available,
    Unavailable(Vec<super::ProjectFile>),
    Retry,
}

/// Replay pinned live-view input gaps without re-reading immutable inputs.
/// Revision images read Git objects directly and use RevisionViewUnavailable,
/// rather than the pinned live facade's PinnedBytesUnavailable.
pub fn observe_pinned_authority_inputs(
    analyzer: &dyn IAnalyzer,
    probe: &std::sync::OnceLock<PinnedInputProbe>,
    pinned: impl FnOnce() -> bool,
    inputs: impl Fn() -> AuthorityInputs<'static>,
) {
    if read_attribution_records_reads(|| analyzer.read_ledger_attached()) || !pinned() {
        return;
    }
    let outcome = probe.get_or_init(|| {
        let (_, receipt) = super::i_analyzer::QueryReadReceipt::capture(analyzer, &inputs);
        if receipt.channels().store_failed {
            return PinnedInputProbe::Retry;
        }
        let files: Vec<_> = receipt
            .incomplete_reasons()
            .iter()
            .filter_map(|reason| match reason {
                super::QueryReadIncomplete::StructureUnavailable(file) => Some(file.clone()),
                _ => None,
            })
            .collect();
        if !files.is_empty() {
            PinnedInputProbe::Unavailable(files)
        } else if receipt.incomplete_reasons().is_empty() {
            PinnedInputProbe::Available
        } else {
            PinnedInputProbe::Retry
        }
    });
    match outcome {
        PinnedInputProbe::Unavailable(files) => {
            for file in files {
                analyzer.record_query_incomplete(super::QueryReadIncomplete::StructureUnavailable(
                    file.clone(),
                ));
            }
        }
        PinnedInputProbe::Retry => {
            inputs();
        }
        PinnedInputProbe::Available => {}
    }
}

/// Bind core-only JS/TS configuration and receiver reads to this analyzer.
/// The resolver calls this on warm reads and after collecting new probes.
pub fn js_ts_configuration_read_recorder(
    analyzer: &super::TreeSitterAnalyzerCore,
    language: Language,
) -> brokk_bifrost_js_ts::tsconfig::JsTsConfigurationReadRecorder {
    use brokk_bifrost_js_ts::tsconfig::JsTsReadAuthority;
    let analyzer: Arc<dyn IAnalyzer> = Arc::new(analyzer.clone_for_read_attribution());
    Arc::new(move |authority, _paths| {
        let capability = memo_attribution(analyzer.as_ref());
        if !capability.is_capturing() {
            return;
        }
        if capability.capture_identity().is_none() {
            capability.record_unattributed();
        }
        if matches!(authority, JsTsReadAuthority::IndeterminateModulePath) {
            analyzer.record_query_incomplete(brokk_bifrost_core::analyzer::query_read_incomplete::QueryReadIncomplete::SemanticEvidenceUnavailable("JS/TS module path lookup indeterminate".into()));
            return;
        }
        if let JsTsReadAuthority::ModulePathObservation { file, kind, .. } = &authority {
            use brokk_bifrost_core::analyzer::project_reads::{
                WorkspacePathKind, observed_path_kind_digest,
            };
            let rel_path = brokk_bifrost_core::path_utils::rel_path_string(file);
            if *kind == WorkspacePathKind::Indeterminate {
                analyzer.record_query_incomplete(brokk_bifrost_core::analyzer::query_read_incomplete::QueryReadIncomplete::SemanticEvidenceUnavailable("JS/TS module path lookup indeterminate".into()));
            } else if let Some(digest) = observed_path_kind_digest(*kind) {
                record_workspace_authority_read(
                    analyzer.as_ref(),
                    WorkspaceFactFamily::WorkspacePathKind,
                    AuthorityInputs::Fact {
                        language: Language::None,
                        subject: FactSubject::File {
                            rel_path: rel_path.into(),
                        },
                        answer: StableDigest::from_array(digest),
                    },
                );
            }
            return;
        }
        if let JsTsReadAuthority::CapturedFiles { files } = &authority {
            use brokk_bifrost_js_ts::tsconfig::JsTsFileState;
            for evidence in files {
                if evidence.file.root() != analyzer.project().root() {
                    capability.record_unattributed();
                    continue;
                }
                let rel_path = brokk_bifrost_core::path_utils::rel_path_string(&evidence.file);
                match evidence.state {
                    JsTsFileState::Present(oid) => analyzer.record_read(ReadKey::file(
                        language,
                        rel_path,
                        git2::Oid::from_bytes(&oid).expect("captured oid"),
                        brokk_bifrost_core::gitblob::ParseVariant::Empty,
                    )),
                    JsTsFileState::PresentPath => {
                        let digest = brokk_bifrost_core::analyzer::project_reads::observed_path_kind_digest(
                            brokk_bifrost_core::analyzer::project_reads::WorkspacePathKind::File,
                        ).expect("file path kind has a digest");
                        analyzer.record_read(workspace_fact_key(
                            WorkspaceFactFamily::WorkspacePathKind,
                            FactSubject::File {
                                rel_path: rel_path.into(),
                            },
                            StableDigest::from_array(digest),
                        ));
                    }
                    JsTsFileState::Absent => {
                        analyzer.record_read(ReadKey::path_absent(language, rel_path))
                    }
                    JsTsFileState::Unavailable => capability.record_unattributed(),
                }
            }
            return;
        }
        if let JsTsReadAuthority::UnresolvedModulePaths { language, paths } = &authority {
            for file in paths {
                analyzer.record_read(ReadKey::path_absent(
                    *language,
                    brokk_bifrost_core::path_utils::rel_path_string(file),
                ));
            }
            return;
        }
        let precise = match &authority {
            JsTsReadAuthority::ModulePathCandidates {
                file,
                specifier,
                answer,
            } => Some((
                FactSubject::FileNamedMember {
                    rel_path: brokk_bifrost_core::path_utils::rel_path_string(file).into(),
                    owner: "".into(),
                    member: specifier.clone().into(),
                    environment: None,
                },
                *answer,
            )),
            JsTsReadAuthority::LibrarySelection { file, answer } => Some((
                FactSubject::File {
                    rel_path: brokk_bifrost_core::path_utils::rel_path_string(file).into(),
                },
                *answer,
            )),
            _ => None,
        };
        if let Some((subject, answer)) = precise {
            let inputs = match answer {
                Some(answer) => AuthorityInputs::Fact {
                    language,
                    subject,
                    answer: StableDigest::from_array(answer),
                },
                None => AuthorityInputs::Unnamed,
            };
            record_workspace_authority_read(
                analyzer.as_ref(),
                WorkspaceFactFamily::JsTsModulePaths,
                inputs,
            );
            return;
        }
        let family = match authority {
            JsTsReadAuthority::IndeterminateModulePath
            | JsTsReadAuthority::ModulePathObservation { .. }
            | JsTsReadAuthority::CapturedFiles { .. }
            | JsTsReadAuthority::UnresolvedModulePaths { .. }
            | JsTsReadAuthority::ModulePaths
            | JsTsReadAuthority::ModulePathCandidates { .. }
            | JsTsReadAuthority::LibrarySelection { .. } => WorkspaceFactFamily::JsTsModulePaths,
            JsTsReadAuthority::WorkspacePackages { .. } => {
                WorkspaceFactFamily::JsTsWorkspacePackages
            }
            JsTsReadAuthority::ReceiverMembers => WorkspaceFactFamily::JsTsReceiverMembers,
            JsTsReadAuthority::JsxPropsOwners => WorkspaceFactFamily::JsTsJsxPropsOwners,
            JsTsReadAuthority::JsxComponentOwners => WorkspaceFactFamily::JsTsJsxComponentOwners,
        };
        if let JsTsReadAuthority::WorkspacePackages { answer } = authority {
            record_workspace_authority_read(
                analyzer.as_ref(),
                family,
                AuthorityInputs::Fact {
                    language,
                    subject: FactSubject::Whole,
                    answer: StableDigest::from_array(answer),
                },
            );
            return;
        }
        record_workspace_authority_read(
            analyzer.as_ref(),
            family,
            AuthorityInputs::SourceOf(&[language]),
        );
    })
}

/// The only implementation of the core attribution backend.
pub struct AnalyzerMemoAttribution<'a> {
    analyzer: &'a dyn IAnalyzer,
}

/// Refuse a wrapper's no-op ledger defaults instead of silently losing reads.
/// Check the thread ledger directly: calling the broken wrapper to record the
/// refusal would lose that refusal too. Healthy reads need no ledger clone.
fn checked_read_ledger_attachment(analyzer: &dyn IAnalyzer) -> bool {
    let attached = analyzer.read_ledger_attached();
    if !analyzer.records_query_reads() {
        let thread_ledger = super::i_analyzer::innermost_read_ledger();
        if attached || thread_ledger.is_some() {
            if let Some(ledger) = thread_ledger {
                ledger.record_unattributed();
            } else {
                analyzer.record_unattributed_read();
            }
            debug_assert!(
                analyzer.records_query_reads(),
                "an analyzer used under capture must forward query read-ledger operations"
            );
        }
    }
    attached
}

pub fn memo_attribution(analyzer: &dyn IAnalyzer) -> MemoCapability<AnalyzerMemoAttribution<'_>> {
    checked_read_ledger_attachment(analyzer);
    MemoCapability::new(AnalyzerMemoAttribution { analyzer })
}

/// An owned recording view of the query's analyzer. This never uses an
/// ordinary analyzer clone, whose active-query registry would be empty.
#[derive(Clone)]
pub struct OwnedMemoCapability {
    analyzer: Arc<dyn IAnalyzer>,
}

impl std::fmt::Debug for OwnedMemoCapability {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // IAnalyzer is not Debug. Identify the recording destination and its
        // current capture instead of requiring every language adapter to be Debug.
        f.debug_struct("OwnedMemoCapability")
            .field("analyzer", &Arc::as_ptr(&self.analyzer))
            .field("capture", &self.capability().capture_identity())
            .finish()
    }
}

pub fn owned_memo_attribution(analyzer: Arc<dyn IAnalyzer>) -> OwnedMemoCapability {
    OwnedMemoCapability { analyzer }
}

/// A recording-only view shares query registration with this exact generation.
pub fn workspace_memo_attribution(workspace: &super::WorkspaceAnalyzer) -> OwnedMemoCapability {
    owned_memo_attribution(recording_view(workspace))
}

/// Ordinary workspace clones open a fresh registry. A recording view must
/// share the original registry so broadcast and helper-thread reads survive.
fn recording_view(workspace: &super::WorkspaceAnalyzer) -> Arc<dyn IAnalyzer> {
    match workspace {
        super::WorkspaceAnalyzer::Multi(analyzer) => {
            Arc::new(analyzer.clone_for_read_attribution())
        }
        super::WorkspaceAnalyzer::Empty(analyzer) => {
            Arc::new(analyzer.clone_for_read_attribution())
        }
    }
}

impl OwnedMemoCapability {
    pub fn capability(&self) -> MemoCapability<AnalyzerMemoAttribution<'_>> {
        memo_attribution(self.analyzer.as_ref())
    }

    pub fn analyzer(&self) -> &dyn IAnalyzer {
        checked_read_ledger_attachment(self.analyzer.as_ref());
        self.analyzer.as_ref()
    }
}

fn captured_ledger_reads(
    reads: &super::ReadLedger,
    runtime_cache_touched: bool,
    channels: brokk_bifrost_core::analyzer::memo_attribution::ReadChannels,
    first_refusal: Option<brokk_bifrost_core::profiling::ReadRefusal>,
    first_execution_refusal: Option<brokk_bifrost_core::profiling::ReadRefusal>,
) -> CapturedMemoReads<ReadKey> {
    if reads.is_empty() {
        CapturedMemoReads::flat(
            Arc::from([]),
            runtime_cache_touched,
            channels,
            first_refusal,
            first_execution_refusal,
        )
    } else {
        CapturedMemoReads::detached(
            Arc::new(super::read_ledger::DetachedReadSnapshot(reads.snapshot())),
            runtime_cache_touched,
            channels,
            first_refusal,
            first_execution_refusal,
        )
    }
}

impl MemoAttribution for AnalyzerMemoAttribution<'_> {
    type Key = ReadKey;
    fn key_retained_bytes(key: &ReadKey) -> usize {
        super::common::allocated_read_key_bytes(key)
    }
    fn is_capturing(&self) -> bool {
        let attached = checked_read_ledger_attachment(self.analyzer);
        read_attribution_records_reads(|| attached)
    }
    fn is_recording_authorities(&self) -> bool {
        (!super::i_analyzer::in_build_phase_attribution()
            && brokk_bifrost_core::analyzer::carried_context::current_evaluation().is_some())
            || self.is_capturing()
    }
    fn capture_identity(&self) -> Option<CaptureIdentity> {
        checked_read_ledger_attachment(self.analyzer);
        super::i_analyzer::innermost_read_ledger().map(|ledger| ledger.capture_identity())
    }
    #[track_caller]
    fn record_unattributed(&self) {
        checked_read_ledger_attachment(self.analyzer);
        self.analyzer.record_unattributed_read();
    }
    fn capture<T>(
        &self,
        build: impl FnOnce() -> T,
    ) -> (T, CapturedMemoReads<ReadKey>, Option<CaptureIdentity>) {
        let forwarded_to =
            super::i_analyzer::innermost_read_ledger().map(|ledger| ledger.capture_identity());
        let (value, reads) = super::capture_query_reads(self.analyzer, || {
            // Even a cold build with no outer capture opens its own capture.
            checked_read_ledger_attachment(self.analyzer);
            build()
        });
        (
            value,
            captured_ledger_reads(
                &reads,
                reads.runtime_cache_touched(),
                reads.channels(),
                reads.first_refusal(),
                reads.first_execution_refusal(),
            ),
            forwarded_to,
        )
    }
    fn capture_authority<T>(&self, build: impl FnOnce() -> T) -> (T, CapturedMemoReads<ReadKey>) {
        let enclosing = super::i_analyzer::innermost_read_ledger();
        let (value, reads) = super::i_analyzer::capture_with_read_ledger_scope(
            self.analyzer,
            enclosing.as_ref(),
            || {
                checked_read_ledger_attachment(self.analyzer);
                build()
            },
        );
        (
            value,
            captured_ledger_reads(
                &reads,
                reads.runtime_cache_touched(),
                reads.channels(),
                reads.first_refusal(),
                reads.first_execution_refusal(),
            ),
        )
    }
    fn replay(&self, reads: &CapturedMemoReads<ReadKey>) {
        if reads.runtime_cache_touched {
            self.analyzer.mark_runtime_cache_touched();
        }
        let _refusal =
            brokk_bifrost_core::profiling::read_refusal_scope(reads.first_refusal.clone());
        let _execution_refusal = brokk_bifrost_core::profiling::read_execution_refusal_scope(
            reads.first_execution_refusal.clone(),
        );
        checked_read_ledger_attachment(self.analyzer);
        reads.replay(
            |keys| {
                super::i_analyzer::replay_shared_query_read_receipt(
                    self.analyzer,
                    keys,
                    reads.channels,
                )
            },
            |receipt| {
                super::i_analyzer::replay_shared_query_read_snapshot(
                    self.analyzer,
                    receipt,
                    reads.channels,
                )
            },
        );
    }
}
impl<'a> AuthorityRecorder<WorkspaceFactFamily, AuthorityInputs<'a>>
    for AnalyzerMemoAttribution<'_>
{
    fn record_authority(
        &self,
        family: &WorkspaceFactFamily,
        inputs: AuthorityInputs<'a>,
        reads: CapturedMemoReads<ReadKey>,
    ) {
        let _refusal =
            brokk_bifrost_core::profiling::read_refusal_scope(reads.first_refusal.clone());
        let _execution_refusal = brokk_bifrost_core::profiling::read_execution_refusal_scope(
            reads.first_execution_refusal.clone(),
        );
        if matches!(&inputs, AuthorityInputs::Fact { .. }) {
            super::i_analyzer::replay_query_read_receipt(self.analyzer, [], reads.channels);
        } else {
            self.replay(&reads);
        }
        record_workspace_authority_read(self.analyzer, *family, inputs);
    }
}

/// The build authority could not answer a metadata question at this path.
///
/// A denied, unavailable, non-file or historical-missing-revision path is not
/// evidence of absence: the answer is unproved, so every verifier treats it as
/// changed and recomputes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MetadataPathUnavailable;

/// The one typed resolver for "what does the build authority hold at this
/// metadata path": a present blob or proven absence.
///
/// Recording (through the Rust and Go manifest identity walks), the warm
/// derivation verifier and the persisted policy read verifier all ask this
/// question here, so the authority they compare is the same one on both sides.
pub fn resolve_metadata_path(
    project: &dyn crate::analyzer::Project,
    rel_path: &std::path::Path,
) -> Result<MetadataPathState, MetadataPathUnavailable> {
    use brokk_bifrost_core::analyzer::project::{ProjectBuildAuthority, SelectedPathAbsence};
    let authority = match project.build_authority() {
        ProjectBuildAuthority::Current => project,
        ProjectBuildAuthority::Full { project, .. } => project,
        // A historical subset is not the revision: a path it does not hold is
        // not proven absent in the revision, so no metadata answer can be given.
        ProjectBuildAuthority::MissingRevision => return Err(MetadataPathUnavailable),
    };
    // One bounded content read answers both halves: the snapshot's blob is the
    // present answer, and only a proven NotFound is absence. A directory,
    // refusal, unreadable entry, indeterminate view or an answer above the
    // size bound proves nothing.
    let file = super::ProjectFile::new(authority.root().to_path_buf(), rel_path.to_path_buf());
    match authority.read_source_snapshot_limited(&file, METADATA_ANSWER_MAX_BYTES) {
        Ok(Some(snapshot)) => Ok(MetadataPathState::Present(snapshot.oid())),
        Ok(None) => Err(MetadataPathUnavailable),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(MetadataPathState::Absent),
        Err(error)
            if brokk_bifrost_core::contained_read::refusal(&error).is_some()
                && authority.probe_fixed_metadata_nonmember(rel_path)
                    == SelectedPathAbsence::Absent =>
        {
            Ok(MetadataPathState::Absent)
        }
        Err(_) => Err(MetadataPathUnavailable),
    }
}

/// The largest metadata answer verification reads. The recorder-shaped read is
/// bounded so a hostile or accidental huge manifest cannot make one
/// verification pass allocate it; over the bound the answer is unproved and
/// the receipt recomputes.
const METADATA_ANSWER_MAX_BYTES: usize = 1024 * 1024;

/// The digest of the build authority's current answer at `rel_path`, or `None`
/// when it cannot prove one. Go also requires its retained identity observation
/// to agree with that answer. A recorded metadata key is current only when this
/// digest equals its recorded answer digest.
pub fn metadata_path_digest(
    analyzer: &dyn IAnalyzer,
    language: Language,
    rel_path: &str,
) -> Option<StableDigest> {
    brokk_bifrost_core::analyzer::project_reads::without_project_reads(|| {
        let project = analyzer.project_for_language(language);
        let path = std::path::Path::new(rel_path);
        let current = resolve_metadata_path(project, path).ok()?;
        if language == Language::Go {
            let file = super::ProjectFile::new(project.root().to_path_buf(), path.to_path_buf());
            if analyzer.retained_identity_metadata_path(language, &file) != Some(current) {
                return None;
            }
        }
        Some(current.digest())
    })
}

/// Test-only switch that makes an identity walk record the untagged
/// `file`/`path_absent` receipts an older binary wrote, so a test can reopen a
/// store from before #16984. Keyed by project root: the process runs tests in
/// parallel and only the registered fixture may write the legacy shape.
#[cfg(any(test, feature = "test-support"))]
static LEGACY_METADATA_RECEIPT_ROOTS: std::sync::LazyLock<
    std::sync::Mutex<std::collections::HashSet<std::path::PathBuf>>,
> = std::sync::LazyLock::new(|| std::sync::Mutex::new(std::collections::HashSet::new()));

/// Register `root` to write the pre-#16984 untagged metadata receipts.
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn write_legacy_metadata_receipts_for_test(root: &std::path::Path, enabled: bool) {
    let mut roots = LEGACY_METADATA_RECEIPT_ROOTS
        .lock()
        .expect("legacy metadata receipt roots poisoned");
    if enabled {
        roots.insert(root.to_path_buf());
    } else {
        roots.remove(root);
    }
}

/// Whether this project root writes the pre-#16984 untagged metadata receipts.
pub(crate) fn writes_legacy_metadata_receipts(root: &std::path::Path) -> bool {
    #[cfg(any(test, feature = "test-support"))]
    {
        LEGACY_METADATA_RECEIPT_ROOTS
            .lock()
            .expect("legacy metadata receipt roots poisoned")
            .contains(root)
    }
    #[cfg(not(any(test, feature = "test-support")))]
    {
        let _ = root;
        false
    }
}

/// The canonical metadata read key for one resolved answer.
pub fn metadata_read_key(language: Language, rel_path: &str, answer: MetadataPathState) -> ReadKey {
    super::read_ledger::workspace_metadata_read_key(language, rel_path, answer)
}

/// Name one selected-view project-file input, including an absent candidate
/// path. Typed pinned-byte and revision-view unavailability and containment
/// refusals refuse the certificate; operational failures record a query failure.
pub fn workspace_authority_file_input(
    analyzer: &dyn IAnalyzer,
    language: Language,
    rel_path: &str,
) -> Option<ReadKey> {
    let rel = std::path::Path::new(rel_path);
    let meta = super::store::workspace_inputs::metadata_project(analyzer.project(), rel);
    let file = super::ProjectFile::new(meta.root().to_path_buf(), rel_path);
    match meta.read_file_snapshot(&file) {
        Ok(snapshot) => Some(ReadKey::file(
            language,
            rel_path,
            snapshot.oid(),
            analyzer.selected_parse_variant(&file)?,
        )),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            Some(ReadKey::path_absent(language, rel_path))
        }
        Err(error) => {
            if brokk_bifrost_core::analyzer::project_reads::pinned_bytes_unavailable(&error) {
                analyzer.record_query_incomplete(super::QueryReadIncomplete::StructureUnavailable(
                    file,
                ));
                return None;
            }
            if brokk_bifrost_core::analyzer::project_reads::pinned_path_not_file(&error)
                || brokk_bifrost_core::contained_read::NonRegularFile::is(&error)
            {
                return None;
            }
            if brokk_bifrost_core::analyzer::project_reads::revision_view_unavailable(&error)
                || brokk_bifrost_core::contained_read::refusal(&error).is_some()
                || brokk_bifrost_core::analyzer_owned_paths::analyzer_owned_refusal(&error)
                    .is_some()
            {
                return None;
            }
            let store_error = error
                .get_ref()
                .and_then(|source| {
                    source.downcast_ref::<brokk_bifrost_store_api::error::StoreError>()
                })
                .cloned()
                .unwrap_or_else(|| {
                    brokk_bifrost_store_api::error::StoreError::new(format!(
                        "reading authority input {file:?}: {error}"
                    ))
                });
            analyzer.record_query_failure(store_error);
            None
        }
    }
}

/// Record, for the current evaluation, the Cargo configuration the Rust
/// analyzer acquired outside the tree. Topology, cfg activation, targets and
/// the extern premise all derive from it without a query read of their own, so
/// each evaluation over a workspace holding Rust records it once (#14930).
pub fn record_cargo_environment(analyzer: &dyn IAnalyzer) {
    if !analyzer.languages().contains(&Language::Rust) {
        return;
    }
    let subject = super::FactSubject::Named {
        name: super::semantic::read_ledger::CARGO_ENVIRONMENT.into(),
    };
    let family = WorkspaceFactFamily::SelectedDependencyEvidence;
    let answer = super::languages::language_support(Language::Rust).and_then(|support| {
        support.workspace_fact_answer(analyzer, family, Language::Rust, &subject)
    });
    record_workspace_authority_read(
        analyzer,
        family,
        answer.map_or(AuthorityInputs::Unnamed, |answer| AuthorityInputs::Fact {
            language: Language::Rust,
            subject,
            answer,
        }),
    );
}

/// Certificate funnel for workspace authorities without a memo wrapper.
pub fn record_workspace_authority_read(
    analyzer: &dyn IAnalyzer,
    family: WorkspaceFactFamily,
    inputs: AuthorityInputs<'_>,
) {
    let attached = checked_read_ledger_attachment(analyzer);
    // The authority owner is the recording boundary. Do not depend on a
    // wrapper forwarding ordinary ledger operations to reach the evaluation.
    if family.is_selection_authority()
        && !super::i_analyzer::in_build_phase_attribution()
        && let Some(evaluation) =
            brokk_bifrost_core::analyzer::carried_context::current_evaluation()
    {
        if let AuthorityInputs::Fact {
            language,
            subject,
            answer,
        } = &inputs
        {
            super::read_ledger::record_evaluation_selection_read(&ReadKey::lookup(
                LookupKind::WorkspaceFact,
                super::LookupQuestion::WorkspaceFact {
                    family,
                    language: *language,
                    subject: subject.clone(),
                },
                *answer,
            ));
        } else {
            // Source scopes and unnamed inputs cannot certify a bounded
            // selection answer. The single admission boundary refuses them.
            evaluation.join(
                brokk_bifrost_core::analyzer::reuse_verdict::ReuseVerdict::ExecutionDependent(
                    brokk_bifrost_core::analyzer::reuse_verdict::ExecutionCause::Other,
                ),
            );
        }
    }
    if !read_attribution_records_reads(|| attached) {
        return;
    }
    match inputs {
        AuthorityInputs::SourceOf(languages) => {
            analyzer.record_read(analyzer.workspace_scope_read_key(languages));
        }
        AuthorityInputs::SourceAndFiles { languages, files } => {
            analyzer.record_read(analyzer.workspace_scope_read_key(languages));
            for key in files.iter() {
                assert!(
                    matches!(key, ReadKey::File { .. } | ReadKey::PathAbsent { .. })
                        || workspace_metadata_read_path(key).is_some(),
                    "non-source authority inputs must name files, absent paths or build-authority metadata"
                );
                analyzer.record_read(key.clone());
            }
        }
        AuthorityInputs::Fact {
            language,
            subject,
            answer,
        } => {
            analyzer.record_read(ReadKey::lookup(
                LookupKind::WorkspaceFact,
                super::LookupQuestion::WorkspaceFact {
                    family,
                    language,
                    subject,
                },
                answer,
            ));
        }
        AuthorityInputs::Unnamed => analyzer.record_unattributed_read(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analyzer::{MultiAnalyzer, capture_query_reads};
    use std::convert::Infallible;
    use std::sync::OnceLock;

    struct FlatReadRecorder {
        delegate: MultiAnalyzer,
        keys: std::sync::Mutex<Vec<ReadKey>>,
    }

    impl brokk_bifrost_core::analyzer::code_unit_index::CodeUnitIndex for FlatReadRecorder {
        fn project(&self) -> &dyn crate::analyzer::Project {
            self.delegate.project()
        }

        fn languages(&self) -> std::collections::BTreeSet<Language> {
            self.delegate.languages()
        }

        fn all_declarations(&self) -> Box<dyn Iterator<Item = crate::analyzer::CodeUnit> + '_> {
            self.delegate.all_declarations()
        }

        fn search_definitions(
            &self,
            name: &str,
            exact: bool,
        ) -> std::collections::BTreeSet<crate::analyzer::CodeUnit> {
            self.delegate.search_definitions(name, exact)
        }

        fn enclosing_code_unit(
            &self,
            file: &crate::analyzer::ProjectFile,
            range: &crate::analyzer::Range,
        ) -> Option<crate::analyzer::CodeUnit> {
            self.delegate.enclosing_code_unit(file, range)
        }

        fn enclosing_code_unit_for_lines(
            &self,
            file: &crate::analyzer::ProjectFile,
            start_line: usize,
            end_line: usize,
        ) -> Option<crate::analyzer::CodeUnit> {
            self.delegate
                .enclosing_code_unit_for_lines(file, start_line, end_line)
        }

        fn get_skeleton(&self, unit: &crate::analyzer::CodeUnit) -> Option<String> {
            self.delegate.get_skeleton(unit)
        }

        fn get_skeleton_header(&self, unit: &crate::analyzer::CodeUnit) -> Option<String> {
            self.delegate.get_skeleton_header(unit)
        }

        fn get_sources(
            &self,
            unit: &crate::analyzer::CodeUnit,
            include_comments: bool,
        ) -> std::collections::BTreeSet<String> {
            self.delegate.get_sources(unit, include_comments)
        }
    }

    impl IAnalyzer for FlatReadRecorder {
        fn update_with_listing(
            &self,
            _: &std::collections::BTreeSet<crate::analyzer::ProjectFile>,
            _: Option<&brokk_bifrost_core::analyzer::project::SharedWorkspaceFileListing>,
        ) -> Self {
            unimplemented!()
        }

        fn update_all(&self) -> Self {
            unimplemented!()
        }

        fn is_access_expression(
            &self,
            _: &crate::analyzer::ProjectFile,
            _: usize,
            _: usize,
        ) -> bool {
            unimplemented!()
        }

        fn find_nearest_declaration(
            &self,
            _: &crate::analyzer::ProjectFile,
            _: usize,
            _: usize,
            _: &str,
        ) -> Option<crate::analyzer::DeclarationInfo> {
            unimplemented!()
        }

        fn record_read(&self, key: ReadKey) {
            self.keys.lock().unwrap().push(key);
        }
    }

    #[test]
    fn detached_snapshot_uses_default_flat_read_receipt_hook() {
        let source = MultiAnalyzer::default();
        let attribution = AnalyzerMemoAttribution { analyzer: &source };
        let first = ReadKey::Configuration(StableDigest::sha256(b"first flat key"));
        let second = ReadKey::Configuration(StableDigest::sha256(b"second flat key"));
        let (_, saved, _) = attribution.capture(|| {
            source.record_read(first.clone());
            source.record_read(second.clone());
        });
        saved.replay(|_| panic!("expected detached capture"), |_| ());

        let recorder = FlatReadRecorder {
            delegate: MultiAnalyzer::default(),
            keys: std::sync::Mutex::default(),
        };
        AnalyzerMemoAttribution {
            analyzer: &recorder,
        }
        .replay(&saved);
        let mut actual = recorder.keys.lock().unwrap().clone();
        actual.sort();
        let mut expected = vec![first, second];
        expected.sort();
        assert_eq!(actual, expected);
    }

    #[test]
    fn detached_memo_replay_preserves_cold_capture_refusal_reasons() {
        let analyzer = MultiAnalyzer::default();
        let read_origin = std::panic::Location::caller();
        let execution_origin = std::panic::Location::caller();
        let read_refusal = brokk_bifrost_core::profiling::ReadRefusal {
            kind: "unattributed",
            reason: "cold read refusal".into(),
            origin: read_origin,
        };
        let execution_refusal = brokk_bifrost_core::profiling::ReadRefusal {
            kind: "execution_dependent",
            reason: "cold execution refusal".into(),
            origin: execution_origin,
        };
        let attribution = AnalyzerMemoAttribution {
            analyzer: &analyzer,
        };
        let (_, cold, _) = attribution.capture(|| {
            analyzer.record_read(ReadKey::Configuration(StableDigest::sha256(
                b"refusal input",
            )));
            analyzer.record_unattributed_read();
            analyzer.mark_execution_dependent();
            crate::analyzer::i_analyzer::innermost_read_ledger()
                .expect("cold memo capture ledger")
                .set_test_refusal_origins(read_refusal.clone(), execution_refusal.clone());
        });
        let cold_reasons = (
            cold.first_refusal
                .as_ref()
                .map(|refusal| refusal.reason.clone()),
            cold.first_execution_refusal
                .as_ref()
                .map(|refusal| refusal.reason.clone()),
        );
        assert_eq!(cold_reasons.0.as_deref(), Some("cold read refusal"));
        assert_eq!(cold_reasons.1.as_deref(), Some("cold execution refusal"));

        let (_, warm) = capture_query_reads(&analyzer, || attribution.replay(&cold));
        if brokk_bifrost_core::profiling::enabled() {
            assert_eq!(
                (
                    warm.first_refusal().map(|refusal| refusal.reason),
                    warm.first_execution_refusal().map(|refusal| refusal.reason),
                ),
                cold_reasons
            );
        } else {
            cold.replay(|_| panic!("cold capture is detached"), |_| ());
            assert_eq!(
                (
                    cold.first_refusal
                        .as_ref()
                        .map(|refusal| refusal.reason.clone()),
                    cold.first_execution_refusal
                        .as_ref()
                        .map(|refusal| refusal.reason.clone()),
                ),
                cold_reasons
            );
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#17909: erased replay replaced a ledger-owned budget verdict with Other"
    )]
    fn erased_budget_replay_keeps_evaluation_cause() {
        use crate::analyzer::i_analyzer::AnalyzerQueryScope;
        use brokk_bifrost_core::analyzer::carried_context::EvaluationExecution;
        use brokk_bifrost_core::analyzer::reuse_verdict::{ExecutionCause, ReuseVerdict};
        let reads = crate::analyzer::ReadLedger::new();
        reads.mark_budget_dependent();
        let captured = erased_captured_reads(&reads, None);
        let analyzer = MultiAnalyzer::default();
        for with_ledger in [false, true] {
            let ledger = Arc::new(crate::analyzer::ReadLedger::new());
            let scope = with_ledger
                .then(|| AnalyzerQueryScope::with_read_ledger(&analyzer, ledger.clone()));
            let evaluation = Arc::new(EvaluationExecution::default());
            let evaluation_guard = evaluation.install();
            replay_erased_reads(
                &[],
                std::slice::from_ref(&captured.receipt),
                captured.channels,
            );
            assert_eq!(
                evaluation.verdict(),
                ReuseVerdict::ExecutionDependent(ExecutionCause::BudgetRefusal)
            );
            if with_ledger {
                assert_eq!(ledger.channels().budget_dependences, 1);
            }
            drop(evaluation_guard);
            drop(scope);
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#16912: erased verdict-only receipt replay updates evaluation without a ledger"
    )]
    fn erased_verdict_only_replay_updates_evaluation_without_ledger() {
        use brokk_bifrost_core::analyzer::carried_context::EvaluationExecution;
        use brokk_bifrost_core::analyzer::reuse_verdict::{ExecutionCause, ReuseVerdict};
        for cause in [ExecutionCause::ConfiguredCap, ExecutionCause::Other] {
            let verdict = ReuseVerdict::ExecutionDependent(cause);
            let reads = crate::analyzer::ReadLedger::new();
            reads.join_verdict(verdict);
            let captured = erased_captured_reads(&reads, None);
            let evaluation = Arc::new(EvaluationExecution::default());
            let _evaluation = evaluation.install();
            replay_erased_reads(&[], &[captured.receipt], captured.channels);
            assert_eq!(evaluation.verdict(), verdict);
        }
    }

    #[test]
    fn windowed_exact_absence_is_request_only_and_replays_full_channels() {
        use crate::analyzer::i_analyzer::QueryReadReceipt;
        use crate::analyzer::test_support::pinned_view_fixture;
        use crate::analyzer::workspace::WorkspaceAnalyzer;
        use brokk_bifrost_core::analyzer::project::{
            FilesystemProject, Project, ProjectPathAbsence,
        };
        use std::path::Path;

        let _fixture = pinned_view_fixture::install();
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("fixture.rb"), "def fixture; end\n").unwrap();
        let (project, guard) = FilesystemProject::new(dir.path())
            .unwrap()
            .with_exact_absence_window();
        let project: Arc<dyn Project> = Arc::new(project);
        let workspace =
            WorkspaceAnalyzer::build_ephemeral_footgun(Arc::clone(&project), Default::default())
                .unwrap();
        let analyzer = workspace.analyzer();
        let path = Path::new("missing");
        let (mut saved, first) = capture_query_reads(analyzer, || {
            let (answer, receipt) = QueryReadReceipt::capture(analyzer, || {
                project.probe_exact_path_absence_in_window(path)
            });
            assert_eq!(answer, ProjectPathAbsence::ProvenAbsent);
            assert!(receipt.reads_allow_request_replay());
            receipt
        });
        assert_eq!(first.unattributed_reads(), 0);
        assert!(first.request_pinned_dependences() > 0);
        assert!(
            first.publishable_keys().is_none(),
            "request evidence cannot be persisted"
        );
        saved.retain_root();
        let (_, replay) = capture_query_reads(analyzer, || saved.replay(analyzer));
        assert_eq!(first.digest(), replay.digest());
        assert_eq!(first.channels(), replay.channels());
        assert!(replay.publishable_keys().is_none());

        let (_, mixed) = QueryReadReceipt::capture(analyzer, || {
            assert_eq!(
                project.probe_exact_path_absence_in_window(path),
                ProjectPathAbsence::ProvenAbsent
            );
            analyzer.record_unattributed_read();
        });
        assert!(
            !mixed.reads_allow_request_replay(),
            "unrelated unnamed reads remain a refusal"
        );
        let (_, unpinned) = QueryReadReceipt::capture(analyzer, || {
            assert_eq!(
                project.probe_exact_path_absence_in_window(path),
                ProjectPathAbsence::ProvenAbsent
            );
            analyzer.mark_execution_dependent();
        });
        assert!(!unpinned.reads_allow_request_replay());
        let (refused, first_refusal) = capture_query_reads(analyzer, || {
            let (_, receipt) = QueryReadReceipt::capture(analyzer, || {
                assert_eq!(
                    project.probe_exact_path_absence_in_window(path),
                    ProjectPathAbsence::ProvenAbsent
                );
                analyzer.refuse_read_reuse();
            });
            receipt
        });
        assert!(first_refusal.reuse_refused());
        let (_, replayed_refusal) = capture_query_reads(analyzer, || refused.replay(analyzer));
        assert!(replayed_refusal.reuse_refused());
        assert_eq!(first_refusal.channels(), replayed_refusal.channels());
        let (_, nested) = QueryReadReceipt::capture(analyzer, || {
            let _outer = project
                .project_read_slot()
                .unwrap()
                .git_ignore(project.as_ref(), Path::new("outer"));
            assert_eq!(
                project.probe_exact_path_absence_in_window(path),
                ProjectPathAbsence::ProvenAbsent
            );
        });
        assert!(
            !nested.reads_allow_request_replay(),
            "an outer getter cannot inherit the inner proof"
        );
        std::fs::write(dir.path().join(path), "present").unwrap();
        let (answer, present) = QueryReadReceipt::capture(analyzer, || {
            project.probe_exact_path_absence_in_window(path)
        });
        assert_eq!(answer, ProjectPathAbsence::PresentOrUnproven);
        assert!(!present.reads_allow_request_replay());
        std::fs::remove_file(dir.path().join(path)).unwrap();
        drop(guard);
        let (answer, expired) = QueryReadReceipt::capture(analyzer, || {
            project.probe_exact_path_absence_in_window(path)
        });
        assert_eq!(answer, ProjectPathAbsence::ProvenAbsent);
        assert!(!expired.reads_allow_request_replay());
    }

    #[test]
    fn fixed_metadata_membership_proves_only_safe_nonmembers_absent() {
        use brokk_bifrost_core::analyzer::project::{FileSetProject, FilesystemProject};
        use brokk_bifrost_core::path_normalization::NormalizePath;
        use std::path::{Path, PathBuf};

        let root_dir = tempfile::tempdir().unwrap();
        // FilesystemProject stores the canonical root (macOS /private/var, Windows long
        // names instead of an 8.3 TEMP spelling); with_project_build requires the
        // scoped project to share it.
        let root = root_dir.path().canonicalize().unwrap().normalize();
        std::fs::write(root.as_path().join("selected.toml"), b"selected").unwrap();
        std::fs::write(root.as_path().join("sibling.toml"), b"sibling").unwrap();
        std::fs::write(
            root.as_path().join("large.toml"),
            vec![b'x'; METADATA_ANSWER_MAX_BYTES + 1],
        )
        .unwrap();
        std::fs::create_dir(root.as_path().join("directory")).unwrap();
        let project = FileSetProject::new(
            root.as_path(),
            [PathBuf::from("selected.toml"), PathBuf::from("large.toml")],
        );
        assert!(matches!(
            resolve_metadata_path(&project, Path::new("selected.toml")),
            Ok(MetadataPathState::Present(_))
        ));
        assert_eq!(
            resolve_metadata_path(&project, Path::new("large.toml")),
            Err(MetadataPathUnavailable)
        );
        assert_eq!(
            resolve_metadata_path(&project, Path::new("missing.toml")),
            Ok(MetadataPathState::Absent)
        );
        assert_eq!(
            resolve_metadata_path(&project, Path::new("sibling.toml")),
            Ok(MetadataPathState::Absent)
        );
        assert_eq!(
            resolve_metadata_path(&project, Path::new("directory")),
            Err(MetadataPathUnavailable)
        );
        assert_eq!(
            resolve_metadata_path(&project, Path::new("../escape.toml")),
            Err(MetadataPathUnavailable)
        );
        assert_eq!(
            resolve_metadata_path(&project, Path::new(".git/config")),
            Err(MetadataPathUnavailable)
        );
        let historical =
            FileSetProject::new(root.as_path(), []).with_missing_revision_build_authority();
        assert_eq!(
            resolve_metadata_path(&historical, Path::new("missing.toml")),
            Err(MetadataPathUnavailable)
        );

        // A separately supplied full authority owns metadata, including the
        // sibling that the source subset excludes.
        let full = Arc::new(FilesystemProject::new(root.as_path()).unwrap());
        let subset = FileSetProject::new(root.as_path(), []).with_project_build(full);
        assert!(matches!(
            resolve_metadata_path(&subset, Path::new("sibling.toml")),
            Ok(MetadataPathState::Present(_))
        ));

        #[cfg(unix)]
        {
            let outside = tempfile::tempdir().unwrap();
            std::fs::write(outside.path().join("secret.toml"), b"secret").unwrap();
            std::os::unix::fs::symlink(
                outside.path().join("secret.toml"),
                root.as_path().join("link.toml"),
            )
            .unwrap();
            assert_eq!(
                resolve_metadata_path(&project, Path::new("link.toml")),
                Err(MetadataPathUnavailable)
            );
        }
    }

    #[test]
    fn a_metadata_answer_above_the_read_bound_is_unproved() {
        use crate::analyzer::project_read_facade::{
            PinnedPathIndex, configuration_blob_fetches_for_test, live_unindexed_reads_for_test,
            with_live_empty_pinned_sources, with_pinned_sources_and_configuration,
        };
        use crate::analyzer::store::{
            ConcreteAnalyzerStore, WorkspaceConfigurationInput, WorkspaceId,
        };
        use brokk_bifrost_core::retention_budget::RetentionBudget;
        use std::collections::BTreeSet;
        use std::sync::Arc;

        let root = tempfile::tempdir().unwrap();
        let project =
            brokk_bifrost_core::analyzer::project::FilesystemProject::new(root.path()).unwrap();
        let path = std::path::Path::new("manifest.toml");
        std::fs::write(root.path().join(path), b"small").unwrap();
        assert!(matches!(
            resolve_metadata_path(&project, path),
            Ok(MetadataPathState::Present(_))
        ));
        std::fs::write(
            root.path().join(path),
            vec![b'x'; METADATA_ANSWER_MAX_BYTES + 1],
        )
        .unwrap();
        assert_eq!(
            resolve_metadata_path(&project, path),
            Err(MetadataPathUnavailable),
            "an answer above the bound must recompute, never allocate the file"
        );

        // A pinned current-authority facade serves selected configuration bytes
        // from SQL. Its bounded read must refuse an oversized answer without
        // copying it into the view's cache.
        let store = Arc::new(ConcreteAnalyzerStore::open_ephemeral().unwrap());
        let generation = store
            .ensure_language_epoch_value("fixture", "test")
            .unwrap();
        let config_path = ".cargo/config.toml";
        let snapshot = store
            .sync_workspace_inputs_for_workspace(
                &WorkspaceId("a".repeat(64)),
                "fixture",
                generation,
                &[],
                &[],
                &[],
                &[],
                &[],
                &[],
                &[WorkspaceConfigurationInput::new(
                    config_path.into(),
                    vec![b'x'; METADATA_ANSWER_MAX_BYTES + 1].into_boxed_slice(),
                )],
                &[],
                &[],
            )
            .unwrap();
        let listing = Ok(
            brokk_bifrost_core::analyzer::project::SharedWorkspaceFileListing::new(
                Arc::new(BTreeSet::new()),
                Arc::new(Vec::new()),
            ),
        );
        let budget = RetentionBudget::for_tests();
        let paths = Arc::new(PinnedPathIndex::new(root.path(), &listing, &budget));
        let configured = with_pinned_sources_and_configuration(
            Arc::new(project),
            listing,
            Vec::new(),
            store,
            &paths,
            [snapshot],
        );
        let fetches = configuration_blob_fetches_for_test();
        assert_eq!(
            resolve_metadata_path(configured.as_ref(), std::path::Path::new(config_path)),
            Err(MetadataPathUnavailable),
            "an oversized pinned configuration answer must be unproved"
        );
        assert_eq!(
            configuration_blob_fetches_for_test(),
            fetches,
            "the cold configuration read must decide from SQL length, not fetch the BLOB"
        );

        // The live unindexed fallback reads an unlisted-by-identity file from
        // disk. It must refuse from the file's size without a raw read.
        let live_root = tempfile::tempdir().unwrap();
        let live_file =
            crate::analyzer::ProjectFile::new(live_root.path().to_path_buf(), "large.txt");
        std::fs::write(
            live_file.abs_path(),
            vec![b'y'; METADATA_ANSWER_MAX_BYTES + 1],
        )
        .unwrap();
        let live = crate::analyzer::project_read_facade::live_unindexed_reads_for_test();
        let live_listing = Ok(
            brokk_bifrost_core::analyzer::project::SharedWorkspaceFileListing::new(
                Arc::new(BTreeSet::from([live_file.clone()])),
                Arc::new(Vec::new()),
            ),
        );
        let live_project =
            brokk_bifrost_core::analyzer::project::FilesystemProject::new(live_root.path())
                .unwrap();
        let live_view =
            with_live_empty_pinned_sources(Arc::new(live_project), live_listing, &budget);
        assert_eq!(
            resolve_metadata_path(live_view.as_ref(), std::path::Path::new("large.txt")),
            Err(MetadataPathUnavailable),
            "an oversized live unindexed answer must be unproved"
        );
        assert_eq!(
            live_unindexed_reads_for_test(),
            live,
            "the live fallback must refuse from the file's metadata, not a raw read"
        );

        // A live project that cannot prove a source size (the trait default)
        // must still use its bounded reader, never the unbounded raw read.
        let subset = brokk_bifrost_core::analyzer::project::FileSetProject::new(
            live_root.path(),
            [std::path::PathBuf::from("large.txt")],
        );
        let subset_listing = Ok(
            brokk_bifrost_core::analyzer::project::SharedWorkspaceFileListing::new(
                Arc::new(BTreeSet::from([live_file.clone()])),
                Arc::new(Vec::new()),
            ),
        );
        let subset_view = with_live_empty_pinned_sources(Arc::new(subset), subset_listing, &budget);
        let unbounded = live_unindexed_reads_for_test();
        assert_eq!(
            resolve_metadata_path(subset_view.as_ref(), std::path::Path::new("large.txt")),
            Err(MetadataPathUnavailable),
            "a live project without a size probe must still refuse the bounded answer"
        );
        assert_eq!(
            live_unindexed_reads_for_test(),
            unbounded,
            "an unsupported size probe must not fall back to the unbounded raw read"
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#11482: an authority memo skipped evaluation evidence without an ordinary ledger"
    )]
    fn evaluation_only_authority_memo_records_selection_and_refuses_unnamed() {
        use super::super::read_ledger::EvaluationSelectionReads;
        use brokk_bifrost_core::analyzer::carried_context::EvaluationExecution;
        let analyzer = MultiAnalyzer::default();
        let memo =
            WorkspaceAuthorityMemo::new(WorkspaceFactFamily::CSharpCompilationConfiguration, 17);
        let evaluation = Arc::new(EvaluationExecution::default());
        let _evaluation = evaluation.install();
        let _empty_frame = crate::analyzer::ReadAttribution::for_request().install();
        let attribution = memo_attribution(&analyzer);
        let answer = StableDigest::from_array([9; 32]);
        assert_eq!(
            memo.read(
                &attribution,
                |value| *value,
                |_| AuthorityInputs::Fact {
                    language: Language::CSharp,
                    subject: FactSubject::Whole,
                    answer,
                }
            ),
            17
        );
        assert_eq!(
            evaluation
                .selection_reads::<EvaluationSelectionReads>()
                .keys(),
            vec![ReadKey::lookup(
                LookupKind::WorkspaceFact,
                super::super::LookupQuestion::WorkspaceFact {
                    family: WorkspaceFactFamily::CSharpCompilationConfiguration,
                    language: Language::CSharp,
                    subject: FactSubject::Whole,
                },
                answer
            ),]
        );
        assert!(evaluation.verdict().is_content());
        memo.read(&attribution, |value| *value, |_| AuthorityInputs::Unnamed);
        assert!(!evaluation.verdict().is_content());
    }

    #[test]
    fn runtime_cache_touch_replays_from_another_units_memo_fill() {
        let analyzer = MultiAnalyzer::default();
        let attribution = memo_attribution(&analyzer);
        let memo = ReplayingMemo::new(OnceLock::new());
        let read = || {
            memo.read(&attribution, |cell, capture| {
                Ok::<_, Infallible>(Arc::clone(cell.get_or_init(|| {
                    Arc::new(capture.build(|| {
                        analyzer.mark_runtime_cache_touched();
                        17
                    }))
                })))
            })
            .unwrap();
        };
        // Unit A fills the shared memo before unit B's checkpoint.
        let (_, first) = capture_query_reads(&analyzer, read);
        assert!(first.runtime_cache_touched());
        // Unit B hits A's entry; eligibility evidence must survive that hit.
        let (_, second) = capture_query_reads(&analyzer, read);
        assert!(second.runtime_cache_touched());
        assert_eq!(second.execution_dependences(), 0);
        assert_eq!(second.budget_dependences(), 0);
        // An independent unit that never consulted the memo stays untouched.
        let (_, independent) = capture_query_reads(&analyzer, || ());
        assert!(!independent.runtime_cache_touched());
    }

    #[test]
    fn owned_memo_reads_reach_the_owner_on_untransported_helper_threads() {
        let analyzer = Arc::new(MultiAnalyzer::default());
        let attribution = owned_memo_attribution(analyzer.clone());
        let memo = ReplayingMemo::new(OnceLock::new());
        let key = ReadKey::Configuration(StableDigest::sha256(b"owned memo input"));
        let read = || {
            let result = memo
                .read(&attribution.capability(), |cell, capture| {
                    Ok::<_, Infallible>(Arc::clone(cell.get_or_init(|| {
                        Arc::new(capture.build(|| {
                            analyzer.record_read(key.clone());
                            17
                        }))
                    })))
                })
                .unwrap();
            assert_eq!(*result, 17);
        };
        let (_, fill_reads) = capture_query_reads(analyzer.as_ref(), read);
        assert_eq!(fill_reads.keys(), vec![key.clone()]);
        assert_eq!(fill_reads.unattributed_reads(), 0);
        let (_, hit_reads) = capture_query_reads(analyzer.as_ref(), || {
            std::thread::scope(|threads| {
                threads.spawn(read).join().expect("memo reader panicked");
            });
        });
        assert_eq!(hit_reads.keys(), vec![key]);
        // This thread has no transported capture identity. The owned analyzer
        // still reaches the consumer and refuses to certify that detached hit.
        assert_eq!(hit_reads.unattributed_reads(), 1);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#16912: carried budget completion survives memo partition close and erased replay"
    )]
    fn carried_budget_partition_completion_survives_erased_replay() {
        use crate::analyzer::i_analyzer::QueryReadReceipt;
        use crate::analyzer::{AnalyzerQueryScope, QueryReadIncomplete};
        use brokk_bifrost_core::analyzer::reuse_verdict::{ExecutionCause, ReuseVerdict};
        use brokk_bifrost_core::analyzer::{carried_context, internal_memo_partitions};
        let analyzer: Arc<dyn IAnalyzer> = Arc::new(MultiAnalyzer::default());
        let capability = erased_read_capability(Arc::clone(&analyzer));
        let completion = AnalyzerQueryScope::capturing_read_incompleteness(analyzer.as_ref());
        let (entry, deferred) = QueryReadReceipt::capture_deferred(analyzer.as_ref(), || {
            let ((), partition) = internal_memo_partitions::capture(&capability, || {
                carried_context::join_evaluation_verdict(ReuseVerdict::ExecutionDependent(
                    ExecutionCause::BudgetRefusal,
                ));
            });
            assert!(completion.captured_read_incompleteness().is_empty());
            Arc::new(ReplayingMemoEntry::from_parts(
                (),
                CapturedMemoReads::flat(
                    Arc::from([partition.receipt]),
                    false,
                    partition.channels,
                    partition.first_refusal,
                    partition.first_execution_refusal,
                ),
            ))
        });
        assert!(
            deferred
                .incomplete_reasons()
                .contains(&QueryReadIncomplete::BudgetRefusal)
        );
        assert!(completion.captured_read_incompleteness().is_empty());
        drop(completion);
        let fresh = AnalyzerQueryScope::new(analyzer.as_ref());
        entry.replay(&capability.memo_attribution());
        assert_eq!(
            fresh.read_completion(),
            Err(QueryReadIncomplete::BudgetRefusal)
        );
    }

    #[test]
    fn deferred_memo_partitions_keep_failure_channels_private_on_both_backends() {
        use crate::analyzer::{AnalyzerQueryScope, QueryReadIncomplete};
        use brokk_bifrost_core::analyzer::internal_memo_partitions;
        for project_backend in [false, true] {
            for cause in [
                QueryReadIncomplete::StoreFailure(brokk_bifrost_store_api::error::StoreError::new(
                    "partition store failure",
                )),
                QueryReadIncomplete::Cancelled,
            ] {
                let analyzer: Arc<dyn IAnalyzer> = Arc::new(MultiAnalyzer::default());
                let (capability, _project_owner) = if project_backend {
                    let (capability, owner) =
                        super::super::tree_sitter_analyzer::memo_partition_test_project_backend();
                    (capability, Some(owner))
                } else {
                    (erased_read_capability(Arc::clone(&analyzer)), None)
                };
                let completion =
                    AnalyzerQueryScope::capturing_read_incompleteness(analyzer.as_ref());
                let key = ReadKey::Configuration(StableDigest::sha256(b"failure partition"));
                let run = || {
                    let outer = super::super::i_analyzer::innermost_read_ledger().unwrap();
                    let before = outer.channels();
                    let ((), partition) = internal_memo_partitions::capture(&capability, || {
                        analyzer.record_read(key.clone());
                        analyzer.mark_runtime_cache_touched();
                        analyzer.record_query_incomplete(cause.clone());
                    });
                    // Completion remains visible during the computation so
                    // failures abort the same walk. Only input channels defer.
                    assert_eq!(
                        completion.captured_read_incompleteness(),
                        vec![cause.clone()]
                    );
                    assert!(outer.keys().is_empty());
                    assert!(
                        !outer.runtime_cache_touched(),
                        "the leaf marker remains deferred"
                    );
                    assert_eq!(
                        outer.channels(),
                        before,
                        "backend={project_backend}, cause={cause:?}"
                    );
                    assert_eq!(partition.forwarded_to, None);
                    // A memo replay moves channels only, never the reasons behind
                    // them, so its execution dependences replay as unexplained.
                    let expected = brokk_bifrost_core::analyzer::memo_attribution::ReadChannels {
                        execution_provenance: if partition.channels.execution_dependences > 0 {
                            brokk_bifrost_core::analyzer::memo_attribution::ExecutionDependenceProvenance::Unexplained
                        } else {
                            partition.channels.execution_provenance
                        },
                        ..partition.channels
                    };
                    let entry = Arc::new(ReplayingMemoEntry::from_parts(
                        (),
                        CapturedMemoReads::flat(
                            Arc::from([partition.receipt]),
                            false,
                            partition.channels,
                            partition.first_refusal,
                            partition.first_execution_refusal,
                        ),
                    ));
                    ReplayingMemo::new(())
                        .read(&capability.memo_attribution(), |_, _| {
                            Ok::<_, Infallible>(entry)
                        })
                        .unwrap();
                    assert!(
                        outer.runtime_cache_touched(),
                        "backend replay restores the leaf's marker"
                    );
                    assert_eq!(
                        outer.channels(),
                        expected,
                        "replay exactly once backend={project_backend}"
                    );
                    assert_eq!(
                        completion.captured_read_incompleteness(),
                        vec![cause.clone()]
                    );
                };
                let (_, selected) = if let Some(owner) = &_project_owner {
                    owner.capture_judged(|| {
                        (
                            run(),
                            brokk_bifrost_core::analyzer::reuse_verdict::ReuseVerdict::Content,
                        )
                    })
                } else {
                    capture_query_reads(analyzer.as_ref(), run)
                };
                assert_eq!(selected.keys(), vec![key]);
                assert!(!selected.channels().is_bounded());
            }
        }
    }

    #[test]
    fn deferred_memo_partition_forwards_only_when_selected() {
        use brokk_bifrost_core::analyzer::internal_memo_partitions;
        let analyzer: Arc<dyn IAnalyzer> = Arc::new(MultiAnalyzer::default());
        let capability = erased_read_capability(Arc::clone(&analyzer));
        let key = ReadKey::Configuration(StableDigest::sha256(b"partition input"));
        let ((answer, partition), untouched) = capture_query_reads(analyzer.as_ref(), || {
            internal_memo_partitions::capture(&capability, || {
                analyzer.record_read(key.clone());
                for _ in 0..16 {
                    analyzer.record_unattributed_read();
                }
                Err::<(), _>("a failed build still carries executed reads")
            })
        });
        assert!(answer.is_err());
        assert!(untouched.keys().is_empty());
        assert_eq!(untouched.unattributed_reads(), 0);
        assert_eq!(partition.channels.unattributed_reads, 16);
        assert_eq!(partition.forwarded_to, None);
        // The ordinary memo accessor owns replay; the internal seam has not
        // re-encoded or replaced the backend's opaque leaf.
        let entry = Arc::new(
            brokk_bifrost_core::analyzer::memo_attribution::ReplayingMemoEntry::from_parts(
                (),
                CapturedMemoReads::flat(
                    Arc::from([partition.receipt]),
                    false,
                    partition.channels,
                    partition.first_refusal,
                    partition.first_execution_refusal,
                ),
            ),
        );
        let memo = ReplayingMemo::new(());
        let (_, selected) = capture_query_reads(analyzer.as_ref(), || {
            memo.read(&capability.memo_attribution(), |_, _| {
                Ok::<_, Infallible>(Arc::clone(&entry))
            })
            .unwrap()
        });
        assert_eq!(selected.keys(), vec![key]);
        assert_eq!(selected.unattributed_reads(), 16);
    }

    #[test]
    fn detached_memo_capture_replays_nested_keys_and_channels() {
        let analyzer = MultiAnalyzer::default();
        let attribution = AnalyzerMemoAttribution {
            analyzer: &analyzer,
        };
        let first = ReadKey::Configuration(StableDigest::sha256(b"first"));
        let second = ReadKey::Configuration(StableDigest::sha256(b"second"));
        let (_, empty, _) = attribution.capture(|| ());
        empty.replay(
            |keys| assert!(keys.is_empty()),
            |_| panic!("empty capture detached"),
        );
        let (_, saved, _) = attribution.capture(|| {
            analyzer.record_read(first.clone());
            let (_, inner, _) = attribution.capture(|| {
                analyzer.record_read(second.clone());
                analyzer.record_unattributed_read();
            });
            inner.replay(|_| panic!("inner capture flattened"), |_| ());
        });
        saved.replay(|_| panic!("cold capture flattened"), |_| ());
        let expected: std::collections::HashSet<_> =
            saved.materialize_keys().iter().cloned().collect();
        assert_eq!(expected, [first, second].into_iter().collect());
        let (_, replayed) = capture_query_reads(&analyzer, || attribution.replay(&saved));
        let actual: std::collections::HashSet<_> = replayed.unordered_keys().into_iter().collect();
        assert_eq!(actual, expected);
        assert_eq!(replayed.channels(), saved.channels);
    }

    #[test]
    fn memo_reads_replay_after_an_uncaptured_build() {
        let analyzer = MultiAnalyzer::default();
        let attribution = memo_attribution(&analyzer);
        let memo = ReplayingMemo::new(OnceLock::new());
        let key = ReadKey::Configuration(StableDigest::sha256(b"memo input"));
        let read = || {
            let result = memo
                .read(&attribution, |cell, capture| {
                    Ok::<_, Infallible>(Arc::clone(cell.get_or_init(|| {
                        Arc::new(capture.build(|| {
                            analyzer.record_read(key.clone());
                            for _ in 0..3 {
                                analyzer.record_unattributed_read();
                                analyzer.mark_execution_dependent();
                            }
                            17
                        }))
                    })))
                })
                .unwrap();
            assert_eq!(*result, 17);
        };
        assert!(!analyzer.read_ledger_attached());
        read();
        assert!(!analyzer.read_ledger_attached());
        for _ in 0..2 {
            let (_, reads) = capture_query_reads(&analyzer, read);
            assert_eq!(reads.keys(), vec![key.clone()]);
            assert_eq!(reads.unattributed_reads(), 3);
            assert_eq!(reads.execution_dependences(), 3);
        }
        // A build on an ordinary helper thread has no transported parent
        // frame. Its keys must reach the capture when the selected entry returns.
        let threaded = ReplayingMemo::new(OnceLock::new());
        let (_, reads) = capture_query_reads(&analyzer, || {
            let result = threaded
                .read(&attribution, |cell, capture| {
                    std::thread::scope(|threads| {
                        threads
                            .spawn(|| {
                                Ok::<_, Infallible>(Arc::clone(cell.get_or_init(|| {
                                    Arc::new(capture.build(|| {
                                        analyzer.record_read(key.clone());
                                        analyzer.record_unattributed_read();
                                        19
                                    }))
                                })))
                            })
                            .join()
                            .expect("memo build helper panicked")
                    })
                })
                .unwrap();
            assert_eq!(*result, 19);
        });
        assert_eq!(reads.keys(), vec![key.clone()]);
        assert_eq!(reads.unattributed_reads(), 1);
        let mut mutable = ReplayingMemo::default();
        for _ in 0..2 {
            let (_, reads) = capture_query_reads(&analyzer, || {
                let result = mutable
                    .read_mut(&attribution, |slot: &mut Option<Arc<_>>, capture| {
                        Ok::<_, Infallible>(Arc::clone(slot.get_or_insert_with(|| {
                            Arc::new(capture.build(|| {
                                analyzer.record_read(key.clone());
                                analyzer.record_unattributed_read();
                                29
                            }))
                        })))
                    })
                    .unwrap();
                assert_eq!(*result, 29);
            });
            assert_eq!(reads.keys(), vec![key.clone()]);
            assert_eq!(reads.unattributed_reads(), 1);
        }
        assert_eq!(
            mutable.clone().account(|slot| usize::from(slot.is_some())),
            1
        );
        let mut pending: PendingMemo<Vec<usize>> = PendingMemo::default();
        let (_, reads) = capture_query_reads(&analyzer, || {
            pending.read_mut(&attribution, |values| values.push(31));
            pending.read(&attribution, |values| assert_eq!(values, &[31]));
        });
        assert_eq!(reads.unattributed_reads(), 2);
        assert_eq!(pending.clone().account(Vec::len), 1);
        let mut authority =
            WorkspaceAuthorityMemo::new(WorkspaceFactFamily::FieldSlots, Vec::new());
        let (_, reads) = capture_query_reads(&analyzer, || {
            authority.read_mut(
                &attribution,
                |values| {
                    values.push(37);
                    analyzer.record_read(key.clone());
                    analyzer.record_unattributed_read();
                },
                |_| AuthorityInputs::Fact {
                    language: Language::Python,
                    subject: FactSubject::Whole,
                    answer: StableDigest::sha256(b"authority answer"),
                },
            );
        });
        assert_eq!(reads.unattributed_reads(), 1);
        assert!(
            !reads.keys().contains(&key),
            "Fact suppresses implementation keys"
        );
        assert_eq!(reads.keys().len(), 1);
        assert_eq!(authority.clone().account(Vec::len), 1);
        // Neither construction nor a byte census outside capture taints a memo.
        let mut scoped: CaptureScopedMemo<Vec<usize>> = CaptureScopedMemo::default();
        assert_eq!(scoped.account(Vec::len), 0);
        let (_, first) = capture_query_reads(&analyzer, || {
            scoped.read_mut(&attribution, |values| values.push(41));
            scoped
                .clone()
                .read(&attribution, |values| assert_eq!(values, &[41]));
        });
        assert_eq!(first.unattributed_reads(), 0);
        let tainted = CaptureScopedMemo::new(OnceLock::new());
        tainted.read(&attribution, |cell| {
            cell.get_or_init(|| 43);
        });
        for _ in 0..2 {
            let (_, reads) = capture_query_reads(&analyzer, || {
                tainted.read(&attribution, |cell| assert_eq!(cell.get(), Some(&43)));
            });
            assert_eq!(reads.unattributed_reads(), 1);
        }
        let scoped = CaptureScopedMemo::new(OnceLock::new());
        let (_, outer) = capture_query_reads(&analyzer, || {
            scoped.read(&attribution, |cell| {
                cell.get_or_init(|| 23);
            });
            let (_, sibling) = capture_query_reads(&analyzer, || {
                let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    scoped.read(&attribution, |cell| cell.get().copied())
                }));
                assert_eq!(result.is_err(), cfg!(debug_assertions));
            });
            assert_eq!(sibling.unattributed_reads(), 1);
            // A foreign write could have happened in release: C cannot trust it again.
            scoped.read(&attribution, |cell| assert_eq!(cell.get(), Some(&23)));
        });
        assert_eq!(outer.unattributed_reads(), 2);
    }
}

/// Two scalar answers from the same complete raw listing. No file collection
/// or source bytes survive this build.
#[derive(Clone, Copy, Debug)]
pub struct WorkspaceFileSetAnswers {
    pub listing: StableDigest,
    pub inventory: StableDigest,
}

pub fn workspace_file_set_answers(
    project: &dyn super::Project,
) -> std::io::Result<WorkspaceFileSetAnswers> {
    brokk_bifrost_core::analyzer::project_reads::without_project_reads(|| {
        let receipt =
            brokk_bifrost_core::analyzer::project_reads::workspace_file_set_receipt(project)?;
        Ok(WorkspaceFileSetAnswers {
            listing: StableDigest::from_array(
                receipt
                    .listing
                    .expect("complete file set has a listing digest"),
            ),
            inventory: StableDigest::from_array(
                receipt
                    .inventory
                    .expect("complete file set has an inventory digest"),
            ),
        })
    })
}

/// Digest the selected language inventory without source content identities.
/// A missing selection or parse variant cannot certify an inventory. Like
/// WorkspaceFileInventory, selection includes host-local Git ignores, including
/// core.excludesFile, .git/info/exclude and parent ignores; see #18707.
pub(crate) fn selected_language_file_inventory_answer(
    analyzer: &dyn IAnalyzer,
    language: Language,
) -> Option<StableDigest> {
    crate::analyzer::i_analyzer::selected_language_inventory_for_verification(analyzer, language)
        .map(|(_, digest)| digest)
}

/// Replay the project getter's scalar inventory certificate into every consumer.
/// Building a resolver index would clone and rehash a warm workspace listing.
#[doc(hidden)]
pub fn record_request_workspace_file_inventory(analyzer: &dyn super::IAnalyzer) -> bool {
    let Some(cell) = analyzer.workspace_file_inventory_cell() else {
        return false;
    };
    let project = analyzer.project();
    let receipt = WorkspaceAuthorityMemo::new(WorkspaceFactFamily::WorkspaceFileInventory, cell);
    let (root, answer) = receipt.read(
        &memo_attribution(analyzer),
        |cell| {
            cell.get_or_init(|| {
                let (listed, reads) =
                    super::capture_query_reads(analyzer, || project.all_files_shared());
                let answer = listed.ok().and_then(|_| {
                    if reads.unattributed_reads() != 0 || reads.execution_dependences() != 0 {
                        return None;
                    }
                    let keys = reads.keys();
                    let mut answers = keys.iter().filter_map(|key| match key {
                        ReadKey::Lookup {
                            kind: LookupKind::WorkspaceFact,
                            question:
                                super::LookupQuestion::WorkspaceFact {
                                    family: WorkspaceFactFamily::WorkspaceFileInventory,
                                    language: Language::None,
                                    subject: FactSubject::Whole,
                                },
                            digest,
                        } => Some(*digest),
                        _ => None,
                    });
                    let answer = answers.next()?;
                    // A custom getter with conflicting authorities has not
                    // certified one inventory for this request view.
                    answers.all(|other| other == answer).then_some(answer)
                });
                (project.root().to_path_buf(), answer)
            })
            .clone()
        },
        |(root, answer)| match answer {
            Some(answer) if root == project.root() => AuthorityInputs::Fact {
                language: Language::None,
                subject: FactSubject::Whole,
                answer: *answer,
            },
            _ => AuthorityInputs::Unnamed,
        },
    );
    root == project.root() && answer.is_some()
}

pub fn workspace_file_listing_answer(
    project: &dyn super::Project,
) -> std::io::Result<StableDigest> {
    workspace_file_set_answers(project).map(|answers| answers.listing)
}
pub fn workspace_file_inventory_answer(
    project: &dyn super::Project,
) -> std::io::Result<StableDigest> {
    workspace_file_set_answers(project).map(|answers| answers.inventory)
}
pub fn workspace_ignore_rules_answer(
    project: &dyn super::Project,
) -> std::io::Result<StableDigest> {
    brokk_bifrost_core::analyzer::project_reads::without_project_reads(|| {
        project.ignore_rules_digest().map(StableDigest::from_array)
    })
}
pub fn workspace_analyzer_languages_answer(project: &dyn super::Project) -> StableDigest {
    brokk_bifrost_core::analyzer::project_reads::without_project_reads(|| {
        StableDigest::from_array(
            brokk_bifrost_core::analyzer::project_reads::workspace_analyzer_languages_digest(
                &project.analyzer_languages(),
            ),
        )
    })
}

pub fn workspace_path_kind_answer(
    project: &dyn super::Project,
    rel_path: &str,
) -> Option<StableDigest> {
    use brokk_bifrost_core::analyzer::project_reads::{
        admitted_workspace_path_kind, observed_path_kind_digest,
    };
    observed_path_kind_digest(admitted_workspace_path_kind(
        project,
        std::path::Path::new(rel_path),
    ))
    .map(StableDigest::from_array)
}

fn workspace_directory_digest(exists: bool) -> StableDigest {
    let mut hash = brokk_bifrost_core::analyzer::canonical_hash::CanonicalHasher::new(
        b"bifrost-workspace-directory:v1",
    );
    hash.field("exists", &[u8::from(exists)]);
    StableDigest::from_array(hash.finish())
}

/// The digest a typed directory observation lowers to. A refused or
/// indeterminate observation has no Boolean answer and no digest.
fn workspace_directory_kind_digest(
    kind: brokk_bifrost_core::analyzer::project_reads::WorkspacePathKind,
) -> Option<StableDigest> {
    use brokk_bifrost_core::analyzer::project_reads::WorkspacePathKind;
    match kind {
        WorkspacePathKind::Directory => Some(workspace_directory_digest(true)),
        WorkspacePathKind::Absent | WorkspacePathKind::File | WorkspacePathKind::Other => {
            Some(workspace_directory_digest(false))
        }
        WorkspacePathKind::Refused | WorkspacePathKind::Indeterminate => None,
    }
}

pub fn workspace_directory_answer(
    project: &dyn super::Project,
    rel_path: &str,
) -> Option<StableDigest> {
    brokk_bifrost_core::analyzer::project_reads::without_project_reads(|| {
        workspace_directory_kind_digest(project.observe_directory(std::path::Path::new(rel_path)))
    })
}

pub use brokk_bifrost_core::analyzer::project_reads::{
    ErasedMemoAttribution, OpaqueReadReceipt, ReadCapability,
};

/// Takes the exact analyzer owner, preserving its query registry.
pub fn erased_read_capability(analyzer: Arc<dyn IAnalyzer>) -> ReadCapability {
    checked_read_ledger_attachment(analyzer.as_ref());
    ReadCapability::new(OwnedReadAttribution { analyzer })
}

/// The erased form of [`workspace_memo_attribution`], for crates below analysis.
pub fn workspace_read_capability(workspace: &super::WorkspaceAnalyzer) -> ReadCapability {
    erased_read_capability(recording_view(workspace))
}

struct OwnedReadAttribution {
    analyzer: Arc<dyn IAnalyzer>,
}
impl brokk_bifrost_core::analyzer::internal_memo_partitions::DeferredMemoAttribution
    for OwnedReadAttribution
{
    fn capture_deferred(
        &self,
        build: &mut dyn FnMut(),
    ) -> brokk_bifrost_core::analyzer::project_reads::ErasedCapturedReads {
        let ((), reads) = super::i_analyzer::capture_memo_partition(self.analyzer.as_ref(), || {
            checked_read_ledger_attachment(self.analyzer.as_ref());
            build();
        });
        erased_captured_reads(&reads, None)
    }
}
impl brokk_bifrost_core::analyzer::project_reads::ErasedReadAttribution for OwnedReadAttribution {
    fn is_live(&self) -> bool {
        true
    }
    fn is_capturing(&self) -> bool {
        memo_attribution(self.analyzer.as_ref()).is_capturing()
    }
    fn capture_identity(&self) -> Option<CaptureIdentity> {
        memo_attribution(self.analyzer.as_ref()).capture_identity()
    }
    #[track_caller]
    fn record_unattributed(&self) {
        memo_attribution(self.analyzer.as_ref()).record_unattributed();
    }
    fn capture(
        &self,
        build: &mut dyn FnMut(),
    ) -> brokk_bifrost_core::analyzer::project_reads::ErasedCapturedReads {
        let ((), reads, forwarded_to) = AnalyzerMemoAttribution {
            analyzer: self.analyzer.as_ref(),
        }
        .capture(build);
        erased_memo_receipt(reads, forwarded_to)
    }
    fn capture_authority(
        &self,
        build: &mut dyn FnMut(),
    ) -> brokk_bifrost_core::analyzer::project_reads::ErasedCapturedReads {
        let ((), reads) = AnalyzerMemoAttribution {
            analyzer: self.analyzer.as_ref(),
        }
        .capture_authority(build);
        erased_memo_receipt(reads, None)
    }
    fn replay(
        &self,
        receipts: &[OpaqueReadReceipt],
        channels: brokk_bifrost_core::analyzer::memo_attribution::ReadChannels,
    ) {
        checked_read_ledger_attachment(self.analyzer.as_ref());
        for receipt in receipts {
            let keys = receipt
                .downcast_ref::<CapturedMemoReads<ReadKey>>()
                .expect("only analysis constructs read receipts");
            if keys.runtime_cache_touched {
                self.analyzer.mark_runtime_cache_touched();
            }
            keys.replay(
                |keys| self.analyzer.record_read_receipt(keys),
                |receipt| self.analyzer.record_read_snapshot(receipt),
            );
        }
        super::i_analyzer::replay_query_read_receipt(self.analyzer.as_ref(), [], channels);
    }
    fn record_inventory(
        &self,
        receipt: &brokk_bifrost_core::analyzer::project_reads::InventoryReadReceipt,
    ) {
        self.record_keys(project_inventory_read_keys(
            receipt,
            self.analyzer.project().root(),
        ));
    }
    fn record(
        &self,
        project: &dyn super::Project,
        read: brokk_bifrost_core::analyzer::project_reads::ProjectRead<'_>,
        receipt: brokk_bifrost_core::analyzer::project_reads::ProjectReadReceipt,
    ) {
        let windowed =
            windowed_exact_absence(project, self.analyzer.project().root(), read, &receipt);
        let contexts = || {
            if super::i_analyzer::has_read_attribution_ledgers() {
                Vec::new()
            } else {
                self.analyzer.read_ledger_contexts()
            }
        };
        if windowed
            && matches!(
                read,
                brokk_bifrost_core::analyzer::project_reads::ProjectRead::GitIgnore { .. }
            )
        {
            record_windowed_exact_absence(&contexts());
            return;
        }
        let keys = project_read_keys(
            &|file| self.analyzer.selected_parse_variant(file),
            project,
            self.analyzer.project().root(),
            read,
            receipt,
        );
        let pin = windowed && keys.is_ok();
        self.record_keys(keys);
        if pin {
            record_windowed_exact_absence(&contexts());
        }
    }
}

/// The exact filesystem probe cannot certify a durable workspace fact. Only
/// its own completed, matching negative observation may substitute a
/// request-pinned crossing for this particular GitIgnore funnel failure.
pub(super) fn windowed_exact_absence(
    project: &dyn super::Project,
    workspace_root: &std::path::Path,
    read: brokk_bifrost_core::analyzer::project_reads::ProjectRead<'_>,
    receipt: &brokk_bifrost_core::analyzer::project_reads::ProjectReadReceipt,
) -> bool {
    use brokk_bifrost_core::analyzer::project_reads::{ProjectRead, WorkspacePathKind};
    let rel_path = match read {
        ProjectRead::GitIgnore { rel_path } | ProjectRead::Path { rel_path } => rel_path,
        _ => return false,
    };
    let Some(observation) = receipt.exact_absence.as_ref() else {
        return false;
    };
    if !observation.matches(project, workspace_root, rel_path)
        || receipt.incomplete.is_some()
        || receipt.directory.is_some()
        || receipt.directory_kind.is_some()
        || receipt.git_ignore_presence_only
    {
        return false;
    }
    match read {
        ProjectRead::GitIgnore { .. } => {
            receipt.inventory.is_none()
                && receipt.listing.is_none()
                && receipt.ignore_rules.is_none()
                && receipt.path_kind.is_none()
                && receipt.observed_path.is_none()
                && receipt.observed_root.is_none()
                && receipt.observed_rel_path.is_none()
                && receipt.path_observation_depth.is_none()
        }
        ProjectRead::Path { .. } => {
            let normalized: std::path::PathBuf = rel_path.components().collect();
            receipt.inventory.is_some()
                && receipt.path_kind == Some(WorkspacePathKind::Absent)
                && receipt.observed_rel_path.as_deref() == Some(normalized.as_path())
                && receipt.observed_path.as_deref()
                    == Some(project.root().join(&normalized).as_path())
                && receipt.observed_root.is_none()
                && receipt.path_observation_depth.is_some()
        }
        _ => false,
    }
}

pub(super) fn record_windowed_exact_absence(contexts: &[Arc<super::AnalyzerQueryContext>]) {
    use brokk_bifrost_core::analyzer::{
        carried_context,
        reuse_verdict::{ExecutionCause, ReuseVerdict},
    };
    let verdict = ReuseVerdict::ExecutionDependent(ExecutionCause::RequestPinned);
    let mut delivered = false;
    super::i_analyzer::for_each_unshadowed_active_ledger(contexts, |ledger| {
        delivered = true;
        // dual-write: ledger
        ledger.mark_request_pinned_dependences(1);
        ledger.join_verdict(verdict);
    });
    if delivered {
        carried_context::join_evaluation_verdict_only(verdict);
    } else {
        carried_context::join_evaluation_verdict(verdict);
    }
}
impl OwnedReadAttribution {
    fn record_keys(&self, keys: std::io::Result<Vec<ReadKey>>) {
        match keys {
            Ok(keys) => {
                for key in keys {
                    self.analyzer.record_read(key);
                }
            }
            Err(_) => self.analyzer.record_unattributed_read(),
        }
    }
}

pub fn workspace_fact_key(
    family: WorkspaceFactFamily,
    subject: FactSubject,
    answer: StableDigest,
) -> ReadKey {
    ReadKey::lookup(
        LookupKind::WorkspaceFact,
        super::LookupQuestion::WorkspaceFact {
            family,
            language: Language::None,
            subject,
        },
        answer,
    )
}
pub fn workspace_file_listing_key(answer: StableDigest) -> ReadKey {
    workspace_fact_key(
        WorkspaceFactFamily::WorkspaceFileListing,
        FactSubject::Whole,
        answer,
    )
}

fn erased_memo_receipt(
    reads: CapturedMemoReads<ReadKey>,
    forwarded_to: Option<CaptureIdentity>,
) -> brokk_bifrost_core::analyzer::project_reads::ErasedCapturedReads {
    // This erased receipt funds pure walk caches only. Keep the raw semantic
    // receipt census separate, and count each owned allocation before erasure.
    use brokk_bifrost_core::allocation_size::allocation_size;
    use std::mem::size_of;
    let retained_bytes =
        allocation_size(size_of::<CapturedMemoReads<ReadKey>>() + 2 * size_of::<usize>())
            + reads
                .allocated_key_bytes(|key| key.allocated_retained_bytes() - size_of::<ReadKey>())
            + [&reads.first_refusal, &reads.first_execution_refusal]
                .into_iter()
                .flatten()
                .map(|refusal| allocation_size(refusal.reason.capacity()))
                .sum::<usize>();
    brokk_bifrost_core::analyzer::project_reads::ErasedCapturedReads {
        channels: reads.channels,
        first_refusal: reads.first_refusal.clone(),
        first_execution_refusal: reads.first_execution_refusal.clone(),
        receipt: OpaqueReadReceipt::new(Arc::new(reads), retained_bytes),
        forwarded_to,
    }
}
pub(super) fn erased_captured_reads(
    reads: &super::ReadLedger,
    forwarded_to: Option<CaptureIdentity>,
) -> brokk_bifrost_core::analyzer::project_reads::ErasedCapturedReads {
    erased_memo_receipt(
        CapturedMemoReads::flat(
            Arc::from(reads.unordered_keys()),
            reads.runtime_cache_touched(),
            reads.channels(),
            reads.first_refusal(),
            reads.first_execution_refusal(),
        ),
        forwarded_to,
    )
}
pub(super) fn replay_erased_reads(
    contexts: &[Arc<super::AnalyzerQueryContext>],
    receipts: &[OpaqueReadReceipt],
    channels: brokk_bifrost_core::analyzer::memo_attribution::ReadChannels,
) {
    // Refusal provenance is timing-only; with timing off, scan nothing.
    let timing = brokk_bifrost_core::profiling::enabled();
    let first_refusal = timing
        .then(|| {
            receipts.iter().find_map(|receipt| {
                receipt
                    .downcast_ref::<CapturedMemoReads<ReadKey>>()
                    .and_then(|reads| reads.first_refusal.clone())
            })
        })
        .flatten();
    let _refusal = brokk_bifrost_core::profiling::read_refusal_scope(first_refusal);
    let first_execution = timing
        .then(|| {
            receipts.iter().find_map(|receipt| {
                receipt
                    .downcast_ref::<CapturedMemoReads<ReadKey>>()
                    .and_then(|reads| reads.first_execution_refusal.clone())
            })
        })
        .flatten();
    let _execution_refusal =
        brokk_bifrost_core::profiling::read_execution_refusal_scope(first_execution);
    for receipt in receipts {
        let reads = receipt
            .downcast_ref::<CapturedMemoReads<ReadKey>>()
            .expect("only analysis constructs read receipts");
        if reads.runtime_cache_touched {
            super::i_analyzer::for_each_unshadowed_active_ledger(contexts, |ledger| {
                ledger.mark_runtime_cache_touched();
            });
        }
        reads.replay(
            |keys| super::i_analyzer::record_receipt_on_active_ledgers(contexts, keys),
            |receipt| super::i_analyzer::record_snapshot_on_active_ledgers(contexts, receipt),
        );
    }

    super::i_analyzer::replay_read_channels(
        [],
        channels,
        |key| super::i_analyzer::record_read_on_active_ledgers(contexts, key),
        |count| super::i_analyzer::record_unattributed_on_active_ledgers(contexts, count),
        |count| super::i_analyzer::replay_execution_dependence_on_active_ledgers(contexts, count),
        |record, count| {
            super::i_analyzer::record_attributed_dependence_on_active_ledgers(
                contexts, record, count,
            )
        },
        |verdict| {
            super::i_analyzer::for_each_unshadowed_active_ledger(contexts, |ledger| {
                ledger.join_verdict(verdict)
            })
        },
        || {
            brokk_bifrost_core::analyzer::carried_context::join_evaluation_verdict(
                brokk_bifrost_core::analyzer::reuse_verdict::ReuseVerdict::ExecutionDependent(
                    brokk_bifrost_core::analyzer::reuse_verdict::ExecutionCause::BudgetRefusal,
                ),
            );
            super::i_analyzer::for_each_unshadowed_active_ledger(contexts, |ledger| {
                ledger.record_carried_budget(1)
            });
        },
        |named_not_retained_only| {
            super::i_analyzer::for_each_unshadowed_active_ledger(contexts, |ledger| {
                if named_not_retained_only {
                    ledger.refuse_read_reuse_named_not_retained();
                } else {
                    ledger.refuse_read_reuse();
                }
            })
        },
        || {
            super::i_analyzer::for_each_unshadowed_active_ledger(contexts, |ledger| {
                ledger.record_store_failure()
            })
        },
        |count| {
            super::i_analyzer::for_each_unshadowed_active_ledger(contexts, |ledger| {
                ledger.record_persistence_refusals(count)
            })
        },
    );
}

/// Inventory attribution needs only the completed source's lexical root and
/// scalar certificate. Direct getters and request-local replay share this path.
pub(super) fn project_inventory_read_keys(
    receipt: &brokk_bifrost_core::analyzer::project_reads::InventoryReadReceipt,
    workspace_root: &std::path::Path,
) -> std::io::Result<Vec<ReadKey>> {
    if let Some(cause) = &receipt.incomplete {
        return Err(std::io::Error::other(cause.clone()));
    }
    if receipt.source_root != workspace_root {
        return Err(std::io::Error::other(
            "a whole-workspace fact cannot certify a different Project root",
        ));
    }
    let mut keys = vec![workspace_fact_key(
        WorkspaceFactFamily::WorkspaceFileInventory,
        FactSubject::Whole,
        receipt
            .inventory
            .map(StableDigest::from_array)
            .ok_or_else(|| std::io::Error::other("inventory getter omitted its receipt"))?,
    )];
    if let Some(digest) = receipt.omissions {
        keys.push(workspace_fact_key(
            WorkspaceFactFamily::WorkspaceConfigurationOmissions,
            FactSubject::Whole,
            StableDigest::from_array(digest),
        ));
    }
    Ok(keys)
}

pub(super) fn project_read_keys(
    variant_for_file: &dyn Fn(
        &super::ProjectFile,
    ) -> Option<brokk_bifrost_core::gitblob::ParseVariant>,
    project: &dyn super::Project,
    workspace_root: &std::path::Path,
    read: brokk_bifrost_core::analyzer::project_reads::ProjectRead<'_>,
    receipt: brokk_bifrost_core::analyzer::project_reads::ProjectReadReceipt,
) -> std::io::Result<Vec<ReadKey>> {
    use brokk_bifrost_core::analyzer::project_reads::{ProjectRead, without_project_reads};
    without_project_reads(|| {
        if matches!(read, ProjectRead::Inventory) {
            return project_inventory_read_keys(
                &brokk_bifrost_core::analyzer::project_reads::InventoryReadReceipt {
                    source_root: project.root().to_path_buf(),
                    inventory: receipt.inventory,
                    omissions: receipt.omission_digest(),
                    incomplete: receipt.incomplete,
                },
                workspace_root,
            );
        }
        if let Some(cause) = &receipt.incomplete {
            return Err(std::io::Error::other(cause.clone()));
        }
        if project.root() != workspace_root
            && matches!(
                read,
                ProjectRead::Listing
                    | ProjectRead::OmissionCertification { .. }
                    | ProjectRead::AnalyzerLanguages { .. }
                    | ProjectRead::Inventory
                    | ProjectRead::IgnoreRules
                    | ProjectRead::GitIgnore { .. }
            )
        {
            return Err(std::io::Error::other(
                "a whole-workspace fact cannot certify a different Project root",
            ));
        }
        let path_in_workspace = |path: &std::path::Path| -> std::io::Result<String> {
            path.strip_prefix(workspace_root)
                .map(crate::path_utils::workspace_relative_slash_path)
                .map_err(std::io::Error::other)
        };
        match read {
            ProjectRead::AnalyzerLanguages { languages } => Ok(vec![workspace_fact_key(
                WorkspaceFactFamily::WorkspaceAnalyzerLanguages, FactSubject::Whole,
                StableDigest::from_array(brokk_bifrost_core::analyzer::project_reads::workspace_analyzer_languages_digest(languages)),
            )]),
            ProjectRead::Listing => Ok(vec![workspace_file_listing_key(
                receipt
                    .listing
                    .map(StableDigest::from_array)
                    .ok_or_else(|| std::io::Error::other("listing getter omitted its receipt"))?,
            )]),
            ProjectRead::Inventory => unreachable!("inventory uses its scalar source certificate"),
            ProjectRead::OmissionCertification { certified } => Ok(vec![workspace_fact_key(
                WorkspaceFactFamily::WorkspaceOmissionCertification, FactSubject::Whole,
                StableDigest::from_array(brokk_bifrost_core::analyzer::project_reads::workspace_omission_certification_digest(certified)),
            )]),

            ProjectRead::GitIgnore { rel_path } => {
                let mut keys = if receipt.inventory.is_some() {
                    project_read_keys(variant_for_file, project, workspace_root, ProjectRead::Inventory, receipt.clone())?
                } else if receipt.git_ignore_presence_only {
                    Vec::new()
                } else {
                    return Err(std::io::Error::other(
                        "git ignore getter omitted its inventory receipt",
                    ));
                };
                if receipt.ignore_rules.is_some() {
                    keys.extend(project_read_keys(
                        variant_for_file, project,
                        workspace_root,
                        ProjectRead::IgnoreRules,
                        receipt.clone(),
                    )?);
                }
                // The matcher's answer depends on the same normalized
                // coordinate as the path observation.
                keys.extend(project_read_keys(
                    variant_for_file, project,
                    workspace_root,
                    ProjectRead::Path { rel_path },
                    receipt,
                )?);
                Ok(keys)
            }
            ProjectRead::IgnoreRules => Ok(vec![workspace_fact_key(
                WorkspaceFactFamily::WorkspaceIgnoreRules,
                FactSubject::Whole,
                receipt
                    .ignore_rules
                    .map(StableDigest::from_array)
                    .ok_or_else(|| std::io::Error::other("ignore getter omitted its receipt"))?,
            )]),
            ProjectRead::Directory { rel_path } => {
                // The getter's typed observation decides; a legacy getter that
                // published only a Boolean named no normalized coordinate.
                let coordinate = receipt.observed_rel_path.as_deref().unwrap_or(rel_path);
                let name = path_in_workspace(&project.root().join(coordinate))?;
                let digest = workspace_directory_kind_digest(
                    receipt.directory_kind.ok_or_else(|| {
                        std::io::Error::other("directory getter omitted its receipt")
                    })?,
                )
                .ok_or_else(|| {
                    std::io::Error::other(
                        "directory observation is refused or indeterminate and has no answer",
                    )
                })?;
                Ok(vec![workspace_fact_key(
                    WorkspaceFactFamily::WorkspaceDirectory,
                    FactSubject::File {
                        rel_path: name.into(),
                    },
                    digest,
                )])
            }
            ProjectRead::Path { .. } | ProjectRead::AbsolutePath { .. } => {
                // Both spellings lower through the receipt's normalized
                // coordinate, never a raw absolute prefix strip.
                if let ProjectRead::AbsolutePath { abs_path } = read {
                    let outside_root = match receipt.observed_rel_path.as_deref() {
                        Some(coordinate) => coordinate.is_absolute(),
                        None => abs_path.strip_prefix(project.root()).is_err(),
                    };
                    if outside_root {
                        // Outside the root is a pure path rejection, decided
                        // before any workspace coordinate exists.
                        return Ok(Vec::new());
                    }
                }
                let coordinate = receipt.observed_rel_path.as_deref().ok_or_else(|| {
                    std::io::Error::other("path getter did not publish its normalized coordinate")
                })?;
                let path = path_in_workspace(&project.root().join(coordinate))?;
                let kind = receipt
                    .path_kind
                    .ok_or_else(|| std::io::Error::other("path getter omitted its receipt"))?;
                let digest = brokk_bifrost_core::analyzer::project_reads::observed_path_kind_digest(kind)
                    .map(StableDigest::from_array)
                    .ok_or_else(|| {
                        std::io::Error::other("path observation is indeterminate and has no answer")
                    })?;
                let mut keys = vec![workspace_fact_key(
                    WorkspaceFactFamily::WorkspacePathKind,
                    FactSubject::File {
                        rel_path: path.into(),
                    },
                    digest,
                )];
                // Fixed/subset projects also consult their own stored membership.
                // Physical projects leave this empty and need only the path kind.
                if receipt.inventory.is_some() {
                    keys.extend(project_read_keys(
                        variant_for_file, project,
                        workspace_root,
                        ProjectRead::Inventory,
                        receipt,
                    )?);
                }
                Ok(keys)
            }

            ProjectRead::Content {
                file,
                blob: Some(blob),
            } => Ok(vec![ReadKey::file(
                file.language(),
                path_in_workspace(&file.abs_path())?,
                blob,
                variant_for_file(file).ok_or_else(|| std::io::Error::other("selected parse variant is unreadable"))?,
            )]),
            ProjectRead::Content { file, blob: None } => Ok(vec![ReadKey::path_absent(
                file.language(),
                path_in_workspace(&file.abs_path())?,
            )]),
            ProjectRead::Unattributed => Err(std::io::Error::other(
                "project source could not name its exact input",
            )),
        }
    })
}

/// Evidence readers report the exact selected content to the current capture.
pub struct QueryEvidenceReadRecorder;
impl super::store::dependency_file_evidence::EvidenceReadRecorder for QueryEvidenceReadRecorder {
    fn record(&self, key: ReadKey) {
        super::i_analyzer::record_request_row_selection_read(key);
    }
    fn refuse_reuse(&self) {
        super::i_analyzer::refuse_request_row_read_reuse();
    }
}
