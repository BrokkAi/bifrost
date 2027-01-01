//! Position-free certificates for Go's generation authorities.
use super::GoAnalyzer;
use super::provider_reads::{
    ProviderAccess, ProviderInventory, ProviderReadError, ProviderRefusal,
    provider_module_trees_answer, provider_roots_answer, provider_standard_directories_answer,
};
use brokk_bifrost_analysis::analyzer::semantic::StableDigest;
use brokk_bifrost_analysis::analyzer::workspace_authority::AuthorityInputs;
use brokk_bifrost_analysis::analyzer::{FactSubject, IAnalyzer, Language, WorkspaceFactFamily};

// Encode the exact stable reasons captured by the cache fill. Refused sources
// that only explain an exclusion do not appear here unless a read recorded a
// gap. The receipt rejects operational reasons, so they cannot be retained.
pub(super) fn stable_completion(
    analyzer: &dyn IAnalyzer,
    reasons: Vec<brokk_bifrost_analysis::analyzer::QueryReadIncomplete>,
) -> Vec<brokk_bifrost_go::packages::GoReadGap> {
    use brokk_bifrost_analysis::analyzer::QueryReadIncomplete;
    use brokk_bifrost_go::packages::{GoReadGap, GoReadGapKind};
    let mut completion =
        reasons
            .into_iter()
            .filter_map(|reason| {
                if matches!(reason, QueryReadIncomplete::Attributed(_)) {
                    // Both callers run inside the cache fill's nested read captures,
                    // before receipt admission and authority publication. Refuse reuse
                    // while keeping the typed reason in the failed-wave receipt.
                    // Only the base stable gap belongs in this position-free projection.
                    analyzer.refuse_read_reuse();
                }
                match reason.base_cause() {
                    QueryReadIncomplete::StructureUnavailable(file) => Some(GoReadGap {
                        kind: GoReadGapKind::StructureUnavailable,
                        detail: brokk_bifrost_core::path_utils::rel_path_string(file),
                    }),
                    QueryReadIncomplete::ArtifactUnavailable(detail) => Some(GoReadGap {
                        kind: GoReadGapKind::ArtifactUnavailable,
                        detail: detail.to_string(),
                    }),
                    QueryReadIncomplete::SemanticEvidenceGap(detail) => Some(GoReadGap {
                        kind: GoReadGapKind::SemanticEvidenceGap,
                        detail: detail.to_string(),
                    }),
                    QueryReadIncomplete::RouteEvidenceGap(gap) => Some(GoReadGap {
                        kind: GoReadGapKind::SemanticEvidenceGap,
                        detail: gap.render(),
                    }),
                    // Execution-dependent reasons make the fill refuse, so a retained
                    // value never carries one. Listing them keeps a new variant from
                    // silently escaping the certificate.
                    QueryReadIncomplete::ProofStopped {
                        stop:
                            brokk_bifrost_core::analyzer::query_read_incomplete::ProofStop::Content(
                                reason,
                            ),
                        ..
                    } => Some(GoReadGap {
                        kind: GoReadGapKind::SemanticEvidenceGap,
                        detail: (*reason).into(),
                    }),
                    QueryReadIncomplete::ProofStopped { .. } => None,
                    QueryReadIncomplete::GapOrigin(origin)
                        if reason.execution_cause().is_none() =>
                    {
                        Some(GoReadGap {
                            kind: GoReadGapKind::SemanticEvidenceGap,
                            detail: format!("gap-origin {origin:?}"),
                        })
                    }
                    QueryReadIncomplete::GapOrigin(_) => None,
                    QueryReadIncomplete::ProviderNotPrepared
                    | QueryReadIncomplete::SemanticModelsPending
                    | QueryReadIncomplete::Cancelled
                    | QueryReadIncomplete::BudgetRefusal
                    | QueryReadIncomplete::SemanticEvidenceUnavailable(_)
                    | QueryReadIncomplete::StoreFailure(_)
                    | QueryReadIncomplete::InternalInvariant(_) => None,
                    QueryReadIncomplete::Attributed(_) => {
                        unreachable!("base cause cannot be attributed")
                    }
                }
            })
            .collect::<Vec<_>>();
    completion.sort();
    completion.dedup();
    completion
}

pub(crate) const LISTING_ABSENCE_FACT_NAME: &str = "listing-absence";
pub(crate) const BOUNDED_IMPORT_ABSENCE_FACT_PREFIX: &str = "bounded-import-absence:";
pub(crate) const BOUNDED_DIR_ABSENCE_FACT_PREFIX: &str = "bounded-dir-absence:";

/// What a listing can prove about package absence, by itself. A full listing
/// proves it for the whole workspace; a bounded one only after a per-import or
/// per-directory proof, so the two must never replay as the same answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ListingAbsenceFactState {
    Unsafe,
    FullSafe,
    BoundedManifestSafe,
}

pub(crate) fn listing_absence_fact_answer(state: ListingAbsenceFactState) -> StableDigest {
    let mut hash = brokk_bifrost_core::analyzer::canonical_hash::CanonicalHasher::new(
        b"go-listing-absence:v2",
    );
    hash.value(&[match state {
        ListingAbsenceFactState::Unsafe => 0u8,
        ListingAbsenceFactState::FullSafe => 1u8,
        ListingAbsenceFactState::BoundedManifestSafe => 2u8,
    }]);
    StableDigest::from_array(hash.finish())
}

pub(crate) fn listing_absence_answer(safe: bool) -> StableDigest {
    let mut hash = brokk_bifrost_core::analyzer::canonical_hash::CanonicalHasher::new(
        b"go-listing-absence:v2",
    );
    hash.value(&[u8::from(safe)]);
    StableDigest::from_array(hash.finish())
}

pub(super) fn profile_answer(value: Option<[u8; 32]>) -> StableDigest {
    let mut hash =
        brokk_bifrost_core::analyzer::canonical_hash::CanonicalHasher::new(b"go-build-profile-v1");
    hash.value(&[u8::from(value.is_some())]);
    if let Some(value) = value {
        hash.value(&value);
    }
    StableDigest::from_array(hash.finish())
}

// Failure text can contain checkout paths and source positions. It cannot
// certify a reusable answer; only the successful, empty state gets a fact.
pub(super) fn selection_error_answer(error: &str) -> Option<StableDigest> {
    error
        .is_empty()
        .then(|| StableDigest::sha256(b"go-build-selection-ready-v1"))
}

pub(super) fn selection_input(name: &str, answer: StableDigest) -> AuthorityInputs<'static> {
    AuthorityInputs::Fact {
        language: Language::Go,
        subject: FactSubject::Named { name: name.into() },
        answer,
    }
}

// This memo lives in the inner analyzer's request registry, never on GoAnalyzer.
// The authority wrapper records the certificate on hits as well as fills.
type MembershipKey = ([u8; 32], String, String);
type InventoryMemo = std::collections::HashMap<
    (
        brokk_bifrost_analysis::analyzer::store::WorkspaceSnapshotId,
        [u8; 32],
    ),
    std::sync::Arc<ProviderInventory>,
>;
type ConfigurationMemo = std::collections::HashMap<
    brokk_bifrost_analysis::analyzer::store::WorkspaceSnapshotId,
    std::sync::Arc<Vec<(std::path::PathBuf, String)>>,
>;
pub(super) struct GoMembershipMemo {
    answers: brokk_bifrost_analysis::analyzer::workspace_authority::WorkspaceAuthorityMemo<
        std::sync::Mutex<std::collections::HashMap<MembershipKey, Option<DomainEvidence>>>,
    >,
    pub(super) scans: std::sync::atomic::AtomicUsize,
    /// The selected provider inventory of a snapshot and profile, built once
    /// per request for all the provider replays that ask for it (#15530).
    inventories: std::sync::Mutex<InventoryMemo>,
    pub(super) inventory_builds: std::sync::atomic::AtomicUsize,
    /// The selected configuration files of a snapshot, read once per request
    /// for every domain's local path directives, capture and replay alike.
    configuration: std::sync::Mutex<ConfigurationMemo>,
    pub(super) configuration_builds: std::sync::atomic::AtomicUsize,
}
impl Default for GoMembershipMemo {
    fn default() -> Self {
        Self {
            answers:
                brokk_bifrost_analysis::analyzer::workspace_authority::WorkspaceAuthorityMemo::new(
                    WorkspaceFactFamily::GoBuildSelection,
                    Default::default(),
                ),
            scans: Default::default(),
            inventories: Default::default(),
            inventory_builds: Default::default(),
            configuration: Default::default(),
            configuration_builds: Default::default(),
        }
    }
}

// Every read goes through the authority wrapper, which records the
// certificate on hits and fills, so the memo is certifying by construction.
impl brokk_bifrost_core::domain_memo::SelfCertifying for GoMembershipMemo {
    fn retire(&self) {
        self.answers.retire_with(|answers| {
            let taken = std::mem::take(&mut *answers.lock().expect("Go membership memo poisoned"));
            drop(taken);
        });
        let inventories = std::mem::take(
            &mut *self
                .inventories
                .lock()
                .expect("Go provider inventory memo poisoned"),
        );
        drop(inventories);
        let configuration = std::mem::take(
            &mut *self
                .configuration
                .lock()
                .expect("Go configuration memo poisoned"),
        );
        drop(configuration);
    }
}
brokk_bifrost_core::self_certifying_domain_memo!(GoMembershipMemo);

/// What recording one domain's membership needs: the membership answer, and the
/// environment part of that answer, if the domain has one.
#[derive(Clone)]
struct DomainEvidence {
    answer: StableDigest,
    /// The provider reads that go with the answer. Empty when the domain has no
    /// module or standard-library package.
    providers: Vec<ProviderRead>,
    /// The provider reads this domain's selected configuration needs and
    /// Bifrost refused (#15530). A refusal is a typed witness, not a state of
    /// the environment: it is reported on every use of this evidence, a memo
    /// hit as much as the fill, because the memo records certificates and not
    /// the incompleteness and reuse refusal that belong to each caller's
    /// capture.
    refusals: Vec<ProviderRefusal>,
}

impl DomainEvidence {
    fn report_refusals(&self, go: &GoAnalyzer, directory: &str, work: &str) {
        use brokk_bifrost_analysis::analyzer::QueryReadIncomplete;
        for refusal in &self.refusals {
            go.record_query_incomplete(QueryReadIncomplete::SemanticEvidenceGap(
                format!(
                    "go provider read refused in domain {directory:?} (go.work {work:?}): \
                     {refusal}"
                )
                .into(),
            ));
            go.refuse_read_reuse();
        }
    }
}

/// How a domain's module and standard-library packages are recorded (#11607).
#[derive(Clone)]
enum ProviderRead {
    /// Every row is determined by the tree and the profile, except for what `go
    /// list` read outside the checkout: `names` are those directories or module
    /// roots, and `member` says which of the two reads this is. Replay reads
    /// the same ones in the head's environment.
    State {
        member: &'static str,
        names: Vec<Box<str>>,
        answer: StableDigest,
    },
    /// A row reports something the environment decided, or a provider directory
    /// cannot be read. The membership then replays only when the head is the
    /// base tree.
    Unverifiable,
}

/// The module package directories `go list` read, see
/// [`provider_module_trees_answer`].
pub(super) const PROVIDER_STATE_MEMBER: &str = "providers";
/// The standard-library package directories, see [`provider_standard_directories_answer`].
pub(super) const PROVIDER_STANDARD_MEMBER: &str = "provider_standard";
/// The module roots of those packages, see [`provider_roots_answer`].
pub(super) const PROVIDER_ROOTS_MEMBER: &str = "provider_roots";
const UNVERIFIABLE_PROVIDERS: &str = "provider_state_unverified";

/// Computes the answer for one provider member from its names, beneath the
/// authorities of `access` and the names of `inventory`.
type ProviderAnswer =
    fn(&ProviderAccess, &ProviderInventory, &[Box<str>]) -> Result<StableDigest, ProviderReadError>;

impl ProviderRead {
    fn inputs(&self) -> AuthorityInputs<'static> {
        match self {
            Self::State {
                member,
                names,
                answer,
            } => AuthorityInputs::Fact {
                language: Language::Go,
                subject: FactSubject::name_group_member(names.clone(), (*member).into()),
                answer: *answer,
            },
            Self::Unverifiable => unverifiable_providers_input(),
        }
    }
}

fn unverifiable_providers_input() -> AuthorityInputs<'static> {
    selection_input(UNVERIFIABLE_PROVIDERS, unverifiable_providers_answer())
}

// A constant: the read exists so that no export-based replay admits the
// evaluation. A head that is the base tree is checked by the membership read.
fn unverifiable_providers_answer() -> StableDigest {
    StableDigest::sha256(b"go-provider-state-unverified-v1")
}

/// One domain's discovery rows, read from the store.
fn domain_membership_rows(
    go: &GoAnalyzer,
    snapshot: &brokk_bifrost_analysis::analyzer::store::WorkspaceSnapshotId,
    base: &[u8; 32],
    directory: &str,
    work: &str,
) -> Option<brokk_bifrost_analysis::analyzer::store::go_package_context::GoDomainMembershipRows> {
    let rows = match go
        .inner
        .analyzer_store()
        .go_domain_membership_rows(snapshot, base, directory, work)
    {
        Ok(rows) => rows,
        Err(error) => {
            go.inner.record_store_error(error);
            return None;
        }
    };
    brokk_bifrost_core::profiling::note_with(|| {
        format!("go.membership_scan domain={directory:?} gowork={work:?} rows={rows:?}")
    });
    Some(rows)
}

fn membership_digest(
    rows: &brokk_bifrost_analysis::analyzer::store::go_package_context::GoDomainMembershipRows,
) -> StableDigest {
    // The answer covers every discovery output analysis reads for the domain's
    // selected publications, not only package and file names: a package that keeps
    // its names but loses completeness, gains a gap, changes provider or module
    // version, or retargets an import must not replay an old complete result.
    let mut hash = brokk_bifrost_core::analyzer::canonical_hash::CanonicalHasher::new(
        b"go-domain-membership-v2",
    );
    for (section, rows) in [
        (&b"publication"[..], &rows.publications),
        (b"module", &rows.modules),
        (b"package", &rows.packages),
        (b"file", &rows.files),
        (b"import", &rows.imports),
    ] {
        hash.value(section);
        hash.value(&(rows.len() as u64).to_le_bytes());
        for row in rows {
            for value in row {
                hash.value(&[u8::from(value.is_some())]);
                if let Some(value) = value {
                    hash.value(value.as_bytes());
                }
            }
        }
    }
    StableDigest::from_array(hash.finish())
}

/// The single membership answer implementation, also intended for later replay.
/// Call without the request memo when checking a previously recorded answer.
pub(super) fn selected_domain_membership_answer(
    go: &GoAnalyzer,
    snapshot: &brokk_bifrost_analysis::analyzer::store::WorkspaceSnapshotId,
    base: &[u8; 32],
    directory: &str,
    work: &str,
) -> Option<StableDigest> {
    domain_membership_rows(go, snapshot, base, directory, work).map(|rows| membership_digest(&rows))
}

/// The request's authorities for provider reads under profile `base`: the
/// checkout, and the host roots of that profile's hardened discovery capture.
fn provider_access(go: &GoAnalyzer, base: &[u8; 32]) -> ProviderAccess {
    ProviderAccess::new(
        brokk_bifrost_analysis::analyzer::dependency_support::host_external_root(
            go.inner.project(),
        ),
        go.host_roots(base).as_ref(),
    )
}

/// The membership answer and the environment part it needs for replay. The
/// membership is a function of the tree, the profile and the module and
/// standard-library directories (#11607): rows that report an environment
/// finding, or directories that cannot be read, leave it unverifiable. A
/// provider read that Bifrost refuses (#15530) is a refusal witness of the
/// evidence, which every user of it reports.
fn selected_domain_evidence(
    go: &GoAnalyzer,
    snapshot: &brokk_bifrost_analysis::analyzer::store::WorkspaceSnapshotId,
    base: &[u8; 32],
    directory: &str,
    work: &str,
) -> Option<DomainEvidence> {
    #[cfg(test)]
    if let Some((root, scans)) = tests::SELECTED_DOMAIN_EVIDENCE_SCANS.get()
        && go.inner.project().root() == root.as_path()
    {
        scans.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }
    let rows = domain_membership_rows(go, snapshot, base, directory, work)?;
    let modules = rows.module_provider_directories();
    let standard = rows.standard_provider_directories();
    let access = provider_access(go, base);
    // The local directories the selected configuration names for module graph
    // loading, whether or not a package is selected from them: the module graph
    // reads the go.mod of each replacement target, and a go.work names its
    // members. A name that leaves the checkout is refused here, before any
    // provider tree is listed or any go.mod or go.sum is opened.
    let directives = domain_local_path_directives(go, snapshot, directory, work)?;
    let mut refusals = Vec::new();
    let mut unavailable = Vec::new();
    match &directives {
        Ok(directives) => {
            for directive in directives {
                let checked = if go.inner.project().host_external_context().is_some() {
                    super::provider_reads::check_local_path_directive_in_project(
                        go.inner.project(),
                        directive,
                    )
                } else {
                    access.check_local_path_directive(directive)
                };
                match checked {
                    Ok(()) => {}
                    Err(ProviderReadError::Refused(refusal)) => refusals.push(refusal),
                    Err(ProviderReadError::Unavailable(reason)) => unavailable.push(reason),
                }
            }
        }
        Err(reason) => unavailable.push(reason.clone()),
    }
    let providers =
        if !refusals.is_empty() || !unavailable.is_empty() || !rows.gaps_are_tree_determined() {
            vec![ProviderRead::Unverifiable]
        } else if !work.is_empty() {
            // `work` is the workspace-relative go.work file; empty means GOWORK=off.
            // In workspace mode cmd/go does not require go.sum entries for every
            // go.mod in the module graph (`mustHaveSums` is false) and discovery
            // sets GOSUMDB=off, so the go.mod of a module-cache module that
            // contributes no selected package is neither pinned by the tree nor
            // covered by a recorded read. Such a domain is not export-verifiable;
            // it replays only when the head is the base tree. Trusting module-cache
            // content by its go.sum hash (#11788) is where this can be relaxed. The
            // go.work and go.mod local directories were checked above.
            vec![ProviderRead::Unverifiable]
        } else {
            let inventory = ProviderInventory::new(rows.provider_packages());
            match inventory.roots() {
                Some(roots) => {
                    debug_assert!(
                        !roots.is_empty() || (modules.is_empty() && standard.is_empty()),
                        "every module or standard package has a root: {rows:?}"
                    );
                    let reads: [(&'static str, Vec<Box<str>>, ProviderAnswer); 3] = [
                        (PROVIDER_STATE_MEMBER, modules, provider_module_trees_answer),
                        (
                            PROVIDER_STANDARD_MEMBER,
                            standard,
                            provider_standard_directories_answer,
                        ),
                        (PROVIDER_ROOTS_MEMBER, roots, provider_roots_answer),
                    ];
                    let mut state = Vec::new();
                    for (member, names, answer) in
                        reads.into_iter().filter(|(_, names, _)| !names.is_empty())
                    {
                        match answer(&access, &inventory, &names) {
                            Ok(answer) => state.push(ProviderRead::State {
                                member,
                                names,
                                answer,
                            }),
                            Err(ProviderReadError::Refused(refusal)) => refusals.push(refusal),
                            Err(ProviderReadError::Unavailable(reason)) => {
                                unavailable.push(format!("{member} {names:?}: {reason}"))
                            }
                        }
                    }
                    if refusals.is_empty() && unavailable.is_empty() {
                        state
                    } else {
                        vec![ProviderRead::Unverifiable]
                    }
                }
                None => {
                    unavailable.push("a provider root cannot be derived".to_owned());
                    vec![ProviderRead::Unverifiable]
                }
            }
        };
    if !unavailable.is_empty() || !refusals.is_empty() {
        brokk_bifrost_core::profiling::note_with(|| {
            format!(
                "go.provider_state_unverified domain={directory:?} work={work:?} \
                 unavailable={unavailable:?} refusals={refusals:?} directives={directives:?}"
            )
        });
    }
    Some(DomainEvidence {
        answer: membership_digest(&rows),
        providers,
        refusals,
    })
}

fn domain_set_answer(domains: &[(String, String)]) -> StableDigest {
    let mut hash = brokk_bifrost_core::analyzer::canonical_hash::CanonicalHasher::new(
        b"go-selected-domains-v1",
    );
    for (directory, work) in domains {
        hash.value(directory.as_bytes());
        hash.value(work.as_bytes());
    }
    StableDigest::from_array(hash.finish())
}

// The selected domains, read for both recording and replay of the same answer.
fn selected_domain_keys(
    go: &GoAnalyzer,
    snapshot: &brokk_bifrost_analysis::analyzer::store::WorkspaceSnapshotId,
    base: &[u8; 32],
) -> Option<Vec<(String, String)>> {
    match go
        .inner
        .analyzer_store()
        .go_selected_domain_keys(snapshot, base)
    {
        Ok(domains) => Some(domains),
        Err(error) => {
            go.inner.record_store_error(error);
            None
        }
    }
}

// One domain's membership is the question; its answer is the digest of that
// domain's selected rows. The domain is named by its directory and go.work path.
fn membership_input(
    directory: &str,
    work: &str,
    answer: &Option<StableDigest>,
) -> AuthorityInputs<'static> {
    answer.map_or(AuthorityInputs::Unnamed, |answer| AuthorityInputs::Fact {
        language: Language::Go,
        subject: FactSubject::NamedMember {
            owner: directory.into(),
            member: work.into(),
        },
        answer,
    })
}

/// Reads the selected base profile once and, for a recorder, the membership
/// of that same profile, so the membership a capture records always belongs
/// to the profile its caller receives.
pub(super) fn selected_profile_with_membership(go: &GoAnalyzer) -> Option<[u8; 32]> {
    use brokk_bifrost_analysis::analyzer::workspace_authority::{
        AuthorityInputs, memo_attribution, record_workspace_authority_read,
    };
    // This read records the attributed "profile" fact (verified again by
    // `answer` below).
    let profile = *go.profile_read();
    // Membership is evidence for a recorder only. With none active, the scan
    // has no consumer, so an ordinary profile read stays cheap.
    if !memo_attribution(go).is_recording_authorities() {
        return profile;
    }
    // With no selected profile there is no membership to read: the profile
    // fact alone certifies the empty selection, so nothing else is recorded.
    let base = profile?;
    let read = || {
        let snapshots = go.inner.selected_workspace_snapshots();
        let snapshot = snapshots.get("go")?;
        let domains = selected_domain_keys(go, snapshot, &base)?;
        record_workspace_authority_read(
            go,
            WorkspaceFactFamily::GoBuildSelection,
            selection_input("domains", domain_set_answer(&domains)),
        );
        let memo = go.inner.active_query_request_memo::<GoMembershipMemo>();
        for (directory, work) in domains {
            let membership = |evidence: &Option<DomainEvidence>| {
                membership_input(
                    &directory,
                    &work,
                    &evidence.as_ref().map(|evidence| evidence.answer),
                )
            };
            let providers = |evidence: &Option<DomainEvidence>, index: usize| {
                evidence
                    .as_ref()
                    .map_or(AuthorityInputs::Unnamed, |evidence| {
                        evidence.providers[index].inputs()
                    })
            };
            let provider_count = |evidence: &Option<DomainEvidence>| {
                evidence.as_ref().map_or(0, |e| e.providers.len())
            };
            if let Some(memo) = &memo {
                let key = (base, directory.clone(), work.clone());
                let read =
                    |inputs: &dyn Fn(&Option<DomainEvidence>) -> AuthorityInputs<'static>| {
                        memo.answers.read(
                            &memo_attribution(go),
                            |answers| {
                                answers
                                    .lock()
                                    .expect("Go membership memo poisoned")
                                    .entry(key.clone())
                                    .or_insert_with(|| {
                                        memo.scans
                                            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                                        selected_domain_evidence(
                                            go, snapshot, &base, &directory, &work,
                                        )
                                    })
                                    .clone()
                            },
                            inputs,
                        )
                    };
                let evidence = read(&membership);
                // A memo hit records the provider read again, as it records the
                // membership read, and reports the refusals again: they belong
                // to this capture, not to the memo's fill.
                for index in 0..provider_count(&evidence) {
                    read(&|evidence| providers(evidence, index));
                }
                if let Some(evidence) = &evidence {
                    evidence.report_refusals(go, &directory, &work);
                }
            } else {
                let evidence = selected_domain_evidence(go, snapshot, &base, &directory, &work);
                record_workspace_authority_read(
                    go,
                    WorkspaceFactFamily::GoBuildSelection,
                    membership(&evidence),
                );
                for index in 0..provider_count(&evidence) {
                    record_workspace_authority_read(
                        go,
                        WorkspaceFactFamily::GoBuildSelection,
                        providers(&evidence, index),
                    );
                }
                if let Some(evidence) = &evidence {
                    evidence.report_refusals(go, &directory, &work);
                }
            }
        }
        Some(())
    };
    if read().is_none() {
        record_workspace_authority_read(
            go,
            WorkspaceFactFamily::GoBuildSelection,
            AuthorityInputs::Unnamed,
        );
    }
    profile
}

// The selected configuration files of a snapshot. Every domain's capture and
// replay reads them, so a request reads them once per snapshot.
fn selected_configuration_inputs(
    go: &GoAnalyzer,
    snapshot: &brokk_bifrost_analysis::analyzer::store::WorkspaceSnapshotId,
) -> Option<std::sync::Arc<Vec<(std::path::PathBuf, String)>>> {
    let memo = go.inner.active_query_request_memo::<GoMembershipMemo>();
    if let Some(memo) = &memo
        && let Some(inputs) = memo
            .configuration
            .lock()
            .expect("Go configuration memo poisoned")
            .get(snapshot)
    {
        return Some(std::sync::Arc::clone(inputs));
    }
    let inputs = match go
        .inner
        .analyzer_store()
        .go_selected_configuration_inputs(snapshot)
    {
        Ok(inputs) => std::sync::Arc::new(inputs),
        Err(error) => {
            go.inner.record_store_error(error);
            return None;
        }
    };
    if let Some(memo) = &memo {
        memo.configuration_builds
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        memo.configuration
            .lock()
            .expect("Go configuration memo poisoned")
            .insert(snapshot.clone(), std::sync::Arc::clone(&inputs));
    }
    Some(inputs)
}

// The local path directives of one domain: the outer `None` is a store failure,
// the inner `Err` says why the domain's configuration cannot be read or parsed.
fn domain_local_path_directives(
    go: &GoAnalyzer,
    snapshot: &brokk_bifrost_analysis::analyzer::store::WorkspaceSnapshotId,
    directory: &str,
    work: &str,
) -> Option<Result<Vec<brokk_bifrost_go::package_discovery::GoLocalPathDirective>, String>> {
    let inputs = selected_configuration_inputs(go, snapshot)?;
    Some(
        brokk_bifrost_go::package_discovery::go_domain_local_path_directives(
            go.inner.project().root(),
            directory,
            work,
            &inputs,
        ),
    )
}

// The packages of every selected domain that a provider read may name. Every
// provider member of every domain replays against the same inventory, so a
// request builds it once per snapshot and profile.
fn selected_provider_inventory(
    go: &GoAnalyzer,
    snapshot: &brokk_bifrost_analysis::analyzer::store::WorkspaceSnapshotId,
    base: &[u8; 32],
) -> Option<std::sync::Arc<ProviderInventory>> {
    let memo = go.inner.active_query_request_memo::<GoMembershipMemo>();
    let key = (snapshot.clone(), *base);
    if let Some(memo) = &memo
        && let Some(inventory) = memo
            .inventories
            .lock()
            .expect("Go provider inventory memo poisoned")
            .get(&key)
    {
        return Some(std::sync::Arc::clone(inventory));
    }
    let packages = match go
        .inner
        .analyzer_store()
        .go_selected_provider_packages(snapshot, base)
    {
        Ok(packages) => packages,
        Err(error) => {
            go.inner.record_store_error(error);
            return None;
        }
    };
    let inventory = std::sync::Arc::new(ProviderInventory::new(packages));
    if let Some(memo) = &memo {
        memo.inventory_builds
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        memo.inventories
            .lock()
            .expect("Go provider inventory memo poisoned")
            .insert(key, std::sync::Arc::clone(&inventory));
    }
    Some(inventory)
}

// Whether every local path the domain's selected configuration names still
// stays in the checkout. A membership recorded before a link replaced a
// replacement directory names no provider read of that directory, so replay
// checks the directives again: a directive that is refused or cannot be read
// is no answer, and the capture that follows records the refusal.
fn domain_local_paths_hold(
    go: &GoAnalyzer,
    snapshot: &brokk_bifrost_analysis::analyzer::store::WorkspaceSnapshotId,
    base: &[u8; 32],
    directory: &str,
    work: &str,
) -> bool {
    let Some(directives) = domain_local_path_directives(go, snapshot, directory, work) else {
        return false;
    };
    // A configuration that cannot be parsed is not an answer about its paths;
    // its capture already reads as unverifiable.
    let Ok(directives) = directives else {
        return true;
    };
    let access = provider_access(go, base);
    directives.iter().all(|directive| {
        let held = if go.inner.project().host_external_context().is_some() {
            super::provider_reads::check_local_path_directive_in_project(
                go.inner.project(),
                directive,
            )
        } else {
            access.check_local_path_directive(directive)
        };
        if let Err(error) = &held {
            brokk_bifrost_core::profiling::note_with(|| {
                format!(
                    "go.local_path_replay_missed domain={directory:?} work={work:?} \
                     directive={directive:?} error={error:?}"
                )
            });
        }
        held.is_ok()
    })
}

// The recorded provider names of `member`, read again under the current
// selected inventory and the profile's host roots. `None` for every refusal and
// every unreadable input: a replay cannot report either, and a miss makes the
// consumer capture afresh, which does.
fn replayed_provider_answer(
    go: &GoAnalyzer,
    member: &str,
    names: &[Box<str>],
) -> Option<StableDigest> {
    let base = (*go.profile_read())?;
    let snapshots =
        brokk_bifrost_analysis::analyzer::IAnalyzer::request_workspace_snapshots_for_reads(
            &go.inner,
        )?;
    let inventory = selected_provider_inventory(go, snapshots.get("go")?, &base)?;
    let answer: ProviderAnswer = match member {
        PROVIDER_STATE_MEMBER => provider_module_trees_answer,
        PROVIDER_STANDARD_MEMBER => provider_standard_directories_answer,
        PROVIDER_ROOTS_MEMBER => provider_roots_answer,
        _ => unreachable!("the caller admits only provider members: {member:?}"),
    };
    match answer(&provider_access(go, &base), &inventory, names) {
        Ok(answer) => Some(answer),
        Err(error) => {
            brokk_bifrost_core::profiling::note_with(|| {
                format!(
                    "go.provider_replay_missed member={member:?} names={names:?} error={error:?}"
                )
            });
            None
        }
    }
}

pub(super) fn answer(
    analyzer: &dyn IAnalyzer,
    family: WorkspaceFactFamily,
    language: Language,
    subject: &FactSubject,
) -> Option<StableDigest> {
    if language != Language::Go {
        return None;
    }
    let go = brokk_bifrost_analysis::analyzer::resolve_analyzer::<GoAnalyzer>(analyzer)?;
    match (family, subject) {
        (WorkspaceFactFamily::GoWorkspaceIndexes, FactSubject::Named { name }) => go
            .workspace_indexes(subject.clone())
            .ok()
            .map(|indexes| StableDigest::from_array(indexes.hierarchy.read_answer(name))),
        (WorkspaceFactFamily::GoWorkspaceIndexes, FactSubject::Whole) => go
            .workspace_indexes(FactSubject::Whole)
            .ok()
            .map(|indexes| StableDigest::from_array(indexes.usage_answer)),
        (WorkspaceFactFamily::GoWorkspacePaths, FactSubject::Whole) => Some(
            StableDigest::from_array(go.workspace_path_index().read_answer()),
        ),
        (WorkspaceFactFamily::GoWorkspacePaths, FactSubject::Named { name })
            if name.as_ref() == LISTING_ABSENCE_FACT_NAME =>
        {
            let cancellation = go.inner.active_query_cancellation().unwrap_or_default();
            go.listing_absence_fact_state(&cancellation)
                .ok()
                .flatten()
                .map(listing_absence_fact_answer)
        }
        (WorkspaceFactFamily::GoWorkspacePaths, FactSubject::Named { name })
            if name.starts_with(BOUNDED_IMPORT_ABSENCE_FACT_PREFIX) =>
        {
            let cancellation = go.inner.active_query_cancellation().unwrap_or_default();
            go.bounded_import_absence_safe(
                &name[BOUNDED_IMPORT_ABSENCE_FACT_PREFIX.len()..],
                &cancellation,
            )
            .ok()
            .flatten()
            .map(listing_absence_answer)
        }
        (WorkspaceFactFamily::GoWorkspacePaths, FactSubject::Named { name })
            if name.starts_with(BOUNDED_DIR_ABSENCE_FACT_PREFIX) =>
        {
            let cancellation = go.inner.active_query_cancellation().unwrap_or_default();
            go.bounded_dir_absence_safe(
                &name[BOUNDED_DIR_ABSENCE_FACT_PREFIX.len()..],
                &cancellation,
            )
            .ok()
            .flatten()
            .map(listing_absence_answer)
        }
        (WorkspaceFactFamily::GoImportFacts, FactSubject::Whole) => {
            go.try_import_facts().map(|facts| facts.answer)
        }
        (WorkspaceFactFamily::GoReverseImports, FactSubject::Whole) => {
            go.reverse_import_index().answer
        }
        (WorkspaceFactFamily::GoBuildSelection, FactSubject::Named { name })
            if name.as_ref() == "profile" =>
        {
            Some(profile_answer(*go.profile_read()))
        }
        (WorkspaceFactFamily::GoBuildSelection, FactSubject::Named { name })
            if name.as_ref() == "error" =>
        {
            selection_error_answer(&go.selection_error_read())
        }
        // Membership is recomputed by the functions that recorded it.
        (WorkspaceFactFamily::GoBuildSelection, FactSubject::Named { name })
            if name.as_ref() == "domains" =>
        {
            let base = (*go.profile_read())?;
            let snapshots =
                brokk_bifrost_analysis::analyzer::IAnalyzer::request_workspace_snapshots_for_reads(
                    &go.inner,
                )?;
            let domains = selected_domain_keys(go, snapshots.get("go")?, &base)?;
            Some(domain_set_answer(&domains))
        }
        // The state of the directories and module roots a recorded membership
        // read outside the checkout, read again in this analyzer's environment.
        // A recorded name has no authority of its own: it is checked against the
        // current inventory and host profile before anything is opened, and a
        // name that fails is no answer, so the read misses and the capture
        // that follows reports the refusal.
        (WorkspaceFactFamily::GoBuildSelection, FactSubject::NameGroupMember { names, member })
            if matches!(
                member.as_ref(),
                PROVIDER_STATE_MEMBER | PROVIDER_STANDARD_MEMBER | PROVIDER_ROOTS_MEMBER
            ) =>
        {
            replayed_provider_answer(go, member, names)
        }
        (WorkspaceFactFamily::GoBuildSelection, FactSubject::Named { name })
            if name.as_ref() == UNVERIFIABLE_PROVIDERS =>
        {
            Some(unverifiable_providers_answer())
        }
        (WorkspaceFactFamily::GoBuildSelection, FactSubject::NamedMember { owner, member }) => {
            let base = (*go.profile_read())?;
            let snapshots =
                brokk_bifrost_analysis::analyzer::IAnalyzer::request_workspace_snapshots_for_reads(
                    &go.inner,
                )?;
            let snapshot = snapshots.get("go")?;
            if !domain_local_paths_hold(go, snapshot, &base, owner, member) {
                return None;
            }
            selected_domain_membership_answer(go, snapshot, &base, owner, member)
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::inline_project::InlineTestProject;
    #[cfg(target_os = "linux")]
    use crate::test_support::OTHER_TOOLCHAIN_GO_ENV_SCRIPT;
    use brokk_bifrost_analysis::analyzer::{
        LookupKind, LookupQuestion, ReadKey, capture_query_reads,
    };
    use brokk_bifrost_core::analyzer::capabilities::ImportAnalysisProvider;
    use brokk_bifrost_core::analyzer::code_unit_index::CodeUnitIndex;
    use brokk_bifrost_test_macros::hardwon;

    #[test]
    #[hardwon("#10984: attributed Go completion must refuse reuse without omitting its base gap")]
    fn attributed_gap_projection_refuses_cache_and_replays_receipt() {
        use brokk_bifrost_analysis::analyzer::common::{
            QueryCacheCell, capture_query_cache_build, replayable_query_cache_cell,
        };
        use brokk_bifrost_analysis::analyzer::i_analyzer::QueryLookupProvenance;
        use brokk_bifrost_analysis::analyzer::{
            AnalyzerQueryScope, ProjectFile, QueryReadIncomplete,
        };
        use brokk_bifrost_go::packages::{GoReadGap, GoReadGapKind, GoWorkspacePathIndex};

        let project = fixture("");
        let workspace = project.workspace_analyzer(Default::default());
        let go =
            brokk_bifrost_analysis::analyzer::resolve_analyzer::<GoAnalyzer>(workspace.analyzer())
                .unwrap();
        let gap = QueryReadIncomplete::SemanticEvidenceGap("missing external type".into())
            .attributed(QueryLookupProvenance {
                file: ProjectFile::new(go.project().root(), "Lookup.java"),
                byte_span: 12..19,
                name: "Missing".into(),
                tier: "same-package",
            });
        let digest = |gaps: Vec<GoReadGap>| {
            GoWorkspacePathIndex::build(
                go.project(),
                |file| go.package_clause_of(file),
                &Default::default(),
                || gaps,
            )
            .read_answer()
        };
        let cell = QueryCacheCell::new();
        let (completion, receipt) = {
            let leader = AnalyzerQueryScope::capturing_read_incompleteness(go);
            let (completion, receipt) = capture_query_cache_build(go, || {
                replayable_query_cache_cell(go, &cell, || {
                    let captured = AnalyzerQueryScope::capturing_read_incompleteness(go);
                    // Inject a typed read failure in the same nested capture used
                    // by both production projections, before their answer hashing.
                    go.record_query_incomplete(gap.clone());
                    stable_completion(go, captured.captured_read_incompleteness())
                })
            });
            assert_eq!(
                leader.captured_read_incompleteness().as_slice(),
                std::slice::from_ref(&gap),
            );
            assert!(!receipt.is_complete());
            (completion, receipt)
        };
        assert!(
            cell.get().is_none(),
            "unsupported projection must not be retained"
        );
        assert_eq!(
            completion,
            [GoReadGap {
                kind: GoReadGapKind::SemanticEvidenceGap,
                detail: "missing external type".into(),
            }]
        );
        assert_ne!(digest(completion.clone()), digest(Vec::new()));
        assert_eq!(
            digest(completion.clone()),
            digest(stable_completion(
                go,
                vec![QueryReadIncomplete::SemanticEvidenceGap(
                    "missing external type".into()
                ),]
            ))
        );
        // Exercise the typed receipt replay used by failed-wave followers,
        // without depending on scheduler timing to enter the same wave.
        let ((), follower_reads) = capture_query_reads(go, || {
            let follower = AnalyzerQueryScope::capturing_read_incompleteness(go);
            assert!(follower.captured_read_incompleteness().is_empty());
            receipt.replay();
            assert_eq!(follower.captured_read_incompleteness(), [gap]);
        });
        assert!(follower_reads.reuse_refused());

        // Plain supported gaps still produce a reusable cache entry.
        let plain_cell = QueryCacheCell::new();
        let (_, reads) = capture_query_reads(go, || {
            replayable_query_cache_cell(go, &plain_cell, || {
                go.record_query_incomplete(QueryReadIncomplete::SemanticEvidenceGap(
                    "plain".into(),
                ));
                stable_completion(
                    go,
                    vec![QueryReadIncomplete::SemanticEvidenceGap("plain".into())],
                )
            })
        });
        assert!(plain_cell.get().is_some());
        assert!(!reads.reuse_refused());
    }

    fn fixture(other: &str) -> crate::inline_project::BuiltInlineTestProject {
        InlineTestProject::with_language(Language::Go)
            .with_git()
            .file("go.mod", "module example.com/repro\n\ngo 1.23\n")
            .file(
                "target.go",
                "package repro\ntype Target struct {}\nfunc (Target) Ping() {}\n",
            )
            .file("other.go", other)
            .build()
    }

    /// The selection reads an evaluation over `workspace` records when it asks
    /// for the Go build profile.
    fn recorded_selection_reads(
        workspace: &brokk_bifrost_analysis::analyzer::WorkspaceAnalyzer,
    ) -> Vec<ReadKey> {
        use brokk_bifrost_analysis::analyzer::read_ledger::EvaluationSelectionReads;
        use brokk_bifrost_core::analyzer::carried_context::EvaluationExecution;
        let go =
            brokk_bifrost_analysis::analyzer::resolve_analyzer::<GoAnalyzer>(workspace.analyzer())
                .unwrap();
        let evaluation = std::sync::Arc::new(EvaluationExecution::default());
        let _installed = evaluation.install();
        let _scope = brokk_bifrost_analysis::analyzer::AnalyzerQueryScope::new(go);
        assert!(go.native_context_base_profile().is_some());
        evaluation
            .selection_reads::<EvaluationSelectionReads>()
            .keys()
    }

    #[test]
    #[hardwon("#11482: aggregate evaluation omitted discovered Go membership")]
    fn go_evaluation_collects_build_membership() {
        use brokk_bifrost_analysis::analyzer::read_ledger::EvaluationSelectionReads;
        use brokk_bifrost_core::analyzer::carried_context::EvaluationExecution;
        let project = fixture("package repro\n");
        let workspace = project.workspace_analyzer(Default::default());
        let go =
            brokk_bifrost_analysis::analyzer::resolve_analyzer::<GoAnalyzer>(workspace.analyzer())
                .unwrap();
        let evaluation = std::sync::Arc::new(EvaluationExecution::default());
        let _installed = evaluation.install();
        let _scope = brokk_bifrost_analysis::analyzer::AnalyzerQueryScope::new(go);
        assert!(go.native_context_base_profile().is_some());
        let scans = go.membership_scan_count_for_test();
        assert!(scans > 0);
        for _ in 0..3 {
            assert!(go.native_context_base_profile().is_some());
        }
        assert_eq!(go.membership_scan_count_for_test(), scans);
        let reads = evaluation
            .selection_reads::<EvaluationSelectionReads>()
            .keys();
        assert!(
            reads.iter().any(|key| matches!(
                key,
                ReadKey::Lookup {
                    question: LookupQuestion::WorkspaceFact {
                        family: WorkspaceFactFamily::GoBuildSelection,
                        subject: FactSubject::NamedMember { .. },
                        ..
                    },
                    ..
                }
            )),
            "{reads:?}"
        );
    }

    #[test]
    #[hardwon("#11482: equal Go profiles concealed changed discovered membership")]
    fn go_membership_answer_changes_with_same_profile() {
        let project = fixture("package repro\n");
        let before_workspace = project.workspace_analyzer(Default::default());
        let before = brokk_bifrost_analysis::analyzer::resolve_analyzer::<GoAnalyzer>(
            before_workspace.analyzer(),
        )
        .unwrap();
        let base = before.native_context_base_profile().unwrap();
        let snapshots = before.inner.selected_workspace_snapshots();
        let snapshot = &snapshots["go"];
        let domains = before
            .inner
            .analyzer_store()
            .go_selected_domain_keys(snapshot, &base)
            .unwrap();
        let (directory, work) = &domains[0];
        let first =
            selected_domain_membership_answer(before, snapshot, &base, directory, work).unwrap();
        project.file("added.go").write("package repro\n").unwrap();
        let after_workspace = project.workspace_analyzer(Default::default());
        let after = brokk_bifrost_analysis::analyzer::resolve_analyzer::<GoAnalyzer>(
            after_workspace.analyzer(),
        )
        .unwrap();
        assert_eq!(after.native_context_base_profile(), Some(base));
        let snapshots = after.inner.selected_workspace_snapshots();
        assert_ne!(
            Some(first),
            selected_domain_membership_answer(after, &snapshots["go"], &base, directory, work)
        );
        let mut added_domains = domains.clone();
        added_domains.push(("new-domain".into(), "".into()));
        added_domains.sort();
        assert_ne!(
            domain_set_answer(&domains),
            domain_set_answer(&added_domains)
        );
    }

    #[test]
    #[hardwon("#11482: membership certificate ignored package completeness and provider state")]
    fn go_membership_answer_changes_with_package_state_under_same_names() {
        let project = fixture("package repro\n");
        let workspace = project.workspace_analyzer(Default::default());
        let go =
            brokk_bifrost_analysis::analyzer::resolve_analyzer::<GoAnalyzer>(workspace.analyzer())
                .unwrap();
        let base = go.native_context_base_profile().unwrap();
        let snapshots = go.inner.selected_workspace_snapshots();
        let snapshot = &snapshots["go"];
        let domains = go
            .inner
            .analyzer_store()
            .go_selected_domain_keys(snapshot, &base)
            .unwrap();
        let (directory, work) = &domains[0];
        let answer = || {
            selected_domain_membership_answer(go, snapshot, &base, directory, work)
                .expect("membership answers")
        };
        // Package and file names stay; each step changes discovery state that a
        // dependency leaving the module cache would change, and must move the answer.
        let mut previous = answer();
        for change in [
            "UPDATE go_package_instances SET complete=1-complete",
            "UPDATE go_package_instances SET gaps=jsonb(json_insert(json(gaps),'$[#]',json('{\"code\":\"gone\"}')))",
            "UPDATE go_package_instances SET provider_module_version=coalesce(provider_module_version,'')||'v9'",
            "UPDATE go_context_publications SET complete=1-complete",
        ] {
            brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
                go.inner.analyzer_store().as_ref(),
            )
            .conn
            .execute(move |conn| {
                assert!(conn.execute(change, []).unwrap() > 0, "{change}");
            });
            let next = answer();
            assert_ne!(previous, next, "{change}");
            previous = next;
        }
    }

    #[test]
    #[hardwon("#11482: aggregate replay never checked the Go selection reads it consumed")]
    fn go_selection_reads_replay_by_recomputing_each_answer() {
        use brokk_bifrost_analysis::analyzer::read_verification::{
            BaseView, ChangedFacts, LookupMemo, LookupReplayLimits, NoSummaryAnswers,
            verify_selection_reads,
        };
        use brokk_bifrost_analysis::analyzer::reuse_verdict::SelectionEvidence;
        let project = fixture("package repro\n");
        let workspace = project.workspace_analyzer(Default::default());
        let reads = recorded_selection_reads(&workspace);
        let changed = ChangedFacts::between(&workspace, &workspace);
        let verify = |keys: &[ReadKey], view| {
            let reads = keys
                .iter()
                .cloned()
                .map(brokk_bifrost_analysis::analyzer::read_ledger::SelectionRead::keyed)
                .collect::<Vec<_>>();
            verify_selection_reads(
                &workspace,
                &changed,
                &reads,
                view,
                false,
                LookupReplayLimits::default(),
                &NoSummaryAnswers,
                &mut LookupMemo::new(),
            )
        };
        let moved = |key: &ReadKey| match key {
            ReadKey::Lookup { kind, question, .. } => ReadKey::Lookup {
                kind: *kind,
                question: question.clone(),
                digest: StableDigest::from_array([9; 32]),
            },
            other => panic!("selection reads are lookups: {other:?}"),
        };
        let named = |key: &ReadKey, wanted: &str| {
            matches!(key, ReadKey::Lookup { question: LookupQuestion::WorkspaceFact {
                subject: FactSubject::Named { name }, ..
            }, .. } if name.as_ref() == wanted)
        };
        let profile = reads
            .iter()
            .filter(|key| named(key, "profile"))
            .cloned()
            .collect::<Vec<_>>();
        assert_eq!(profile.len(), 1, "{reads:?}");
        assert!(reads.iter().any(|key| named(key, "domains")), "{reads:?}");
        // The head is the base: every recorded answer is recomputed, including
        // the discovered membership, and holds.
        assert_eq!(
            verify(&reads, BaseView::HeadIsBase),
            SelectionEvidence::Complete
        );
        // A head that may differ can speak only for the answer that tree
        // content cannot change. The profile is environment and configuration.
        assert_eq!(
            verify(&reads, BaseView::HeadMayDiffer),
            SelectionEvidence::Incomplete
        );
        assert_eq!(
            verify(&profile, BaseView::HeadMayDiffer),
            SelectionEvidence::Complete
        );
        // A changed environment changes the recorded profile answer.
        assert_eq!(
            verify(&[moved(&profile[0])], BaseView::HeadMayDiffer),
            SelectionEvidence::Incomplete
        );
        // An equal profile does not vouch for the membership it selected.
        for key in reads.iter().filter(|key| !named(key, "profile")) {
            let mut membership = reads.clone();
            membership.retain(|read| read != key);
            membership.push(moved(key));
            assert_eq!(
                verify(&membership, BaseView::HeadIsBase),
                SelectionEvidence::Incomplete,
                "{key:?}"
            );
        }
    }

    fn go_is_installed() -> bool {
        std::process::Command::new("go")
            .arg("version")
            .output()
            .is_ok()
    }

    /// Whether the recorded `reads` still hold on `head`, for a base row produced
    /// over an export of the key's tree and a head that may differ from it.
    fn export_base_holds(
        head: &brokk_bifrost_analysis::analyzer::WorkspaceAnalyzer,
        base: &brokk_bifrost_analysis::analyzer::WorkspaceAnalyzer,
        reads: &[ReadKey],
    ) -> bool {
        use brokk_bifrost_analysis::analyzer::read_verification::{
            BaseView, ChangedFacts, LookupMemo, LookupReplayLimits, NoSummaryAnswers,
            verify_selection_reads,
        };
        use brokk_bifrost_analysis::analyzer::reuse_verdict::SelectionEvidence;
        let reads = reads
            .iter()
            .cloned()
            .map(brokk_bifrost_analysis::analyzer::read_ledger::SelectionRead::keyed)
            .collect::<Vec<_>>();
        verify_selection_reads(
            head,
            &ChangedFacts::between(base, head),
            &reads,
            BaseView::HeadMayDiffer,
            true,
            LookupReplayLimits::default(),
            &NoSummaryAnswers,
            &mut LookupMemo::new(),
        ) == SelectionEvidence::Complete
    }

    fn provider_directories(reads: &[ReadKey]) -> Vec<Box<str>> {
        provider_names(reads, PROVIDER_STATE_MEMBER)
    }

    fn provider_names(reads: &[ReadKey], wanted: &str) -> Vec<Box<str>> {
        reads
            .iter()
            .filter_map(|key| match key {
                ReadKey::Lookup {
                    question:
                        LookupQuestion::WorkspaceFact {
                            subject: FactSubject::NameGroupMember { names, member },
                            ..
                        },
                    ..
                } if member.as_ref() == wanted => Some(names.clone()),
                _ => None,
            })
            .flatten()
            .collect()
    }

    /// Go membership and domains are a function of the exported tree and the
    /// profile, and the directories `go list` read outside the checkout are
    /// verified against the head's environment (#11607).
    #[test]
    #[hardwon(
        "#11607: Go domains and membership replayed only against the base tree, so every edited head evaluated its base again"
    )]
    fn an_export_base_replays_over_an_edited_head_while_the_environment_holds() {
        if !go_is_installed() {
            return;
        }
        let build = |other: &str| {
            InlineTestProject::with_language(Language::Go)
                .with_git()
                .file("go.mod", "module example.com/repro\n\ngo 1.23\n")
                .file(
                    "target.go",
                    "package repro\nimport \"fmt\"\nfunc Target() { fmt.Println() }\n",
                )
                .file("other.go", other)
                .build()
        };
        let base_project = build("package repro\n");
        let head_project = build("package repro\nfunc Edited() {}\n");
        let base = base_project.workspace_analyzer(Default::default());
        let head = head_project.workspace_analyzer(Default::default());
        let reads = recorded_selection_reads(&base);
        assert!(
            provider_names(&reads, PROVIDER_STANDARD_MEMBER)
                .iter()
                .any(|directory| {
                    std::path::Path::new(directory.as_ref())
                        .file_name()
                        .is_some_and(|name| name == "fmt")
                }),
            "the standard-library packages go list read are recorded: {reads:?}"
        );
        assert!(export_base_holds(&head, &base, &reads));

        // A toolchain that reports another default for a key outside the old
        // profile is a different environment.
        #[cfg(target_os = "linux")]
        {
            use std::os::unix::fs::PermissionsExt;
            let scripts = tempfile::tempdir().unwrap();
            let wrapper = scripts.path().join("go-other-default");
            std::fs::write(
                &wrapper,
                format!("#!/bin/sh\n{OTHER_TOOLCHAIN_GO_ENV_SCRIPT}\n"),
            )
            .unwrap();
            std::fs::set_permissions(&wrapper, std::fs::Permissions::from_mode(0o755)).unwrap();
            let mut config = brokk_bifrost_core::analyzer::config::AnalyzerConfig::default();
            config.go.dependency_discovery.go_executable = Some(wrapper);
            let other_toolchain = head_project.workspace_analyzer(config);
            assert!(!export_base_holds(&other_toolchain, &base, &reads));
        }
    }

    /// What one capture of the Go build membership reports: the provider
    /// refusals among its incompleteness, and whether it refused reuse.
    fn membership_capture(go: &GoAnalyzer) -> (Vec<String>, bool) {
        use brokk_bifrost_analysis::analyzer::{AnalyzerQueryScope, QueryReadIncomplete};
        let (incomplete, reads) = capture_query_reads(go, || {
            let capture = AnalyzerQueryScope::capturing_read_incompleteness(go);
            assert!(go.native_context_base_profile().is_some());
            capture.captured_read_incompleteness()
        });
        let refusals = incomplete
            .iter()
            .filter_map(|reason| match reason {
                QueryReadIncomplete::SemanticEvidenceGap(detail)
                    if detail.starts_with("go provider read refused") =>
                {
                    Some(detail.to_string())
                }
                _ => None,
            })
            .collect();
        (refusals, reads.reuse_refused())
    }

    /// A named FIFO that blocks any open for reading that waits for a writer.
    #[cfg(unix)]
    fn make_fifo(path: &std::path::Path) {
        let status = std::process::Command::new("mkfifo")
            .arg(path)
            .status()
            .unwrap();
        assert!(status.success(), "mkfifo {path:?}");
    }

    /// A directory outside every project that holds a module, with a FIFO
    /// where `go.sum` would be: the go command never reads a replacement's
    /// `go.sum`, so only an open by Bifrost could stall on it.
    fn outside_module() -> tempfile::TempDir {
        let outside = tempfile::tempdir().unwrap();
        std::fs::write(
            outside.path().join("go.mod"),
            "module example.com/dep\n\ngo 1.23\n",
        )
        .unwrap();
        std::fs::write(
            outside.path().join("dep.go"),
            "package dep\nfunc Run() {}\n",
        )
        .unwrap();
        #[cfg(unix)]
        make_fifo(&outside.path().join("go.sum"));
        outside
    }

    /// A project whose root `go.mod` replaces `example.com/dep` with `target`,
    /// importing it (`imported`) or only `fmt`.
    fn project_replacing(
        target: &str,
        imported: bool,
    ) -> crate::inline_project::BuiltInlineTestProject {
        let (import, call) = if imported {
            ("example.com/dep", "dep.Run()")
        } else {
            ("fmt", "fmt.Println()")
        };
        InlineTestProject::with_language(Language::Go)
            .with_git()
            .file(
                "go.mod",
                format!(
                    "module example.com/repro\n\ngo 1.23\n\nrequire example.com/dep v0.0.0\n\nreplace example.com/dep => {target}\n"
                ),
            )
            .file(
                "main.go",
                format!("package repro\nimport \"{import}\"\nfunc Main() {{ {call} }}\n"),
            )
            .build()
    }

    /// A local `replace` is the repository's choice, so one that names a
    /// directory outside the checkout is refused whether or not a package is
    /// imported from it, and however the path is spelled. The refusal is
    /// typed, it refuses reuse, and the capture opens nothing outside: the
    /// outside directory's `go.sum` is a FIFO that stalls any open waiting for
    /// a writer. The positive invalidation coverage of provider trees, module
    /// roots, embed targets, nested modules and links is on the authorized
    /// roots in `provider_reads`.
    #[test]
    #[hardwon(
        "#15530: a local replace outside the checkout was read, certified and reused as a provider root"
    )]
    fn a_local_replacement_outside_the_checkout_is_refused_and_never_certified() {
        if !go_is_installed() {
            return;
        }
        let outside = outside_module();
        let absolute = outside.path().to_string_lossy().into_owned();
        // Enough parents to leave any checkout; the target need not exist.
        let relative = format!("{}outside", "../".repeat(24));
        for target in [absolute.as_str(), relative.as_str()] {
            for imported in [true, false] {
                let project = project_replacing(target, imported);
                let workspace = project.workspace_analyzer(Default::default());
                let go = brokk_bifrost_analysis::analyzer::resolve_analyzer::<GoAnalyzer>(
                    workspace.analyzer(),
                )
                .unwrap();
                let (refusals, refused) = membership_capture(go);
                assert!(
                    refused,
                    "{target} imported={imported}: reuse must be refused"
                );
                assert!(
                    refusals.iter().any(|detail| {
                        detail.contains("names a directory outside the checkout")
                            && detail.contains("go.mod")
                    }),
                    "{target} imported={imported}: {refusals:?}"
                );
                let reads = recorded_selection_reads(&workspace);
                assert!(
                    provider_directories(&reads).is_empty()
                        && provider_names(&reads, PROVIDER_ROOTS_MEMBER).is_empty(),
                    "no outside directory or root is recorded: {reads:?}"
                );
            }
        }
    }

    /// A module in `app` replacing `../submod` names a directory the checkout
    /// contains, so it works, imported or not; the same spelling from the
    /// checkout root names a sibling checkout.
    #[test]
    #[hardwon(
        "#15530: a replace spelled relative to a module below the checkout root was classified from the wrong base"
    )]
    fn a_replacement_in_a_sibling_directory_of_the_checkout_is_not_refused() {
        if !go_is_installed() {
            return;
        }
        for imported in [true, false] {
            let (import, call) = if imported {
                ("example.com/sub", "sub.Run()")
            } else {
                ("fmt", "fmt.Println()")
            };
            let project = InlineTestProject::with_language(Language::Go)
                .with_git()
                .file(
                    "app/go.mod",
                    "module example.com/app\n\ngo 1.23\n\nrequire example.com/sub v0.0.0\n\nreplace example.com/sub => ../submod\n",
                )
                .file(
                    "app/main.go",
                    format!("package app\nimport \"{import}\"\nfunc Main() {{ {call} }}\n"),
                )
                .file("submod/go.mod", "module example.com/sub\n\ngo 1.23\n")
                .file("submod/sub.go", "package sub\nfunc Run() {}\n")
                .build();
            let workspace = project.workspace_analyzer(Default::default());
            let go = brokk_bifrost_analysis::analyzer::resolve_analyzer::<GoAnalyzer>(
                workspace.analyzer(),
            )
            .unwrap();
            let (refusals, refused) = membership_capture(go);
            assert!(
                refusals.is_empty() && !refused,
                "imported={imported}: {refusals:?} refused={refused}"
            );
            let reads = recorded_selection_reads(&workspace);
            assert!(
                export_base_holds(&workspace, &workspace, &reads),
                "imported={imported}: {reads:?}"
            );
        }
        // From the checkout root, `../submod` is a sibling of the checkout.
        let project = project_replacing("../submod", true);
        let workspace = project.workspace_analyzer(Default::default());
        let go =
            brokk_bifrost_analysis::analyzer::resolve_analyzer::<GoAnalyzer>(workspace.analyzer())
                .unwrap();
        let (refusals, refused) = membership_capture(go);
        assert!(refused && !refusals.is_empty(), "{refusals:?}");
    }

    /// A membership recorded while an unused replacement directory lay inside
    /// the checkout names no provider read of it. When that directory later
    /// becomes a link out of the checkout, with go.mod and every stored row
    /// unchanged, replay must miss, and a fresh capture reports the refusal.
    #[cfg(unix)]
    #[test]
    #[hardwon(
        "#15530: a recorded membership replayed after an unused in-checkout replacement became a link out of the checkout"
    )]
    fn a_replacement_that_becomes_a_link_out_misses_on_replay_and_is_refused_on_capture() {
        if !go_is_installed() {
            return;
        }
        let outside = outside_module();
        let project = InlineTestProject::with_language(Language::Go)
            .with_git()
            .file(
                "app/go.mod",
                "module example.com/app\n\ngo 1.23\n\nrequire example.com/sub v0.0.0\n\nreplace example.com/sub => ../submod\n",
            )
            .file(
                "app/main.go",
                "package app\nimport \"fmt\"\nfunc Main() { fmt.Println() }\n",
            )
            .file("submod/go.mod", "module example.com/sub\n\ngo 1.23\n")
            .file("submod/sub.go", "package sub\n")
            .build();
        let workspace = project.workspace_analyzer(Default::default());
        let go =
            brokk_bifrost_analysis::analyzer::resolve_analyzer::<GoAnalyzer>(workspace.analyzer())
                .unwrap();
        assert_eq!(membership_capture(go), (Vec::new(), false));
        // Replay runs inside a request scope over the head's snapshots. The
        // tree-pinned rows say nothing of what lies at `submod` on disk.
        let evaluation = std::sync::Arc::new(
            brokk_bifrost_core::analyzer::carried_context::EvaluationExecution::default(),
        );
        let _installed = evaluation.install();
        let _scope = brokk_bifrost_analysis::analyzer::AnalyzerQueryScope::new(go);
        let replay = || {
            answer(
                go,
                WorkspaceFactFamily::GoBuildSelection,
                Language::Go,
                &FactSubject::NamedMember {
                    owner: "app".into(),
                    member: "".into(),
                },
            )
        };
        assert!(replay().is_some(), "control: the clean membership replays");

        let submod = go.project().root().join("submod");
        std::fs::remove_dir_all(&submod).unwrap();
        std::os::unix::fs::symlink(outside.path(), &submod).unwrap();
        assert_eq!(replay(), None, "the old receipt must miss");
        let (refusals, refused) = membership_capture(go);
        assert!(refused, "{refusals:?}");
        assert!(
            refusals
                .iter()
                .any(|detail| detail.contains("submod") || detail.contains("resolves outside")),
            "{refusals:?}"
        );
    }

    /// Replaying the provider member reads of a request builds the selected
    /// inventory once per snapshot and profile.
    #[test]
    fn provider_replays_of_a_request_share_one_selected_inventory() {
        use brokk_bifrost_analysis::analyzer::AnalyzerQueryScope;
        if !go_is_installed() {
            return;
        }
        let project = InlineTestProject::with_language(Language::Go)
            .with_git()
            .file("go.mod", "module example.com/repro\n\ngo 1.23\n")
            .file(
                "main.go",
                "package repro\nimport \"fmt\"\nfunc Main() { fmt.Println() }\n",
            )
            .build();
        let workspace = project.workspace_analyzer(Default::default());
        let reads = recorded_selection_reads(&workspace);
        let go =
            brokk_bifrost_analysis::analyzer::resolve_analyzer::<GoAnalyzer>(workspace.analyzer())
                .unwrap();
        let evaluation = std::sync::Arc::new(
            brokk_bifrost_core::analyzer::carried_context::EvaluationExecution::default(),
        );
        let _installed = evaluation.install();
        let _scope = AnalyzerQueryScope::new(go);
        let memo = go
            .inner
            .active_query_request_memo::<GoMembershipMemo>()
            .expect("a request memo");
        let builds = || {
            memo.inventory_builds
                .load(std::sync::atomic::Ordering::Relaxed)
        };
        let before = builds();
        for _ in 0..2 {
            for member in [PROVIDER_STANDARD_MEMBER, PROVIDER_ROOTS_MEMBER] {
                let names = provider_names(&reads, member);
                assert!(
                    answer(
                        go,
                        WorkspaceFactFamily::GoBuildSelection,
                        Language::Go,
                        &FactSubject::name_group_member(names, member.into()),
                    )
                    .is_some(),
                    "{member}"
                );
            }
        }
        assert_eq!(builds(), before + 1, "four replays share one inventory");
        // Another profile is another inventory.
        let snapshots = go.inner.selected_workspace_snapshots();
        let snapshot = &snapshots["go"];
        selected_provider_inventory(go, snapshot, &[9; 32]).unwrap();
        selected_provider_inventory(go, snapshot, &[9; 32]).unwrap();
        assert_eq!(builds(), before + 2);
    }

    /// Every domain's capture and replay needs the selected configuration
    /// files, and only those: a request reads them once per snapshot and never
    /// the Go source rows.
    #[test]
    fn the_selected_configuration_is_read_once_per_request_and_holds_no_sources() {
        use brokk_bifrost_analysis::analyzer::AnalyzerQueryScope;
        let project = InlineTestProject::with_language(Language::Go)
            .with_git()
            .file("go.mod", "module example.com/repro\n\ngo 1.23\n")
            .file("go.work", "go 1.23\n\nuse .\n")
            .file("main.go", "package repro\nfunc Main() {}\n")
            .file("sub/other.go", "package sub\n")
            .build();
        let workspace = project.workspace_analyzer(Default::default());
        let go =
            brokk_bifrost_analysis::analyzer::resolve_analyzer::<GoAnalyzer>(workspace.analyzer())
                .unwrap();
        let snapshots = go.inner.selected_workspace_snapshots();
        let snapshot = &snapshots["go"];
        let stored = go
            .inner
            .analyzer_store()
            .go_selected_configuration_inputs(snapshot)
            .unwrap();
        let paths = stored
            .iter()
            .map(|(path, _)| path.to_string_lossy().into_owned())
            .collect::<Vec<_>>();
        assert_eq!(paths, ["go.mod", "go.work"], "{paths:?}");
        assert!(stored.iter().all(|(_, source)| !source.is_empty()));

        let evaluation = std::sync::Arc::new(
            brokk_bifrost_core::analyzer::carried_context::EvaluationExecution::default(),
        );
        let _installed = evaluation.install();
        let _scope = AnalyzerQueryScope::new(go);
        let memo = go
            .inner
            .active_query_request_memo::<GoMembershipMemo>()
            .expect("a request memo");
        let builds = || {
            memo.configuration_builds
                .load(std::sync::atomic::Ordering::Relaxed)
        };
        let before = builds();
        for (directory, work) in [("", ""), ("", "go.work"), ("", "go.work")] {
            domain_local_path_directives(go, snapshot, directory, work)
                .unwrap()
                .ok();
        }
        assert_eq!(builds(), before + 1, "three domains share one read");
        assert_eq!(
            *selected_configuration_inputs(go, snapshot).unwrap(),
            stored
        );
        assert_eq!(builds(), before + 1);
    }

    /// A go.work names its members, and cmd/go reads every one of them, so a
    /// `use` or `replace` beyond the checkout is refused for a go.work domain
    /// as for any other. Without the refusal the domain's constant
    /// "unverifiable" read would let the same tree reuse its result.
    #[test]
    #[hardwon(
        "#15530: a go.work use or replace outside the checkout was not refused, only marked unverifiable"
    )]
    fn a_go_work_naming_a_directory_outside_the_checkout_is_refused() {
        if !go_is_installed() {
            return;
        }
        let relative = format!("{}outside", "../".repeat(24));
        for (go_work, directive) in [
            (format!("go 1.23\n\nuse .\nuse {relative}\n"), "use"),
            (
                format!("go 1.23\n\nuse .\nreplace example.com/dep => {relative}\n"),
                "replace",
            ),
        ] {
            let project = InlineTestProject::with_language(Language::Go)
                .with_git()
                .file("go.mod", "module example.com/repro\n\ngo 1.23\n")
                .file("go.work", go_work)
                .file(
                    "main.go",
                    "package repro\nimport \"fmt\"\nfunc Main() { fmt.Println() }\n",
                )
                .build();
            let workspace = project.workspace_analyzer(Default::default());
            let go = brokk_bifrost_analysis::analyzer::resolve_analyzer::<GoAnalyzer>(
                workspace.analyzer(),
            )
            .unwrap();
            let (refusals, refused) = membership_capture(go);
            assert!(refused, "{directive}: reuse must be refused");
            assert!(
                refusals.iter().any(|detail| detail.contains(directive)
                    && detail.contains("go.work")
                    && detail.contains("names a directory outside the checkout")),
                "{directive}: {refusals:?}"
            );
        }
    }

    /// A go.work member that is a link inside the checkout to a directory
    /// whose go.mod replaces a module with a directory beyond the checkout.
    /// The selected configuration holds that go.mod under the link's target,
    /// so the `use` member itself must carry the check: capture refuses reuse
    /// and a membership recorded before the link existed misses on replay.
    #[cfg(unix)]
    #[test]
    #[hardwon(
        "#15530: an outside replace in the go.mod of a go.work member reached through a link was never checked"
    )]
    fn a_workspace_member_link_to_an_outside_replace_is_refused_and_misses_on_replay() {
        use brokk_bifrost_analysis::analyzer::AnalyzerQueryScope;
        if !go_is_installed() {
            return;
        }
        let project = InlineTestProject::with_language(Language::Go)
            .with_git()
            .file("go.work", "go 1.23\n\nuse ./a\nuse ./alias\n")
            .file("a/go.mod", "module example.com/a\n\ngo 1.23\n")
            .file("a/a.go", "package a\n")
            .file("alias/.keep", "")
            .file(
                "real_dir/go.mod",
                "module example.com/real\n\ngo 1.23\n\nreplace example.com/ext => ../../outside\n",
            )
            .file("real_dir/real.go", "package real\n")
            .build();
        let workspace = project.workspace_analyzer(Default::default());
        let go =
            brokk_bifrost_analysis::analyzer::resolve_analyzer::<GoAnalyzer>(workspace.analyzer())
                .unwrap();
        let go_work = |detail: &String| detail.contains("go.work \"go.work\"");
        // The linked directory is its own domain, which refuses; the go.work
        // domain is clean while `alias` is an empty directory.
        let (refusals, _) = membership_capture(go);
        assert!(!refusals.iter().any(go_work), "control: {refusals:?}");
        let evaluation = std::sync::Arc::new(
            brokk_bifrost_core::analyzer::carried_context::EvaluationExecution::default(),
        );
        let _installed = evaluation.install();
        let _scope = AnalyzerQueryScope::new(go);
        let replay = || {
            answer(
                go,
                WorkspaceFactFamily::GoBuildSelection,
                Language::Go,
                &FactSubject::NamedMember {
                    owner: "".into(),
                    member: "go.work".into(),
                },
            )
        };
        assert!(replay().is_some(), "control: the clean membership replays");

        let alias = go.project().root().join("alias");
        std::fs::remove_dir_all(&alias).unwrap();
        std::os::unix::fs::symlink("real_dir", &alias).unwrap();
        assert_eq!(replay(), None, "the old receipt must miss");
        let (refusals, refused) = membership_capture(go);
        assert!(refused, "{refusals:?}");
        assert!(
            refusals.iter().any(|detail| go_work(detail)
                && detail.contains("names a directory outside the checkout")),
            "{refusals:?}"
        );
    }

    /// The membership is memoized for a request, and the memo records the
    /// certificate of each domain, not the incompleteness and the refusal of
    /// reuse: every caller of a refused domain reports both, the second one
    /// as much as the one that filled the memo.
    #[test]
    #[hardwon(
        "#15530: a memo hit on a refused provider read reported no gap and left the result reusable"
    )]
    fn a_memo_hit_on_a_refused_domain_still_reports_the_refusal() {
        use brokk_bifrost_analysis::analyzer::AnalyzerQueryScope;
        use brokk_bifrost_core::analyzer::carried_context::EvaluationExecution;
        if !go_is_installed() {
            return;
        }
        let outside = outside_module();
        let project = project_replacing(&outside.path().to_string_lossy(), false);
        let workspace = project.workspace_analyzer(Default::default());
        let go =
            brokk_bifrost_analysis::analyzer::resolve_analyzer::<GoAnalyzer>(workspace.analyzer())
                .unwrap();
        let evaluation = std::sync::Arc::new(EvaluationExecution::default());
        let _installed = evaluation.install();
        let _scope = AnalyzerQueryScope::new(go);
        let scans = go.membership_scan_count_for_test();
        let first = membership_capture(go);
        let filled = go.membership_scan_count_for_test();
        assert!(filled > scans, "the first caller fills the memo");
        let second = membership_capture(go);
        assert_eq!(
            go.membership_scan_count_for_test(),
            filled,
            "the second caller is a memo hit"
        );
        assert!(first.1 && !first.0.is_empty(), "{first:?}");
        assert_eq!(first, second);
    }

    /// A recorded provider name group has no authority of its own. Replay
    /// answers none for a name that the current inventory does not list or no
    /// authority contains, without opening it, so the read misses and the
    /// capture that follows reports the refusal. The directory named here
    /// holds FIFOs where a blocking open would wait forever.
    #[test]
    #[hardwon(
        "#15530: replaying a recorded provider name group hashed whatever path the name spelled"
    )]
    fn forged_provider_names_have_no_replay_answer() {
        if !go_is_installed() {
            return;
        }
        let outside = outside_module();
        let project = InlineTestProject::with_language(Language::Go)
            .with_git()
            .file("go.mod", "module example.com/repro\n\ngo 1.23\n")
            .file(
                "main.go",
                "package repro\nimport \"fmt\"\nfunc Main() { fmt.Println() }\n",
            )
            .build();
        let workspace = project.workspace_analyzer(Default::default());
        let reads = recorded_selection_reads(&workspace);
        let go =
            brokk_bifrost_analysis::analyzer::resolve_analyzer::<GoAnalyzer>(workspace.analyzer())
                .unwrap();
        // Replay runs inside a request scope over the head's snapshots.
        let evaluation = std::sync::Arc::new(
            brokk_bifrost_core::analyzer::carried_context::EvaluationExecution::default(),
        );
        let _installed = evaluation.install();
        let _scope = brokk_bifrost_analysis::analyzer::AnalyzerQueryScope::new(go);
        let replay = |member: &str, names: Vec<Box<str>>| {
            answer(
                go,
                WorkspaceFactFamily::GoBuildSelection,
                Language::Go,
                &FactSubject::name_group_member(names, member.into()),
            )
        };
        // Control: the names `go list` recorded replay in this harness.
        for member in [PROVIDER_STANDARD_MEMBER, PROVIDER_ROOTS_MEMBER] {
            let recorded = provider_names(&reads, member);
            assert!(!recorded.is_empty(), "{member}: {reads:?}");
            assert!(
                replay(member, recorded.clone()).is_some(),
                "{member} {recorded:?}"
            );
        }
        let checkout = go.project().root().to_string_lossy().into_owned();
        let recorded_standard = provider_names(&reads, PROVIDER_STANDARD_MEMBER);
        let recorded_root = provider_names(&reads, PROVIDER_ROOTS_MEMBER);
        for member in [
            PROVIDER_STATE_MEMBER,
            PROVIDER_STANDARD_MEMBER,
            PROVIDER_ROOTS_MEMBER,
        ] {
            for name in [
                outside.path().to_string_lossy().into_owned(),
                outside.path().join("sub").to_string_lossy().into_owned(),
                checkout.clone(),
                format!("{checkout}/target.go"),
                "relative/provider".to_owned(),
                String::new(),
                // Under an authority, but no package of the inventory.
                format!("{}/not-a-package", recorded_root[0]),
                format!("{}/../fmt", recorded_standard[0]),
            ] {
                assert_eq!(
                    replay(member, vec![name.clone().into()]),
                    None,
                    "{member} {name:?}"
                );
            }
        }
        // Names of other members are not names of this one.
        assert_eq!(
            replay(PROVIDER_STATE_MEMBER, recorded_standard.clone()),
            None
        );
        assert_eq!(
            replay(PROVIDER_STANDARD_MEMBER, recorded_root.clone()),
            None
        );
    }

    /// In workspace mode cmd/go does not require go.sum entries for the go.mod
    /// files of the module graph and discovery turns the checksum database off,
    /// so a module-cache go.mod that no selected package reads is not pinned by
    /// anything recorded. The same layout without a go.work is reused.
    #[test]
    #[hardwon(
        "#11607: review found go.work domains leave unselected module-cache go.mod files unverified"
    )]
    fn a_go_work_domain_refuses_an_export_base() {
        if !go_is_installed() {
            return;
        }
        let holds = |go_work: Option<&str>| {
            let mut project = InlineTestProject::with_language(Language::Go)
                .with_git()
                .file("go.mod", "module example.com/repro\n\ngo 1.23\n")
                .file(
                    "main.go",
                    "package repro\nimport \"fmt\"\nfunc Main() { fmt.Println() }\n",
                );
            if let Some(go_work) = go_work {
                project = project.file("go.work", go_work);
            }
            let project = project.build();
            let workspace = project.workspace_analyzer(Default::default());
            let reads = recorded_selection_reads(&workspace);
            export_base_holds(&workspace, &workspace, &reads)
        };
        assert!(holds(None), "the layout without go.work is reusable");
        assert!(
            !holds(Some("go 1.23\n\nuse .\n")),
            "a go.work domain is not export-verifiable"
        );
    }

    fn questions() -> Vec<(WorkspaceFactFamily, FactSubject)> {
        vec![
            (
                WorkspaceFactFamily::GoWorkspaceIndexes,
                FactSubject::Named {
                    name: "example.com/repro.Target".into(),
                },
            ),
            (WorkspaceFactFamily::GoWorkspaceIndexes, FactSubject::Whole),
            (WorkspaceFactFamily::GoWorkspacePaths, FactSubject::Whole),
            (WorkspaceFactFamily::GoImportFacts, FactSubject::Whole),
            (WorkspaceFactFamily::GoReverseImports, FactSubject::Whole),
            (
                WorkspaceFactFamily::GoBuildSelection,
                FactSubject::Named {
                    name: "profile".into(),
                },
            ),
            (
                WorkspaceFactFamily::GoBuildSelection,
                FactSubject::Named {
                    name: "error".into(),
                },
            ),
        ]
    }

    fn verify_fact(
        head: &brokk_bifrost_analysis::analyzer::WorkspaceAnalyzer,
        base: &brokk_bifrost_analysis::analyzer::WorkspaceAnalyzer,
        family: WorkspaceFactFamily,
        subject: FactSubject,
        recorded: StableDigest,
    ) -> brokk_bifrost_analysis::analyzer::ReadVerdict {
        use brokk_bifrost_analysis::analyzer::{
            ChangedFacts, LookupMemo, LookupReplayLimits, NoSummaryAnswers,
        };
        let key = ReadKey::lookup(
            LookupKind::WorkspaceFact,
            LookupQuestion::WorkspaceFact {
                family,
                language: Language::Go,
                subject,
            },
            recorded,
        );
        brokk_bifrost_analysis::analyzer::read_verification::verify_read_set(
            head,
            &ChangedFacts::between(base, head),
            &brokk_bifrost_analysis::test_support::read_ledger_test_inputs(),
            &[key],
            LookupReplayLimits::default(),
            &NoSummaryAnswers,
            &mut LookupMemo::new(),
        )
    }

    #[test]
    #[hardwon(
        "#8799: review found the workspace path answer certified index data but not its replayed stable gaps"
    )]
    fn go_workspace_fact_revalidation_tracks_stable_completion_both_ways() {
        for (family, file, initial) in [
            (
                WorkspaceFactFamily::GoWorkspacePaths,
                "other_test.go",
                "package repro\n",
            ),
            (
                WorkspaceFactFamily::GoImportFacts,
                "other.go",
                "// no package clause\n",
            ),
        ] {
            let project = InlineTestProject::with_language(Language::Go)
                .with_git()
                .file("go.mod", "module example.com/repro\n\ngo 1.23\n")
                .file("target.go", "package repro\ntype Target struct {}\n")
                .file(file, initial)
                .build();
            let base = project.workspace_analyzer(Default::default());
            let before = {
                let (_, reads) = capture_query_reads(base.analyzer(), || match family {
                    WorkspaceFactFamily::GoWorkspacePaths => {
                        brokk_bifrost_analysis::analyzer::resolve_analyzer::<GoAnalyzer>(
                            base.analyzer(),
                        )
                        .unwrap()
                        .workspace_path_index();
                    }
                    WorkspaceFactFamily::GoImportFacts => {
                        brokk_bifrost_analysis::analyzer::resolve_analyzer::<GoAnalyzer>(
                            base.analyzer(),
                        )
                        .unwrap()
                        .import_facts();
                    }
                    _ => unreachable!(),
                });
                assert!(reads.keys().iter().any(|key| matches!(key, ReadKey::Lookup { kind: LookupKind::WorkspaceFact, question: LookupQuestion::WorkspaceFact { family: recorded, .. }, .. } if *recorded == family)), "{family:?}: {:?}", reads.keys());
                answer(base.analyzer(), family, Language::Go, &FactSubject::Whole).unwrap()
            };
            project
                .file(file)
                .write(format!("//{}\n", "x".repeat(16_001)))
                .unwrap();
            let gap = project.workspace_analyzer(Default::default());
            let during =
                { answer(gap.analyzer(), family, Language::Go, &FactSubject::Whole).unwrap() };
            assert_ne!(
                verify_fact(&gap, &base, family, FactSubject::Whole, before),
                brokk_bifrost_analysis::analyzer::ReadVerdict::Unchanged,
                "added gap: {family:?}"
            );
            project.file(file).write(initial).unwrap();
            let restored = project.workspace_analyzer(Default::default());
            assert_ne!(
                verify_fact(&restored, &gap, family, FactSubject::Whole, during),
                brokk_bifrost_analysis::analyzer::ReadVerdict::Unchanged,
                "removed gap: {family:?}"
            );
        }
    }

    #[test]
    fn workspace_authorities_repeat_the_same_snapshot_answers() {
        let project = fixture("package repro\ntype Other interface { Missing() }\n");
        let go = GoAnalyzer::new(project.certified_project_dyn());
        go.set_selection_error(String::new());
        for (family, subject) in questions() {
            let first = answer(&go, family, Language::Go, &subject).expect("Go fact answer");
            assert_eq!(
                Some(first),
                answer(&go, family, Language::Go, &subject),
                "{family:?} {subject:?}"
            );
            for _ in 0..2 {
                let (_, reads) =
                    capture_query_reads(&go, || answer(&go, family, Language::Go, &subject));
                assert_eq!(reads.unattributed_reads(), 0);
                assert!(reads.keys().iter().any(|key| matches!(key, ReadKey::Lookup { kind: LookupKind::WorkspaceFact, question: LookupQuestion::WorkspaceFact { family: recorded, subject: recorded_subject, .. }, digest: recorded_answer } if *recorded == family && *recorded_subject == subject && *recorded_answer == first)), "{family:?}: {:?}", reads.keys());
            }
        }
    }

    #[test]
    fn a_comment_above_declarations_preserves_workspace_authority_answers() {
        let project = fixture("package repro\ntype Other interface { Missing() }\n");
        let base = GoAnalyzer::new(project.certified_project_dyn());
        base.set_selection_error(String::new());
        let before = questions()
            .into_iter()
            .map(|(family, subject)| answer(&base, family, Language::Go, &subject))
            .collect::<Vec<_>>();
        project.file("other.go").write("// comment before the first declaration\npackage repro\ntype Other interface { Missing() }\n").unwrap();
        let head = GoAnalyzer::new(project.certified_project_dyn());
        head.set_selection_error(String::new());
        let after = questions()
            .into_iter()
            .map(|(family, subject)| answer(&head, family, Language::Go, &subject))
            .collect::<Vec<_>>();
        assert_eq!(before, after);
    }

    #[test]
    #[hardwon("#7496: a warm hierarchy answer ignored an unimported interface edit")]
    fn an_unimported_interface_edit_changes_the_hierarchy_certificate() {
        let project = fixture("package repro\ntype Other interface { Missing() }\n");
        let base = GoAnalyzer::new(project.certified_project_dyn());
        let subject = FactSubject::Named {
            name: "example.com/repro.Target".into(),
        };
        let before = answer(
            &base,
            WorkspaceFactFamily::GoWorkspaceIndexes,
            Language::Go,
            &subject,
        )
        .unwrap();
        let base_workspace = project.certified_workspace_analyzer(Default::default());
        assert_eq!(
            verify_fact(
                &base_workspace,
                &base_workspace,
                WorkspaceFactFamily::GoWorkspaceIndexes,
                subject.clone(),
                before
            ),
            brokk_bifrost_analysis::analyzer::ReadVerdict::Unchanged
        );
        project
            .file("other.go")
            .write("package repro\ntype Other interface { Ping() }\n")
            .unwrap();
        let head_workspace = project.certified_workspace_analyzer(Default::default());
        assert_ne!(
            verify_fact(
                &head_workspace,
                &base_workspace,
                WorkspaceFactFamily::GoWorkspaceIndexes,
                subject.clone(),
                before
            ),
            brokk_bifrost_analysis::analyzer::ReadVerdict::Unchanged
        );
        let head = GoAnalyzer::new(project.certified_project_dyn());
        assert_ne!(
            Some(before),
            answer(
                &head,
                WorkspaceFactFamily::GoWorkspaceIndexes,
                Language::Go,
                &subject
            )
        );
    }

    #[test]
    fn an_unimported_package_edit_changes_complete_inventory_and_usage_answers() {
        let project = InlineTestProject::with_language(Language::Go)
            .with_git()
            .file("go.mod", "module example.com/repro\n\ngo 1.23\n")
            .file("target.go", "package repro\ntype Target struct {}\n")
            .file(
                "extra/other_test.go",
                "package extra\ntype Other struct {}\n",
            )
            .build();
        let base = GoAnalyzer::new(project.certified_project_dyn());
        let subjects = [
            (WorkspaceFactFamily::GoWorkspacePaths, FactSubject::Whole),
            (WorkspaceFactFamily::GoImportFacts, FactSubject::Whole),
            (WorkspaceFactFamily::GoWorkspaceIndexes, FactSubject::Whole),
        ];
        let before = subjects
            .iter()
            .map(|(family, subject)| answer(&base, *family, Language::Go, subject).unwrap())
            .collect::<Vec<_>>();
        let base_workspace = project.certified_workspace_analyzer(Default::default());
        project
            .file("extra/other_test.go")
            .write("package extra_test\ntype Other struct {}\n")
            .unwrap();
        let head_workspace = project.certified_workspace_analyzer(Default::default());
        let head = GoAnalyzer::new(project.certified_project_dyn());
        for ((family, subject), before) in subjects.iter().zip(before) {
            assert_ne!(
                verify_fact(
                    &head_workspace,
                    &base_workspace,
                    *family,
                    subject.clone(),
                    before
                ),
                brokk_bifrost_analysis::analyzer::ReadVerdict::Unchanged,
                "{family:?}"
            );
            assert_ne!(
                Some(before),
                answer(&head, *family, Language::Go, subject),
                "{family:?}"
            );
        }
    }

    #[test]
    fn an_unimported_importer_edit_changes_the_reverse_import_certificate() {
        let project = InlineTestProject::with_language(Language::Go)
            .with_git()
            .file("go.mod", "module example.com/repro\n\ngo 1.23\n")
            .file("target.go", "package repro\ntype Target struct {}\n")
            .file("other/other.go", "package other\n")
            .build();
        let base = project.certified_workspace_analyzer(Default::default());
        let family = WorkspaceFactFamily::GoReverseImports;
        let subject = FactSubject::Whole;
        let before = answer(base.analyzer(), family, Language::Go, &subject).unwrap();
        assert_eq!(
            verify_fact(&base, &base, family, subject.clone(), before),
            brokk_bifrost_analysis::analyzer::ReadVerdict::Unchanged
        );
        project
            .file("other/other.go")
            .write("package other\nimport \"example.com/repro\"\nvar value repro.Target\n")
            .unwrap();
        let head = project.certified_workspace_analyzer(Default::default());
        let after = answer(head.analyzer(), family, Language::Go, &subject)
            .expect("the changed head has a complete reverse-import answer");
        assert_ne!(before, after);
        assert_ne!(
            verify_fact(&head, &base, family, subject, before),
            brokk_bifrost_analysis::analyzer::ReadVerdict::Unchanged
        );
    }

    #[test]
    fn selected_build_state_changes_its_own_named_answers() {
        let project = fixture("package repro\n");
        let go = GoAnalyzer::new(project.project_dyn());
        go.set_selection_error(String::new());
        let profile = FactSubject::Named {
            name: "profile".into(),
        };
        let error = FactSubject::Named {
            name: "error".into(),
        };
        let before_profile = answer(
            &go,
            WorkspaceFactFamily::GoBuildSelection,
            Language::Go,
            &profile,
        )
        .unwrap();
        let before_error = answer(
            &go,
            WorkspaceFactFamily::GoBuildSelection,
            Language::Go,
            &error,
        )
        .unwrap();
        go.set_profile(Some([41; 32]));
        go.set_selection_error("selected build refused".into());
        assert_ne!(
            Some(before_profile),
            answer(
                &go,
                WorkspaceFactFamily::GoBuildSelection,
                Language::Go,
                &profile
            )
        );
        let (failed, reads) = capture_query_reads(&go, || {
            answer(
                &go,
                WorkspaceFactFamily::GoBuildSelection,
                Language::Go,
                &error,
            )
        });
        assert!(
            failed.is_none(),
            "failure text has no position-free certificate: {before_error:?}"
        );
        assert!(reads.unattributed_reads() > 0);
    }

    #[test]
    fn build_membership_is_unnamed_only_when_a_selected_profile_cannot_be_read() {
        let project = fixture("package repro\n");
        let workspace = project.workspace_analyzer(Default::default());
        let go =
            brokk_bifrost_analysis::analyzer::resolve_analyzer::<GoAnalyzer>(workspace.analyzer())
                .unwrap();
        let base = go
            .native_context_base_profile()
            .expect("a selected Go profile");
        let unattributed = |go: &GoAnalyzer| {
            capture_query_reads(go, || selected_profile_with_membership(go))
                .1
                .unattributed_reads()
        };
        assert_eq!(unattributed(go), 0);
        // No selected profile: the attributed profile fact certifies it.
        go.set_profile(None);
        assert_eq!(unattributed(go), 0);
        // A selected profile whose membership the store cannot read. A missing
        // Go snapshot reaches the same unnamed fallback; every GoAnalyzer a
        // unit test can build selects one.
        go.set_profile(Some(base));
        brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
            workspace.store().unwrap().as_ref(),
        )
        .conn
        .execute(|conn| {
            let _fixture =
                brokk_bifrost_store::analyzer::store::sealed_families::Fixture::new(conn);
            conn.execute_batch("DROP TABLE go_context_selections")
        })
        .unwrap();
        assert!(unattributed(go) > 0);
    }

    #[test]
    #[hardwon(
        "#2445: cloning Go build-selection memos recorded answers during recording-view construction"
    )]
    fn copying_an_analyzer_does_not_consult_build_selection() {
        let project = fixture("package repro\n");
        let go = GoAnalyzer::new(project.project_dyn());
        go.set_profile(Some([41; 32]));
        go.set_selection_error("selected build refused".into());
        let (cloned, reads) = capture_query_reads(&go, || go.clone());
        assert!(reads.keys().is_empty(), "{:?}", reads.keys());
        assert_eq!(reads.unattributed_reads(), 0);
        {
            let copy = cloned;
            assert_eq!(*copy.profile_read(), Some([41; 32]));
            assert_eq!(&*copy.selection_error_read(), "selected build refused");
            copy.set_profile(Some([42; 32]));
            copy.set_selection_error("copy selection changed".into());
            assert_eq!(*go.profile_read(), Some([41; 32]));
            assert_eq!(&*go.selection_error_read(), "selected build refused");
        }
    }

    #[test]
    #[hardwon("#2445: Go workspace-index builds rejected correctly transported source reads")]
    fn workspace_index_worker_records_files_into_the_owners_capture() {
        use brokk_bifrost_analysis::analyzer::i_analyzer::read_key_recorded_on_active_ledgers;
        use brokk_bifrost_analysis::analyzer::{AnalyzerQueryScope, QueryScope};
        use brokk_bifrost_core::analyzer::pool_memo::PoolSafeMemo;
        use brokk_bifrost_go::graph::resolver::{GoGraphSource, build_go_workspace_indexes};

        let project = fixture("package repro\ntype Other interface { Ping() }\n");
        let go = GoAnalyzer::new(project.project_dyn());
        let file = project.file("target.go");
        let target = go
            .declarations(&file)
            .into_iter()
            .find(|unit| unit.identifier() == "Target")
            .unwrap();
        let files = go.get_analyzed_files().into_iter().collect::<Vec<_>>();
        let memo = PoolSafeMemo::new();
        // Capture the actual builder's reads before the authority replaces
        // them with its answer Fact. The pool transports the owner's frame.
        let (indexes, reads) = capture_query_reads(&go, || {
            memo.get_or_try_build_on_dedicated_pool(|| {
                assert!(go.current_thread_read_ledger().is_none());
                let scope = AnalyzerQueryScope::new(&go);
                let source = GoGraphSource {
                    token: scope.token(),
                    index: &go,
                    imports: &go,
                    workspace_paths: &go.workspace_path_index(),
                    package_clauses: &go,
                    source_facts: &go,
                };
                let indexes = build_go_workspace_indexes(source, &files)?;
                let oid = go.inner.resolve_live_oid_for_file(&file).unwrap();
                assert!(read_key_recorded_on_active_ledgers(
                    &go,
                    &go.inner.file_read_key(
                        &file,
                        oid,
                        brokk_bifrost_core::gitblob::ParseVariant::Empty
                    )
                ));
                assert!(scope.store_error().is_none());
                Ok::<_, brokk_bifrost_go::graph::resolver::GoGraphBuildError>(indexes)
            })
            .unwrap()
        });
        assert!(indexes.hierarchy.supports(&target));
        assert!(reads.keys().iter().any(
            |key| matches!(key, ReadKey::File { rel_path, .. } if rel_path.as_ref() == "target.go")
        ));
        assert_eq!(reads.unattributed_reads(), 0);
    }

    #[test]
    fn changed_module_receipts_cannot_certify_a_retained_generation() {
        let project = fixture("package repro\n");
        let retained = GoAnalyzer::new(project.project_dyn());
        let target = project.file("target.go");
        assert!(!retained.declarations(&target).is_empty());
        project
            .file("go.mod")
            .write("module example.com/changed\n\ngo 1.23\n")
            .unwrap();
        let head = GoAnalyzer::new(project.project_dyn());
        assert!(!head.declarations(&target).is_empty());
        let (units, reads) = capture_query_reads(&retained, || retained.declarations(&target));
        assert!(!units.is_empty());
        assert!(
            reads.unattributed_reads() > 0,
            "new raw probes do not describe the retained generation's cached identities"
        );
    }

    #[test]
    #[hardwon("#7496: restored module inputs hid a source memo fill under another namespace")]
    fn restored_module_inputs_do_not_certify_a_mismounted_cache_fill() {
        use super::super::source_storage::CanonicalGoSourceFacts;
        let project = fixture("package repro\n");
        let mut retained = GoAnalyzer::new(project.project_dyn());
        let target = project.file("target.go");
        retained.inner.clear_retained_file_states_for_test();
        project
            .file("go.mod")
            .write("module example.com/changed\n\ngo 1.23\n")
            .unwrap();
        let changed = GoAnalyzer::new(project.project_dyn());
        assert!(!changed.declarations(&target).is_empty());
        let (facts, reads) = capture_query_reads(&retained, || {
            retained
                .inner
                .canonical_go_source_facts(&target, &retained.memo_caches.source_facts)
        });
        assert!(facts.is_some());
        assert!(reads.unattributed_reads() > 0);
        project
            .file("go.mod")
            .write("module example.com/repro\n\ngo 1.23\n")
            .unwrap();
        let restored = GoAnalyzer::new(project.project_dyn());
        assert!(!restored.declarations(&target).is_empty());
        let (facts, reads) = capture_query_reads(&retained, || {
            retained
                .inner
                .canonical_go_source_facts(&target, &retained.memo_caches.source_facts)
        });
        let cached = facts.unwrap();
        let fresh = restored
            .inner
            .canonical_go_source_facts(&target, &restored.memo_caches.source_facts)
            .unwrap();
        assert!(
            cached.declaration_units == fresh.declaration_units || reads.unattributed_reads() > 0,
            "cached identities were mounted from different inputs: cached {:?}, fresh {:?}",
            cached.declaration_units,
            fresh.declaration_units
        );
    }

    #[test]
    fn an_unready_hierarchy_inventory_refuses_reuse() {
        let project = InlineTestProject::with_language(Language::Go)
            .file("go.mod", "module \"invalid path\"\n")
            .file("target.go", "package repro\ntype Target struct {}\n")
            .build();
        let go = GoAnalyzer::new(project.project_dyn());
        let (value, reads) = capture_query_reads(&go, || {
            answer(
                &go,
                WorkspaceFactFamily::GoWorkspaceIndexes,
                Language::Go,
                &FactSubject::Named {
                    name: "repro.Target".into(),
                },
            )
        });
        assert!(value.is_none());
        assert!(reads.unattributed_reads() > 0);
    }

    #[test]
    fn warm_import_memos_replay_module_files_and_absent_probes() {
        let project = InlineTestProject::with_language(Language::Go)
            .with_git()
            .file("go.mod", "module example.com/repro\n\ngo 1.23\n")
            .file("pkg/target.go", "package pkg\ntype Target struct {}\n")
            .file(
                "main.go",
                "package main\nimport \"example.com/repro/pkg\"\nvar value pkg.Target\n",
            )
            .build();
        let go = GoAnalyzer::new(project.certified_project_dyn());
        let main = project.file("main.go");
        let target = project.file("pkg/target.go");
        let metadata_answers = |reads: &brokk_bifrost_analysis::analyzer::ReadLedger| {
            reads
                .keys()
                .into_iter()
                .filter_map(|key| {
                    brokk_bifrost_analysis::analyzer::read_ledger::workspace_metadata_read_path(
                        &key,
                    )
                    .map(|(_, path)| path.to_string())
                })
                .collect::<std::collections::BTreeSet<_>>()
        };
        for _ in 0..2 {
            let (_, reads) = capture_query_reads(&go, || {
                let units = go.imported_code_units_of(&main);
                assert!(!units.is_empty());
                go.referencing_files_of(&target)
            });
            assert_eq!(reads.unattributed_reads(), 0);
            let files = metadata_answers(&reads);
            assert!(files.contains("go.mod"), "{:?}", reads.keys());
            assert!(files.contains("pkg/go.mod"), "{:?}", reads.keys());
            // The identity walk names the build authority. The project-read
            // channel separately names the same read through the analyzer's
            // own view with the file's workspace language, which is no
            // language for a manifest; the delegate-language key would mean
            // the walk fell back to an untagged receipt.
            assert!(
                reads.keys().iter().all(|key| !matches!(
                    key,
                    ReadKey::File { language, rel_path, .. }
                        | ReadKey::PathAbsent { language, rel_path, .. }
                        if *language == Language::Go
                            && matches!(rel_path.as_ref(), "go.mod" | "pkg/go.mod")
                )),
                "manifest probes carry the build authority: {:?}",
                reads.keys()
            );
        }
        // A retained source-fact hit also uses the identity-input hook.
        for _ in 0..2 {
            let (_, reads) = capture_query_reads(&go, || go.declarations(&target));
            assert!(
                metadata_answers(&reads).contains("pkg/go.mod"),
                "{:?}",
                reads.keys()
            );
        }
    }

    // Count every scan of the fixture, even from a clone without a request memo.
    pub(super) static SELECTED_DOMAIN_EVIDENCE_SCANS: std::sync::OnceLock<(
        std::path::PathBuf,
        std::sync::atomic::AtomicUsize,
    )> = std::sync::OnceLock::new();

    #[test]
    #[hardwon("#21825: resolution readiness walked Go provider trees per policy unit")]
    fn warm_ready_skips_membership_until_the_query_reads_the_profile() {
        use brokk_bifrost_analysis::analyzer::read_ledger::EvaluationSelectionReads;
        use brokk_bifrost_analysis::analyzer::{AnalyzerQueryScope, ResolutionEnsureOutcome};
        use brokk_bifrost_core::analyzer::carried_context::EvaluationExecution;
        use std::sync::atomic::{AtomicUsize, Ordering};

        let project = fixture("package repro\nimport _ \"errors\"\n");
        let workspace = project.workspace_analyzer(Default::default());
        let go =
            brokk_bifrost_analysis::analyzer::resolve_analyzer::<GoAnalyzer>(workspace.analyzer())
                .unwrap();
        let token = brokk_bifrost_analysis::CancellationToken::new();
        let ensure = || {
            assert!(matches!(
                workspace
                    .ensure_resolution_for_languages(&[Language::Go], &token, &token)
                    .unwrap(),
                ResolutionEnsureOutcome::Ready(_)
            ));
        };
        ensure();
        let evaluation = std::sync::Arc::new(EvaluationExecution::default());
        let _installed = evaluation.install();
        let _scope = AnalyzerQueryScope::new(go);
        let reads = evaluation.selection_reads::<EvaluationSelectionReads>();
        let selection = || {
            reads
                .keys()
                .into_iter()
                .filter_map(|key| match key {
                    ReadKey::Lookup {
                        question:
                            LookupQuestion::WorkspaceFact {
                                family: WorkspaceFactFamily::GoBuildSelection,
                                subject,
                                ..
                            },
                        ..
                    } => Some(subject),
                    _ => None,
                })
                .collect::<Vec<_>>()
        };
        let (_, scans) = SELECTED_DOMAIN_EVIDENCE_SCANS
            .get_or_init(|| (go.project().root().to_owned(), AtomicUsize::new(0)));
        for _ in 0..3 {
            ensure();
        }
        assert_eq!(scans.load(Ordering::Relaxed), 0);
        assert!(selection().is_empty());
        for _ in 0..3 {
            assert!(go.native_context_base_profile().is_some());
            assert_eq!(scans.load(Ordering::Relaxed), 1);
        }
        let subjects = selection();
        for expected in ["profile", "domains"] {
            assert!(
                subjects.iter().any(|s| matches!(
                    s, FactSubject::Named { name } if name.as_ref() == expected
                )),
                "{subjects:?}"
            );
        }
        assert!(
            subjects
                .iter()
                .any(|s| matches!(s, FactSubject::NamedMember { .. }))
        );
        if go_is_installed() {
            assert!(
                subjects.iter().any(|s| matches!(
                    s, FactSubject::NameGroupMember { member, .. }
                        if member.as_ref() == PROVIDER_STANDARD_MEMBER
                )),
                "{subjects:?}"
            );
        }
    }
}
