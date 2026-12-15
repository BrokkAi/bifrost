//! A [`CSharpSource`] view scoped to one reference file's compilation
//! membership.
//!
//! The C# usage resolver resolves references from one file at a time. Every
//! declaration it considers must be one that file's compilation can see: a
//! physical declaration that shares a fully qualified name with a visible one
//! is not the same identity when membership proves the reference cannot see
//! it. [`MembershipScopedSource`] wraps the analyzer source and applies that
//! rule to every candidate the resolver can obtain through it.
//!
//! The answer is three-valued, as [`CSharpCompilationVisibility`] is:
//!
//! - `Visible` keeps the declaration and adds no doubt.
//! - `NotVisible` drops it.
//! - `Unresolved`, or a failed membership read (`None`), keeps the declaration
//!   and counts it as doubt. An answer reached through doubt is not proven.
//!
//! A declaration whose source root differs from the reference's root is
//! outside the workspace and passes unchanged, with no doubt.

use brokk_bifrost_core::analyzer::memo_attribution::CaptureScopedMemo;

use brokk_bifrost_core::CancellationToken;
use brokk_bifrost_core::analyzer::capabilities::{
    AdditionalFileDependencies, CSharpCompilationMembershipOpenCause, DescendantIndexScope,
    FileDependencyFacts, ImportAnalysisProvider, ImportEdgeFactsVisit, ImportGraphBindingSurface,
    ImportGraphInputDigests, ImportReachability, ImportResolutionDependencies,
    ImportedFileEdgeFacts, ImportedFileEdgeTargets, TypeHierarchyProvider,
};
use brokk_bifrost_core::analyzer::fq_name::FqName;
use brokk_bifrost_core::analyzer::model::{
    ImportInfo, Language, ParseCompleteness, SignatureMetadata, SummaryFileProjection,
};
use brokk_bifrost_core::analyzer::query_batch::LimitedQueryRows;
use brokk_bifrost_core::analyzer::query_token::QueryToken;
use brokk_bifrost_core::analyzer::structural::materialization::MaterializationRecord;
use brokk_bifrost_core::analyzer::{
    BoundedDefinitionLookup, CodeUnit, CodeUnitIndex, ProjectFile, Range,
};
use brokk_bifrost_core::hash::{HashMap, HashSet};
use std::collections::BTreeSet;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

use crate::graph_support::{CSharpCompilationVisibility, CSharpSource, identity_visibility};

/// A [`CSharpSource`] view for resolving references in one file. Every
/// candidate declaration it returns is filtered by the reference file's
/// compilation membership: a provably invisible declaration is dropped, a
/// declaration of unproven membership is kept and counted as doubt, and a
/// declaration outside the workspace (a different [`ProjectFile`] root) or a
/// visible one passes unchanged.
pub struct MembershipScopedSource<'a> {
    inner: &'a dyn CSharpSource,
    read_capability: brokk_bifrost_core::analyzer::project_reads::ReadCapability,
    reference: ProjectFile,
    /// Request-lifetime membership answers by declaring file.
    ///
    /// A `Mutex` rather than the request-local `RefCell` the analysis-side
    /// definition provider uses: this wrapper implements [`CSharpSource`],
    /// whose [`CodeUnitIndex`] supertrait requires `Send + Sync`.
    answers: Arc<CaptureScopedMemo<Mutex<VisibilityAnswers<ProjectFile>>>>,
    /// Request-lifetime visibility of type identities by fully qualified
    /// name: whether any physical part of the type is visible.
    type_identities: Arc<CaptureScopedMemo<Mutex<VisibilityAnswers<String>>>>,
    /// Request-lifetime direct ancestors derived through this view, with
    /// whether the derivation admitted doubt.
    direct_ancestors: Arc<CaptureScopedMemo<Mutex<DirectAncestors>>>,
    /// Optional evidence that compilation membership is open for this view.
    /// Without attached evidence, enumeration is not logged; this does not
    /// establish that the actual compilation membership is complete.
    /// Definition-resolution callers attach a cause only after the recording
    /// `compilation_membership_completeness` read.
    open_cause: Option<CSharpCompilationMembershipOpenCause>,
    /// Append-only request log of what the resolution assumed about the
    /// compilation. A `Mutex` for the same `Sync` reason as `answers`.
    log: Arc<CaptureScopedMemo<Mutex<Vec<LogEntry>>>>,
    /// Count of doubt events: one per gating obligation logged live and one per
    /// memo hit that replays gating obligations. Kept only so diagnostics that
    /// print the count stay byte-identical to the former doubt counter.
    events: Arc<AtomicUsize>,
    /// Query-owned filtered type lists shared by the source accessors.
    static_types: CaptureScopedMemo<
        OnceLock<std::sync::Arc<brokk_bifrost_core::retention_budget::Accounted<Vec<CodeUnit>>>>,
    >,
    usage_static_types: CaptureScopedMemo<
        OnceLock<std::sync::Arc<brokk_bifrost_core::retention_budget::Accounted<Vec<CodeUnit>>>>,
    >,
}

/// One assumption a resolution made about the compilation's contents. Every
/// variant names the declaration, namespace or file the assumption is about.
/// Diagnostics print the complete list through `Debug`.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Obligation {
    /// A candidate declared in `file` was admitted although the reference's
    /// compilation is not proven to contain `file`.
    CandidateMembership { file: ProjectFile },
    /// A name lookup read the declarations of `namespace` for `name` (the empty
    /// name asks about the namespace as a whole) from an open compilation.
    EnumeratedNamespaceTier { namespace: String, name: String },
    /// The declarations named exactly `fqn` were read from an open compilation
    /// (a type probe of a tier walk, by fully qualified name).
    EnumeratedTypeProbe { fqn: String },
    /// The members called `name` of `type_fq` were read from indexed parts that
    /// an omitted file could extend.
    EnumeratedTypeMembers { type_fq: String, name: String },
    /// The resolution assumed no extension member applies to `receiver_type`.
    NoExtensionMember { receiver_type: String },
    /// A fact read under conditional compilation in `file`.
    ConditionalCompilation { file: ProjectFile },
}

impl Obligation {
    /// Whether the single admission gate withdraws a site for this obligation.
    ///
    /// Only an unproven candidate and an open extension lookup withdraw a
    /// site. The `Enumerated*` and conditional-compilation obligations are
    /// logged but do not gate: nothing discharges them yet, and gating them
    /// without a structural discharge would withdraw sites whose answers are
    /// kept today.
    fn gates(&self) -> bool {
        matches!(
            self,
            Self::CandidateMembership { .. } | Self::NoExtensionMember { .. }
        )
    }
}

/// One request-log entry: an obligation logged live, or the shared obligations
/// of a memoized derivation replayed by a memo hit. A replay stores one `Arc`
/// clone, so nested memo reuse does not copy obligations. The log is
/// positional (a site is withdrawn by anything gating after its mark), so
/// replays are never deduplicated in the log itself.
enum LogEntry {
    Live(Obligation),
    Replay(Arc<[Obligation]>),
}

impl LogEntry {
    fn gates(&self) -> bool {
        match self {
            Self::Live(obligation) => obligation.gates(),
            Self::Replay(obligations) => obligations.iter().any(Obligation::gates),
        }
    }

    fn obligations(&self) -> std::slice::Iter<'_, Obligation> {
        match self {
            Self::Live(obligation) => std::slice::from_ref(obligation).iter(),
            Self::Replay(obligations) => obligations.iter(),
        }
    }
}

/// A derived value and the obligations deriving it logged. Built only by
/// [`MembershipScopedSource::doubted`].
#[derive(Clone, Debug)]
pub struct Doubted<T> {
    value: T,
    obligations: Arc<[Obligation]>,
}

impl<T> Doubted<T> {
    pub fn value(&self) -> &T {
        &self.value
    }

    /// Whether any logged obligation withdraws a site that uses the value.
    pub fn doubted(&self) -> bool {
        self.obligations.iter().any(Obligation::gates)
    }

    pub fn obligations(&self) -> &[Obligation] {
        &self.obligations
    }

    pub fn into_parts(self) -> (T, bool) {
        let doubted = self.doubted();
        (self.value, doubted)
    }
}

impl<T> Doubted<Option<T>> {
    /// `None` when the derivation produced no value; the obligations it logged
    /// were already recorded when it ran.
    pub fn transpose(self) -> Option<Doubted<T>> {
        let obligations = self.obligations;
        self.value.map(|value| Doubted { value, obligations })
    }
}

/// A per-scan cache of derivations through a [`MembershipScopedSource`].
///
/// A hit replays the obligations its derivation logged when it was computed,
/// so an answer reached through them stays unproven at every site that reuses
/// it.
pub struct DoubtMemo<K, V>(HashMap<K, Doubted<V>>);

impl<K, V> Default for DoubtMemo<K, V> {
    fn default() -> Self {
        Self(HashMap::default())
    }
}

impl<K: std::hash::Hash + Eq, V> DoubtMemo<K, V> {
    /// The cached answer for `key`, replaying its obligations into `membership`.
    pub fn get(&self, key: &K, membership: &MembershipScopedSource<'_>) -> Option<&V> {
        let entry = self.0.get(key)?;
        membership.replay(&entry.obligations);
        Some(&entry.value)
    }

    pub fn insert(&mut self, key: K, derived: Doubted<V>) -> &V {
        match self.0.entry(key) {
            std::collections::hash_map::Entry::Occupied(mut entry) => {
                entry.insert(derived);
                &entry.into_mut().value
            }
            std::collections::hash_map::Entry::Vacant(entry) => &entry.insert(derived).value,
        }
    }

    /// The cached answer for `key`, or `derive` measured and cached.
    pub fn get_or_derive(
        &mut self,
        key: K,
        membership: &MembershipScopedSource<'_>,
        derive: impl FnOnce() -> V,
    ) -> &V {
        if self.0.contains_key(&key) {
            return self
                .get(&key, membership)
                .expect("a contained key has an entry");
        }
        let derived = membership.doubted(derive);
        self.insert(key, derived)
    }
}

/// The log position when one reference site started. The obligations logged
/// after it are the site's.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SiteMark(usize);

/// The single admission decision for one reference site.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SiteAdmission {
    /// Nothing the site relied on withdraws it.
    Proven,
    /// Every obligation was discharged while membership is open: keep the
    /// answer and report the run incomplete with this cause. Only
    /// `admit_site_discharging` returns this.
    StableUnderOpenMembership(CSharpCompilationMembershipOpenCause),
    /// Undischarged obligations withdraw the site.
    Withdrawn,
}

/// Direct ancestors by type, with the doubt each derivation admitted.
type DirectAncestors = DoubtMemo<CodeUnit, Vec<CodeUnit>>;

type VisibilityAnswers<K> = HashMap<K, Option<CSharpCompilationVisibility>>;

impl<'a> MembershipScopedSource<'a> {
    /// A view without an open cause: `Enumerated*` obligations stay unlogged
    /// and no membership read is made. Definition lookups build their view with
    /// [`Self::with_open_cause`] from the recording completeness read.
    pub fn new(inner: &'a dyn CSharpSource, reference: &ProjectFile) -> Self {
        Self::with_open_cause(inner, reference, None)
    }

    /// A view that treats compilation membership as open for `open_cause`.
    pub fn with_open_cause(
        inner: &'a dyn CSharpSource,
        reference: &ProjectFile,
        open_cause: Option<CSharpCompilationMembershipOpenCause>,
    ) -> Self {
        let read_capability = inner.read_capability();
        Self {
            inner,
            read_capability,
            reference: reference.clone(),
            answers: Arc::default(),
            type_identities: Arc::default(),
            direct_ancestors: Arc::default(),
            open_cause,
            log: Arc::default(),
            events: Arc::default(),
            static_types: CaptureScopedMemo::default(),
            usage_static_types: CaptureScopedMemo::default(),
        }
    }

    /// The analyzer source this view filters, for questions about every
    /// physical declaration of an identity rather than the visible ones.
    pub fn unscoped(&self) -> &dyn CSharpSource {
        self.inner
    }

    /// Number of doubt events so far (unproven-membership declarations, failed
    /// membership reads, open extension lookups and replayed doubtful memo
    /// hits), for diagnostics. Proof gates use [`Self::admit_site`], never
    /// counts.
    pub fn doubt(&self) -> usize {
        self.events.load(Ordering::Relaxed)
    }

    /// Why compilation membership is open for this request.
    pub fn open_cause(&self) -> Option<CSharpCompilationMembershipOpenCause> {
        self.open_cause
    }

    /// Every obligation logged so far.
    pub fn obligations(&self) -> Vec<Obligation> {
        self.since(0)
    }

    fn with_log<R>(&self, f: impl FnOnce(&mut Vec<LogEntry>) -> R) -> R {
        self.log
            .read(&self.read_capability.memo_attribution(), |log_memo| {
                f(&mut log_memo.lock().expect("obligation log poisoned"))
            })
    }

    /// Number of request-log entries: a live obligation or a whole replay is
    /// one entry.
    pub fn log_len(&self) -> usize {
        self.with_log(|log| log.len())
    }

    /// The obligations logged since entry `mark`, replays expanded, in order.
    fn since(&self, mark: usize) -> Vec<Obligation> {
        self.with_log(|log| {
            log[mark..]
                .iter()
                .flat_map(LogEntry::obligations)
                .cloned()
                .collect()
        })
    }

    /// Log `obligation` as a doubt event if it gates.
    pub(crate) fn record(&self, obligation: Obligation) {
        if obligation.gates() {
            self.events.fetch_add(1, Ordering::Relaxed);
        }
        self.with_log(|log| log.push(LogEntry::Live(obligation)));
    }

    /// Log an enumeration of the compilation's declarations. A no-op under
    /// complete membership, where the index is the whole compilation.
    fn record_enumeration(&self, obligation: impl FnOnce() -> Obligation) {
        if self.open_cause.is_some() {
            self.record(obligation());
        }
    }

    fn log_children(&self, parent: &CodeUnit) {
        self.record_enumeration(|| {
            if parent.is_class() {
                Obligation::EnumeratedTypeMembers {
                    type_fq: parent.fq_name(),
                    name: String::new(),
                }
            } else {
                Obligation::EnumeratedNamespaceTier {
                    namespace: parent.fq_name(),
                    name: String::new(),
                }
            }
        });
    }

    /// Log a read of the declarations named exactly `fqn`. A no-op under
    /// complete membership.
    pub fn log_type_probe(&self, fqn: &str) {
        self.record_enumeration(|| Obligation::EnumeratedTypeProbe {
            fqn: fqn.to_owned(),
        });
    }

    /// Log a read of the members of `type_fq` called `name`. A no-op under
    /// complete membership.
    pub fn log_type_members(&self, type_fq: &str, name: &str) {
        self.record_enumeration(|| Obligation::EnumeratedTypeMembers {
            type_fq: type_fq.to_owned(),
            name: name.to_owned(),
        });
    }

    /// Log a read of the declarations of `namespace` called `name` (empty for
    /// the namespace as a whole). A no-op under complete membership.
    pub fn log_namespace(&self, namespace: &str, name: &str) {
        self.record_enumeration(|| Obligation::EnumeratedNamespaceTier {
            namespace: namespace.to_owned(),
            name: name.to_owned(),
        });
    }

    /// Re-log the obligations a memoized derivation logged when it ran. The
    /// whole replay is one doubt event when any of them gates.
    fn replay(&self, obligations: &Arc<[Obligation]>) {
        if obligations.is_empty() {
            return;
        }
        if obligations.iter().any(Obligation::gates) {
            self.events.fetch_add(1, Ordering::Relaxed);
        }
        self.with_log(|log| log.push(LogEntry::Replay(Arc::clone(obligations))));
    }

    /// Run `derive` and record the obligations it logged. This is the only way
    /// to build a [`Doubted`], so a [`DoubtMemo`] cannot hold an answer whose
    /// obligations were never measured.
    pub fn doubted<T>(&self, derive: impl FnOnce() -> T) -> Doubted<T> {
        let before = self.log_len();
        let value = derive();
        let mut obligations = Vec::new();
        self.with_log(|log| {
            let mut seen = HashSet::default();
            for obligation in log[before..].iter().flat_map(LogEntry::obligations) {
                if seen.insert(obligation) {
                    obligations.push(obligation.clone());
                }
            }
        });
        Doubted {
            value,
            obligations: obligations.into(),
        }
    }

    /// Start measuring one reference site: the obligations logged after this
    /// point belong to it.
    pub fn site(&self) -> SiteMark {
        SiteMark(self.log_len())
    }

    /// Decide whether the site that began at `mark` is proven.
    ///
    /// This is the one admission decision for usage hits, the inverted index
    /// and definition lookups. Axiom: the full compilation is a valid C#
    /// program, as the closure proof of unqualified calls already assumes.
    /// Hidden projects with other LangVersion or target-framework settings are
    /// not modeled.
    pub fn admit_site(&self, mark: SiteMark) -> SiteAdmission {
        self.with_log(|log| {
            if log[mark.0..].iter().any(LogEntry::gates) {
                SiteAdmission::Withdrawn
            } else {
                SiteAdmission::Proven
            }
        })
    }

    /// Decide a site by default deny: every obligation logged since `mark`
    /// withdraws it unless `discharged` proves it. Each discharge is a positive
    /// proof about the reference's own file (see the design in #13133), and an
    /// obligation the caller does not recognize stays undischarged.
    ///
    /// Under open membership a site whose obligations are all discharged is
    /// `StableUnderOpenMembership`. A site that logged nothing proved nothing,
    /// so it is `Proven` and the caller keeps today's open-membership answer.
    pub fn admit_site_discharging(
        &self,
        mark: SiteMark,
        discharged: &dyn Fn(&Obligation) -> bool,
    ) -> SiteAdmission {
        let (obligations, end) = self.with_log(|log| {
            let obligations = log[mark.0..]
                .iter()
                .flat_map(LogEntry::obligations)
                .cloned()
                .collect::<Vec<_>>();
            (obligations, log.len())
        });
        // A structural proof can read through this view and append to its log.
        // Keep those reads and entries, but never use them as a circular proof
        // of the snapshot, even when an appended obligation is a duplicate.
        let discharged = obligations.iter().all(discharged);
        self.with_log(|log| {
            if log.len() != end || !discharged {
                return SiteAdmission::Withdrawn;
            }
            match self.open_cause {
                Some(cause) if !obligations.is_empty() => {
                    SiteAdmission::StableUnderOpenMembership(cause)
                }
                _ => SiteAdmission::Proven,
            }
        })
    }

    /// Log an obligation no proof discharges (conditional compilation, an
    /// unaudited read) so the site is withdrawn.
    pub fn log_undischargeable(&self, obligation: Obligation) {
        self.record(obligation);
    }

    /// The membership of `unit`'s file for the reference, `None` for a
    /// declaration outside the workspace (its own provenance applies).
    fn visibility(&self, unit: &CodeUnit) -> Option<Option<CSharpCompilationVisibility>> {
        self.answers
            .read(&self.read_capability.memo_attribution(), |answers_memo| {
                if unit.source().root() != self.reference.root() {
                    return None;
                }
                let cached = answers_memo
                    .lock()
                    .expect("membership answer cache poisoned")
                    .get(unit.source())
                    .copied();
                Some(match cached {
                    Some(answer) => answer,
                    None => {
                        let answer = self
                            .inner
                            .compilation_visibility(&self.reference, unit.source());
                        answers_memo
                            .lock()
                            .expect("membership answer cache poisoned")
                            .insert(unit.source().clone(), answer);
                        answer
                    }
                })
            })
    }

    /// Admit one declaration on its own. A type is a physical part: an
    /// invisible part is dropped and an unproven one is kept. The part adds
    /// doubt where it contributes (its base list, its members), and here
    /// only when no physical part of its type is visible, so the type itself
    /// is unproven. Any other declaration of unproven membership is kept as
    /// doubt.
    pub fn admit(&self, unit: &CodeUnit) -> bool {
        match self.visibility(unit) {
            None | Some(Some(CSharpCompilationVisibility::Visible)) => true,
            Some(Some(CSharpCompilationVisibility::NotVisible)) => false,
            Some(Some(CSharpCompilationVisibility::Unresolved) | None) => {
                if unit.is_class() {
                    self.admit_unproven_part(unit);
                } else {
                    self.record_candidate(unit);
                }
                true
            }
        }
    }

    fn record_candidate(&self, unit: &CodeUnit) {
        self.record(Obligation::CandidateMembership {
            file: unit.source().clone(),
        });
    }

    /// Doubt for an unproven type part unless its type identity has a
    /// visible (or external) physical part.
    fn admit_unproven_part(&self, part: &CodeUnit) {
        self.type_identities.read(
            &self.read_capability.memo_attribution(),
            |type_identities_memo| {
                let fqn = part.fq_name();
                let cached = type_identities_memo
                    .lock()
                    .expect("type identity cache poisoned")
                    .get(&fqn)
                    .copied();
                let answer = match cached {
                    Some(answer) => answer,
                    None => {
                        let answer = identity_visibility(
                            self.inner,
                            &self.reference,
                            &fqn,
                            Some(part),
                            CodeUnit::is_class,
                        );
                        type_identities_memo
                            .lock()
                            .expect("type identity cache poisoned")
                            .insert(fqn, answer);
                        answer
                    }
                };
                if answer != Some(CSharpCompilationVisibility::Visible) {
                    self.record_candidate(part);
                }
            },
        )
    }

    /// Admit a candidate set. Types follow [`Self::admit`]. Members are
    /// grouped by identity (fully qualified name, kind, signature): an
    /// identity with a visible declaration keeps only its visible ones,
    /// without doubt; one without keeps its unproven declarations as doubt;
    /// invisible declarations are dropped.
    pub fn admit_all(&self, units: impl IntoIterator<Item = CodeUnit>) -> Vec<CodeUnit> {
        let units = units
            .into_iter()
            .map(|unit| {
                let visibility = self.visibility(&unit);
                (unit, visibility)
            })
            .collect::<Vec<_>>();
        let identity = |unit: &CodeUnit| {
            (
                unit.fq_name(),
                unit.kind(),
                unit.signature().map(str::to_owned),
            )
        };
        let proven = units
            .iter()
            .filter(|(unit, visibility)| {
                !unit.is_class()
                    && matches!(
                        visibility,
                        None | Some(Some(CSharpCompilationVisibility::Visible))
                    )
            })
            .map(|(unit, _)| identity(unit))
            .collect::<HashSet<_>>();
        units
            .into_iter()
            .filter(|(unit, visibility)| match visibility {
                None | Some(Some(CSharpCompilationVisibility::Visible)) => true,
                Some(Some(CSharpCompilationVisibility::NotVisible)) => false,
                Some(Some(CSharpCompilationVisibility::Unresolved) | None) => {
                    if unit.is_class() {
                        self.admit_unproven_part(unit);
                        true
                    } else if proven.contains(&identity(unit)) {
                        false
                    } else {
                        self.record_candidate(unit);
                        true
                    }
                }
            })
            .map(|(unit, _)| unit)
            .collect()
    }

    /// Every physical part of `code_unit`'s type, itself included. The
    /// analyzer's descendant index keys each subtype by the part its base
    /// resolved to, and a transitive walk visits one part per type, so a
    /// type's descendants are those of all its parts.
    fn physical_parts(&self, code_unit: &CodeUnit) -> Vec<CodeUnit> {
        self.record_enumeration(|| Obligation::EnumeratedTypeMembers {
            type_fq: code_unit.fq_name(),
            name: String::new(),
        });
        let mut parts = crate::graph_support::partial_type_parts(self.inner, code_unit);
        if !parts.contains(code_unit) {
            parts.push(code_unit.clone());
        }
        parts
    }

    /// The analyzer's direct descendants of `ancestor` whose derivation
    /// through this view names it.
    fn descendants_seen_here(
        &self,
        ancestor: &CodeUnit,
        descendants: HashSet<CodeUnit>,
    ) -> HashSet<CodeUnit> {
        let fqn = ancestor.fq_name();
        descendants
            .into_iter()
            .filter(|descendant| {
                self.admit(descendant)
                    && self
                        .get_direct_ancestors(descendant)
                        .definite()
                        .to_vec()
                        .iter()
                        .any(|candidate| candidate.fq_name() == fqn)
            })
            .collect()
    }

    fn admit_vec(&self, units: impl IntoIterator<Item = CodeUnit>) -> Vec<CodeUnit> {
        self.admit_all(units)
    }

    fn admit_set(&self, units: impl IntoIterator<Item = CodeUnit>) -> HashSet<CodeUnit> {
        self.admit_all(units).into_iter().collect()
    }

    fn admit_btree(&self, units: impl IntoIterator<Item = CodeUnit>) -> BTreeSet<CodeUnit> {
        self.admit_all(units).into_iter().collect()
    }

    /// A part's base list counts as doubt when the part's membership is
    /// unproven, and is empty when the part is provably invisible.
    pub fn admit_supertypes(&self, part: &CodeUnit, raw: &[String]) -> bool {
        match self.visibility(part) {
            None | Some(Some(CSharpCompilationVisibility::Visible)) => true,
            Some(Some(CSharpCompilationVisibility::NotVisible)) => false,
            Some(Some(CSharpCompilationVisibility::Unresolved) | None) => {
                if !raw.is_empty() {
                    self.record_candidate(part);
                }
                true
            }
        }
    }

    /// Filter rows only: the batch's inspected count and completeness describe
    /// the provider's work, not the admitted subset.
    fn admit_rows(&self, batch: LimitedQueryRows<CodeUnit>) -> LimitedQueryRows<CodeUnit> {
        LimitedQueryRows {
            rows: self.admit_vec(batch.rows),
            inspected: batch.inspected,
            complete: batch.complete,
            known_non_indexed: batch.known_non_indexed,
            incomplete_reasons: batch.incomplete_reasons,
        }
    }
}

impl CodeUnitIndex for MembershipScopedSource<'_> {
    fn project(&self) -> &dyn brokk_bifrost_core::analyzer::project::Project {
        self.inner.project()
    }

    fn languages(&self) -> BTreeSet<Language> {
        self.inner.languages()
    }

    fn analyzed_files(&self) -> Vec<ProjectFile> {
        self.inner.analyzed_files()
    }

    fn get_analyzed_files(&self) -> BTreeSet<ProjectFile> {
        self.inner.get_analyzed_files()
    }

    fn analyzed_files_for_language(&self, language: Language) -> Vec<ProjectFile> {
        self.inner.analyzed_files_for_language(language)
    }

    fn is_analyzed(&self, file: &ProjectFile) -> bool {
        self.inner.is_analyzed(file)
    }

    fn retain_analyzed(&self, candidates: &[ProjectFile]) -> Vec<ProjectFile> {
        self.inner.retain_analyzed(candidates)
    }

    fn is_empty(&self) -> bool {
        self.inner.is_empty()
    }

    fn top_level_declarations(&self, file: &ProjectFile) -> Vec<CodeUnit> {
        self.admit_vec(self.inner.top_level_declarations(file))
    }

    fn get_top_level_declarations(&self, file: &ProjectFile) -> Vec<CodeUnit> {
        self.admit_vec(self.inner.get_top_level_declarations(file))
    }

    fn declarations(&self, file: &ProjectFile) -> BTreeSet<CodeUnit> {
        self.admit_btree(self.inner.declarations(file))
    }

    fn declares(&self, file: &ProjectFile, unit: &CodeUnit) -> bool {
        self.admit(unit) && self.inner.declares(file, unit)
    }

    fn declarations_named(&self, file: &ProjectFile, identifier: &str) -> Vec<CodeUnit> {
        self.admit_vec(self.inner.declarations_named(file, identifier))
    }

    fn get_declarations(&self, file: &ProjectFile) -> BTreeSet<CodeUnit> {
        self.admit_btree(self.inner.get_declarations(file))
    }

    fn declarations_of_files(
        &self,
        files: &[ProjectFile],
    ) -> HashMap<ProjectFile, BTreeSet<CodeUnit>> {
        self.inner
            .declarations_of_files(files)
            .into_iter()
            .map(|(file, units)| (file, self.admit_btree(units)))
            .collect()
    }

    fn location_declarations(&self, file: &ProjectFile) -> BTreeSet<CodeUnit> {
        self.admit_btree(self.inner.location_declarations(file))
    }

    fn parse_completeness(&self, file: &ProjectFile) -> ParseCompleteness {
        self.inner.parse_completeness(file)
    }

    fn materialization_records(&self, file: &ProjectFile) -> Vec<MaterializationRecord> {
        self.inner.materialization_records(file)
    }

    fn all_declarations(&self) -> Box<dyn Iterator<Item = CodeUnit> + '_> {
        Box::new(
            self.inner
                .all_declarations()
                .filter(|unit| self.admit(unit)),
        )
    }

    fn declarations_for_files_answer(
        &self,
        files: &[ProjectFile],
    ) -> brokk_bifrost_core::analyzer::query_read_incomplete::LookupOutcome<
        brokk_bifrost_core::analyzer::code_unit_index::FileDeclarationsInventory,
    > {
        use brokk_bifrost_core::analyzer::query_read_incomplete::LookupOutcome;
        match self.inner.declarations_for_files_answer(files) {
            LookupOutcome::Found(mut inventory) => {
                inventory.units = self.admit_vec(inventory.units);
                LookupOutcome::Found(inventory)
            }
            outcome => outcome,
        }
    }

    fn get_all_declarations(&self) -> Vec<CodeUnit> {
        self.admit_vec(self.inner.get_all_declarations())
    }

    fn all_declarations_with_primary_ranges(&self) -> Vec<(CodeUnit, Option<Range>)> {
        self.inner
            .all_declarations_with_primary_ranges()
            .into_iter()
            .filter(|(unit, _)| self.admit(unit))
            .collect()
    }

    fn summary_file_projection(&self, file: &ProjectFile) -> Option<Arc<SummaryFileProjection>> {
        self.inner.summary_file_projection(file)
    }

    fn declarations_sharing_name(&self, unit: &CodeUnit) -> Vec<CodeUnit> {
        self.admit_vec(self.inner.declarations_sharing_name(unit))
    }

    fn definitions(&self, fq_name: &str) -> Box<dyn Iterator<Item = CodeUnit> + '_> {
        Box::new(
            self.inner
                .definitions(fq_name)
                .filter(|unit| self.admit(unit)),
        )
    }

    fn prefetch_definitions(&self, fq_names: &[String]) {
        self.inner.prefetch_definitions(fq_names)
    }

    fn get_definitions(&self, fq_name: &str) -> Vec<CodeUnit> {
        self.admit_vec(self.inner.get_definitions(fq_name))
    }

    fn definitions_by_structured_name(
        &self,
        fq_name: &FqName,
        language: Language,
    ) -> Vec<CodeUnit> {
        self.admit_vec(self.inner.definitions_by_structured_name(fq_name, language))
    }

    fn lookup_candidates_by_short_name(&self, symbol: &str) -> BTreeSet<CodeUnit> {
        self.admit_btree(self.inner.lookup_candidates_by_short_name(symbol))
    }

    fn lookup_candidates_by_identifier(&self, identifier: &str) -> BTreeSet<CodeUnit> {
        self.admit_btree(self.inner.lookup_candidates_by_identifier(identifier))
    }

    fn search_definitions(&self, pattern: &str, auto_quote: bool) -> BTreeSet<CodeUnit> {
        self.admit_btree(self.inner.search_definitions(pattern, auto_quote))
    }

    fn search_definitions_by_suffix_pattern(
        &self,
        pattern: &str,
        terminal_identifiers: &[String],
        language: Language,
    ) -> BTreeSet<CodeUnit> {
        self.admit_btree(self.inner.search_definitions_by_suffix_pattern(
            pattern,
            terminal_identifiers,
            language,
        ))
    }

    fn has_complete_symbol_lookup_index(&self) -> bool {
        self.inner.has_complete_symbol_lookup_index()
    }

    fn search_definitions_persisted(&self, pattern: &str) -> BTreeSet<CodeUnit> {
        self.admit_btree(self.inner.search_definitions_persisted(pattern))
    }

    fn direct_children(&self, code_unit: &CodeUnit) -> Vec<CodeUnit> {
        self.log_children(code_unit);
        self.admit_vec(self.inner.direct_children(code_unit))
    }

    fn get_direct_children(&self, code_unit: &CodeUnit) -> Vec<CodeUnit> {
        self.log_children(code_unit);
        self.admit_vec(self.inner.get_direct_children(code_unit))
    }

    fn direct_children_in_file(&self, code_unit: &CodeUnit) -> Vec<CodeUnit> {
        self.log_children(code_unit);
        self.admit_vec(self.inner.direct_children_in_file(code_unit))
    }

    fn get_members_in_class(&self, class_unit: &CodeUnit) -> Vec<CodeUnit> {
        self.log_children(class_unit);
        self.admit_vec(self.inner.get_members_in_class(class_unit))
    }

    fn parent_of(&self, code_unit: &CodeUnit) -> Option<CodeUnit> {
        self.inner
            .parent_of(code_unit)
            .filter(|parent| self.admit(parent))
    }

    fn ranges(&self, code_unit: &CodeUnit) -> Vec<Range> {
        self.inner.ranges(code_unit)
    }

    fn enclosing_code_unit(&self, file: &ProjectFile, range: &Range) -> Option<CodeUnit> {
        self.inner
            .enclosing_code_unit(file, range)
            .filter(|unit| self.admit(unit))
    }

    fn enclosing_code_unit_for_lines(
        &self,
        file: &ProjectFile,
        start_line: usize,
        end_line: usize,
    ) -> Option<CodeUnit> {
        self.inner
            .enclosing_code_unit_for_lines(file, start_line, end_line)
            .filter(|unit| self.admit(unit))
    }

    fn ranges_of(&self, code_unit: &CodeUnit) -> Vec<Range> {
        self.inner.ranges_of(code_unit)
    }

    fn location_ranges(&self, code_unit: &CodeUnit) -> Vec<Range> {
        self.inner.location_ranges(code_unit)
    }

    fn ranges_with_limit(
        &self,
        code_unit: &CodeUnit,
        max_ranges: usize,
        cancellation: &CancellationToken,
    ) -> (Vec<Range>, usize, bool) {
        self.inner
            .ranges_with_limit(code_unit, max_ranges, cancellation)
    }

    fn get_skeleton(&self, code_unit: &CodeUnit) -> Option<String> {
        self.inner.get_skeleton(code_unit)
    }

    fn get_skeleton_header(&self, code_unit: &CodeUnit) -> Option<String> {
        self.inner.get_skeleton_header(code_unit)
    }

    fn get_skeletons(&self, file: &ProjectFile) -> std::collections::BTreeMap<CodeUnit, String> {
        self.inner
            .get_skeletons(file)
            .into_iter()
            .filter(|(unit, _)| self.admit(unit))
            .collect()
    }

    fn get_source(&self, code_unit: &CodeUnit, include_comments: bool) -> Option<String> {
        self.inner.get_source(code_unit, include_comments)
    }

    fn get_sources(&self, code_unit: &CodeUnit, include_comments: bool) -> BTreeSet<String> {
        self.inner.get_sources(code_unit, include_comments)
    }

    fn signatures(&self, code_unit: &CodeUnit) -> Vec<String> {
        self.inner.signatures(code_unit)
    }

    fn signatures_of(&self, code_unit: &CodeUnit) -> Vec<String> {
        self.inner.signatures_of(code_unit)
    }

    fn signature_metadata(&self, code_unit: &CodeUnit) -> Vec<SignatureMetadata> {
        self.inner.signature_metadata(code_unit)
    }

    fn signature_metadata_of(&self, code_unit: &CodeUnit) -> Vec<SignatureMetadata> {
        self.inner.signature_metadata_of(code_unit)
    }

    fn indexed_source(&self, file: &ProjectFile) -> Option<String> {
        self.inner.indexed_source(file)
    }

    fn indexed_source_matches(&self, file: &ProjectFile, source: &str) -> bool {
        self.inner.indexed_source_matches(file, source)
    }

    fn render_source_fragment(
        &self,
        code_unit: &CodeUnit,
        source: String,
        declaration_start: usize,
    ) -> String {
        self.inner
            .render_source_fragment(code_unit, source, declaration_start)
    }
}

impl ImportAnalysisProvider for MembershipScopedSource<'_> {
    fn imported_code_units_of(
        &self,
        file: &ProjectFile,
    ) -> Arc<brokk_bifrost_core::retention_budget::Accounted<HashSet<CodeUnit>>> {
        brokk_bifrost_core::analyzer::capabilities::uncharged_imported_code_units(
            || -> HashSet<CodeUnit> {
                self.admit_set(self.inner.imported_code_units_of(file).iter().cloned())
            },
        )
    }

    fn referencing_files_of(&self, file: &ProjectFile) -> HashSet<ProjectFile> {
        self.inner.referencing_files_of(file)
    }

    fn referencing_files_of_targets(
        &self,
        targets: &HashSet<ProjectFile>,
        cancellation: &CancellationToken,
    ) -> (HashMap<ProjectFile, HashSet<ProjectFile>>, bool) {
        self.inner
            .referencing_files_of_targets(targets, cancellation)
    }

    fn import_infos_for_files(
        &self,
        files: &[ProjectFile],
    ) -> Option<HashMap<ProjectFile, Vec<ImportInfo>>> {
        self.inner.import_infos_for_files(files)
    }

    fn file_dependency_facts_for_files(
        &self,
        files: &[ProjectFile],
    ) -> Option<HashMap<ProjectFile, FileDependencyFacts>> {
        self.inner.file_dependency_facts_for_files(files)
    }

    fn has_complete_import_resolution_dependencies(&self) -> bool {
        self.inner.has_complete_import_resolution_dependencies()
    }

    fn import_graph_module_path_keys_for_files(
        &self,
        files: &[ProjectFile],
    ) -> Option<HashMap<ProjectFile, Vec<String>>> {
        self.inner.import_graph_module_path_keys_for_files(files)
    }

    fn import_graph_binding_surfaces_for_files(
        &self,
        files: &[ProjectFile],
        cancellation: Option<&CancellationToken>,
    ) -> Option<HashMap<ProjectFile, Vec<ImportGraphBindingSurface>>> {
        self.inner
            .import_graph_binding_surfaces_for_files(files, cancellation)
    }

    fn import_graph_input_digests_for_files(
        &self,
        files: &[ProjectFile],
        cancellation: Option<&CancellationToken>,
    ) -> Option<HashMap<ProjectFile, ImportGraphInputDigests>> {
        self.inner
            .import_graph_input_digests_for_files(files, cancellation)
    }

    fn import_resolution_dependencies_for_files(
        &self,
        files: &[ProjectFile],
        import_infos: Option<&HashMap<ProjectFile, Vec<ImportInfo>>>,
        cancellation: Option<&CancellationToken>,
    ) -> Option<HashMap<ProjectFile, ImportResolutionDependencies>> {
        self.inner
            .import_resolution_dependencies_for_files(files, import_infos, cancellation)
    }

    fn for_each_import_edge_facts_from_infos(
        &self,
        files: &[ProjectFile],
        import_infos: Option<&HashMap<ProjectFile, Vec<ImportInfo>>>,
        selected_ordinals: &HashMap<ProjectFile, Vec<u32>>,
        cancellation: Option<&CancellationToken>,
        visit: &mut dyn FnMut(
            &ProjectFile,
            Vec<ImportedFileEdgeFacts>,
            brokk_bifrost_core::analyzer::capabilities::ImportFileCompleteness,
        ) -> bool,
    ) -> ImportEdgeFactsVisit {
        self.inner.for_each_import_edge_facts_from_infos(
            files,
            import_infos,
            selected_ordinals,
            cancellation,
            visit,
        )
    }

    fn import_resolution_dependencies_for_ordinals(
        &self,
        files: &[ProjectFile],
        import_infos: Option<&HashMap<ProjectFile, Vec<ImportInfo>>>,
        selected_ordinals: &HashMap<ProjectFile, Vec<u32>>,
        cancellation: Option<&CancellationToken>,
    ) -> Option<HashMap<ProjectFile, ImportResolutionDependencies>> {
        self.inner.import_resolution_dependencies_for_ordinals(
            files,
            import_infos,
            selected_ordinals,
            cancellation,
        )
    }

    fn additional_direct_file_dependencies(
        &self,
        files: &[ProjectFile],
        cancellation: &CancellationToken,
    ) -> Option<AdditionalFileDependencies> {
        self.inner
            .additional_direct_file_dependencies(files, cancellation)
    }

    fn import_target_paths(
        &self,
        file: &ProjectFile,
        import: &ImportInfo,
        is_file: &dyn Fn(&std::path::Path) -> bool,
    ) -> Option<Vec<std::path::PathBuf>> {
        self.inner.import_target_paths(file, import, is_file)
    }

    fn import_info_of(&self, token: QueryToken<'_>, file: &ProjectFile) -> Vec<ImportInfo> {
        self.inner.import_info_of(token, file)
    }

    fn import_info_of_checked(
        &self,
        token: QueryToken<'_>,
        file: &ProjectFile,
    ) -> Option<Vec<ImportInfo>> {
        self.inner.import_info_of_checked(token, file)
    }

    fn imported_code_units_from_infos(
        &self,
        file: &ProjectFile,
        imports: &[ImportInfo],
    ) -> Option<Arc<HashSet<CodeUnit>>> {
        self.inner
            .imported_code_units_from_infos(file, imports)
            .map(|units| Arc::new(self.admit_set(units.iter().cloned())))
    }

    fn imported_files_from_infos(
        &self,
        file: &ProjectFile,
        imports: &[ImportInfo],
    ) -> Option<HashSet<ProjectFile>> {
        self.inner.imported_files_from_infos(file, imports)
    }

    fn imported_file_edge_provenance_from_infos(
        &self,
        file: &ProjectFile,
        imports: &[ImportInfo],
    ) -> Option<ImportedFileEdgeTargets> {
        self.inner
            .imported_file_edge_provenance_from_infos(file, imports)
    }

    fn for_each_imported_files_from_infos(
        &self,
        files: &[ProjectFile],
        import_infos: Option<&HashMap<ProjectFile, Vec<ImportInfo>>>,
        cancellation: Option<&CancellationToken>,
        visit: &mut dyn FnMut(&ProjectFile, HashSet<ProjectFile>) -> bool,
    ) -> Option<()> {
        self.inner
            .for_each_imported_files_from_infos(files, import_infos, cancellation, visit)
    }

    fn for_each_imported_file_edges_from_infos(
        &self,
        files: &[ProjectFile],
        import_infos: Option<&HashMap<ProjectFile, Vec<ImportInfo>>>,
        cancellation: Option<&CancellationToken>,
        visit: &mut dyn FnMut(&ProjectFile, ImportedFileEdgeTargets) -> bool,
    ) -> Option<()> {
        self.inner
            .for_each_imported_file_edges_from_infos(files, import_infos, cancellation, visit)
    }

    fn could_import_file(
        &self,
        source_file: &ProjectFile,
        imports: &[ImportInfo],
        target: &ProjectFile,
    ) -> bool {
        self.inner.could_import_file(source_file, imports, target)
    }

    fn prefetch_import_targets(
        &self,
        files: &[ProjectFile],
        import_infos: Option<&HashMap<ProjectFile, Vec<ImportInfo>>>,
        cancellation: &CancellationToken,
    ) {
        self.inner
            .prefetch_import_targets(files, import_infos, cancellation)
    }

    fn prefetch_file_dependency_targets(
        &self,
        files: &[ProjectFile],
        import_infos: Option<&HashMap<ProjectFile, Vec<ImportInfo>>>,
        cancellation: &CancellationToken,
    ) {
        self.inner
            .prefetch_file_dependency_targets(files, import_infos, cancellation)
    }

    fn import_reachability(
        &self,
        source_file: &ProjectFile,
        imports: &[ImportInfo],
        target: &ProjectFile,
    ) -> ImportReachability {
        self.inner.import_reachability(source_file, imports, target)
    }
}

/// The hierarchy as this view sees it. Ancestors are derived through the
/// view itself, so each part's base list counts by that part's membership
/// (an invisible part contributes nothing, an unproven one contributes
/// doubt), never from the analyzer's memo, which merges every physical part.
/// A descendant from the analyzer's index stays only when that derivation
/// names the ancestor. Transitive walks and scoped variants use the trait
/// defaults over these two.
impl TypeHierarchyProvider for MembershipScopedSource<'_> {
    fn get_direct_ancestors(
        &self,
        code_unit: &CodeUnit,
    ) -> brokk_bifrost_core::analyzer::capabilities::HierarchyAnswer {
        let edges: Vec<CodeUnit> = {
            self.direct_ancestors.read(
                &self.read_capability.memo_attribution(),
                |direct_ancestors_memo| {
                    let cached = direct_ancestors_memo
                        .lock()
                        .expect("direct ancestor cache poisoned")
                        .get(code_unit, self)
                        .cloned();
                    if let Some(ancestors) = cached {
                        return ancestors;
                    }
                    // Derive outside the lock: the derivation reads this view's
                    // hierarchy again.
                    let derived =
                        self.doubted(|| self.inner.direct_ancestors_through(self, code_unit));
                    direct_ancestors_memo
                        .lock()
                        .expect("direct ancestor cache poisoned")
                        .insert(code_unit.clone(), derived)
                        .clone()
                },
            )
        };
        brokk_bifrost_core::analyzer::capabilities::HierarchyAnswer::complete(edges)
    }

    fn get_direct_descendants(
        &self,
        code_unit: &CodeUnit,
    ) -> brokk_bifrost_core::analyzer::capabilities::HierarchyAnswer {
        let mut answer =
            brokk_bifrost_core::analyzer::capabilities::HierarchyAnswer::complete(Vec::new());
        for part in self.physical_parts(code_unit) {
            answer.merge(self.inner.get_direct_descendants(&part));
        }
        answer.edges = self
            .descendants_seen_here(code_unit, answer.edges.into_iter().collect())
            .into_iter()
            .collect();
        answer.edges.sort();
        answer
    }

    fn supports_type_hierarchy(&self, code_unit: &CodeUnit) -> bool {
        self.inner.supports_type_hierarchy(code_unit)
    }

    fn get_direct_descendants_within(
        &self,
        code_unit: &CodeUnit,
        scope: &DescendantIndexScope<'_>,
    ) -> Result<
        brokk_bifrost_core::analyzer::capabilities::HierarchyAnswer,
        brokk_bifrost_core::analyzer::capabilities::Cancelled,
    > {
        let mut answer =
            brokk_bifrost_core::analyzer::capabilities::HierarchyAnswer::complete(Vec::new());
        for part in self.physical_parts(code_unit) {
            answer.merge(self.inner.get_direct_descendants_within(&part, scope)?);
        }
        answer.edges = self
            .descendants_seen_here(code_unit, answer.edges.into_iter().collect())
            .into_iter()
            .collect();
        answer.edges.sort();
        Ok(answer)
    }

    fn get_polymorphic_matches<T: CodeUnitIndex>(
        &self,
        target: &CodeUnit,
        analyzer: &T,
    ) -> brokk_bifrost_core::analyzer::capabilities::HierarchyAnswer {
        if !target.is_function() {
            return brokk_bifrost_core::analyzer::capabilities::HierarchyAnswer::complete(
                Vec::new(),
            );
        }
        let Some(parent) = analyzer.parent_of(target) else {
            return brokk_bifrost_core::analyzer::capabilities::HierarchyAnswer::complete(
                Vec::new(),
            );
        };
        self.get_descendants(&parent)
    }
}

impl CSharpSource for MembershipScopedSource<'_> {
    fn record_pack_open(&self, reason: &'static str) {
        self.inner.record_pack_open(reason);
    }
    fn fenced_pack_owner_exists(&self, owner_fqn: &str) -> bool {
        self.inner.fenced_pack_owner_exists(owner_fqn)
    }
    fn pack_open_reason(&self, owner_fqn: &str, member: Option<&str>) -> Option<&'static str> {
        self.inner.pack_open_reason(owner_fqn, member)
    }
    fn model_extension_methods(
        &self,
        member: &str,
    ) -> crate::graph::resolver::CSharpModelExtensionMethods {
        self.inner.model_extension_methods(member)
    }

    fn fenced_pack_active(&self) -> bool {
        self.inner.fenced_pack_active()
    }

    fn read_capability(&self) -> brokk_bifrost_core::analyzer::project_reads::ReadCapability {
        self.read_capability.clone()
    }

    fn persisted_declaration_candidates_by_fqn(
        &self,
        fqn: &str,
        normalized: bool,
    ) -> BTreeSet<CodeUnit> {
        self.admit_btree(
            self.inner
                .persisted_declaration_candidates_by_fqn(fqn, normalized),
        )
    }

    fn persisted_declaration_candidates_by_fqn_limited(
        &self,
        fqn: &str,
        normalized: bool,
        limit: usize,
        continue_query: &mut dyn FnMut() -> bool,
    ) -> LimitedQueryRows<CodeUnit> {
        self.admit_rows(self.inner.persisted_declaration_candidates_by_fqn_limited(
            fqn,
            normalized,
            limit,
            continue_query,
        ))
    }

    fn declaration_candidates_by_identifier(&self, identifier: &str) -> BTreeSet<CodeUnit> {
        self.admit_btree(self.inner.declaration_candidates_by_identifier(identifier))
    }

    fn declaration_candidates_by_identifier_limited(
        &self,
        identifier: &str,
        limit: usize,
        continue_query: &mut dyn FnMut() -> bool,
    ) -> LimitedQueryRows<CodeUnit> {
        self.admit_rows(self.inner.declaration_candidates_by_identifier_limited(
            identifier,
            limit,
            continue_query,
        ))
    }

    fn member_candidates_for_owner(&self, owner_fqn: &str, name: &str) -> BTreeSet<CodeUnit> {
        self.log_type_members(owner_fqn, name);
        self.admit_btree(self.inner.member_candidates_for_owner(owner_fqn, name))
    }

    fn member_candidates_for_owner_limited(
        &self,
        owner_fqn: &str,
        name: &str,
        limit: usize,
        continue_query: &mut dyn FnMut() -> bool,
    ) -> LimitedQueryRows<CodeUnit> {
        self.log_type_members(owner_fqn, name);
        self.admit_rows(self.inner.member_candidates_for_owner_limited(
            owner_fqn,
            name,
            limit,
            continue_query,
        ))
    }

    fn workspace_namespace_exists(&self, namespace: &str) -> bool {
        self.log_namespace(namespace, "");
        self.inner.workspace_namespace_exists(namespace)
    }

    fn compilation_visibility(
        &self,
        reference: &ProjectFile,
        candidate: &ProjectFile,
    ) -> Option<CSharpCompilationVisibility> {
        self.inner.compilation_visibility(reference, candidate)
    }

    fn direct_children_where(
        &self,
        parent: &CodeUnit,
        keep: &dyn Fn(&CodeUnit) -> bool,
    ) -> Vec<CodeUnit> {
        self.log_children(parent);
        self.admit_vec(
            self.inner
                .direct_children(parent)
                .into_iter()
                .filter(|child| keep(child)),
        )
    }

    fn direct_ancestors_through(
        &self,
        view: &dyn CSharpSource,
        code_unit: &CodeUnit,
    ) -> Vec<CodeUnit> {
        self.inner.direct_ancestors_through(view, code_unit)
    }

    fn with_usage_definitions(
        &self,
        token: QueryToken<'_>,
        read: &mut dyn FnMut(&dyn BoundedDefinitionLookup),
    ) {
        self.inner.with_usage_definitions(token, &mut |lookup| {
            let scoped = MembershipScopedLookup {
                inner: lookup,
                source: self,
            };
            read(&scoped);
        });
    }

    fn all_files(&self) -> Vec<ProjectFile> {
        self.inner.all_files()
    }

    fn package_name_of(&self, file: &ProjectFile) -> Option<String> {
        self.inner.package_name_of(file)
    }

    fn file_namespace_hint_limited(
        &self,
        file: &ProjectFile,
        limit: usize,
    ) -> LimitedQueryRows<String> {
        self.inner.file_namespace_hint_limited(file, limit)
    }

    fn import_info_of_limited(
        &self,
        token: QueryToken<'_>,
        file: &ProjectFile,
        limit: usize,
    ) -> LimitedQueryRows<ImportInfo> {
        self.inner.import_info_of_limited(token, file, limit)
    }

    fn workspace_import_info_limited(
        &self,
        limit: usize,
        continue_query: &mut dyn FnMut() -> bool,
    ) -> LimitedQueryRows<ImportInfo> {
        self.inner
            .workspace_import_info_limited(limit, continue_query)
    }

    fn declared_raw_supertypes(&self, code_unit: &CodeUnit) -> Option<Vec<String>> {
        let raw = self.inner.declared_raw_supertypes(code_unit);
        if self.admit_supertypes(code_unit, raw.as_deref().unwrap_or_default()) {
            raw
        } else {
            Some(Vec::new())
        }
    }

    fn raw_supertypes_limited(
        &self,
        code_unit: &CodeUnit,
        limit: usize,
    ) -> LimitedQueryRows<String> {
        let mut batch = self.inner.raw_supertypes_limited(code_unit, limit);
        if !self.admit_supertypes(code_unit, &batch.rows) {
            batch.rows.clear();
        }
        batch
    }

    fn signature_metadata_limited(
        &self,
        code_unit: &CodeUnit,
        limit: usize,
    ) -> LimitedQueryRows<SignatureMetadata> {
        self.inner.signature_metadata_limited(code_unit, limit)
    }

    fn type_identifiers_of(&self, file: &ProjectFile) -> Option<HashSet<String>> {
        self.inner.type_identifiers_of(file)
    }

    fn namespace_of_file(&self, file: &ProjectFile) -> String {
        self.inner.namespace_of_file(file)
    }

    fn namespace_of_file_limited(
        &self,
        file: &ProjectFile,
        limit: usize,
    ) -> LimitedQueryRows<String> {
        self.inner.namespace_of_file_limited(file, limit)
    }

    fn using_namespaces_of(&self, file: &ProjectFile) -> Vec<String> {
        self.inner.using_namespaces_of(file)
    }

    fn using_namespaces_of_limited(
        &self,
        file: &ProjectFile,
        limit: usize,
        continue_query: &mut dyn FnMut() -> bool,
    ) -> LimitedQueryRows<String> {
        self.inner
            .using_namespaces_of_limited(file, limit, continue_query)
    }

    fn using_aliases_of(
        &self,
        file: &ProjectFile,
    ) -> Arc<brokk_bifrost_core::retention_budget::Accounted<HashMap<String, String>>> {
        self.inner.using_aliases_of(file)
    }

    fn using_aliases_of_limited(
        &self,
        file: &ProjectFile,
        limit: usize,
        continue_query: &mut dyn FnMut() -> bool,
    ) -> LimitedQueryRows<(String, String)> {
        self.inner
            .using_aliases_of_limited(file, limit, continue_query)
    }

    fn global_static_using_type_names(
        &self,
    ) -> std::sync::Arc<brokk_bifrost_core::retention_budget::Accounted<Vec<String>>> {
        self.inner.global_static_using_type_names()
    }

    fn global_static_using_type_names_limited(
        &self,
        limit: usize,
        continue_query: &mut dyn FnMut() -> bool,
    ) -> LimitedQueryRows<String> {
        self.inner
            .global_static_using_type_names_limited(limit, continue_query)
    }

    fn global_static_using_types(
        &self,
    ) -> std::sync::Arc<brokk_bifrost_core::retention_budget::Accounted<Vec<CodeUnit>>> {
        self.static_types.read(
            &self.read_capability.memo_attribution(),
            |static_types_memo| {
                static_types_memo
                    .get_or_init(|| {
                        std::sync::Arc::new(
                            brokk_bifrost_core::retention_budget::Accounted::uncharged(
                                self.admit_vec(
                                    self.inner.global_static_using_types().iter().cloned(),
                                ),
                            ),
                        )
                    })
                    .clone()
            },
        )
    }

    fn usage_global_static_using_types(
        &self,
    ) -> std::sync::Arc<brokk_bifrost_core::retention_budget::Accounted<Vec<CodeUnit>>> {
        self.usage_static_types.read(
            &self.read_capability.memo_attribution(),
            |usage_static_types_memo| {
                usage_static_types_memo
                    .get_or_init(|| {
                        std::sync::Arc::new(
                            brokk_bifrost_core::retention_budget::Accounted::uncharged(
                                self.admit_vec(
                                    self.inner.usage_global_static_using_types().iter().cloned(),
                                ),
                            ),
                        )
                    })
                    .clone()
            },
        )
    }

    fn global_using_namespaces(
        &self,
    ) -> std::sync::Arc<brokk_bifrost_core::retention_budget::Accounted<HashSet<String>>> {
        self.inner.global_using_namespaces()
    }

    fn file_using_namespaces_of(&self, token: QueryToken<'_>, file: &ProjectFile) -> Vec<String> {
        self.inner.file_using_namespaces_of(token, file)
    }

    fn sorted_global_using_namespaces(&self) -> Vec<String> {
        self.inner.sorted_global_using_namespaces()
    }

    fn global_using_namespaces_limited(
        &self,
        limit: usize,
        continue_query: &mut dyn FnMut() -> bool,
    ) -> LimitedQueryRows<String> {
        self.inner
            .global_using_namespaces_limited(limit, continue_query)
    }

    fn global_using_aliases(
        &self,
    ) -> std::sync::Arc<brokk_bifrost_core::retention_budget::Accounted<HashMap<String, String>>>
    {
        self.inner.global_using_aliases()
    }

    fn global_using_aliases_limited(
        &self,
        limit: usize,
        continue_query: &mut dyn FnMut() -> bool,
    ) -> LimitedQueryRows<(String, String)> {
        self.inner
            .global_using_aliases_limited(limit, continue_query)
    }
}

/// A [`BoundedDefinitionLookup`] handed to a usage-resolution callback,
/// filtering every candidate it returns through the enclosing
/// [`MembershipScopedSource`].
struct MembershipScopedLookup<'l, 's> {
    inner: &'l dyn BoundedDefinitionLookup,
    source: &'s MembershipScopedSource<'s>,
}

impl BoundedDefinitionLookup for MembershipScopedLookup<'_, '_> {
    fn fqn(&self, fqn: &str) -> Vec<CodeUnit> {
        self.source.admit_vec(self.inner.fqn(fqn))
    }

    fn fqn_in_language(&self, fqn: &str, language: Language) -> Vec<CodeUnit> {
        self.source
            .admit_vec(self.inner.fqn_in_language(fqn, language))
    }

    fn fqn_in_any_language(&self, fqn: &str) -> Vec<CodeUnit> {
        self.source.admit_vec(self.inner.fqn_in_any_language(fqn))
    }

    fn package_exists_in_any_language(&self, package: &str) -> bool {
        self.inner.package_exists_in_any_language(package)
    }

    fn types_in_package(&self, package: &str, simple: &str) -> Vec<CodeUnit> {
        self.source.log_namespace(package, simple);
        self.source
            .admit_vec(self.inner.types_in_package(package, simple))
    }

    fn by_normalized_fqn(&self, normalized: &str) -> Vec<CodeUnit> {
        self.source
            .admit_vec(self.inner.by_normalized_fqn(normalized))
    }

    fn identifier(&self, ident: &str) -> Vec<CodeUnit> {
        self.source.admit_vec(self.inner.identifier(ident))
    }

    fn members_for_owner_name(
        &self,
        owner_fqn: &str,
        normalized_owner_fqn: &str,
        name: &str,
    ) -> Vec<CodeUnit> {
        self.source.log_type_members(owner_fqn, name);
        self.source.admit_vec(self.inner.members_for_owner_name(
            owner_fqn,
            normalized_owner_fqn,
            name,
        ))
    }

    fn members_for_owner(&self, owner: &CodeUnit, name: &str) -> Vec<CodeUnit> {
        self.source.log_type_members(&owner.fq_name(), name);
        self.source
            .admit_vec(self.inner.members_for_owner(owner, name))
    }

    fn file_identifier(&self, file: &ProjectFile, ident: &str) -> Vec<CodeUnit> {
        self.source
            .admit_vec(self.inner.file_identifier(file, ident))
    }

    fn fqn_direct_children(&self, fqn: &str) -> Vec<CodeUnit> {
        self.source.log_namespace(fqn, "");
        self.source.admit_vec(self.inner.fqn_direct_children(fqn))
    }

    fn fqn_exists(&self, fqn: &str) -> bool {
        self.inner.fqn_exists(fqn)
    }

    fn package_exists(&self, package: &str) -> bool {
        self.source.log_namespace(package, "");
        self.inner.package_exists(package)
    }

    fn package_exists_in_language(&self, package: &str, language: Language) -> bool {
        self.inner.package_exists_in_language(package, language)
    }

    fn fqn_prefix_exists(&self, prefix: &str) -> bool {
        self.inner.fqn_prefix_exists(prefix)
    }

    fn fqn_candidates(&self, fqns: Vec<String>) -> Vec<CodeUnit> {
        self.source.admit_vec(self.inner.fqn_candidates(fqns))
    }

    fn file_identifier_in_files(&self, files: &[ProjectFile], ident: &str) -> Vec<CodeUnit> {
        self.source
            .admit_vec(self.inner.file_identifier_in_files(files, ident))
    }
}
