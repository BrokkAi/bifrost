//! Configuration-only answers for targets whose existence the selection proved.
use brokk_bifrost_analysis::IAnalyzer;
use brokk_bifrost_analysis::analyzer::derivation_host;
use brokk_bifrost_core::allocation_size::allocation_size;
use brokk_bifrost_core::analyzer::canonical_hash::CanonicalHasher;
use brokk_bifrost_core::analyzer::model::Language;
use brokk_bifrost_core::retention_budget::Accounted;
use brokk_bifrost_core::retention_budget::RetainedBytes;
use brokk_bifrost_rust::cargo_config::{
    RustCargoConfigDocument, RustCargoConfiguration, is_cargo_configuration_path,
};
use brokk_bifrost_rust::selected_context::{
    RustCallerTargetKind, RustSelectedManifestMount, RustTargetConfiguration,
    RustTargetConfigurationWorkspace,
};
use brokk_bifrost_semantic::analyzer::semantic::derivation::*;
use std::path::Path;

// The store owns the fence and the consumer owns the erased envelope type.
fn with_configuration_preparation<R>(
    inventory: &dyn brokk_bifrost_resolution::inventory::SelectedMountInventory,
    callback: impl FnOnce(&mut Option<PreparationEnvelope>) -> R,
) -> Result<R, brokk_bifrost_analysis::analyzer::store::StoreError> {
    #[cfg(test)]
    if FORCE_MISSING_CONFIGURATION_INVENTORY.with(std::cell::Cell::get) {
        return Err(brokk_bifrost_analysis::analyzer::store::StoreError::new(
            "Rust configuration preparation unsupported by selected inventory",
        ));
    }
    let mut callback = Some(callback);
    let mut answer = None;
    let mut invalid = false;
    inventory.with_rust_configuration_preparation_slot(
        || Box::new(None::<PreparationEnvelope>),
        &mut |erased| {
            let Some(slot) = erased.downcast_mut::<Option<PreparationEnvelope>>() else {
                invalid = true;
                debug_assert!(false, "incorrect Rust configuration preparation slot type");
                return;
            };
            let Some(callback) = callback.take() else {
                invalid = true;
                debug_assert!(false, "Rust configuration preparation slot visited twice");
                return;
            };
            answer = Some(callback(slot));
        },
    )?;
    if invalid {
        return Err(brokk_bifrost_analysis::analyzer::store::StoreError::new(
            "Rust configuration preparation slot invalid",
        ));
    }
    answer.ok_or_else(|| {
        brokk_bifrost_analysis::analyzer::store::StoreError::new(
            "Rust configuration preparation slot unavailable",
        )
    })
}

#[cfg(test)]
thread_local! {
    static FORCE_MISSING_CONFIGURATION_INVENTORY: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct RustUnitConfigurationKey {
    pub manifest_path: String,
    pub target_kind: String,
    pub target_name: String,
}

impl RetainedBytes for RustUnitConfigurationKey {
    fn retained_bytes(&self) -> usize {
        std::mem::size_of::<Self>()
            + allocation_size(self.manifest_path.capacity())
            + allocation_size(self.target_kind.capacity())
            + allocation_size(self.target_name.capacity())
    }
}

fn target_kind(kind: &str) -> Option<RustCallerTargetKind> {
    Some(match kind {
        "lib" => RustCallerTargetKind::Library,
        "bin" => RustCallerTargetKind::Binary,
        "test" => RustCallerTargetKind::Test,
        "example" => RustCallerTargetKind::Example,
        "bench" => RustCallerTargetKind::Bench,
        "build" => RustCallerTargetKind::Build,
        _ => return None,
    })
}

#[derive(Clone, Debug)]
pub struct RustUnitConfigurationFacts(
    pub RustTargetConfiguration,
    pub(super) Option<ReachabilityFailure>,
);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum ReachabilityFailureClass {
    Content,
    Provider,
}
#[derive(Clone, Debug)]
pub(super) struct ReachabilityFailure {
    pub class: ReachabilityFailureClass,
    pub detail: String,
    pub gaps: Vec<brokk_bifrost_rust::cargo_config::RustStandardRootConfigGap>,
}
/// Every recorded configuration gap can leave a reaching build's cfg unknown.
/// Keep this exhaustive when new typed gaps are added.
fn cfg_incomplete_for_gap(
    gap: &brokk_bifrost_rust::cargo_config::RustStandardRootConfigGap,
) -> bool {
    use brokk_bifrost_rust::cargo_config::RustStandardRootConfigGap as Gap;
    match gap {
        Gap::ExternalConfigurationNotModeled { .. }
        | Gap::MalformedConfiguration(_)
        | Gap::ProfileRustflags
        | Gap::RustcArgumentFile
        | Gap::RustcCrateAttribute
        | Gap::BuildStd
        | Gap::UnknownTarget
        | Gap::RustcWrapper
        | Gap::RustcWorkspaceWrapper
        | Gap::Rustc
        | Gap::PathsOverride
        | Gap::SourceReplacement
        | Gap::Replace
        | Gap::UnmodeledProjectManifest(_)
        | Gap::LegacyDependencySyntax(_)
        | Gap::UnevaluatedInvocationConfiguration(_)
        | Gap::UnprovableTargetEdition(_)
        | Gap::UnclassifiedConfiguration => true,
    }
}

fn apply_unprovable_target_edition(
    facts: &mut RustTargetConfiguration,
    editions: &Result<(), String>,
) {
    let Err(error) = editions else {
        return;
    };
    facts.edition = brokk_bifrost_rust::selected_context::RustCargoEdition::Rust2015;
    if let Some(gaps) = &mut facts.standard_root_config_gaps {
        gaps.push(
            brokk_bifrost_rust::cargo_config::RustStandardRootConfigGap::UnprovableTargetEdition(
                error.clone(),
            ),
        );
    }
}

fn finalize_cfg_completeness(
    facts: &mut RustTargetConfiguration,
    failure: Option<&ReachabilityFailure>,
) {
    // Extern-name gaps have separate authority and do not alter cfg atoms.
    // An unexamined member invocation can change both its selected graph and
    // the extern names of any unit it might reach.
    if facts.standard_root_config_gaps.as_ref().is_some_and(|gaps| {
        gaps.iter().any(|gap| matches!(gap, brokk_bifrost_rust::cargo_config::RustStandardRootConfigGap::UnevaluatedInvocationConfiguration(_)))
    }) {
        facts.extern_names_complete = false;
    }
    facts.complete &= failure.is_none()
        && facts.standard_root_acquisition_complete
        && facts
            .standard_root_config_gaps
            .as_ref()
            .is_some_and(|gaps| !gaps.iter().any(cfg_incomplete_for_gap));
}

fn gap_heap_bytes(gap: &brokk_bifrost_rust::cargo_config::RustStandardRootConfigGap) -> usize {
    use brokk_bifrost_rust::cargo_config::RustStandardRootConfigGap as Gap;
    match gap {
        Gap::ExternalConfigurationNotModeled { label, .. }
        | Gap::MalformedConfiguration(label)
        | Gap::UnmodeledProjectManifest(label)
        | Gap::LegacyDependencySyntax(label)
        | Gap::UnevaluatedInvocationConfiguration(label)
        | Gap::UnprovableTargetEdition(label) => allocation_size(label.capacity()),
        _ => 0,
    }
}
impl RetainedBytes for ReachabilityFailure {
    fn retained_bytes(&self) -> usize {
        std::mem::size_of::<Self>()
            + allocation_size(self.detail.capacity())
            + allocation_size(
                self.gaps.capacity()
                    * std::mem::size_of::<
                        brokk_bifrost_rust::cargo_config::RustStandardRootConfigGap,
                    >(),
            )
            + self.gaps.iter().map(gap_heap_bytes).sum::<usize>()
    }
}
fn reaching_failure(
    class: ReachabilityFailureClass,
    detail: String,
    gaps: Vec<brokk_bifrost_rust::cargo_config::RustStandardRootConfigGap>,
) -> ReachabilityFailure {
    ReachabilityFailure {
        class,
        detail,
        gaps,
    }
}
fn collected_reaching_gaps(
    all: &[(
        std::path::PathBuf,
        Vec<brokk_bifrost_rust::cargo_config::RustStandardRootConfigGap>,
    )],
    global: &[brokk_bifrost_rust::cargo_config::RustStandardRootConfigGap],
    current: &[brokk_bifrost_rust::cargo_config::RustStandardRootConfigGap],
) -> Vec<brokk_bifrost_rust::cargo_config::RustStandardRootConfigGap> {
    all.iter()
        .flat_map(|(_, gaps)| gaps.iter())
        .chain(global)
        .chain(current)
        .cloned()
        .collect()
}
impl RetainedBytes for RustUnitConfigurationFacts {
    fn retained_bytes(&self) -> usize {
        std::mem::size_of::<Self>()
            + self.1.as_ref().map_or(0, |failure| {
                failure
                    .retained_bytes()
                    .saturating_sub(std::mem::size_of_val(failure))
            })
            + self.0.standard_root_config_gaps.as_ref().map_or(0, |gaps| {
                use brokk_bifrost_rust::cargo_config::RustStandardRootConfigGap;
                allocation_size(gaps.capacity() * std::mem::size_of::<RustStandardRootConfigGap>())
                    + gaps.iter().map(gap_heap_bytes).sum::<usize>()
            })
            + allocation_size(
                self.0.extern_name_gaps.capacity()
                    * std::mem::size_of::<brokk_bifrost_rust::selected_context::RustExternNameGap>(
                    ),
            )
            + self
                .0
                .extern_name_gaps
                .iter()
                .map(|gap| {
                    allocation_size(gap.declaring_manifest.capacity())
                        + allocation_size(gap.dependency_key.capacity())
                        + allocation_size(gap.kind.capacity())
                        + gap
                            .target_predicate
                            .as_ref()
                            .map_or(0, |s| allocation_size(s.capacity()))
                })
                .sum::<usize>()
            + self
                .0
                .cfg_atoms
                .iter()
                .chain(&self.0.features)
                .chain(&self.0.extern_names)
                .map(|s| {
                    allocation_size(s.capacity())
                        + std::mem::size_of::<String>()
                        + 4 * std::mem::size_of::<usize>()
                })
                .sum::<usize>()
    }
}

pub struct RustUnitConfiguration;

#[cfg(test)]
thread_local! {
    pub(super) static INVOCATION_MEMBER_EXPANSIONS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static CONFIGURATION_PREPARATIONS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static CONFIGURATION_MANIFEST_PARSES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    pub(super) static REACHING_ROOT_INDEX_BUILDS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static CONFIGURATION_INPUT_FAILURES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static FAIL_REACHING_ROOT: std::cell::RefCell<Option<std::path::PathBuf>> = const { std::cell::RefCell::new(None) };
    static REACHING_ABSENCE_PROBES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static ALL_ABSENCE_PROBES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static FORCE_ABSENCE_FALLBACK: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    static CANCEL_DURING_REPLAY: std::cell::RefCell<Option<brokk_bifrost_core::cancellation::CancellationToken>> = const { std::cell::RefCell::new(None) };
}

/// Owned by one continuously live selected-reader fence, never shared across
/// requests. Every consumer replays the same reads into its own capture.
struct ParsedConfiguration {
    reads: Vec<brokk_bifrost_analysis::analyzer::ReadKey>,
    workspace: std::cell::RefCell<RustTargetConfigurationWorkspace>,
    workspace_failures: brokk_bifrost_rust::selected_context::RustSelectedWorkspaceFailures,
    direct: RustCargoConfiguration,
    locks: super::file_dependency_evidence::SelectedCargoLockCatalog,
    retained_bytes: usize,
}
impl RetainedBytes for ParsedConfiguration {
    fn retained_bytes(&self) -> usize {
        std::mem::size_of::<Self>().saturating_add(self.retained_bytes)
    }
}

/// Each entry owns the charge for both its value and its ordered-map key/node.
struct PreparedAcquisition {
    value: (
        RustCargoConfiguration,
        brokk_bifrost_analysis::analyzer::ReadKey,
    ),
    projection: Option<[u8; 32]>,
    map_entry_bytes: usize,
}
impl PreparedAcquisition {
    fn new(
        value: (
            RustCargoConfiguration,
            brokk_bifrost_analysis::analyzer::ReadKey,
        ),
        directory: &Path,
    ) -> Self {
        // The immutable acquired configuration and its read projection share
        // the same selected-fence lifetime.
        let projection = value.0.standard_root_read_projection();
        Self {
            value,
            projection,
            map_entry_bytes: map_entry_bytes::<Self>(directory),
        }
    }
}
impl RetainedBytes for PreparedAcquisition {
    fn retained_bytes(&self) -> usize {
        std::mem::size_of::<Self>()
            .saturating_add(self.map_entry_bytes)
            .saturating_add(
                self.value
                    .retained_bytes()
                    .saturating_sub(std::mem::size_of_val(&self.value)),
            )
    }
}
struct PreparedLockProofs {
    value: brokk_bifrost_rust::cargo_lock_identity::CargoLockAssociations,
    map_entry_bytes: usize,
}
impl RetainedBytes for PreparedLockProofs {
    fn retained_bytes(&self) -> usize {
        use brokk_bifrost_core::allocation_size::allocation_size;
        use brokk_bifrost_core::hash::allocated_table_slot_bytes;
        use brokk_bifrost_rust::cargo_lock_identity::{
            CargoLockAssociation, CargoLockAssociationKey, CargoLockChecksum, CargoLockedPackage,
        };
        fn key_heap(key: &CargoLockAssociationKey) -> usize {
            allocation_size(key.owner_manifest.capacity())
                .saturating_add(allocation_size(key.dependency_key.capacity()))
                .saturating_add(
                    key.target_predicate
                        .as_ref()
                        .map_or(0, |value| allocation_size(value.capacity())),
                )
        }
        let table = allocated_table_slot_bytes::<(CargoLockAssociationKey, CargoLockAssociation)>(
            self.value.capacity(),
        );
        let entries = self
            .value
            .iter()
            .map(|(key, association)| {
                let value = match association {
                    CargoLockAssociation::LocalPatch { package, evidence } => {
                        allocation_size(std::mem::size_of::<CargoLockedPackage>())
                            .saturating_add(key_heap(&package.key))
                            .saturating_add(allocation_size(package.lock_path.capacity()))
                            .saturating_add(allocation_size(
                                package.dependency_reference.capacity(),
                            ))
                            .saturating_add(allocation_size(package.name.capacity()))
                            .saturating_add(allocation_size(package.version.capacity()))
                            .saturating_add(
                                package
                                    .source
                                    .as_ref()
                                    .map_or(0, |value| allocation_size(value.capacity())),
                            )
                            .saturating_add(match &package.checksum {
                                CargoLockChecksum::Missing => 0,
                                CargoLockChecksum::Sha256(value)
                                | CargoLockChecksum::Malformed(value) => {
                                    allocation_size(value.capacity())
                                }
                            })
                            .saturating_add(allocation_size(evidence.manifest.capacity()))
                    }
                    _ => 0,
                };
                key_heap(key).saturating_add(value)
            })
            .sum::<usize>();
        std::mem::size_of::<Self>()
            .saturating_add(self.map_entry_bytes)
            .saturating_add(table)
            .saturating_add(entries)
    }
}
fn map_entry_bytes<T>(directory: &Path) -> usize {
    use brokk_bifrost_core::allocation_size::allocation_size;
    allocation_size(directory.as_os_str().len())
        .saturating_add(std::mem::size_of::<std::path::PathBuf>())
        .saturating_add(std::mem::size_of::<Accounted<T>>())
        .saturating_add(4 * std::mem::size_of::<usize>())
}
#[derive(Default)]
struct PreparationEnvelope {
    configuration: Option<Result<ConfigurationPreparation, String>>,
    root_facts: std::collections::BTreeMap<std::path::PathBuf, Accounted<RootCertificateFacts>>,
}

#[derive(Clone, Copy)]
pub(super) struct RootCertificateFacts {
    pub oid: git2::Oid,
    pub no_core: bool,
    pub no_std: bool,
    pub shadow_core: bool,
    pub shadow_std: bool,
    pub parse_error: bool,
    pub map_entry_bytes: usize,
}
impl RetainedBytes for RootCertificateFacts {
    fn retained_bytes(&self) -> usize {
        std::mem::size_of::<Self>() + self.map_entry_bytes
    }
}

/// Root facts share the configuration fence; a failed fetch installs nothing.
pub(super) fn root_certificate_facts(
    analyzer: &dyn IAnalyzer,
    operation: &dyn brokk_bifrost_analysis::analyzer::operation::RustSelectedOperation<'_>,
    root: &brokk_bifrost_core::analyzer::model::ProjectFile,
    fetch: impl FnOnce() -> Option<RootCertificateFacts>,
) -> Option<RootCertificateFacts> {
    let inventory = operation.inventory();
    if inventory.selected_read_cancellation().is_cancelled() {
        super::std_types::operational_proof_stop(
            brokk_bifrost_core::analyzer::query_read_incomplete::ProofStop::Cancelled(
                "standard root configuration cancelled",
            ),
        );
        return None;
    }
    let binding = inventory.derivation_reader_binding().map_err(|_| {
        if inventory.selected_read_cancellation().is_cancelled() {
            super::std_types::operational_proof_stop(brokk_bifrost_core::analyzer::query_read_incomplete::ProofStop::Cancelled("standard root configuration cancelled"));
        } else {
            super::std_types::unavailable_proof_input(brokk_bifrost_core::analyzer::query_read_incomplete::ProviderProofStop::StandardRootReadFenceUnavailable);
        }
    }).ok()?;
    let path = root.rel_path();
    let cached =
        with_configuration_preparation(inventory, |slot: &mut Option<PreparationEnvelope>| {
            slot.get_or_insert_with(PreparationEnvelope::default)
                .root_facts
                .get(path)
                .map(|facts| **facts)
        })
        .map_err(|_| {
            if inventory.selected_read_cancellation().is_cancelled() {
                super::std_types::operational_proof_stop(
                brokk_bifrost_core::analyzer::query_read_incomplete::ProofStop::Cancelled("standard root configuration cancelled"));
            } else {
                super::std_types::unavailable_proof_input(brokk_bifrost_core::analyzer::query_read_incomplete::ProviderProofStop::StandardRootReadFenceUnavailable);
            }
        })
        .ok()?;
    let value = if let Some(value) = cached {
        value
    } else {
        let mut value = fetch()?;
        if inventory.selected_read_cancellation().is_cancelled() {
            super::std_types::operational_proof_stop(
                brokk_bifrost_core::analyzer::query_read_incomplete::ProofStop::Cancelled(
                    "standard root configuration cancelled",
                ),
            );
            return None;
        }
        if !inventory.derivation_read_still_bound(&binding) {
            super::std_types::unavailable_proof_input(brokk_bifrost_core::analyzer::query_read_incomplete::ProviderProofStop::StandardRootReadFenceChanged);
            return None;
        }
        value.map_entry_bytes = map_entry_bytes::<RootCertificateFacts>(path);
        let rust =
            brokk_bifrost_analysis::analyzer::resolve_analyzer::<super::RustAnalyzer>(analyzer)
                .expect("Rust analyzer");
        let charged = Accounted::charged_required(rust.analyzer_store().retention_budget(), value);
        with_configuration_preparation(inventory, |slot: &mut Option<PreparationEnvelope>| {
                slot.get_or_insert_with(PreparationEnvelope::default)
                    .root_facts
                    .insert(path.to_path_buf(), charged);
            })
            .map_err(|_| {
                if inventory.selected_read_cancellation().is_cancelled() {
    super::std_types::operational_proof_stop(brokk_bifrost_core::analyzer::query_read_incomplete::ProofStop::Cancelled("standard root configuration cancelled"));
} else {
    super::std_types::unavailable_proof_input(brokk_bifrost_core::analyzer::query_read_incomplete::ProviderProofStop::StandardRootReadFenceUnavailable);
}
            })
            .ok()?;
        value
    };
    analyzer.record_read(
        brokk_bifrost_analysis::analyzer::read_ledger::ReadKey::file(
            Language::Rust,
            brokk_bifrost_core::path_utils::rel_path_string(root),
            value.oid,
            brokk_bifrost_core::gitblob::ParseVariant::Empty,
        ),
    );
    Some(value)
}

// The authority permits reuse only in the project observation window that
// produced these exact absence observations. Each receipt is still replayed
// into every consuming unit, including units with a deterministic failure.
struct AbsenceObservations {
    authority: brokk_bifrost_core::analyzer::project::ExactAbsenceAuthority,
    receipt: brokk_bifrost_analysis::analyzer::i_analyzer::QueryReadReceipt,
}

impl AbsenceObservations {
    fn replay_if_current(&self, analyzer: &dyn IAnalyzer) -> bool {
        #[cfg(test)]
        if FORCE_ABSENCE_FALLBACK.with(std::cell::Cell::get) {
            return false;
        }
        let Some(current) = analyzer.project().exact_absence_authority() else {
            return false;
        };
        if !self.authority.is_live() || !current.is_live() || !self.authority.same_window(&current)
        {
            return false;
        }
        self.receipt.replay(analyzer);
        // The captured input is stable only inside this selected fence. Keep
        // enclosing derivations and cross-operation request memos from reusing
        // their answers in a different fence, while the subreceipt stays local.
        brokk_bifrost_analysis::analyzer::i_analyzer::join_execution_dependence(analyzer);
        true
    }

    fn heap_bytes(&self) -> usize {
        self.receipt
            .conservative_retained_bytes()
            .saturating_sub(std::mem::size_of_val(&self.receipt))
    }
}

fn probe_exact_absence(analyzer: &dyn IAnalyzer, path: &Path) -> bool {
    #[cfg(test)]
    ALL_ABSENCE_PROBES.with(|count| count.set(count.get() + 1));
    let project = analyzer.project();
    let answer = if project
        .exact_absence_authority()
        .is_some_and(|authority| authority.is_live())
    {
        project.probe_exact_path_absence_in_window(path)
    } else {
        project.probe_exact_path_absence(path)
    };
    answer == brokk_bifrost_core::analyzer::project::ProjectPathAbsence::ProvenAbsent
}

fn mark_window_observation_once(analyzer: &dyn IAnalyzer, marked: &mut bool) {
    if !*marked
        && analyzer
            .project()
            .exact_absence_authority()
            .is_some_and(|authority| authority.is_live())
    {
        brokk_bifrost_analysis::analyzer::i_analyzer::join_execution_dependence(analyzer);
        *marked = true;
    }
}

struct AbsenceObservationBuilder {
    authority: Option<brokk_bifrost_core::analyzer::project::ExactAbsenceAuthority>,
    receipt: Option<brokk_bifrost_analysis::analyzer::i_analyzer::QueryReadReceipt>,
    outer_marked: bool,
}

impl AbsenceObservationBuilder {
    fn new(analyzer: &dyn IAnalyzer) -> Self {
        Self {
            authority: analyzer
                .project()
                .exact_absence_authority()
                .filter(|authority| authority.is_live()),
            receipt: None,
            outer_marked: false,
        }
    }

    fn probe(&mut self, analyzer: &dyn IAnalyzer, path: &Path) -> bool {
        use brokk_bifrost_analysis::analyzer::i_analyzer::QueryReadReceipt;
        if self.authority.is_none() {
            let absent = probe_exact_absence(analyzer, path);
            if absent {
                mark_window_observation_once(analyzer, &mut self.outer_marked);
            }
            return absent;
        }
        let (absent, receipt) =
            QueryReadReceipt::capture(analyzer, || probe_exact_absence(analyzer, path));
        if absent {
            self.record(receipt);
            // This mark belongs to the caller, not the reusable subreceipt.
            mark_window_observation_once(analyzer, &mut self.outer_marked);
        }
        absent
    }

    fn record(&mut self, receipt: brokk_bifrost_analysis::analyzer::i_analyzer::QueryReadReceipt) {
        if !receipt.reads_allow_request_replay() {
            self.authority = None;
            self.receipt = None;
        } else if let Some(existing) = &mut self.receipt {
            existing.extend(&receipt);
        } else {
            self.receipt = Some(receipt);
        }
    }

    fn finish(self, analyzer: &dyn IAnalyzer) -> Option<AbsenceObservations> {
        let authority = self.authority?;
        let current = analyzer.project().exact_absence_authority()?;
        if !authority.is_live() || !current.is_live() || !authority.same_window(&current) {
            return None;
        }
        let mut receipt = self.receipt?;
        receipt.retain_root();
        Some(AbsenceObservations { authority, receipt })
    }
}

struct ConfigurationPreparation {
    parsed: Accounted<ParsedConfiguration>,
    lock_proofs: std::collections::BTreeMap<std::path::PathBuf, Accounted<PreparedLockProofs>>,
    acquired: std::collections::BTreeMap<std::path::PathBuf, Accounted<PreparedAcquisition>>,
    rejected_roots:
        std::collections::BTreeMap<std::path::PathBuf, Accounted<PreparedRootRejection>>,
    reaching: Option<PreparedReachingOutcome>,
}

struct PreparedRootRejection {
    detail: String,
    map_entry_bytes: usize,
}

impl RetainedBytes for PreparedRootRejection {
    fn retained_bytes(&self) -> usize {
        std::mem::size_of::<Self>()
            .saturating_add(self.map_entry_bytes)
            .saturating_add(allocation_size(self.detail.capacity()))
    }
}

fn retained_root_rejection(directory: &Path, detail: String) -> Accounted<PreparedRootRejection> {
    let value = PreparedRootRejection {
        detail,
        map_entry_bytes: map_entry_bytes::<PreparedRootRejection>(directory),
    };
    derivation_host::with_current_analyzer(|analyzer| {
        let rust =
            brokk_bifrost_analysis::analyzer::resolve_analyzer::<super::RustAnalyzer>(analyzer)
                .expect("Rust analyzer");
        Accounted::charged_required(rust.analyzer_store().retention_budget(), value)
    })
}

enum PreparedReachingOutcome {
    Ready(Accounted<PreparedReachingRoots>),
    Failed(Accounted<PreparedReachingFailure>),
}
struct PreparedReachingFailure {
    failure: ReachabilityFailure,
    absent_paths: Vec<std::path::PathBuf>,
    present_paths: Vec<std::path::PathBuf>,
    absence_observations: Option<AbsenceObservations>,
}
impl RetainedBytes for PreparedReachingFailure {
    fn retained_bytes(&self) -> usize {
        std::mem::size_of::<Self>()
            + self
                .failure
                .retained_bytes()
                .saturating_sub(std::mem::size_of_val(&self.failure))
            + allocation_size(
                self.absent_paths.capacity() * std::mem::size_of::<std::path::PathBuf>(),
            )
            + self
                .absent_paths
                .iter()
                .map(|path| allocation_size(path.capacity()))
                .sum::<usize>()
            + self
                .absence_observations
                .as_ref()
                .map_or(0, AbsenceObservations::heap_bytes)
            + self
                .present_paths
                .retained_bytes()
                .saturating_sub(std::mem::size_of_val(&self.present_paths))
    }
}
fn deterministic_reaching_failure(
    failure: ReachabilityFailure,
    absent_paths: std::collections::BTreeSet<std::path::PathBuf>,
    present_paths: std::collections::BTreeSet<std::path::PathBuf>,
    observations: AbsenceObservationBuilder,
) -> PreparedReachingOutcome {
    derivation_host::with_current_analyzer(|analyzer| {
        let rust =
            brokk_bifrost_analysis::analyzer::resolve_analyzer::<super::RustAnalyzer>(analyzer)
                .expect("Rust analyzer");
        PreparedReachingOutcome::Failed(Accounted::charged_required(
            rust.analyzer_store().retention_budget(),
            PreparedReachingFailure {
                failure,
                absent_paths: absent_paths.into_iter().collect(),
                present_paths: present_paths.into_iter().collect(),
                absence_observations: observations.finish(analyzer),
            },
        ))
    })
}

struct PreparedReachingRoots {
    by_manifest: std::collections::BTreeMap<std::path::PathBuf, Vec<std::path::PathBuf>>,
    by_root: std::collections::BTreeMap<std::path::PathBuf, Vec<std::path::PathBuf>>,
    unmodeled_target_roots: std::collections::BTreeSet<std::path::PathBuf>,
    absent_paths: Vec<std::path::PathBuf>,
    present_paths: Vec<std::path::PathBuf>,
    global_config_gaps: Vec<brokk_bifrost_rust::cargo_config::RustStandardRootConfigGap>,
    absence_observations: Option<AbsenceObservations>,
}
impl RetainedBytes for PreparedReachingRoots {
    fn retained_bytes(&self) -> usize {
        fn map_bytes(
            map: &std::collections::BTreeMap<std::path::PathBuf, Vec<std::path::PathBuf>>,
        ) -> usize {
            map.iter()
                .map(|(key, values)| {
                    allocation_size(key.capacity())
                        + allocation_size(
                            values.capacity() * std::mem::size_of::<std::path::PathBuf>(),
                        )
                        + values
                            .iter()
                            .map(|v| allocation_size(v.capacity()))
                            .sum::<usize>()
                        + std::mem::size_of::<(std::path::PathBuf, Vec<std::path::PathBuf>)>()
                        + 4 * std::mem::size_of::<usize>()
                })
                .sum()
        }
        std::mem::size_of::<Self>() + map_bytes(&self.by_manifest) + map_bytes(&self.by_root)
            + allocation_size(self.unmodeled_target_roots.len() * (std::mem::size_of::<std::path::PathBuf>() + 4 * std::mem::size_of::<usize>()))
            + self.unmodeled_target_roots.iter().map(|path| allocation_size(path.capacity())).sum::<usize>()
            + self.absence_observations.as_ref().map_or(0, AbsenceObservations::heap_bytes)
            + self.absent_paths.retained_bytes().saturating_sub(std::mem::size_of_val(&self.absent_paths))
            + self.present_paths.retained_bytes().saturating_sub(std::mem::size_of_val(&self.present_paths))
            + allocation_size(self.global_config_gaps.capacity() * std::mem::size_of::<brokk_bifrost_rust::cargo_config::RustStandardRootConfigGap>())
            + self.global_config_gaps.iter().map(|gap| match gap {
                brokk_bifrost_rust::cargo_config::RustStandardRootConfigGap::ExternalConfigurationNotModeled { label, .. }
                | brokk_bifrost_rust::cargo_config::RustStandardRootConfigGap::MalformedConfiguration(label)
                | brokk_bifrost_rust::cargo_config::RustStandardRootConfigGap::UnmodeledProjectManifest(label)
                | brokk_bifrost_rust::cargo_config::RustStandardRootConfigGap::LegacyDependencySyntax(label)
                | brokk_bifrost_rust::cargo_config::RustStandardRootConfigGap::UnevaluatedInvocationConfiguration(label) => allocation_size(label.capacity()),
                _ => 0,
            }).sum::<usize>()
    }
}
impl DerivationKind for RustUnitConfiguration {
    type Key = RustUnitConfigurationKey;
    type Output = RustUnitConfigurationFacts;
    const ID: DerivationKindId = DerivationKindId("derivation:rust_unit_configuration:v1");
    const QUESTION_SHAPE:
        brokk_bifrost_semantic::analyzer::semantic::read_ledger::PersistedDerivationFamily =
        brokk_bifrost_semantic::analyzer::semantic::read_ledger::PersistedDerivationFamily::new(
            Self::ID,
            true,
            false,
            true,
            true,
        );
    const STRATUM: u16 = 0;
    // Directory absence depends on the full symlink/ignore/case-fold probe,
    // not a file-absence key. Each new revision must rerun that probe.
    const VERIFY: Verification = Verification::Recompute;
    const CHILDREN: &'static [(DerivationKindId, u16)] = &[];
    fn question(key: &Self::Key) -> DerivationQuestion {
        DerivationQuestion {
            language: Some(Language::Rust),
            subject: None,
            rel_path: Some(key.manifest_path.clone().into()),
            name: Some(
                serde_json::to_string(&(&key.target_kind, &key.target_name))
                    .expect("target key serializes")
                    .into(),
            ),
        }
    }
    fn key_from_question(q: &DerivationQuestion) -> Option<Self::Key> {
        if q.language != Some(Language::Rust) || q.subject.is_some() {
            return None;
        }
        let (kind, name): (String, String) = serde_json::from_str(q.name.as_deref()?).ok()?;
        target_kind(&kind)?;
        let manifest_path = q.rel_path.as_deref()?;
        if Path::new(manifest_path).file_name()? != "Cargo.toml" {
            return None;
        }
        Some(RustUnitConfigurationKey {
            manifest_path: manifest_path.into(),
            target_kind: kind,
            target_name: name,
        })
    }
    fn compute<R: DerivationRevision, A: DerivationAuthority>(
        &self,
        _: &mut DerivationFrame<'_, R, A>,
        key: &Self::Key,
    ) -> Computed<Self::Output> {
        let _scope = brokk_bifrost_core::attribution::enter_scope(
            "rust_unit_configuration",
            brokk_bifrost_core::attribution::CoverageClass::RecomputeOnCurrency,
        );
        let result = derivation_host::with_bound_inventory(|inventory| {
            if inventory.selected_read_cancellation().is_cancelled() {
                return Err("cancelled".to_string());
            }
            if !inventory
                .proves_configuration_only_selection()
                .map_err(|error| error.to_string())?
            {
                return Ok(None);
            }
            let snapshot = derivation_host::selected_rust_snapshot(inventory)?;
            if !inventory.rust_source_listing_complete(
                &snapshot,
                brokk_bifrost_analysis::analyzer::store::rust_source_listing_derivation_identity(),
            ).map_err(|error| error.to_string())? {
                return Ok(None);
            }
            with_configuration_preparation(inventory,
                    |envelope: &mut Option<PreparationEnvelope>| {
                        if inventory.selected_read_cancellation().is_cancelled() {
                            *envelope = None;
                            return Err("cancelled".to_string());
                        }
                        let slot = &mut envelope.get_or_insert_with(PreparationEnvelope::default).configuration;
                        if slot.is_none() {
                            #[cfg(test)]
                            CONFIGURATION_PREPARATIONS.with(|count| count.set(count.get() + 1));
                            // Acquisition is operational and must be retried on the
                            // same fence; only outcomes computed from recorded inputs
                            // may be retained in the preparation slot.
                            #[cfg(test)]
                            let inputs = if CONFIGURATION_INPUT_FAILURES.with(|remaining| {
                                if remaining.get() == 0 { false } else { remaining.set(remaining.get() - 1); true }
                            }) {
                                Err("injected configuration input failure".to_owned())
                            } else {
                                inventory.rust_configuration_inputs(&snapshot).map_err(|e| e.to_string())
                            };
                            #[cfg(not(test))]
                            let inputs = inventory.rust_configuration_inputs(&snapshot).map_err(|e| e.to_string());
                            let inputs = match inputs {
                                Ok(inputs) => inputs,
                                Err(_) if inventory.selected_read_cancellation().is_cancelled() => return Err("cancelled".to_owned()),
                                Err(error) => return Err(error),
                            };
                            let unavailable = match inventory
                                .rust_unavailable_configuration_inputs(&snapshot)
                            {
                                Ok(unavailable) => unavailable,
                                Err(error)
                                    if error.is_cancelled()
                                        || inventory
                                            .selected_read_cancellation()
                                            .is_cancelled() =>
                                {
                                    return Err("cancelled".to_owned());
                                }
                                Err(error) => return Err(error.to_string()),
                            };
                            let prepared = (|| {
                                let (manifests, failed_workspace_manifests) =
                                    selected_manifests_with_check(&inputs, &mut || {
                                        if inventory.selected_read_cancellation().is_cancelled() {
                                            Err("cancelled".to_string())
                                        } else {
                                            Ok(())
                                        }
                                    })?;
                                for entry in &unavailable {
                                    // An unreadable Cargo.toml has unknown contents and may
                                    // declare path dependencies reaching any sibling crate, so it
                                    // fails closed like an unparseable manifest rather than
                                    // joining `failed_workspace_manifests`.
                                    let path = Path::new(&entry.rel_path);
                                    if super::file_dependency_evidence::cargo_input(path) {
                                        return Err(format!(
                                            concat!(
                                                "selected Cargo configuration input '{}' ",
                                                "is unavailable ({})"
                                            ),
                                            entry.rel_path,
                                            entry.cause.as_str(),
                                        ));
                                    }
                                }
                                let reads = configuration_input_reads(&inputs)?;
                                let direct = direct_configuration_with_check(&inputs, &mut || {
                                    if inventory.selected_read_cancellation().is_cancelled() {
                                        Err("cancelled".to_string())
                                    } else {
                                        Ok(())
                                    }
                                })?;
                                let bytes =
                                    inputs.iter().fold(0usize, |sum, (path, oid, contents)| {
                                        sum.saturating_add(path.capacity())
                                            .saturating_add(oid.capacity())
                                            .saturating_add(contents.capacity().saturating_mul(64))
                                            .saturating_add(4096)
                                    });
                                let workspace = RustTargetConfigurationWorkspace::new_with_check(manifests, &mut || {
                                    if inventory.selected_read_cancellation().is_cancelled() { Err("cancelled".to_string()) } else { Ok(()) }
                                })?;
                                // The shared scan uses explicit members and direct
                                // path declarations only. Registry patches do not
                                // add workspace members, so this failure view does
                                // not depend on the configuration's patch layers.
                                let workspace_failures = if !failed_workspace_manifests.is_empty()
                                    || workspace.manifests().values().any(|manifest| manifest.facts.dependencies.iter().any(|dependency| dependency.workspace_inherited)) {
                                    workspace.workspace_failures(&direct, &failed_workspace_manifests, &mut || {
                                        if inventory.selected_read_cancellation().is_cancelled() { Err("cancelled".to_string()) } else { Ok(()) }
                                    })?
                                } else { Default::default() };
                                let failure_bytes = workspace_failures.retained_bytes()
                                    .saturating_sub(std::mem::size_of_val(&workspace_failures));
                                let locks = super::file_dependency_evidence::SelectedCargoLockCatalog::from_selected_inputs(&inputs, &workspace, &workspace_failures, &mut || {
                                    if inventory.selected_read_cancellation().is_cancelled() { Err("cancelled".to_string()) } else { Ok(()) }
                                })?;
                                let parsed = ParsedConfiguration { reads, workspace: std::cell::RefCell::new(workspace), workspace_failures, direct, locks, retained_bytes: bytes.saturating_add(failure_bytes) };
                                let parsed = derivation_host::with_current_analyzer(|analyzer| {
                                    let rust = brokk_bifrost_analysis::analyzer::resolve_analyzer::<super::RustAnalyzer>(analyzer).expect("Rust analyzer");
                                    Accounted::charged_required(rust.analyzer_store().retention_budget(), parsed)
                                });
                                Ok(ConfigurationPreparation {
                                    parsed,
                                    lock_proofs: Default::default(),
                                    acquired: Default::default(),
                                    rejected_roots: Default::default(),
                                    reaching: None,
                                })
                            })();
                            if inventory.selected_read_cancellation().is_cancelled() {
                                return Err("cancelled".to_string());
                            }
                            *slot = Some(prepared);
                        }
                        let mut reach_failure = None;
                        let result = (|| {
                            let prepared = slot
                                .as_mut()
                                .expect("prepared above")
                                .as_mut()
                                .map_err(|error| error.clone())?;
                            let parsed = &prepared.parsed;
                            let mut workspace = parsed.workspace.borrow_mut();
                            // Each proof receives the inputs consumed by the shared preparation.
                            derivation_host::with_current_analyzer(|analyzer| {
                                for read in &parsed.reads { analyzer.record_read(read.clone()); }
                            });
                            if let Some(error) = parsed.workspace_failures.intrinsic_error_for_manifest(Path::new(&key.manifest_path)) {
                                return Err(format!("invalid Cargo workspace: {error}"));
                            }
                            let mut just_built = false;
                            if prepared.reaching.is_none() {
                                #[cfg(test)]
                                REACHING_ROOT_INDEX_BUILDS.with(|count| count.set(count.get() + 1));
                                let mut observations = derivation_host::with_current_analyzer(AbsenceObservationBuilder::new);
                                let (seeds, complete) = workspace.root_members_with_failures(&parsed.workspace_failures);
                                if !complete {
                                    let error = "Cargo workspace roots are incomplete".to_owned();
                                    reach_failure = Some(reaching_failure(ReachabilityFailureClass::Content, error.clone(), Vec::new()));
                                    return Err(error);
                                }
                                let roots: Vec<_> = seeds.keys().cloned().collect();
                                // This is required request-owned state, so bound it
                                // before allocating an arbitrarily large relation.
                                const MAX_REACHING_ROOTS: usize = 16_384;
                                const MAX_REACHING_RELATIONS: usize = 1_000_000;
                                if roots.len() > MAX_REACHING_ROOTS {
                                    let error = "Cargo reaching-root limit exceeded".to_owned();
                                    let failure = reaching_failure(ReachabilityFailureClass::Content, error.clone(), Vec::new());
                                    prepared.reaching = Some(deterministic_reaching_failure(failure.clone(), Default::default(), Default::default(), observations));
                                    reach_failure = Some(failure);
                                    return Err(error);
                                }
                                let mut by_manifest = std::collections::BTreeMap::<std::path::PathBuf, Vec<std::path::PathBuf>>::new();
                                let mut by_root = std::collections::BTreeMap::new();
                                let mut unmodeled_target_roots = std::collections::BTreeSet::new();
                                let mut relation_count = 0usize;
                                let mut absent_paths = std::collections::BTreeSet::new();
                                let mut present_paths = std::collections::BTreeSet::new();
                                // Member coordinates selected by Cargo acquisition replay through
                                // its whole-view read key, not the filesystem absence receipt.
                                let mut selected_members = std::collections::BTreeSet::new();
                                // A parsed [project] is Cargo's package alias, but the
                                // shared discovery does not yet model it (#16529).
                                // Its unknown reach refuses every certificate as Content.
                                let mut global_config_gaps: Vec<_> = workspace.manifests().iter()
                                    .filter(|(_, manifest)| manifest.document().get("project").is_some())
                                    .map(|(path, _)| brokk_bifrost_rust::cargo_config::RustStandardRootConfigGap::UnmodeledProjectManifest(path.to_string_lossy().into_owned()))
                                    .collect();
                                for (path, manifest) in workspace.manifests() {
                                    let document = manifest.document();
                                    if manifest.facts.package.is_none() && !manifest.facts.is_workspace && document.get("project").is_none() { continue; }
                                    for key in ["dev_dependencies", "build_dependencies"] {
                                        if document.get(key).is_some() || document.get("target").and_then(toml::Value::as_table).is_some_and(|targets| targets.values().any(|scope| scope.get(key).is_some())) {
                                            global_config_gaps.push(brokk_bifrost_rust::cargo_config::RustStandardRootConfigGap::LegacyDependencySyntax(format!("{}: {key}", path.display())));
                                        }
                                    }
                                }
                                let mut cacheable_failures = true;
                                let mut failures = Vec::new();
                                let mut missing = Vec::new();
                                let mut all_gaps = Vec::new();
                                // All discovered root closures are checked with and without
                                // an override. Parsed manifests with neither package nor
                                // workspace cannot be Cargo targets and need no edges.
                                for directory in roots {
                                    if parsed.workspace_failures.failed_roots().contains_key(&directory)
                                        || parsed.workspace_failures.affects_manifest(&directory.join("Cargo.toml")) {
                                        continue;
                                    }
                                    #[cfg(test)]
                                    if FAIL_REACHING_ROOT.with(|value| value.borrow().as_ref() == Some(&directory)) {
                                        cacheable_failures = false;
                                        missing.push(directory.clone());
                                        continue;
                                    }
                                    if !prepared.acquired.contains_key(&directory) {
                                        let pair = match inventory.rust_acquired_configuration_for_standard_root(&snapshot, &directory) {
                                            Ok(Some(pair)) => pair,
                                            Ok(None) => { cacheable_failures = false; missing.push(directory.clone()); continue; }
                                            Err(error) => { cacheable_failures = false; failures.push((directory.clone(), error.to_string())); continue; }
                                        };
                                        let value = PreparedAcquisition::new(pair, &directory);
                                        let value = derivation_host::with_current_analyzer(|analyzer| {
                                            let rust = brokk_bifrost_analysis::analyzer::resolve_analyzer::<super::RustAnalyzer>(analyzer).expect("Rust analyzer");
                                            Accounted::charged_required(rust.analyzer_store().retention_budget(), value)
                                        });
                                        prepared.acquired.insert(directory.clone(), value);
                                    }
                                    let (configuration, read) = &prepared.acquired[&directory].value;
                                    derivation_host::with_current_analyzer(|analyzer| analyzer.record_read(read.clone()));
                                    use brokk_bifrost_rust::cargo_config::RustStandardRootConfigGap as Gap;
                                    let Some(mut gaps) = configuration.standard_root_gaps(&directory) else {
                                        cacheable_failures = false;
                                        failures.push((directory.clone(), "Cargo root acquisition unavailable".to_owned()));
                                        continue;
                                    };
                                    if workspace.cargo_manifests().get(&directory).is_some_and(|manifest| manifest.get("replace").is_some()) {
                                        gaps.push(Gap::Replace);
                                    }
                                    #[cfg(test)]
                                    INVOCATION_MEMBER_EXPANSIONS.with(|count| count.set(count.get() + 1));
                                    let members = match workspace.invocation_members(&directory, configuration, &mut || if inventory.selected_read_cancellation().is_cancelled() { Err("cancelled".into()) } else { Ok(()) }) {
                                        Ok(members) => members,
                                        Err(error) if inventory.selected_read_cancellation().is_cancelled() => return Err(error),
                                        Err(error) => {
                                            reach_failure = Some(reaching_failure(ReachabilityFailureClass::Provider, error.clone(), collected_reaching_gaps(&all_gaps, &global_config_gaps, &gaps)));
                                            return Err(error);
                                        }
                                    };
                                    let local_layers = match configuration.standard_root_local_layers(&directory) {
                                        Some(layers) => layers,
                                        None => {
                                            let error = "Cargo root acquisition unavailable".to_owned();
                                            reach_failure = Some(reaching_failure(ReachabilityFailureClass::Provider, error.clone(), collected_reaching_gaps(&all_gaps, &global_config_gaps, &gaps)));
                                            return Err(error);
                                        }
                                    };
                                    // Cargo invoked at the root or any member manifest
                                    // sees every configuration along the route to root.
                                    let mut directories = std::collections::BTreeSet::new();
                                    directories.insert(directory.clone());
                                    for manifest in &members {
                                        let member_dir = manifest.parent().ok_or("Cargo member has no directory")?;
                                        for ancestor in member_dir.ancestors().take_while(|ancestor| ancestor.starts_with(&directory)) {
                                            directories.insert(ancestor.to_path_buf());
                                            if directories.len().saturating_mul(2).saturating_add(absent_paths.len()).saturating_add(present_paths.len()).saturating_add(selected_members.len()) > MAX_REACHING_RELATIONS {
                                                let error = format!("Cargo invocation configuration probe limit exceeded; configuration gaps: {all_gaps:?}; current gaps: {gaps:?}; global gaps: {global_config_gaps:?}");
                                                let failure = reaching_failure(ReachabilityFailureClass::Content, error.clone(), collected_reaching_gaps(&all_gaps, &global_config_gaps, &gaps));
                                                prepared.reaching = Some(deterministic_reaching_failure(failure.clone(), absent_paths, present_paths, observations));
                                                reach_failure = Some(failure);
                                                return Err(error);
                                            }
                                        }
                                    }
                                    let mut member_configuration_may_override = false;
                                    for invocation_dir in directories {
                                        // Root filenames, including absent and masked candidates,
                                        // are already covered by the acquired root-layer receipt.
                                        if invocation_dir == directory { continue; }
                                        let config_dir = invocation_dir.join(".cargo");
                                        let legacy = config_dir.join("config");
                                        // An existing legacy file masks `config.toml` entirely, as in acquisition.
                                        let mut legacy_present = false;
                                        for path in [legacy.clone(), config_dir.join("config.toml")] {
                                            if local_layers.iter().any(|layer| layer.path == path)
                                                || (path != legacy && (legacy_present || local_layers.iter().any(|layer| layer.path == legacy))) {
                                                continue;
                                            }
                                            if absent_paths.contains(&path) { continue; }
                                            if present_paths.contains(&path) {
                                                legacy_present |= path == legacy;
                                                member_configuration_may_override = true;
                                                gaps.push(Gap::UnevaluatedInvocationConfiguration(brokk_bifrost_core::path_utils::workspace_relative_slash_path(&path)));
                                                continue;
                                            }
                                            if absent_paths.len().saturating_add(present_paths.len()).saturating_add(selected_members.len()) >= MAX_REACHING_RELATIONS {
                                                let error = format!("Cargo invocation configuration probe limit exceeded; configuration gaps: {all_gaps:?}; current gaps: {gaps:?}; global gaps: {global_config_gaps:?}");
                                                let failure = reaching_failure(ReachabilityFailureClass::Content, error.clone(), collected_reaching_gaps(&all_gaps, &global_config_gaps, &gaps));
                                                prepared.reaching = Some(deterministic_reaching_failure(failure.clone(), absent_paths, present_paths, observations));
                                                reach_failure = Some(failure);
                                                return Err(error);
                                            }
                                            use brokk_bifrost_core::analyzer::configuration::SelectedCoordinateStatus as Status;
                                            let status = derivation_host::with_current_analyzer(|analyzer| {
                                                analyzer.project().selected_configuration_coordinate_status(&path)
                                            });
                                            let present = match status {
                                                Ok(Some(Status::Absent)) => {
                                                    selected_members.insert(path);
                                                    continue;
                                                }
                                                Ok(Some(Status::Held)) => {
                                                    selected_members.insert(path.clone());
                                                    true
                                                }
                                                Ok(Some(Status::Unavailable(_))) => false,
                                                Ok(None) | Err(_) => {
                                                    if derivation_host::with_current_analyzer(|analyzer| observations.probe(analyzer, &path)) {
                                                        absent_paths.insert(path);
                                                        continue;
                                                    }
                                                    let listed = derivation_host::with_current_analyzer(|analyzer| analyzer.project().file_by_rel_path(&path).is_some());
                                                    if listed { present_paths.insert(path.clone()); }
                                                    listed
                                                }
                                            };
                                            if present {
                                                legacy_present |= path == legacy;
                                            } else {
                                                cacheable_failures = false;
                                                failures.push((directory.clone(), format!("Cargo configuration presence unavailable: {}", path.display())));
                                            }
                                            member_configuration_may_override = true;
                                            gaps.push(Gap::UnevaluatedInvocationConfiguration(brokk_bifrost_core::path_utils::workspace_relative_slash_path(&path)));
                                        }
                                    }
                                    all_gaps.push((directory.clone(), gaps.clone()));
                                    let uncertain = gaps.iter().any(|gap| match gap {
                                        Gap::UnclassifiedConfiguration => !configuration.reaching_closure_flags_only_unclassified(&directory),
                                        Gap::ExternalConfigurationNotModeled {..} | Gap::MalformedConfiguration(_) | Gap::PathsOverride | Gap::SourceReplacement | Gap::Replace | Gap::UnmodeledProjectManifest(_) | Gap::LegacyDependencySyntax(_) | Gap::UnevaluatedInvocationConfiguration(_) => true,
                                        _ => false,
                                    });
                                    let mut probe_limit_exceeded = false;
                                    let reached = workspace.validate_invocation_with_members(&directory, &members, configuration, member_configuration_may_override, &parsed.workspace_failures, &mut |path| {
                                        if absent_paths.contains(path) { return true; }
                                        if absent_paths.len().saturating_add(present_paths.len()).saturating_add(selected_members.len()) >= MAX_REACHING_RELATIONS {
                                            probe_limit_exceeded = true;
                                            return false;
                                        }
                                        #[cfg(test)]
                                        REACHING_ABSENCE_PROBES.with(|count| count.set(count.get() + 1));
                                        let absent = derivation_host::with_current_analyzer(|analyzer| {
                                            observations.probe(analyzer, path)
                                        });
                                        if absent {
                                            absent_paths.insert(path.to_path_buf());
                                        }
                                        absent
                                    }, &mut || if inventory.selected_read_cancellation().is_cancelled() { Err("cancelled".into()) } else { Ok(()) });
                                    if probe_limit_exceeded {
                                        let error = format!("Cargo reaching-root probe limit exceeded; configuration gaps: {all_gaps:?}; global gaps: {global_config_gaps:?}");
                                        let failure = reaching_failure(ReachabilityFailureClass::Content, error.clone(), collected_reaching_gaps(&all_gaps, &global_config_gaps, &[]));
                                        prepared.reaching = Some(deterministic_reaching_failure(failure.clone(), absent_paths, present_paths, observations));
                                        reach_failure = Some(failure);
                                        return Err(error);
                                    }
                                    let reached = match reached {
                                        Ok(reached) => reached,
                                        // Cargo rejects this invocation, so it cannot
                                        // supply a build context to any unit. Other
                                        // independently valid roots remain usable.
                                        Err(brokk_bifrost_rust::selected_context::ReachingClosureFailure::InvalidWorkspace(error)) => {
                                            prepared.rejected_roots.insert(directory.clone(), retained_root_rejection(&directory, error));
                                            continue;
                                        }
                                        Err(brokk_bifrost_rust::selected_context::ReachingClosureFailure::Deterministic(error)) => { failures.push((directory.clone(), error)); continue; }
                                        Err(brokk_bifrost_rust::selected_context::ReachingClosureFailure::WorkspaceUncertain(error)) => {
                                            if inventory.selected_read_cancellation().is_cancelled() { return Err("cancelled".into()); }
                                            prepared.rejected_roots.insert(directory.clone(), retained_root_rejection(&directory, error.clone()));
                                            cacheable_failures = false;
                                            failures.push((directory.clone(), error)); continue;
                                        }
                                        Err(brokk_bifrost_rust::selected_context::ReachingClosureFailure::Transient(error)) => {
                                            if inventory.selected_read_cancellation().is_cancelled() { return Err("cancelled".into()); }
                                            cacheable_failures = false;
                                            failures.push((directory.clone(), error)); continue;
                                        }
                                    };
                                    if uncertain {
                                        // The override may add arbitrary local edges.
                                        // Keep its typed refusal on every unit, but
                                        // still traverse known edges so an unrelated
                                        // operational failure takes precedence.
                                        global_config_gaps.extend(gaps);
                                    }
                                    let reached: Vec<_> = reached.into_iter().collect();
                                    relation_count = relation_count.saturating_add(reached.len());
                                    if relation_count > MAX_REACHING_RELATIONS {
                                        let error = format!("Cargo reaching-root relation limit exceeded; configuration gaps: {all_gaps:?}; global gaps: {global_config_gaps:?}");
                                        let failure = reaching_failure(ReachabilityFailureClass::Content, error.clone(), collected_reaching_gaps(&all_gaps, &global_config_gaps, &[]));
                                        prepared.reaching = Some(deterministic_reaching_failure(failure.clone(), absent_paths, present_paths, observations));
                                        reach_failure = Some(failure);
                                        return Err(error);
                                    }
                                    let mut has_unmodeled_target = false;
                                    for path in &reached {
                                        has_unmodeled_target |= workspace.manifests()[path].has_unmodeled_target();
                                        by_manifest.entry(path.clone()).or_default().push(directory.clone());
                                    }
                                    if has_unmodeled_target { unmodeled_target_roots.insert(directory.clone()); }
                                    by_root.insert(directory, reached);
                                }
                                if !failures.is_empty() || !missing.is_empty() {
                                    let error = format!("Cargo root failures: {failures:?}; missing: {missing:?}; configuration gaps: {all_gaps:?}; global gaps: {global_config_gaps:?}");
                                    let class = if cacheable_failures && missing.is_empty() { ReachabilityFailureClass::Content } else { ReachabilityFailureClass::Provider };
                                    let failure = reaching_failure(class, error.clone(), collected_reaching_gaps(&all_gaps, &global_config_gaps, &[]));
                                    if cacheable_failures && missing.is_empty() { prepared.reaching = Some(deterministic_reaching_failure(failure.clone(), absent_paths, present_paths, observations)); }
                                    reach_failure = Some(failure);
                                    return Err(error);
                                }
                                let absence_observations = derivation_host::with_current_analyzer(|analyzer| observations.finish(analyzer));
                                let value = PreparedReachingRoots { by_manifest, by_root, unmodeled_target_roots, absent_paths: absent_paths.into_iter().collect(), present_paths: present_paths.into_iter().collect(), global_config_gaps, absence_observations };
                                just_built = true;
                                prepared.reaching = Some(PreparedReachingOutcome::Ready(derivation_host::with_current_analyzer(|analyzer| {
                                    let rust = brokk_bifrost_analysis::analyzer::resolve_analyzer::<super::RustAnalyzer>(analyzer).expect("Rust analyzer");
                                    Accounted::charged_required(rust.analyzer_store().retention_budget(), value)
                                })));
                            }
                            let reaching = match prepared.reaching.as_ref().expect("prepared above") {
                                PreparedReachingOutcome::Ready(value) => value,
                                PreparedReachingOutcome::Failed(error) => {
                                    derivation_host::with_current_analyzer(|analyzer| {
                                        for (_, read) in prepared.acquired.values().map(|entry| &entry.value) { analyzer.record_read(read.clone()); }
                                    });
                                    #[cfg(test)]
                                    CANCEL_DURING_REPLAY.with(|slot| { if let Some(token) = slot.borrow_mut().take() { token.cancel(); } });
                                    if inventory.selected_read_cancellation().is_cancelled() { return Err("cancelled".into()); }
                                    let replayed = error.absence_observations.as_ref().is_some_and(|observations| derivation_host::with_current_analyzer(|analyzer| observations.replay_if_current(analyzer)));
                                    if inventory.selected_read_cancellation().is_cancelled() { return Err("cancelled".into()); }
                                    let mut fallback_marked = false;
                                    for path in error.absent_paths.iter().filter(|_| !replayed) {
                                        #[cfg(test)]
                                        CANCEL_DURING_REPLAY.with(|slot| { if let Some(token) = slot.borrow_mut().take() { token.cancel(); } });
                                        if inventory.selected_read_cancellation().is_cancelled() { return Err("cancelled".into()); }
                                        let absent = derivation_host::with_current_analyzer(|analyzer| {
                                            probe_exact_absence(analyzer, path)
                                        });
                                        if !absent {
                                            let message = "Cargo path absence is no longer proved".to_owned();
                                            reach_failure = Some(reaching_failure(ReachabilityFailureClass::Provider, message.clone(), error.failure.gaps.clone()));
                                            return Err(message);
                                        }
                                        derivation_host::with_current_analyzer(|analyzer| mark_window_observation_once(analyzer, &mut fallback_marked));
                                    }
                                    for path in &error.present_paths {
                                        #[cfg(test)]
                                        CANCEL_DURING_REPLAY.with(|slot| { if let Some(token) = slot.borrow_mut().take() { token.cancel(); } });
                                        if inventory.selected_read_cancellation().is_cancelled() { return Err("cancelled".into()); }
                                        let present = derivation_host::with_current_analyzer(|analyzer| analyzer.project().file_by_rel_path(path).is_some());
                                        if !present {
                                            let message = "Cargo configuration presence is no longer proved".to_owned();
                                            reach_failure = Some(reaching_failure(ReachabilityFailureClass::Provider, message.clone(), error.failure.gaps.clone()));
                                            return Err(message);
                                        }
                                    }
                                    reach_failure = Some(error.failure.clone());
                                    return Err(error.failure.detail.clone());
                                }
                            };
                            derivation_host::with_current_analyzer(|analyzer| {
                                for (_, read) in prepared.acquired.values().map(|entry| &entry.value) { analyzer.record_read(read.clone()); }
                            });
                            // Reuse only inside the original live observation window.
                            // Otherwise the full absence probe must run again.
                            #[cfg(test)]
                            if !just_built { CANCEL_DURING_REPLAY.with(|slot| { if let Some(token) = slot.borrow_mut().take() { token.cancel(); } }); }
                            if inventory.selected_read_cancellation().is_cancelled() { return Err("cancelled".into()); }
                            let replayed = !just_built && reaching.absence_observations.as_ref().is_some_and(|observations| derivation_host::with_current_analyzer(|analyzer| observations.replay_if_current(analyzer)));
                            if inventory.selected_read_cancellation().is_cancelled() { return Err("cancelled".into()); }
                            let mut fallback_marked = false;
                            for path in reaching.absent_paths.iter().filter(|_| !just_built && !replayed) {
                                        #[cfg(test)]
                                        CANCEL_DURING_REPLAY.with(|slot| { if let Some(token) = slot.borrow_mut().take() { token.cancel(); } });
                                        if inventory.selected_read_cancellation().is_cancelled() { return Err("cancelled".into()); }
                                let absent = derivation_host::with_current_analyzer(|analyzer| {
                                    probe_exact_absence(analyzer, path)
                                });
                                if !absent {
                                            let message = "Cargo path absence is no longer proved".to_owned();
                                            reach_failure = Some(reaching_failure(ReachabilityFailureClass::Provider, message.clone(), reaching.global_config_gaps.clone()));
                                            return Err(message);
                                        }
                                derivation_host::with_current_analyzer(|analyzer| mark_window_observation_once(analyzer, &mut fallback_marked));
                            }
                            for path in reaching.present_paths.iter().filter(|_| !just_built) {
                                        #[cfg(test)]
                                        CANCEL_DURING_REPLAY.with(|slot| { if let Some(token) = slot.borrow_mut().take() { token.cancel(); } });
                                        if inventory.selected_read_cancellation().is_cancelled() { return Err("cancelled".into()); }
                                let present = derivation_host::with_current_analyzer(|analyzer| analyzer.project().file_by_rel_path(path).is_some());
                                if !present {
                                            let message = "Cargo configuration presence is no longer proved".to_owned();
                                            reach_failure = Some(reaching_failure(ReachabilityFailureClass::Provider, message.clone(), reaching.global_config_gaps.clone()));
                                            return Err(message);
                                        }
                            }
                            let fallback;
                            let roots = match reaching.by_manifest.get(Path::new(&key.manifest_path)) {
                                Some(roots) => roots,
                                None if reaching.global_config_gaps.iter().any(|gap| matches!(gap,
                                    brokk_bifrost_rust::cargo_config::RustStandardRootConfigGap::Replace
                                    | brokk_bifrost_rust::cargo_config::RustStandardRootConfigGap::PathsOverride
                                    | brokk_bifrost_rust::cargo_config::RustStandardRootConfigGap::SourceReplacement
                                    | brokk_bifrost_rust::cargo_config::RustStandardRootConfigGap::UnmodeledProjectManifest(_)
                                    | brokk_bifrost_rust::cargo_config::RustStandardRootConfigGap::LegacyDependencySyntax(_)
                                    | brokk_bifrost_rust::cargo_config::RustStandardRootConfigGap::UnevaluatedInvocationConfiguration(_))) => {
                                    let owner = workspace.directory(Path::new(&key.manifest_path))?;
                                    if !prepared.acquired.contains_key(&owner) {
                                        return Err("Cargo unit owner root is unavailable".into());
                                    }
                                    if !reaching.by_root.get(&owner).is_some_and(|paths| paths.iter().any(|path| path == Path::new(&key.manifest_path))) {
                                        let message = "Cargo unit owner has no verified reaching root".to_owned();
                                        reach_failure = Some(reaching_failure(ReachabilityFailureClass::Content, message.clone(), reaching.global_config_gaps.clone()));
                                        return Err(message);
                                    }
                                    fallback = vec![owner];
                                    &fallback
                                }
                                None => {
                                    let message = "Cargo unit has no proven reaching root".to_owned();
                                    reach_failure = Some(reaching_failure(ReachabilityFailureClass::Content, message.clone(), reaching.global_config_gaps.clone()));
                                    return Err(message);
                                },
                            };
                            let kind = target_kind(&key.target_kind).ok_or("invalid target kind")?;
                            let target_edition =
                                workspace.check_target_editions(Path::new(&key.manifest_path));
                            let mut combined: Option<RustTargetConfiguration> = None;
                            let mut projection = CanonicalHasher::new(b"rust-unit-all-build-roots-v1");
                            let mut projection_complete = true;
                            for directory in roots {
                                let reached = reaching.by_root.get(directory).ok_or("Cargo reaching root is unavailable")?;
                                if !reached.iter().any(|path| path == Path::new(&key.manifest_path)) {
                                    return Err("Cargo reaching root does not contain the unit".into());
                                }
                                let acquisition = prepared.acquired.get(directory).ok_or("Cargo reaching root acquisition is unavailable")?;
                                let (configuration, _) = &acquisition.value;
                                let acquired_projection = acquisition.projection;
                                if !prepared.lock_proofs.contains_key(directory) {
                                    let proofs = parsed.locks.associations_for_validated_build_root(directory, reached, &workspace, configuration, &parsed.workspace_failures, &mut || {
                                        if inventory.selected_read_cancellation().is_cancelled() { Err("cancelled".into()) } else { Ok(()) }
                                    })?;
                                    let value = PreparedLockProofs { value: proofs, map_entry_bytes: map_entry_bytes::<PreparedLockProofs>(directory) };
                                    let value = derivation_host::with_current_analyzer(|analyzer| {
                                        let rust = brokk_bifrost_analysis::analyzer::resolve_analyzer::<super::RustAnalyzer>(analyzer).expect("Rust analyzer");
                                        Accounted::charged_required(rust.analyzer_store().retention_budget(), value)
                                    });
                                    prepared.lock_proofs.insert(directory.clone(), value);
                                }
                                let proofs = &prepared.lock_proofs.get(directory).ok_or("Cargo reaching root lock proofs are unavailable")?.value;
                                derivation_host::with_current_analyzer(|analyzer| {
                                    if let Some(mount) = workspace.manifests().get(Path::new(&key.manifest_path)) {
                                        use brokk_bifrost_rust::cargo_lock_identity::{CargoLockAssociation, CargoLockAssociationKey};
                                        let missing = mount.facts.dependencies.iter().any(|fact| {
                                            let proof_key = CargoLockAssociationKey { owner_manifest: mount.relative_path.clone(), owner_manifest_oid: mount.content_oid, dependency_key: fact.manifest_name.clone(), dependency_kind: fact.kind, target_predicate: fact.target_predicate.clone() };
                                            matches!(proofs.get(&proof_key), Some(CargoLockAssociation::MissingLockfile))
                                        });
                                        if missing {
                                            let path = brokk_bifrost_core::path_utils::workspace_relative_slash_path(&directory.join("Cargo.lock"));
                                            analyzer.record_read(brokk_bifrost_analysis::analyzer::ReadKey::path_absent(Language::Rust, path));
                                        }
                                    }
                                });
                                let mut facts = derivation_host::with_current_analyzer(|analyzer| {
                                    let rust = brokk_bifrost_analysis::analyzer::resolve_analyzer::<super::RustAnalyzer>(analyzer).expect("Rust analyzer");
                                    workspace.configuration_for_build_root_with_projection_and_failures(Path::new(&key.manifest_path), kind, directory, configuration, Some(proofs), Some(rust.analyzer_store().retention_budget()), acquired_projection, &parsed.workspace_failures,
                                        &mut || if inventory.selected_read_cancellation().is_cancelled() { Err("cancelled".into()) } else { Ok(()) })
                                })?;
                                apply_unprovable_target_edition(&mut facts, &target_edition);
                                facts.standard_root_rustflags_extern |= parsed.direct.has_extern_flags(directory);
                                // Cargo's per-package target applies to dependencies built
                                // from that package. A closure-wide check is conservative.
                                if reaching.unmodeled_target_roots.contains(directory)
                                    && let Some(gaps) = &mut facts.standard_root_config_gaps
                                {
                                    gaps.push(brokk_bifrost_rust::cargo_config::RustStandardRootConfigGap::UnknownTarget);
                                }
                                projection.value(directory.to_string_lossy().as_bytes());
                                if let Some(value) = facts.standard_root_read_projection { projection.value(&value); } else { projection_complete = false; }
                                if let Some(all) = &mut combined {
                                    all.complete &= facts.complete && all.features == facts.features && all.cfg_atoms == facts.cfg_atoms && all.edition == facts.edition;
                                    all.features = all.features.intersection(&facts.features).cloned().collect();
                                    all.cfg_atoms = brokk_bifrost_rust::cfg::intersect_cfg_atoms(&all.cfg_atoms, &facts.cfg_atoms);
                                    all.extern_names.extend(facts.extern_names);
                                    all.extern_names_complete &= facts.extern_names_complete;
                                    all.extern_name_gaps.extend(facts.extern_name_gaps);
                                    all.standard_root_acquisition_complete &= facts.standard_root_acquisition_complete;
                                    all.standard_root_rustflags_extern |= facts.standard_root_rustflags_extern;
                                    match (&mut all.standard_root_config_gaps, facts.standard_root_config_gaps) {
                                        (Some(left), Some(right)) => left.extend(right),
                                        (left, _) => *left = None,
                                    }
                                } else { combined = Some(facts); }
                            }
                            let mut combined = combined.ok_or("Cargo unit has no reaching roots")?;
                            if let Some(gaps) = &mut combined.standard_root_config_gaps {
                                gaps.extend(reaching.global_config_gaps.iter().cloned());
                            }
                            combined.standard_root_read_projection = projection_complete.then(|| projection.finish());
                            Ok(Some(combined))
                        })();
                        if inventory.selected_read_cancellation().is_cancelled() {
                            *envelope = None;
                            return Err("cancelled".to_string());
                        }
                        match (result, reach_failure) {
                            (Err(_), Some(failure)) => {
                                let prepared = slot.as_mut().expect("prepared above").as_mut().map_err(|error| error.clone())?;
                                let parsed = &prepared.parsed;
                                let mut workspace = parsed.workspace.borrow_mut();
                                let manifest = Path::new(&key.manifest_path);
                                let owner = workspace.directory(manifest)?;
                                if let Some(rejection) = prepared.rejected_roots.get(&owner) {
                                    return Err(format!("Cargo owner invocation is not valid: {}", rejection.detail));
                                }
                                if !prepared.acquired.contains_key(&owner) {
                                    let pair = inventory.rust_acquired_configuration_for_standard_root(&snapshot, &owner)
                                        .map_err(|error| error.to_string())?.ok_or("Cargo unit owner root is unavailable")?;
                                    let value = PreparedAcquisition::new(pair, &owner);
                                    let value = derivation_host::with_current_analyzer(|analyzer| {
                                        let rust = brokk_bifrost_analysis::analyzer::resolve_analyzer::<super::RustAnalyzer>(analyzer).expect("Rust analyzer");
                                        Accounted::charged_required(rust.analyzer_store().retention_budget(), value)
                                    });
                                    prepared.acquired.insert(owner.clone(), value);
                                }
                                let acquisition = &prepared.acquired[&owner];
                                let (configuration, read) = &acquisition.value;
                                let acquired_projection = acquisition.projection;
                                derivation_host::with_current_analyzer(|analyzer| analyzer.record_read(read.clone()));
                                // A previous global reach failure may have stopped
                                // before this owner was checked. Validate that owner
                                // against its acquired configuration before using its
                                // extern inventory; ordinary unrelated reach gaps keep
                                // the existing best-effort fallback.
                                let owner_was_validated = matches!(prepared.reaching.as_ref(),
                                    Some(PreparedReachingOutcome::Ready(reaching)) if reaching.by_root.contains_key(&owner));
                                if !owner_was_validated {
                                    let status = workspace.validate_invocation(&owner, configuration, &parsed.workspace_failures,
                                        &mut |_| false,
                                        &mut || if inventory.selected_read_cancellation().is_cancelled() { Err("cancelled".into()) } else { Ok(()) });
                                    if inventory.selected_read_cancellation().is_cancelled() { return Err("cancelled".into()); }
                                    if let Err(brokk_bifrost_rust::selected_context::ReachingClosureFailure::InvalidWorkspace(error)
                                        | brokk_bifrost_rust::selected_context::ReachingClosureFailure::WorkspaceUncertain(error)) = status {
                                        return Err(format!("Cargo owner invocation is not valid: {error}"));
                                    }
                                }
                                let kind = target_kind(&key.target_kind).ok_or("invalid target kind")?;
                                let mut facts = derivation_host::with_current_analyzer(|analyzer| {
                                    let rust = brokk_bifrost_analysis::analyzer::resolve_analyzer::<super::RustAnalyzer>(analyzer).expect("Rust analyzer");
                                    workspace.configuration_for_build_root_with_projection_and_failures(manifest, kind, &owner, configuration, None, Some(rust.analyzer_store().retention_budget()), acquired_projection, &parsed.workspace_failures,
                                        &mut || if inventory.selected_read_cancellation().is_cancelled() { Err("cancelled".into()) } else { Ok(()) })
                                })?;
                                let target_edition = workspace.check_target_editions(manifest);
                                apply_unprovable_target_edition(&mut facts, &target_edition);
                                facts.standard_root_rustflags_extern |= parsed.direct.has_extern_flags(&owner);
                                if let Some(gaps) = &mut facts.standard_root_config_gaps {
                                    gaps.extend(failure.gaps.iter().cloned());
                                }
                                Ok(Some((facts, Some(failure))))
                            }
                            (Ok(answer), _) => Ok(answer.map(|facts| (facts, None))),
                            (Err(error), _) => Err(error),
                        }
                    },
                )
                .map_err(|error| error.to_string())?
        });
        match result {
            Ok(None) => Computed::Unavailable(UnavailableCause::ConfigurationOverlaid),
            Ok(Some((mut facts, failure))) => {
                finalize_cfg_completeness(&mut facts, failure.as_ref());
                let validity = if failure
                    .as_ref()
                    .is_some_and(|failure| failure.class == ReachabilityFailureClass::Provider)
                {
                    ReuseValidity::NotReusable(NotReusableCause::ExecutionDependent)
                } else {
                    ReuseValidity::Reusable
                };
                Computed::Available {
                    complete: facts.complete,
                    value: RustUnitConfigurationFacts(facts, failure),
                    validity,
                    reuse: brokk_bifrost_core::analyzer::reuse_verdict::ReuseVerdict::Content,
                }
            }
            Err(error) if error == "cancelled" => {
                Computed::Unavailable(UnavailableCause::Cancelled)
            }
            Err(error) => Computed::Unavailable(UnavailableCause::Failed(error.into())),
        }
    }
    fn output_projection(value: &Self::Output, hash: &mut CanonicalHasher) {
        let facts = &value.0;
        for (label, values) in [
            ("cfg", &facts.cfg_atoms),
            ("features", &facts.features),
            ("extern", &facts.extern_names),
        ] {
            hash.sequence(label, &values.iter().collect::<Vec<_>>(), |h, value| {
                h.value(value.as_bytes())
            });
        }
        hash.value(format!("{:?}", facts.edition).as_bytes());
        hash.value(format!("{:?}", facts.standard_root_read_projection).as_bytes());
        hash.value(&[
            u8::from(facts.standard_root_acquisition_complete),
            u8::from(facts.standard_root_rustflags_extern),
        ]);
        hash.value(format!("{:?}", facts.standard_root_config_gaps).as_bytes());
        hash.value(format!("{:?}", value.1).as_bytes());
        hash.value(&[u8::from(facts.extern_names_complete)]);
        hash.value(format!("{:?}", facts.extern_name_gaps).as_bytes());
        hash.value(&[u8::from(facts.complete)]);
    }
}

#[cfg(test)]
fn selected_manifests(
    inputs: &[(String, String, Vec<u8>)],
) -> Result<Vec<RustSelectedManifestMount>, String> {
    selected_manifests_with_check(inputs, &mut || Ok(())).map(|(mounts, _)| mounts)
}

pub(super) fn selected_manifests_with_check(
    inputs: &[(String, String, Vec<u8>)],
    check: &mut impl FnMut() -> Result<(), String>,
) -> Result<
    (
        Vec<RustSelectedManifestMount>,
        std::collections::BTreeSet<std::path::PathBuf>,
    ),
    String,
> {
    let mut mounts = Vec::new();
    let mut failed = std::collections::BTreeSet::new();
    for (path, _, bytes) in inputs
        .iter()
        .filter(|(path, _, _)| {
            Path::new(path)
                .file_name()
                .is_some_and(|name| name == "Cargo.toml")
        })
        // A raw ESC cannot start a TOML document (including TOML 1.1,
        // which Cargo accepts: https://toml.io/en/v1.1.0). Cargo cannot
        // build this manifest, so it cannot introduce a reaching root.
        // Do not generalize to other parse errors: Cargo's grammar is newer.
        .filter(|(_, _, bytes)| bytes.first() != Some(&0x1b))
    {
        check()?;
        #[cfg(test)]
        CONFIGURATION_MANIFEST_PARSES.with(|count| count.set(count.get() + 1));
        let document =
            brokk_bifrost_rust::cargo_manifest::RustCargoManifestDocument::from_source_bytes(
                bytes.clone().into_boxed_slice(),
            )?;
        if document.validate_workspace_dependencies().is_err() {
            failed.insert(Path::new(path).to_path_buf());
            continue;
        }
        mounts.push(RustSelectedManifestMount::from_document(
            Path::new(path),
            document,
        )?);
    }
    Ok((mounts, failed))
}

#[cfg(test)]
fn configuration_from_acquired(
    key: &RustUnitConfigurationKey,
    inputs: &[(String, String, Vec<u8>)],
    manifests: Vec<RustSelectedManifestMount>,
    config: &RustCargoConfiguration,
    directory: &Path,
) -> Result<RustTargetConfiguration, String> {
    let mut facts =
        brokk_bifrost_rust::selected_context::rust_target_configuration_before_preparation(
            Path::new(&key.manifest_path),
            target_kind(&key.target_kind).ok_or("invalid target kind")?,
            manifests,
            config,
        )?;
    // A failed include can prevent its parent from entering reconstructed
    // layers. Direct retained configuration bytes still provide positive flag
    // evidence; a parse failure is already carried by the acquired gap and
    // cannot make this best-effort scan authorize a certificate.
    let direct = direct_configuration(inputs);
    facts.standard_root_rustflags_extern |= direct.has_extern_flags(directory);
    Ok(facts)
}

#[cfg(test)]
fn direct_configuration(inputs: &[(String, String, Vec<u8>)]) -> RustCargoConfiguration {
    direct_configuration_with_check(inputs, &mut || Ok(())).unwrap()
}

fn direct_configuration_with_check(
    inputs: &[(String, String, Vec<u8>)],
    check: &mut impl FnMut() -> Result<(), String>,
) -> Result<RustCargoConfiguration, String> {
    let mut files = Vec::new();
    for (path, _, bytes) in inputs {
        check()?;
        let path = Path::new(path);
        if is_cargo_configuration_path(path)
            && let Ok(doc) = RustCargoConfigDocument::from_source_bytes(bytes)
        {
            files.push((path.to_path_buf(), doc));
        }
    }
    Ok(RustCargoConfiguration::from_files(files))
}

/// The complete recorded read set; the input golden uses this same boundary.
fn configuration_input_reads(
    inputs: &[(String, String, Vec<u8>)],
) -> Result<Vec<brokk_bifrost_analysis::analyzer::ReadKey>, String> {
    inputs.iter().map(|(path, oid, _)| {
        assert!(brokk_bifrost_analysis::analyzer::store::WorkspaceConfigurationInput::is_native_input(Language::Rust, Path::new(path)));
        let oid = git2::Oid::from_str(oid).map_err(|e| e.to_string())?;
        Ok(brokk_bifrost_analysis::analyzer::ReadKey::file(Language::Rust, path.clone(), oid, brokk_bifrost_core::gitblob::ParseVariant::Empty))
    }).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use brokk_bifrost_analysis::CodeUnitIndex;
    use brokk_bifrost_analysis::analyzer::derivation_host::AnalyzerDerivations;
    use brokk_bifrost_analysis::analyzer::resolve_analyzer;
    use brokk_bifrost_core::cancellation::CancellationToken;
    use brokk_bifrost_core::retention_budget::RetentionBudget;
    use brokk_bifrost_store::analyzer::store::resolution_operation::{
        SelectedResolutionOperationInput, SelectedResolutionOperationOpenOutcome,
    };
    use brokk_bifrost_store::analyzer::store::resolution_selection::SelectedResolutionLanguage;
    use brokk_bifrost_test_macros::hardwon;

    #[test]
    #[hardwon("#14438: retained acquired configurations and lock proofs need a live charge")]
    fn preparation_entries_own_and_release_their_charges() {
        use brokk_bifrost_rust::cargo_lock_identity::{
            CargoLockAssociation, CargoLockAssociationKey, CargoLockAssociations,
        };
        use brokk_bifrost_rust::selected_context::RustCargoDependencyKind;
        let budget = RetentionBudget::for_test_capacity(1_000_000);
        let before = budget.snapshot().accounted_bytes;
        let directory = Path::new("workspace");
        let read = brokk_bifrost_analysis::analyzer::ReadKey::path_absent(
            Language::Rust,
            "workspace/.cargo/config.toml",
        );
        let acquisition = Accounted::charged_required(
            &budget,
            PreparedAcquisition::new((RustCargoConfiguration::default(), read), directory),
        );
        let after_acquisition = budget.snapshot().accounted_bytes;
        assert!(after_acquisition > before);
        let mut associations = CargoLockAssociations::new();
        associations.insert(
            CargoLockAssociationKey {
                owner_manifest: "workspace/Cargo.toml".into(),
                owner_manifest_oid: git2::Oid::zero(),
                dependency_key: "dep".into(),
                dependency_kind: RustCargoDependencyKind::Normal,
                target_predicate: None,
            },
            CargoLockAssociation::MissingLockfile,
        );
        let proofs = Accounted::charged_required(
            &budget,
            PreparedLockProofs {
                value: associations,
                map_entry_bytes: map_entry_bytes::<PreparedLockProofs>(directory),
            },
        );
        assert!(budget.snapshot().accounted_bytes > after_acquisition);
        drop(proofs);
        assert_eq!(budget.snapshot().accounted_bytes, after_acquisition);
        drop(acquisition);
        assert_eq!(budget.snapshot().accounted_bytes, before);
    }

    #[test]
    #[hardwon("#14438: an inventory without the store bridge cannot certify a standard root")]
    fn missing_configuration_inventory_refuses_standard_root() {
        use brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryScope;
        use brokk_bifrost_core::analyzer::model::ProjectFile;
        let project = crate::inline_project::InlineTestProject::with_language(Language::Rust)
            .file(
                "Cargo.toml",
                "[package]\nname='app'\nversion='0.1.0'\nedition='2021'\n",
            )
            .file("src/lib.rs", "pub fn subject() {}")
            .build();
        let workspace = project.certified_workspace_analyzer(Default::default());
        crate::analyzer::rust::test_support::prepare_rust_workspace_for_test(&workspace);
        let analyzer =
            resolve_analyzer::<super::super::RustAnalyzer>(workspace.analyzer()).unwrap();
        let _scope = AnalyzerQueryScope::new(analyzer);
        let cancellation = CancellationToken::default();
        let factory = super::super::native_points::RustDefinitionOperationFactory::new(
            analyzer,
            &cancellation,
        )
        .unwrap();
        let brokk_bifrost_analysis::analyzer::store::resolution_operation::SelectedOperationOpenOutcome::Ready(operation) = factory.open(&cancellation).unwrap() else {
            panic!("operation unavailable");
        };
        let _frame = analyzer.retained_operation_read_frame(&*operation).unwrap();
        let _lease = operation.inventory().derivation_read_boxed().unwrap();
        let file = ProjectFile::new(analyzer.project().root().to_path_buf(), "src/lib.rs");
        assert!(
            super::super::external_calls::standard_root_attributes_allow(
                analyzer,
                &*operation,
                &file,
                "core",
                false,
                &cancellation
            )
        );
        let proof = AnalyzerQueryScope::capturing_proof_completion(analyzer);
        FORCE_MISSING_CONFIGURATION_INVENTORY.with(|missing| missing.set(true));
        let answer = super::super::external_calls::standard_root_attributes_allow(
            analyzer,
            &*operation,
            &file,
            "core",
            false,
            &cancellation,
        );
        FORCE_MISSING_CONFIGURATION_INVENTORY.with(|missing| missing.set(false));
        assert!(!answer);
        let reasons = proof.captured_read_incompleteness();
        assert!(
            reasons.iter().any(|reason| {
                reason.execution_cause() == Some(
            brokk_bifrost_analysis::analyzer::read_ledger::DerivationExecutionCause::Provider
        )
            }),
            "{reasons:?}"
        );
    }

    #[test]
    #[hardwon("#14438: nonstandard roots must not prepare standard-root configuration")]
    fn nonstandard_root_does_not_prepare_configuration() {
        use brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryScope;
        use brokk_bifrost_analysis::analyzer::store::resolution_operation::rust_crate_rows::RustAbsoluteRoot;
        use brokk_bifrost_core::analyzer::model::ProjectFile;
        use brokk_bifrost_core::analyzer::resolution_facts::ResolutionNamespace;
        let project = crate::inline_project::InlineTestProject::with_language(Language::Rust)
            .file("Cargo.toml", "[package]\nname='app'\nversion='0.1.0'\nedition='2021'\n[dependencies]\ndep={path='dep'}\n")
            .file("src/lib.rs", "pub fn subject() {}")
            .file("dep/Cargo.toml", "[package]\nname='dep'\nversion='0.1.0'\nedition='2021'\n")
            .file("dep/src/lib.rs", "pub fn target() {}")
            .build();
        let workspace = project.certified_workspace_analyzer(Default::default());
        crate::analyzer::rust::test_support::prepare_rust_workspace_for_test(&workspace);
        let analyzer =
            resolve_analyzer::<super::super::RustAnalyzer>(workspace.analyzer()).unwrap();
        let _scope = AnalyzerQueryScope::new(analyzer);
        let cancellation = CancellationToken::default();
        let factory = super::super::native_points::RustDefinitionOperationFactory::new(
            analyzer,
            &cancellation,
        )
        .unwrap();
        let brokk_bifrost_analysis::analyzer::store::resolution_operation::SelectedOperationOpenOutcome::Ready(operation) =
            factory.open(&cancellation).unwrap()
        else {
            panic!("operation unavailable")
        };
        let file = ProjectFile::new(analyzer.project().root().to_path_buf(), "src/lib.rs");
        assert!(matches!(
            super::super::external_calls::selected_absolute_root(
                analyzer,
                &*operation,
                &file,
                "dep",
                ResolutionNamespace::Type,
                Some(&cancellation)
            ),
            Some(RustAbsoluteRoot::Indexed { .. } | RustAbsoluteRoot::External(_))
        ));
        CONFIGURATION_PREPARATIONS.with(|count| count.set(0));
        let proof = AnalyzerQueryScope::capturing_proof_completion(analyzer);
        assert_eq!(
            super::super::external_calls::selected_standard_root(
                analyzer,
                &*operation,
                &file,
                "dep",
                Some(&cancellation)
            ),
            None
        );
        assert_eq!(CONFIGURATION_PREPARATIONS.with(std::cell::Cell::get), 0);
        // Since 89e31c3993b a nonstandard terminal records the deterministic
        // identity gap before returning None: the proof stop and its evidence
        // detail, with no execution cause. That Content refusal is more
        // conservative than silence and still prepares no configuration.
        let reasons = proof.captured_read_incompleteness();
        assert!(
            matches!(
                reasons.as_slice(),
                [
                    brokk_bifrost_analysis::analyzer::QueryReadIncomplete::SemanticEvidenceGap(
                        detail
                    ),
                    brokk_bifrost_analysis::analyzer::QueryReadIncomplete::ProofStopped {
                        stop: brokk_bifrost_core::analyzer::query_read_incomplete::ProofStop::Content("standard_root_extern_names_unproven"),
                        ..
                    }
                ] if detail.as_ref() == "standard root dep has no proven standard terminal"
            ),
            "{reasons:?}"
        );
    }

    #[test]
    #[hardwon("#14438: acquired configuration read projection is shared by targets on one fence")]
    fn acquired_read_projection_is_computed_once_per_root() {
        use brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryScope;
        use brokk_bifrost_rust::cargo_config::standard_root_projection_computations;
        let project = crate::inline_project::InlineTestProject::with_language(Language::Rust)
            .file(
                "Cargo.toml",
                "[package]\nname='app'\nversion='0.1.0'\nedition='2021'\n",
            )
            .file("src/lib.rs", "pub fn f() {}")
            .file("src/main.rs", "fn main() {}")
            .file("src/bin/extra.rs", "fn main() {}")
            .file(
                ".cargo/config.toml",
                "[build]\nrustflags=['--cfg','harmless']\n",
            )
            .build();
        let workspace = project.certified_workspace_analyzer(Default::default());
        crate::analyzer::rust::test_support::prepare_rust_workspace_for_test(&workspace);
        let analyzer =
            resolve_analyzer::<super::super::RustAnalyzer>(workspace.analyzer()).unwrap();
        let _scope = AnalyzerQueryScope::new(analyzer);
        let cancellation = CancellationToken::default();
        let snapshots = analyzer.inner.selected_workspace_snapshots();
        let languages = [SelectedResolutionLanguage::new("rust", Language::Rust)];
        let input = SelectedResolutionOperationInput::new(
            analyzer.project(),
            analyzer.inner.workspace_id(),
            snapshots.as_ref(),
            &languages,
            &[],
        );
        let SelectedResolutionOperationOpenOutcome::Ready(operation) =
            brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
                analyzer.analyzer_store().as_ref(),
            )
            .open_selected_resolution_operation(input, &cancellation)
            .unwrap()
        else {
            panic!("operation unavailable");
        };
        let _lease = operation.ready.inventory.derivation_read().unwrap();
        standard_root_projection_computations(true);
        let mut projections = Vec::new();
        for (kind, name) in [("lib", "app"), ("bin", "app"), ("bin", "extra")] {
            let key = RustUnitConfigurationKey {
                manifest_path: "Cargo.toml".into(),
                target_kind: kind.into(),
                target_name: name.into(),
            };
            let Demanded::Available { value, .. } =
                analyzer
                    .inner
                    .derivations()
                    .unwrap()
                    .demand_in_operation::<RustUnitConfiguration>(analyzer, &*operation, &key)
            else {
                panic!("configuration unavailable: {kind}/{name}");
            };
            projections.push(value.0.standard_root_read_projection);
        }
        assert!(projections[0].is_some());
        assert!(
            projections
                .iter()
                .all(|projection| *projection == projections[0])
        );
        assert_eq!(
            standard_root_projection_computations(false),
            1,
            "one acquired root, three targets"
        );
        let inventory = &operation.ready.inventory;
        let snapshot = derivation_host::selected_rust_snapshot(inventory.as_ref()).unwrap();
        let pair = inventory
            .rust_acquired_configuration_for_standard_root(&snapshot, Path::new(""))
            .unwrap()
            .expect("acquired root");
        let prepared = PreparedAcquisition::new(pair, Path::new(""));
        assert_eq!(
            prepared.projection,
            prepared.value.0.standard_root_read_projection(),
            "cached and freshly recomputed digests must match"
        );
    }

    #[test]
    fn absence_observations_refuse_execution_dependent_receipts() {
        use brokk_bifrost_analysis::analyzer::MultiAnalyzer;
        use brokk_bifrost_analysis::analyzer::i_analyzer::QueryReadReceipt;
        use brokk_bifrost_core::analyzer::project::ExactAbsenceAuthority;

        let analyzer = MultiAnalyzer::default();
        let (authority, _guard) = ExactAbsenceAuthority::scoped();
        let mut observations = AbsenceObservationBuilder {
            authority: Some(authority),
            receipt: None,
            outer_marked: false,
        };
        let (_, clean) = QueryReadReceipt::capture(&analyzer, || ());
        observations.record(clean);
        assert!(observations.receipt.is_some());
        let (_, unpinned) =
            QueryReadReceipt::capture(&analyzer, || analyzer.mark_execution_dependent());
        assert!(!unpinned.reads_allow_request_replay());
        observations.record(unpinned);
        assert!(observations.authority.is_none());
        assert!(observations.receipt.is_none());

        let (authority, _guard) = ExactAbsenceAuthority::scoped();
        let mut unattributed = AbsenceObservationBuilder {
            authority: Some(authority),
            receipt: None,
            outer_marked: false,
        };
        let (_, unknown) =
            QueryReadReceipt::capture(&analyzer, || analyzer.record_unattributed_read());
        assert!(!unknown.reads_allow_request_replay());
        unattributed.record(unknown);
        assert!(unattributed.authority.is_none());
        assert!(
            unattributed.receipt.is_none(),
            "ordinary unattributed reads are not replayable"
        );
    }

    #[test]
    fn revision_image_exact_absence_replays_inside_rust_fence_only() {
        use brokk_bifrost_analysis::WorkspaceAnalyzer;
        use brokk_bifrost_analysis::analyzer::i_analyzer::{
            AnalyzerQueryScope, capture_query_reads,
        };
        use brokk_bifrost_analysis::analyzer::{LookupQuestion, ReadKey, WorkspaceFactFamily};
        use brokk_bifrost_analysis::revision_input::image::{
            RevisionImageProject, RevisionObjectDatabase,
        };
        use brokk_bifrost_core::analyzer::project::{Project, ProjectPathAbsence};
        use brokk_bifrost_core::analyzer::tree_identity::{HostExternalContext, TreeScope};
        use std::sync::Arc;

        for capacity in [0, 1_000_000_000] {
            let db = Arc::new(RevisionObjectDatabase::new_ephemeral(&[]).unwrap());
            let blob = db.write_blob(b"pub fn present() {}\n").unwrap();
            let mut raw = b"100644 exists.rs\0".to_vec();
            raw.extend_from_slice(blob.as_bytes());
            let tree = db.write_object(git2::ObjectType::Tree, &raw).unwrap();
            let root = tempfile::tempdir().unwrap();
            let image = Arc::new(
                RevisionImageProject::from_tree(
                    Arc::clone(&db),
                    tree.into(),
                    root.path().to_path_buf(),
                    TreeScope::Whole,
                    HostExternalContext::default(),
                    Vec::new(),
                    None,
                )
                .unwrap(),
            );
            let budget = RetentionBudget::for_test_capacity(capacity);
            let workspace = WorkspaceAnalyzer::build_revision_image_with_cancellation(
                image.clone(),
                Default::default(),
                None,
                None,
                image.blob_identities(),
                &budget,
                &CancellationToken::default(),
            )
            .unwrap();
            let analyzer = resolve_analyzer::<super::super::RustAnalyzer>(workspace.analyzer())
                .expect("Rust analyzer for revision image");
            let _scope = AnalyzerQueryScope::new(analyzer);
            let path = Path::new("missing/Cargo.toml");
            let (ordinary, ordinary_reads) =
                capture_query_reads(analyzer, || image.probe_exact_path_absence(path));
            assert_eq!(ordinary, ProjectPathAbsence::ProvenAbsent);
            assert!(
                ordinary_reads.unattributed_reads() > 0,
                "ordinary image probe retains its preexisting unscoped observation"
            );
            assert_eq!(ordinary_reads.request_pinned_dependences(), 0);
            for refused in [Path::new("exists.rs"), Path::new("EXISTS.rs")] {
                let (answer, reads) = capture_query_reads(analyzer, || {
                    image.probe_exact_path_absence_in_window(refused)
                });
                assert_eq!(answer, ProjectPathAbsence::PresentOrUnproven);
                assert_eq!(reads.request_pinned_dependences(), 0);
            }
            let (answer, nested) = capture_query_reads(analyzer, || {
                let _outer = image
                    .project_read_slot()
                    .unwrap()
                    .path(image.as_ref(), Path::new("outer"));
                image.probe_exact_path_absence_in_window(path)
            });
            assert_eq!(answer, ProjectPathAbsence::ProvenAbsent);
            assert_eq!(nested.request_pinned_dependences(), 0);
            assert!(nested.unattributed_reads() > 0);

            // The real Rust analyzer records the windowed Path, inventory and
            // ignore keys and replays their complete channels into later units.
            let run = || {
                let (observations, first) = capture_query_reads(analyzer, || {
                    let mut builder = AbsenceObservationBuilder::new(analyzer);
                    assert!(builder.probe(analyzer, path));
                    assert!(
                        builder
                            .receipt
                            .as_ref()
                            .is_some_and(|receipt| receipt.reads_allow_request_replay())
                    );
                    builder
                        .finish(analyzer)
                        .expect("image negative is reusable within its fence")
                });
                let (_, replay) = capture_query_reads(analyzer, || {
                    assert!(observations.replay_if_current(analyzer))
                });
                assert_eq!(first.unattributed_reads(), 0);
                assert!(first.request_pinned_dependences() > 0);
                assert!(
                    first.unpinned_execution_dependences() > 0,
                    "outer answer cannot cross fences"
                );
                assert!(first.publishable_keys().is_none());
                assert_eq!(first.digest(), replay.digest());
                assert_eq!(first.channels(), replay.channels());
                assert!(replay.publishable_keys().is_none());
                for family in [
                    WorkspaceFactFamily::WorkspacePathKind,
                    WorkspaceFactFamily::WorkspaceFileInventory,
                    WorkspaceFactFamily::WorkspaceIgnoreRules,
                ] {
                    assert!(first.keys().iter().any(|key| matches!(key, ReadKey::Lookup { question: LookupQuestion::WorkspaceFact { family: actual, .. }, .. } if *actual == family)), "missing {family:?} in {:?}", first.keys());
                }
                observations
            };
            let observations = run();
            let _ = run(); // admitted cold/hit or twice-denied point scans
            let other = Arc::new(
                RevisionImageProject::from_tree(
                    db,
                    tree.into(),
                    root.path().to_path_buf(),
                    TreeScope::Whole,
                    HostExternalContext::default(),
                    Vec::new(),
                    None,
                )
                .unwrap(),
            );
            let other_workspace = WorkspaceAnalyzer::build_revision_image_with_cancellation(
                other.clone(),
                Default::default(),
                None,
                None,
                other.blob_identities(),
                &budget,
                &CancellationToken::default(),
            )
            .unwrap();
            let other_analyzer =
                resolve_analyzer::<super::super::RustAnalyzer>(other_workspace.analyzer()).unwrap();
            assert!(
                !observations.replay_if_current(other_analyzer),
                "another image/fence cannot reuse the proof"
            );
        }
    }

    #[test]
    #[hardwon("#16908: shared absence evidence must replay on every configuration unit")]
    fn reaching_absence_window_replays_and_expires() {
        use brokk_bifrost_analysis::analyzer::i_analyzer::{
            AnalyzerQueryScope, QueryReadReceipt, capture_query_reads,
        };
        use brokk_bifrost_analysis::{
            FilesystemProject, WorkspaceAnalyzer, WorkspaceFileListingCache,
        };
        use std::sync::Arc;

        for (failed, cancel) in [(false, false), (true, false), (false, true), (true, true)] {
            let extra = if failed {
                "zzbad={path='../../outside'}\n"
            } else {
                ""
            };
            let fixture = crate::inline_project::InlineTestProject::with_language(Language::Rust)
                .file("a/Cargo.toml", "[package]\nname='a'\nversion='0.1.0'\n")
                .file("a/src/lib.rs", "pub fn a() {}")
                .file("a/src/main.rs", "fn main() {}")
                .file("z/Cargo.toml", format!("[package]\nname='z'\nversion='0.1.0'\n[dependencies]\nfirst={{path='../missing'}}\n{extra}"))
                .file("z/src/lib.rs", "pub fn z() {}")
                .build();
            let root = fixture.root().canonicalize().unwrap();
            let listing = Arc::new(WorkspaceFileListingCache::new(root.clone()));
            let (project, guard) = FilesystemProject::with_cached_listing(&root, listing)
                .unwrap()
                .with_exact_absence_window();
            let workspace =
                WorkspaceAnalyzer::build_ephemeral_footgun(Arc::new(project), Default::default())
                    .unwrap();
            crate::analyzer::rust::test_support::prepare_rust_workspace_for_test(&workspace);
            let analyzer =
                resolve_analyzer::<super::super::RustAnalyzer>(workspace.analyzer()).unwrap();
            let _scope = AnalyzerQueryScope::new(analyzer);
            let cancellation = CancellationToken::default();
            let snapshots = analyzer.inner.selected_workspace_snapshots();
            let languages = [SelectedResolutionLanguage::new("rust", Language::Rust)];
            let input = SelectedResolutionOperationInput::new(
                analyzer.project(),
                analyzer.inner.workspace_id(),
                snapshots.as_ref(),
                &languages,
                &[],
            );
            let SelectedResolutionOperationOpenOutcome::Ready(operation) =
                brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
                    analyzer.analyzer_store().as_ref(),
                )
                .open_selected_resolution_operation(input, &cancellation)
                .unwrap()
            else {
                panic!("operation unavailable")
            };
            let _lease = operation.ready.inventory.derivation_read().unwrap();
            let demand = |kind: &str| {
                let key = RustUnitConfigurationKey {
                    manifest_path: "a/Cargo.toml".into(),
                    target_kind: kind.into(),
                    target_name: "a".into(),
                };
                // A fresh host forces compute while preserving the selected fence.
                let host = AnalyzerDerivations::without_declared_recipes(
                    &RetentionBudget::for_test_capacity(1_000_000),
                );
                capture_query_reads(analyzer, || {
                    QueryReadReceipt::capture(analyzer, || {
                        host.demand_in_operation::<RustUnitConfiguration>(
                            analyzer,
                            &*operation,
                            &key,
                        )
                    })
                })
            };
            ALL_ABSENCE_PROBES.with(|count| count.set(0));
            let ((first, first_receipt), first_reads) = demand("lib");
            let first_count = ALL_ABSENCE_PROBES.with(std::cell::Cell::get);
            assert!(first_count > 0, "fixture must observe an absence");
            let ((warm, warm_receipt), warm_reads) = demand("bin");
            assert_eq!(
                ALL_ABSENCE_PROBES.with(std::cell::Cell::get),
                first_count,
                "later unit must replay"
            );
            let Demanded::Available {
                value: first_value, ..
            } = first
            else {
                panic!("initial configuration unavailable");
            };
            let Demanded::Available {
                value: warm_value,
                identity: warm_identity,
                complete: warm_complete,
                ..
            } = warm
            else {
                panic!("later configuration unavailable");
            };
            assert_eq!(first_value.1.is_some(), failed);
            assert_eq!(warm_value.1.is_some(), failed);
            if !failed {
                assert!(
                    warm_complete,
                    "a proved absent dependency must retain complete facts: {:?}",
                    *warm_value
                );
            }
            assert!(warm_reads.channels().unpinned_execution_dependences() > 0);
            assert!(
                !warm_receipt.reads_allow_request_replay(),
                "outer answer cannot cross fences"
            );
            assert!(
                warm_reads.publishable_keys().is_none(),
                "window proof must never publish"
            );

            with_configuration_preparation(operation.ready.inventory.as_ref(), |slot| {
                let prepared = slot
                    .as_ref()
                    .unwrap()
                    .configuration
                    .as_ref()
                    .unwrap()
                    .as_ref()
                    .unwrap();
                assert_eq!(
                    matches!(prepared.reaching, Some(PreparedReachingOutcome::Failed(_))),
                    failed
                );
                let observations = match prepared.reaching.as_ref().unwrap() {
                    PreparedReachingOutcome::Ready(ready) => ready.absence_observations.as_ref(),
                    PreparedReachingOutcome::Failed(failure) => {
                        failure.absence_observations.as_ref()
                    }
                }
                .expect("eligible internal absence evidence");
                assert!(
                    observations.receipt.reads_allow_request_replay(),
                    "the fence-local subreceipt remains replayable"
                );
                let (_, subreceipt_reads) =
                    capture_query_reads(analyzer, || observations.receipt.replay(analyzer));
                assert!(subreceipt_reads.channels().request_pinned_dependences > 0);
                assert!(subreceipt_reads.publishable_keys().is_none());
            })
            .unwrap();
            if cancel {
                CANCEL_DURING_REPLAY.with(|slot| *slot.borrow_mut() = Some(cancellation.clone()));
                let ((cancelled, _), _) = demand("bin");
                assert!(matches!(
                    cancelled,
                    Demanded::Unavailable(UnavailableCause::Cancelled)
                ));
                continue;
            }
            // Keep the real window alive, but force the same-fence fallback
            // to physically reobserve its exact inputs for a parity comparison.
            FORCE_ABSENCE_FALLBACK.with(|force| force.set(true));
            let ((fallback, fallback_receipt), fallback_reads) = demand("bin");
            let ((_, first_fallback_receipt), first_fallback_reads) = demand("lib");
            FORCE_ABSENCE_FALLBACK.with(|force| force.set(false));
            assert!(ALL_ABSENCE_PROBES.with(std::cell::Cell::get) > first_count);
            let Demanded::Available {
                identity: fallback_identity,
                complete: fallback_complete,
                ..
            } = fallback
            else {
                panic!("fallback configuration unavailable");
            };
            assert_eq!(warm_complete, fallback_complete);
            assert_eq!(warm_identity, fallback_identity);
            assert_eq!(warm_receipt.digest(), fallback_receipt.digest());
            assert_eq!(
                warm_receipt.incomplete_reasons(),
                fallback_receipt.incomplete_reasons()
            );
            assert_eq!(first_receipt.digest(), first_fallback_receipt.digest());
            assert_eq!(
                first_receipt.incomplete_reasons(),
                first_fallback_receipt.incomplete_reasons()
            );
            let keys = |reads: &brokk_bifrost_analysis::analyzer::ReadLedger| {
                reads
                    .unordered_keys()
                    .into_iter()
                    .collect::<std::collections::HashSet<_>>()
            };
            let refusal = |reads: &brokk_bifrost_analysis::analyzer::ReadLedger| {
                reads.first_refusal().map(|r| {
                    (
                        r.kind,
                        r.reason,
                        r.origin.file(),
                        r.origin.line(),
                        r.origin.column(),
                    )
                })
            };
            assert_eq!(keys(&warm_reads), keys(&fallback_reads));
            assert_eq!(warm_reads.channels(), fallback_reads.channels());
            assert_eq!(refusal(&warm_reads), refusal(&fallback_reads));
            assert_eq!(keys(&first_reads), keys(&first_fallback_reads));
            assert_eq!(first_reads.channels(), first_fallback_reads.channels());
            assert_eq!(refusal(&first_reads), refusal(&first_fallback_reads));
            assert!(fallback_reads.publishable_keys().is_none());

            // A separate selected fence must acquire the proof again even
            // while the same project-owned window remains live.
            let fresh_input = SelectedResolutionOperationInput::new(
                analyzer.project(),
                analyzer.inner.workspace_id(),
                snapshots.as_ref(),
                &languages,
                &[],
            );
            let SelectedResolutionOperationOpenOutcome::Ready(fresh_operation) =
                brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
                    analyzer.analyzer_store().as_ref(),
                )
                .open_selected_resolution_operation(fresh_input, &cancellation)
                .unwrap()
            else {
                panic!("fresh operation unavailable")
            };
            let _fresh_lease = fresh_operation.ready.inventory.derivation_read().unwrap();
            let fresh_host = AnalyzerDerivations::without_declared_recipes(
                &RetentionBudget::for_test_capacity(1_000_000),
            );
            let fresh_key = RustUnitConfigurationKey {
                manifest_path: "a/Cargo.toml".into(),
                target_kind: "bin".into(),
                target_name: "a".into(),
            };
            let first_same_host = fresh_host.demand_in_operation::<RustUnitConfiguration>(
                analyzer,
                &*operation,
                &fresh_key,
            );
            assert!(matches!(first_same_host, Demanded::Available { .. }));
            let before_fresh = ALL_ABSENCE_PROBES.with(std::cell::Cell::get);
            let (fresh, fresh_reads) = capture_query_reads(analyzer, || {
                fresh_host.demand_in_operation::<RustUnitConfiguration>(
                    analyzer,
                    &*fresh_operation,
                    &fresh_key,
                )
            });
            assert!(matches!(fresh, Demanded::Available { .. }));
            assert!(
                ALL_ABSENCE_PROBES.with(std::cell::Cell::get) > before_fresh,
                "a new fence must reprobe"
            );
            assert!(fresh_reads.publishable_keys().is_none());
            drop(_fresh_lease);
            drop(fresh_operation);

            // Expiry removes the typed window authority; the ordinary probe
            // remains unattributed and is never admitted as a reusable receipt.
            drop(guard);
            let before_expiry = ALL_ABSENCE_PROBES.with(std::cell::Cell::get);
            let ((_, _), expiry_reads) = demand("bin");
            assert!(ALL_ABSENCE_PROBES.with(std::cell::Cell::get) > before_expiry);
            assert!(expiry_reads.channels().unattributed_reads > 0);
            assert!(expiry_reads.publishable_keys().is_none());

            // A new owner window over the same unchanged tree starts with a
            // physical observation of its own, never the expired receipt.
            {
                let listing = Arc::new(WorkspaceFileListingCache::new(root.clone()));
                let (project, _new_guard) = FilesystemProject::with_cached_listing(&root, listing)
                    .unwrap()
                    .with_exact_absence_window();
                let new_workspace = WorkspaceAnalyzer::build_ephemeral_footgun(
                    Arc::new(project),
                    Default::default(),
                )
                .unwrap();
                crate::analyzer::rust::test_support::prepare_rust_workspace_for_test(
                    &new_workspace,
                );
                let new_analyzer =
                    resolve_analyzer::<super::super::RustAnalyzer>(new_workspace.analyzer())
                        .unwrap();
                let _new_scope = AnalyzerQueryScope::new(new_analyzer);
                let new_snapshots = new_analyzer.inner.selected_workspace_snapshots();
                let new_input = SelectedResolutionOperationInput::new(
                    new_analyzer.project(),
                    new_analyzer.inner.workspace_id(),
                    new_snapshots.as_ref(),
                    &languages,
                    &[],
                );
                let SelectedResolutionOperationOpenOutcome::Ready(new_operation) =
                    brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
                        new_analyzer.analyzer_store().as_ref(),
                    )
                    .open_selected_resolution_operation(new_input, &cancellation)
                    .unwrap()
                else {
                    panic!("new window operation unavailable")
                };
                let _new_lease = new_operation.ready.inventory.derivation_read().unwrap();
                let before_window = ALL_ABSENCE_PROBES.with(std::cell::Cell::get);
                let new_host = AnalyzerDerivations::without_declared_recipes(
                    &RetentionBudget::for_test_capacity(1_000_000),
                );
                let new_key = RustUnitConfigurationKey {
                    manifest_path: "a/Cargo.toml".into(),
                    target_kind: "bin".into(),
                    target_name: "a".into(),
                };
                let (new_answer, new_reads) = capture_query_reads(new_analyzer, || {
                    new_host.demand_in_operation::<RustUnitConfiguration>(
                        new_analyzer,
                        &*new_operation,
                        &new_key,
                    )
                });
                let Demanded::Available { complete, .. } = new_answer else {
                    panic!("new window answer unavailable")
                };
                if !failed {
                    assert!(complete, "new window must retain complete facts");
                }
                assert!(
                    ALL_ABSENCE_PROBES.with(std::cell::Cell::get) > before_window,
                    "a new window must reprobe"
                );
                assert!(new_reads.channels().unpinned_execution_dependences() > 0);
                assert!(new_reads.publishable_keys().is_none());
            }

            std::fs::create_dir(root.join("missing")).unwrap();
            let before_expired = ALL_ABSENCE_PROBES.with(std::cell::Cell::get);
            let ((expired, _), _) = demand("bin");
            assert!(ALL_ABSENCE_PROBES.with(std::cell::Cell::get) > before_expired);
            let Demanded::Available { value, .. } = expired else {
                panic!("expired observation must fail closed")
            };
            assert_eq!(
                value.1.as_ref().map(|failure| failure.class),
                Some(ReachabilityFailureClass::Provider)
            );
        }
    }

    #[test]
    #[hardwon("#14438: every Cargo build reaching a unit must satisfy the standard-root premises")]
    fn standard_root_checks_all_reaching_build_roots() {
        use brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryScope;
        fn check(a_flags: &str, c_flags: &str) -> (bool, usize) {
            let project = crate::inline_project::InlineTestProject::with_language(Language::Rust)
                .file(
                    "a/Cargo.toml",
                    "[package]\nname='a'\nversion='0.1.0'\n[dependencies]\nb={path='../b'}\n",
                )
                .file("a/src/lib.rs", "pub fn a() {}")
                .file("a/.cargo/config.toml", a_flags)
                .file("b/Cargo.toml", "[package]\nname='b'\nversion='0.1.0'\n")
                .file("b/src/lib.rs", "pub fn b() {}")
                .file("c/Cargo.toml", "[package]\nname='c'\nversion='0.1.0'\n")
                .file("c/src/lib.rs", "pub fn c() {}")
                .file("c/.cargo/config.toml", c_flags)
                .build();
            let workspace = project.certified_workspace_analyzer(Default::default());
            crate::analyzer::rust::test_support::prepare_rust_workspace_for_test(&workspace);
            let analyzer =
                resolve_analyzer::<super::super::RustAnalyzer>(workspace.analyzer()).unwrap();
            let _scope = AnalyzerQueryScope::new(analyzer);
            let cancellation = CancellationToken::default();
            let snapshots = analyzer.inner.selected_workspace_snapshots();
            let languages = [SelectedResolutionLanguage::new("rust", Language::Rust)];
            let input = SelectedResolutionOperationInput::new(
                analyzer.project(),
                analyzer.inner.workspace_id(),
                snapshots.as_ref(),
                &languages,
                &[],
            );
            let SelectedResolutionOperationOpenOutcome::Ready(operation) =
                brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
                    analyzer.analyzer_store().as_ref(),
                )
                .open_selected_resolution_operation(input, &cancellation)
                .unwrap()
            else {
                panic!("operation unavailable")
            };
            let host = AnalyzerDerivations::without_declared_recipes(
                &RetentionBudget::for_test_capacity(1_000_000),
            );
            let inventory = &operation.ready.inventory;
            let _lease = inventory.derivation_read().unwrap();
            let key = RustUnitConfigurationKey {
                manifest_path: "b/Cargo.toml".into(),
                target_kind: "lib".into(),
                target_name: "b".into(),
            };
            REACHING_ROOT_INDEX_BUILDS.with(|n| n.set(0));
            let answer =
                host.demand_in_operation::<RustUnitConfiguration>(analyzer, &*operation, &key);
            let Demanded::Available { value, .. } = answer else {
                panic!("unit configuration unavailable")
            };
            (
                value.0.standard_root_rustflags_extern,
                REACHING_ROOT_INDEX_BUILDS.with(std::cell::Cell::get),
            )
        }
        const FLAG: &str = "[build]\nrustflags=['--extern','std=other']\n";
        assert_eq!(check(FLAG, ""), (true, 1));
        assert_eq!(check("", ""), (false, 1));
        assert_eq!(check("", FLAG), (false, 1));
    }

    #[test]
    #[hardwon(
        "#14438: member invocation config must invalidate every reaching standard-root certificate"
    )]
    fn member_invocation_configuration_warm_matches_fresh() {
        use brokk_bifrost_analysis::IAnalyzer;
        use brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryScope;
        use brokk_bifrost_analysis::analyzer::workspace::WorkspaceAnalyzer;
        use brokk_bifrost_core::analyzer::model::ProjectFile;
        use brokk_bifrost_rust::cargo_config::RustStandardRootConfigGap;
        use std::collections::BTreeSet;
        fn gap(workspace: &WorkspaceAnalyzer) -> Option<bool> {
            crate::analyzer::rust::test_support::prepare_rust_workspace_for_test(workspace);
            let analyzer =
                resolve_analyzer::<super::super::RustAnalyzer>(workspace.analyzer()).unwrap();
            let _scope = AnalyzerQueryScope::new(analyzer);
            let cancel = CancellationToken::default();
            let snapshots = analyzer.inner.selected_workspace_snapshots();
            let languages = [SelectedResolutionLanguage::new("rust", Language::Rust)];
            let input = SelectedResolutionOperationInput::new(
                analyzer.project(),
                analyzer.inner.workspace_id(),
                snapshots.as_ref(),
                &languages,
                &[],
            );
            let SelectedResolutionOperationOpenOutcome::Ready(operation) =
                brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
                    analyzer.analyzer_store().as_ref(),
                )
                .open_selected_resolution_operation(input, &cancel)
                .unwrap()
            else {
                return None;
            };
            let key = RustUnitConfigurationKey {
                manifest_path: "a/Cargo.toml".into(),
                target_kind: "lib".into(),
                target_name: "a".into(),
            };
            match analyzer
                .inner
                .derivations()
                .unwrap()
                .demand_in_operation::<RustUnitConfiguration>(analyzer, &*operation, &key)
            {
                Demanded::Available { value, .. } => Some(
                    value
                        .0
                        .standard_root_config_gaps
                        .as_ref()?
                        .iter()
                        .any(|gap| {
                            matches!(
                                gap,
                                RustStandardRootConfigGap::UnevaluatedInvocationConfiguration(_)
                            )
                        }),
                ),
                Demanded::Unavailable(_) => None,
            }
        }
        for (config_path, auto_member, expected) in [
            ("nested/.cargo/config.toml", false, false),
            ("a/.cargo/config.toml", false, true),
            ("tools/.cargo/config.toml", false, false),
            ("auto/.cargo/config.toml", true, true),
            ("group/.cargo/config.toml", false, true),
        ] {
            let dependency = if auto_member {
                "[dependencies]\nauto={path='../auto'}\n"
            } else {
                ""
            };
            let fixture = crate::inline_project::InlineTestProject::with_language(Language::Rust)
                .file("Cargo.toml", "[workspace]\nmembers=['a','group/b']\n")
                .file(
                    "group/b/Cargo.toml",
                    "[package]\nname='b'\nversion='0.1.0'\n",
                )
                .file("group/b/src/lib.rs", "pub fn b() {}")
                .file(
                    "a/Cargo.toml",
                    format!("[package]\nname='a'\nversion='0.1.0'\n{dependency}"),
                )
                .file("a/src/lib.rs", "pub fn a() {}")
                .file(
                    "nested/Cargo.toml",
                    "[package]\nname='nested'\nversion='0.1.0'\n",
                )
                .file("nested/src/lib.rs", "pub fn nested() {}")
                .file(
                    "auto/Cargo.toml",
                    "[package]\nname='auto'\nversion='0.1.0'\n",
                )
                .file("auto/src/lib.rs", "pub fn auto() {}")
                .file(config_path, "[build]\nrustflags=['--extern','std=other']\n")
                .build();
            assert_eq!(
                gap(&fixture.certified_workspace_analyzer(Default::default())),
                Some(expected),
                "{config_path}"
            );
        }
        let masked = crate::inline_project::InlineTestProject::with_language(Language::Rust)
            .file("Cargo.toml", "[workspace]\nmembers=['a']\n")
            .file("a/Cargo.toml", "[package]\nname='a'\nversion='0.1.0'\n")
            .file("a/src/lib.rs", "pub fn a() {}")
            .file(".cargo/config", "")
            .file(".cargo/config.toml", "malformed=[")
            .build();
        assert_eq!(
            gap(&masked.certified_workspace_analyzer(Default::default())),
            Some(false)
        );
        for filename in ["config", "config.toml"] {
            let fixture = crate::inline_project::InlineTestProject::with_language(Language::Rust)
                .file("Cargo.toml", "[workspace]\nmembers=['a','b']\n")
                .file(".cargo/config.toml", "")
                .file("a/Cargo.toml", "[package]\nname='a'\nversion='0.1.0'\n")
                .file("a/src/lib.rs", "pub fn a() {}")
                .file("b/Cargo.toml", "[package]\nname='b'\nversion='0.1.0'\n")
                .file("b/src/lib.rs", "pub fn b() {}")
                .build();
            let mut warm = fixture.certified_workspace_analyzer(Default::default());
            crate::analyzer::rust::test_support::prepare_rust_workspace_for_test(&warm);
            assert_eq!(gap(&warm), Some(false));
            let path = format!("b/.cargo/{filename}");
            let file = ProjectFile::new(fixture.root().to_path_buf(), &path);
            file.write("[build]\nrustflags=['--extern','std=other']\n")
                .unwrap();
            warm = warm.update(&BTreeSet::from([file.clone()]));
            crate::analyzer::rust::test_support::prepare_rust_workspace_for_test(&warm);
            assert_eq!(gap(&warm), Some(true));
            assert_eq!(
                gap(&warm),
                gap(&fixture.certified_workspace_analyzer(Default::default()))
            );
            std::fs::remove_file(file.abs_path()).unwrap();
            warm = warm.update(&BTreeSet::from([file]));
            crate::analyzer::rust::test_support::prepare_rust_workspace_for_test(&warm);
            assert_eq!(gap(&warm), Some(false));
            assert_eq!(
                gap(&warm),
                gap(&fixture.certified_workspace_analyzer(Default::default()))
            );
        }
    }

    #[test]
    #[hardwon("#14438: an unprovable target edition charges its retained detail")]
    fn unprovable_target_edition_charges_its_detail() {
        use brokk_bifrost_core::retention_budget::RetainedBytes;
        use brokk_bifrost_rust::cargo_config::RustStandardRootConfigGap as Gap;
        use brokk_bifrost_rust::selected_context::{RustCargoEdition, RustTargetConfiguration};
        let retained = |gaps: Vec<Gap>| {
            RustUnitConfigurationFacts(
                RustTargetConfiguration {
                    standard_root_read_projection: Some([0; 32]),
                    standard_root_acquisition_complete: true,
                    standard_root_rustflags_extern: false,
                    standard_root_config_gaps: Some(gaps),
                    extern_names_complete: true,
                    extern_name_gaps: Vec::new(),
                    cfg_atoms: Default::default(),
                    features: Default::default(),
                    enabled_dependencies: Default::default(),
                    edition: RustCargoEdition::Rust2021,
                    extern_names: Default::default(),
                    complete: false,
                },
                None,
            )
            .retained_bytes()
        };
        let detail = "unprovable target edition detail";
        let without = retained(Vec::new());
        let with = retained(vec![Gap::UnprovableTargetEdition(detail.to_owned())]);
        assert!(
            with >= without + detail.len(),
            "detail heap must be charged: {without} -> {with}"
        );
    }

    #[test]
    #[hardwon("#14438: every recorded reaching-root configuration gap makes cfg incomplete")]
    fn all_reaching_configuration_gaps_close_cfg_completeness() {
        use brokk_bifrost_rust::cargo_config::RustStandardRootConfigGap as Gap;
        use brokk_bifrost_rust::selected_context::{
            RustCargoEdition, RustExternNameGap, RustExternNameGapReason, RustTargetConfiguration,
        };
        fn facts() -> RustTargetConfiguration {
            RustTargetConfiguration {
                standard_root_read_projection: Some([0; 32]),
                standard_root_acquisition_complete: true,
                standard_root_rustflags_extern: false,
                standard_root_config_gaps: Some(Vec::new()),
                extern_names_complete: true,
                extern_name_gaps: Vec::new(),
                cfg_atoms: Default::default(),
                features: Default::default(),
                enabled_dependencies: Default::default(),
                edition: RustCargoEdition::Rust2021,
                extern_names: Default::default(),
                complete: true,
            }
        }
        let mut unknown_edition = facts();
        apply_unprovable_target_edition(
            &mut unknown_edition,
            &Err("unknown target edition".into()),
        );
        finalize_cfg_completeness(&mut unknown_edition, None);
        assert_eq!(unknown_edition.edition, RustCargoEdition::Rust2015);
        assert!(!unknown_edition.complete);
        assert!(
            unknown_edition
                .standard_root_config_gaps
                .as_ref()
                .unwrap()
                .iter()
                .any(|gap| matches!(gap, Gap::UnprovableTargetEdition(_)))
        );
        let gaps = [
            Gap::ExternalConfigurationNotModeled {
                label: "outside".into(),
                sha256: [0; 32],
                bytes: 1,
            },
            Gap::MalformedConfiguration("bad".into()),
            Gap::ProfileRustflags,
            Gap::RustcArgumentFile,
            Gap::RustcCrateAttribute,
            Gap::BuildStd,
            Gap::UnknownTarget,
            Gap::RustcWrapper,
            Gap::RustcWorkspaceWrapper,
            Gap::Rustc,
            Gap::PathsOverride,
            Gap::SourceReplacement,
            Gap::Replace,
            Gap::UnmodeledProjectManifest("Cargo.toml".into()),
            Gap::LegacyDependencySyntax("Cargo.toml".into()),
            Gap::UnevaluatedInvocationConfiguration("member/.cargo/config".into()),
            Gap::UnprovableTargetEdition("edition".into()),
            Gap::UnclassifiedConfiguration,
        ];
        for gap in gaps {
            let mut value = facts();
            value.standard_root_config_gaps = Some(vec![gap.clone()]);
            finalize_cfg_completeness(&mut value, None);
            assert!(!value.complete, "{gap:?}");
        }
        let mut unavailable = facts();
        unavailable.standard_root_config_gaps = None;
        finalize_cfg_completeness(&mut unavailable, None);
        assert!(!unavailable.complete, "missing acquired gaps");
        let mut incomplete_acquisition = facts();
        incomplete_acquisition.standard_root_acquisition_complete = false;
        finalize_cfg_completeness(&mut incomplete_acquisition, None);
        assert!(!incomplete_acquisition.complete, "incomplete acquisition");
        for class in [
            ReachabilityFailureClass::Content,
            ReachabilityFailureClass::Provider,
        ] {
            let mut value = facts();
            let failure = reaching_failure(class, "root unavailable".into(), Vec::new());
            finalize_cfg_completeness(&mut value, Some(&failure));
            assert!(!value.complete, "{class:?}");
        }
        // An unrecorded external library name cannot change cfg evaluation.
        let mut name_only = facts();
        name_only.extern_names_complete = false;
        name_only.extern_name_gaps.push(RustExternNameGap {
            declaring_manifest: "Cargo.toml".into(),
            dependency_key: "widget".into(),
            kind: "normal".into(),
            target_predicate: None,
            reason: RustExternNameGapReason::UnrenamedManifestNotSelected,
        });
        finalize_cfg_completeness(&mut name_only, None);
        assert!(name_only.complete, "extern-name proof is independent");
    }

    #[test]
    #[hardwon("#14438: a member invocation configuration must not hide a cfg-gated import")]
    fn unevaluated_member_configuration_keeps_cfg_imports_unfiltered() {
        use brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryScope;
        use brokk_bifrost_core::analyzer::model::ProjectFile;
        let project = crate::inline_project::InlineTestProject::with_language(Language::Rust)
            .file("Cargo.toml", "[workspace]\nmembers=['a']\n")
            .file(
                ".cargo/config.toml",
                "[build]\ntarget='x86_64-unknown-linux-gnu'\n",
            )
            .file(
                "a/Cargo.toml",
                "[package]\nname='a'\nversion='0.1.0'\nedition='2021'\n",
            )
            .file(
                "a/src/lib.rs",
                "#[cfg(target_os=\"windows\")] use std::ptr as selected; pub fn a() {}",
            )
            .file(
                "a/.cargo/config.toml",
                "[build]\ntarget='x86_64-pc-windows-msvc'\n",
            )
            .build();
        let workspace = project.certified_workspace_analyzer(Default::default());
        crate::analyzer::rust::test_support::prepare_rust_workspace_for_test(&workspace);
        let analyzer =
            resolve_analyzer::<super::super::RustAnalyzer>(workspace.analyzer()).unwrap();
        let _scope = AnalyzerQueryScope::new(analyzer);
        let cancellation = CancellationToken::default();
        let snapshots = analyzer.inner.selected_workspace_snapshots();
        let languages = [SelectedResolutionLanguage::new("rust", Language::Rust)];
        let input = SelectedResolutionOperationInput::new(
            analyzer.project(),
            analyzer.inner.workspace_id(),
            snapshots.as_ref(),
            &languages,
            &[],
        );
        let SelectedResolutionOperationOpenOutcome::Ready(operation) =
            brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
                analyzer.analyzer_store().as_ref(),
            )
            .open_selected_resolution_operation(input, &cancellation)
            .unwrap()
        else {
            panic!("operation unavailable");
        };
        let file = ProjectFile::new(analyzer.project().root().to_path_buf(), "a/src/lib.rs");
        let imports = super::super::std_types::selected_import_infos(
            analyzer,
            &*operation,
            &file,
            &cancellation,
        )
        .expect("selected import facts");
        assert!(
            imports
                .iter()
                .any(|import| import.local_name() == Some("selected")),
            "the member-directory invocation can activate this import: {imports:?}"
        );
        let key = RustUnitConfigurationKey {
            manifest_path: "a/Cargo.toml".into(),
            target_kind: "lib".into(),
            target_name: "a".into(),
        };
        let Demanded::Available {
            value, complete, ..
        } = analyzer
            .inner
            .derivations()
            .unwrap()
            .demand_in_operation::<RustUnitConfiguration>(analyzer, &*operation, &key)
        else {
            panic!("ordinary facts stay available");
        };
        assert!(
            !complete,
            "unexamined member configuration must make cfg incomplete"
        );
        assert!(value.0.standard_root_config_gaps.as_ref().unwrap().iter().any(|gap| matches!(gap, brokk_bifrost_rust::cargo_config::RustStandardRootConfigGap::UnevaluatedInvocationConfiguration(_))));
    }

    #[test]
    #[hardwon("#17094: a member override can rescue a root patch and alter a shared unit")]
    fn member_override_of_rejected_patch_keeps_shared_configuration_uncertain() {
        use brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryScope;
        use brokk_bifrost_rust::cargo_config::RustStandardRootConfigGap as Gap;

        for direct_bad in [false, true] {
            let extra = if direct_bad {
                "\nbad={package='widget',path='../bad'}"
            } else {
                ""
            };
            let project = crate::inline_project::InlineTestProject::with_language(Language::Rust)
                .file("w/Cargo.toml", "[workspace]\nmembers=['member']\nexclude=['bad','good']\nresolver='2'\n")
                .file("w/.cargo/config.toml", "[patch.crates-io]\nwidget={path='bad'}\n")
                .file("w/member/.cargo/config.toml", "[patch.crates-io]\nwidget={path='../good'}\n")
                .file("w/member/Cargo.toml", format!("[package]\nname='member'\nversion='0.1.0'\nedition='2021'\n[dependencies]\nwidget={{package='widget',version='1'}}\nshared={{path='../../shared'}}{extra}\n"))
                .file("w/member/src/lib.rs", "pub fn member() {}")
                .file("w/bad/Cargo.toml", "[workspace]\n[package]\nname='widget'\nversion='1.0.0'\nedition='2021'\n[dependencies]\nbroken.workspace=true\n")
                .file("w/bad/src/lib.rs", "pub fn bad() {}")
                .file("w/good/Cargo.toml", "[workspace]\n[package]\nname='widget'\nversion='1.0.0'\nedition='2021'\n")
                .file("w/good/src/lib.rs", "pub fn good() {}")
                .file("shared/Cargo.toml", "[workspace]\n[package]\nname='shared'\nversion='0.1.0'\nedition='2021'\n[features]\nalt=[]\n")
                .file("shared/src/lib.rs", "pub fn shared() {}")
                .file("other/Cargo.toml", "[workspace]\n[package]\nname='other'\nversion='0.1.0'\nedition='2021'\n[dependencies]\nshared={path='../shared',features=['alt']}\n")
                .file("other/src/lib.rs", "pub fn other() {}")
                .build();
            let workspace = project.certified_workspace_analyzer(Default::default());
            crate::analyzer::rust::test_support::prepare_rust_workspace_for_test(&workspace);
            let analyzer =
                resolve_analyzer::<super::super::RustAnalyzer>(workspace.analyzer()).unwrap();
            let _scope = AnalyzerQueryScope::new(analyzer);
            let cancellation = CancellationToken::default();
            let snapshots = analyzer.inner.selected_workspace_snapshots();
            let languages = [SelectedResolutionLanguage::new("rust", Language::Rust)];
            let input = SelectedResolutionOperationInput::new(
                analyzer.project(),
                analyzer.inner.workspace_id(),
                snapshots.as_ref(),
                &languages,
                &[],
            );
            let SelectedResolutionOperationOpenOutcome::Ready(operation) =
                brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
                    analyzer.analyzer_store().as_ref(),
                )
                .open_selected_resolution_operation(input, &cancellation)
                .unwrap()
            else {
                panic!("operation unavailable")
            };
            let key = RustUnitConfigurationKey {
                manifest_path: "shared/Cargo.toml".into(),
                target_kind: "lib".into(),
                target_name: "shared".into(),
            };
            let Demanded::Available {
                value, complete, ..
            } = analyzer
                .inner
                .derivations()
                .unwrap()
                .demand_in_operation::<RustUnitConfiguration>(analyzer, &*operation, &key)
            else {
                panic!("independent shared configuration should remain available")
            };
            if direct_bad {
                assert!(
                    complete && value.0.extern_names_complete,
                    "a direct invalid dependency rejects the owner despite its member config: facts={:?}, failure={:?}",
                    value.0,
                    value.1
                );
            } else {
                assert!(
                    !complete && !value.0.extern_names_complete,
                    "the member may supply a different feature and extern context"
                );
                assert!(value.0.standard_root_config_gaps.as_ref().unwrap().iter().any(|gap| matches!(gap, Gap::UnevaluatedInvocationConfiguration(path) if path == "w/member/.cargo/config.toml")), "the member configuration gap must remain visible");
            }
        }
    }

    #[test]
    #[hardwon("#14438: an override must not hide independent failed root closures")]
    fn reaching_root_failures_keep_override_gap_and_all_causes() {
        use brokk_bifrost_analysis::IAnalyzer;
        use brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryScope;
        for with_override in [false, true] {
            let project = crate::inline_project::InlineTestProject::with_language(Language::Rust)
                .file("a/Cargo.toml", "[package]\nname='a'\nversion='0.1.0'\n[dependencies]\nbad={path='../../absent-a'}\n")
                .file("a/src/lib.rs", "pub fn a() {}")
                .file("a/.cargo/config.toml", if with_override { "paths=['vendor']\n" } else { "" })
                .file("b/Cargo.toml", "[package]\nname='b'\nversion='0.1.0'\n[dependencies]\nbad={path='../../absent-b'}\n")
                .file("b/src/lib.rs", "pub fn b() {}")
                .build();
            let workspace = project.certified_workspace_analyzer(Default::default());
            crate::analyzer::rust::test_support::prepare_rust_workspace_for_test(&workspace);
            let analyzer =
                resolve_analyzer::<super::super::RustAnalyzer>(workspace.analyzer()).unwrap();
            let _scope = AnalyzerQueryScope::new(analyzer);
            let cancellation = CancellationToken::default();
            let snapshots = analyzer.inner.selected_workspace_snapshots();
            let languages = [SelectedResolutionLanguage::new("rust", Language::Rust)];
            let input = SelectedResolutionOperationInput::new(
                analyzer.project(),
                analyzer.inner.workspace_id(),
                snapshots.as_ref(),
                &languages,
                &[],
            );
            let SelectedResolutionOperationOpenOutcome::Ready(operation) =
                brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
                    analyzer.analyzer_store().as_ref(),
                )
                .open_selected_resolution_operation(input, &cancellation)
                .unwrap()
            else {
                panic!("operation unavailable")
            };
            let _lease = operation.ready.inventory.derivation_read().unwrap();
            REACHING_ROOT_INDEX_BUILDS.with(|count| count.set(0));
            for name in ["a", "b"] {
                let key = RustUnitConfigurationKey {
                    manifest_path: format!("{name}/Cargo.toml"),
                    target_kind: "lib".into(),
                    target_name: name.into(),
                };
                let result = analyzer
                    .inner
                    .derivations()
                    .unwrap()
                    .demand_in_operation::<RustUnitConfiguration>(analyzer, &*operation, &key);
                let Demanded::Available { value, .. } = result else {
                    panic!("ordinary configuration must remain available")
                };
                let failure = value.1.as_ref().expect("standard root failure");
                assert_eq!(failure.class, ReachabilityFailureClass::Content);
                assert!(
                    failure.detail.contains("\"a\"") && failure.detail.contains("\"b\""),
                    "{}",
                    failure.detail
                );
                assert_eq!(failure.gaps.iter().any(|gap| matches!(gap, brokk_bifrost_rust::cargo_config::RustStandardRootConfigGap::PathsOverride)), with_override);
            }
            assert_eq!(
                REACHING_ROOT_INDEX_BUILDS.with(std::cell::Cell::get),
                1,
                "deterministic failures share a fence"
            );
        }
    }

    #[test]
    #[hardwon("#14438: unrelated deterministic reachability failure is a certificate Content gap")]
    fn unrelated_out_of_tree_root_is_content_gap() {
        use brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryScope;
        let project = crate::inline_project::InlineTestProject::with_language(Language::Rust)
            .file("app/Cargo.toml", "[package]\nname='app'\nversion='0.1.0'\nedition='2021'\n")
            .file("app/src/lib.rs", "pub fn f(p: *mut i32) { unsafe { std::ptr::write(p, 1) } }")
            .file("bad/Cargo.toml", "[package]\nname='bad'\nversion='0.1.0'\n[dependencies]\nx={path='../../outside'}\n")
            .file("bad/src/lib.rs", "pub fn bad() {}")
            .build();
        let workspace = project.certified_workspace_analyzer(Default::default());
        crate::analyzer::rust::test_support::prepare_rust_workspace_for_test(&workspace);
        let analyzer =
            resolve_analyzer::<super::super::RustAnalyzer>(workspace.analyzer()).unwrap();
        let _scope = AnalyzerQueryScope::new(analyzer);
        let cancellation = CancellationToken::default();
        let snapshots = analyzer.inner.selected_workspace_snapshots();
        let languages = [SelectedResolutionLanguage::new("rust", Language::Rust)];
        let input = SelectedResolutionOperationInput::new(
            analyzer.project(),
            analyzer.inner.workspace_id(),
            snapshots.as_ref(),
            &languages,
            &[],
        );
        let SelectedResolutionOperationOpenOutcome::Ready(operation) =
            brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
                analyzer.analyzer_store().as_ref(),
            )
            .open_selected_resolution_operation(input, &cancellation)
            .unwrap()
        else {
            panic!("operation unavailable")
        };
        let key = RustUnitConfigurationKey {
            manifest_path: "app/Cargo.toml".into(),
            target_kind: "lib".into(),
            target_name: "app".into(),
        };
        let result = analyzer
            .inner
            .derivations()
            .unwrap()
            .demand_in_operation::<RustUnitConfiguration>(analyzer, &*operation, &key);
        let Demanded::Available { value, .. } = result else {
            panic!("ordinary configuration unavailable")
        };
        assert_eq!(
            value.1.as_ref().expect("reachability gap").class,
            ReachabilityFailureClass::Content
        );
    }

    #[test]
    #[hardwon("#14438: a failed reaching root cannot prove a cfg-gated import inactive")]
    fn failed_reaching_root_keeps_cfg_imports_unfiltered() {
        use brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryScope;
        use brokk_bifrost_core::analyzer::model::ProjectFile;
        struct Reset;
        impl Drop for Reset {
            fn drop(&mut self) {
                FAIL_REACHING_ROOT.with(|value| *value.borrow_mut() = None);
            }
        }
        let project = crate::inline_project::InlineTestProject::with_language(Language::Rust)
            .file("a/Cargo.toml", "[package]\nname='a'\nversion='0.1.0'\nedition='2021'\n[dependencies]\nb={path='../b'}\n")
            .file("a/src/lib.rs", "pub fn a() {}")
            .file("a/.cargo/config.toml", "[build]\ntarget='x86_64-unknown-linux-gnu'\n")
            .file("b/Cargo.toml", "[package]\nname='b'\nversion='0.1.0'\nedition='2021'\n")
            .file("b/src/lib.rs", "#[cfg(target_os=\"windows\")] use std::ptr as selected; pub fn b() {}")
            .file("b/.cargo/config.toml", "[build]\ntarget='x86_64-unknown-linux-gnu'\n")
            .file("c/Cargo.toml", "[package]\nname='c'\nversion='0.1.0'\nedition='2021'\n[dependencies]\nb={path='../b'}\n")
            .file("c/src/lib.rs", "pub fn c() {}")
            .file("c/.cargo/config.toml", "[build]\ntarget='x86_64-pc-windows-msvc'\n")
            .build();
        let workspace = project.certified_workspace_analyzer(Default::default());
        crate::analyzer::rust::test_support::prepare_rust_workspace_for_test(&workspace);
        let analyzer =
            resolve_analyzer::<super::super::RustAnalyzer>(workspace.analyzer()).unwrap();
        let _scope = AnalyzerQueryScope::new(analyzer);
        let cancellation = CancellationToken::default();
        let snapshots = analyzer.inner.selected_workspace_snapshots();
        let languages = [SelectedResolutionLanguage::new("rust", Language::Rust)];
        let input = SelectedResolutionOperationInput::new(
            analyzer.project(),
            analyzer.inner.workspace_id(),
            snapshots.as_ref(),
            &languages,
            &[],
        );
        let SelectedResolutionOperationOpenOutcome::Ready(operation) =
            brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
                analyzer.analyzer_store().as_ref(),
            )
            .open_selected_resolution_operation(input, &cancellation)
            .unwrap()
        else {
            panic!("operation unavailable");
        };
        FAIL_REACHING_ROOT.with(|value| *value.borrow_mut() = Some("c".into()));
        let _reset = Reset;
        let file = ProjectFile::new(analyzer.project().root().to_path_buf(), "b/src/lib.rs");
        let imports = super::super::std_types::selected_import_infos(
            analyzer,
            &*operation,
            &file,
            &cancellation,
        )
        .expect("selected import facts");
        assert!(
            imports
                .iter()
                .any(|import| import.local_name() == Some("selected")),
            "the unexamined Windows root may activate this import: {imports:?}"
        );
        let key = RustUnitConfigurationKey {
            manifest_path: "b/Cargo.toml".into(),
            target_kind: "lib".into(),
            target_name: "b".into(),
        };
        let Demanded::Available {
            value, complete, ..
        } = analyzer
            .inner
            .derivations()
            .unwrap()
            .demand_in_operation::<RustUnitConfiguration>(analyzer, &*operation, &key)
        else {
            panic!("ordinary facts stay available");
        };
        assert!(!complete, "unexamined root must make cfg facts incomplete");
        assert_eq!(
            value.1.as_ref().expect("reachability failure").class,
            ReachabilityFailureClass::Provider
        );
    }

    #[test]
    #[hardwon("#14438: cancellation during observation replay stays Cancelled")]
    fn reaching_observation_replay_polls_cancellation() {
        use brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryScope;
        use brokk_bifrost_semantic::analyzer::semantic::derivation::UnavailableCause;
        for failed in [false, true] {
            let extra = if failed {
                "zzbad={path='../../outside'}\n"
            } else {
                ""
            };
            let project = crate::inline_project::InlineTestProject::with_language(Language::Rust)
                .file("Cargo.toml", format!("[package]\nname='a'\nversion='0.1.0'\n[dependencies]\nfirst={{path='missing'}}\n{extra}"))
                .file("src/lib.rs", "pub fn a() {}")
                .file("src/main.rs", "fn main() {}")
                .build();
            let workspace = project.certified_workspace_analyzer(Default::default());
            crate::analyzer::rust::test_support::prepare_rust_workspace_for_test(&workspace);
            let analyzer =
                resolve_analyzer::<super::super::RustAnalyzer>(workspace.analyzer()).unwrap();
            let _scope = AnalyzerQueryScope::new(analyzer);
            let cancellation = CancellationToken::default();
            let snapshots = analyzer.inner.selected_workspace_snapshots();
            let languages = [SelectedResolutionLanguage::new("rust", Language::Rust)];
            let input = SelectedResolutionOperationInput::new(
                analyzer.project(),
                analyzer.inner.workspace_id(),
                snapshots.as_ref(),
                &languages,
                &[],
            );
            let SelectedResolutionOperationOpenOutcome::Ready(operation) =
                brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
                    analyzer.analyzer_store().as_ref(),
                )
                .open_selected_resolution_operation(input, &cancellation)
                .unwrap()
            else {
                panic!("operation unavailable")
            };
            let _lease = operation.ready.inventory.derivation_read().unwrap();
            let host = AnalyzerDerivations::without_declared_recipes(
                &RetentionBudget::for_test_capacity(1_000_000),
            );
            let key = |kind: &str| RustUnitConfigurationKey {
                manifest_path: "Cargo.toml".into(),
                target_kind: kind.into(),
                target_name: "a".into(),
            };
            let first = host.demand_in_operation::<RustUnitConfiguration>(
                analyzer,
                &*operation,
                &key("lib"),
            );
            let Demanded::Available { value, .. } = first else {
                panic!("ordinary configuration unavailable")
            };
            assert_eq!(value.1.is_some(), failed);
            CANCEL_DURING_REPLAY.with(|slot| *slot.borrow_mut() = Some(cancellation.clone()));
            let second = host.demand_in_operation::<RustUnitConfiguration>(
                analyzer,
                &*operation,
                &key("bin"),
            );
            assert!(
                matches!(second, Demanded::Unavailable(UnavailableCause::Cancelled)),
                "failed={failed}"
            );
        }
    }

    #[test]
    #[hardwon("#14438: transient configuration input acquisition retries in the same fence")]
    fn configuration_preparation_retries_transient_input_failure() {
        use brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryScope;
        let project = crate::inline_project::InlineTestProject::with_language(Language::Rust)
            .file("Cargo.toml", "[package]\nname='a'\nversion='0.1.0'\n")
            .file("src/lib.rs", "pub fn a() {}")
            .build();
        let workspace = project.certified_workspace_analyzer(Default::default());
        crate::analyzer::rust::test_support::prepare_rust_workspace_for_test(&workspace);
        let analyzer =
            resolve_analyzer::<super::super::RustAnalyzer>(workspace.analyzer()).unwrap();
        let _scope = AnalyzerQueryScope::new(analyzer);
        let cancellation = CancellationToken::default();
        let snapshots = analyzer.inner.selected_workspace_snapshots();
        let languages = [SelectedResolutionLanguage::new("rust", Language::Rust)];
        let input = SelectedResolutionOperationInput::new(
            analyzer.project(),
            analyzer.inner.workspace_id(),
            snapshots.as_ref(),
            &languages,
            &[],
        );
        let SelectedResolutionOperationOpenOutcome::Ready(operation) =
            brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
                analyzer.analyzer_store().as_ref(),
            )
            .open_selected_resolution_operation(input, &cancellation)
            .unwrap()
        else {
            panic!("operation unavailable")
        };
        let _lease = operation.ready.inventory.derivation_read().unwrap();
        let host = AnalyzerDerivations::without_declared_recipes(
            &RetentionBudget::for_test_capacity(1_000_000),
        );
        let key = RustUnitConfigurationKey {
            manifest_path: "Cargo.toml".into(),
            target_kind: "lib".into(),
            target_name: "a".into(),
        };
        CONFIGURATION_PREPARATIONS.with(|count| count.set(0));
        CONFIGURATION_INPUT_FAILURES.with(|remaining| remaining.set(1));
        let first = host.demand_in_operation::<RustUnitConfiguration>(analyzer, &*operation, &key);
        assert!(matches!(
            first,
            Demanded::Unavailable(
                brokk_bifrost_semantic::analyzer::semantic::derivation::UnavailableCause::Failed(_)
            )
        ));
        let second = host.demand_in_operation::<RustUnitConfiguration>(analyzer, &*operation, &key);
        assert!(matches!(second, Demanded::Available { .. }));
        assert_eq!(CONFIGURATION_PREPARATIONS.with(std::cell::Cell::get), 2);
        assert_eq!(CONFIGURATION_INPUT_FAILURES.with(std::cell::Cell::get), 0);
    }

    #[test]
    #[hardwon("#14438: shared missing dependencies are probed once during fence preparation")]
    fn reaching_roots_share_one_absence_probe() {
        use brokk_bifrost_analysis::IAnalyzer;
        use brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryScope;
        let mut fixture = crate::inline_project::InlineTestProject::with_language(Language::Rust);
        for i in 0..12 {
            fixture = fixture
                .file(format!("r{i}/Cargo.toml"), format!("[package]\nname='r{i}'\nversion='0.1.0'\n[dependencies]\nmissing={{path='../missing'}}\n"))
                .file(format!("r{i}/src/lib.rs"), "pub fn f() {}");
        }
        let project = fixture.build();
        let workspace = project.certified_workspace_analyzer(Default::default());
        crate::analyzer::rust::test_support::prepare_rust_workspace_for_test(&workspace);
        let analyzer =
            resolve_analyzer::<super::super::RustAnalyzer>(workspace.analyzer()).unwrap();
        let _scope = AnalyzerQueryScope::new(analyzer);
        let cancellation = CancellationToken::default();
        let snapshots = analyzer.inner.selected_workspace_snapshots();
        let languages = [SelectedResolutionLanguage::new("rust", Language::Rust)];
        let input = SelectedResolutionOperationInput::new(
            analyzer.project(),
            analyzer.inner.workspace_id(),
            snapshots.as_ref(),
            &languages,
            &[],
        );
        let SelectedResolutionOperationOpenOutcome::Ready(operation) =
            brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
                analyzer.analyzer_store().as_ref(),
            )
            .open_selected_resolution_operation(input, &cancellation)
            .unwrap()
        else {
            panic!("operation unavailable")
        };
        let _lease = operation.ready.inventory.derivation_read().unwrap();
        let key = RustUnitConfigurationKey {
            manifest_path: "r0/Cargo.toml".into(),
            target_kind: "lib".into(),
            target_name: "r0".into(),
        };
        REACHING_ABSENCE_PROBES.with(|count| count.set(0));
        let answer = analyzer
            .inner
            .derivations()
            .unwrap()
            .demand_in_operation::<RustUnitConfiguration>(analyzer, &*operation, &key);
        assert!(matches!(answer, Demanded::Available { .. }));
        assert_eq!(REACHING_ABSENCE_PROBES.with(std::cell::Cell::get), 1);
    }

    #[test]
    #[hardwon("#14438: a transient closure failure must retry within the same fence")]
    fn reaching_root_transient_failure_retries() {
        use brokk_bifrost_analysis::IAnalyzer;
        use brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryScope;
        let project = crate::inline_project::InlineTestProject::with_language(Language::Rust)
            .file(
                "Cargo.toml",
                "[package]\nname='a'\nversion='0.1.0'\n[dependencies]\nmissing={path='missing'}\n",
            )
            .file("src/lib.rs", "pub fn a() {}")
            .file("src/main.rs", "fn main() {}")
            .file("missing/marker.txt", "exists")
            .file(".cargo/config.toml", "paths=['vendor']\n")
            .build();
        let workspace = project.certified_workspace_analyzer(Default::default());
        crate::analyzer::rust::test_support::prepare_rust_workspace_for_test(&workspace);
        let analyzer =
            resolve_analyzer::<super::super::RustAnalyzer>(workspace.analyzer()).unwrap();
        let _scope = AnalyzerQueryScope::new(analyzer);
        let cancellation = CancellationToken::default();
        let snapshots = analyzer.inner.selected_workspace_snapshots();
        let languages = [SelectedResolutionLanguage::new("rust", Language::Rust)];
        let input = SelectedResolutionOperationInput::new(
            analyzer.project(),
            analyzer.inner.workspace_id(),
            snapshots.as_ref(),
            &languages,
            &[],
        );
        let SelectedResolutionOperationOpenOutcome::Ready(operation) =
            brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
                analyzer.analyzer_store().as_ref(),
            )
            .open_selected_resolution_operation(input, &cancellation)
            .unwrap()
        else {
            panic!("operation unavailable")
        };
        let _lease = operation.ready.inventory.derivation_read().unwrap();
        REACHING_ROOT_INDEX_BUILDS.with(|count| count.set(0));
        for _ in 0..2 {
            let key = RustUnitConfigurationKey {
                manifest_path: "Cargo.toml".into(),
                target_kind: "lib".into(),
                target_name: "a".into(),
            };
            let Demanded::Available { value, .. } =
                analyzer
                    .inner
                    .derivations()
                    .unwrap()
                    .demand_in_operation::<RustUnitConfiguration>(analyzer, &*operation, &key)
            else {
                panic!("ordinary configuration unavailable")
            };
            assert_eq!(
                value.1.as_ref().expect("reachability failure").class,
                ReachabilityFailureClass::Provider
            );
            assert!(value.1.as_ref().unwrap().gaps.iter().any(|gap| matches!(
                gap,
                brokk_bifrost_rust::cargo_config::RustStandardRootConfigGap::PathsOverride
            )));
        }
        assert_eq!(REACHING_ROOT_INDEX_BUILDS.with(std::cell::Cell::get), 2);
    }

    #[test]
    #[hardwon(
        "#14438: known unmodeled Cargo overrides are Content even when they may reach an unclaimed unit"
    )]
    fn unmodeled_override_reachability_preserves_content_gaps() {
        use brokk_bifrost_analysis::IAnalyzer;
        use brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryScope;
        use brokk_bifrost_rust::cargo_config::RustStandardRootConfigGap;
        for override_kind in [
            "replace",
            "paths",
            "none",
            "wrapper",
            "replace-and-unresolved",
            "project-alias",
            "legacy-dev",
            "legacy-build",
            "legacy-target-dev",
            "legacy-target-build",
        ] {
            let root = if override_kind == "replace-and-unresolved" {
                "[workspace]\n[package]\nname='app'\nversion='0.1.0'\n[replace]\n'foo:1.0.0'={path='foo'}\n[dependencies]\nmissing={path='../outside'}\n"
            } else if override_kind == "replace" {
                "[workspace]\n[package]\nname='app'\nversion='0.1.0'\n[replace]\n'foo:1.0.0'={path='foo'}\n"
            } else if override_kind == "legacy-dev" {
                "[workspace]\n[package]\nname='app'\nversion='0.1.0'\nedition='2021'\n[dev_dependencies]\nstd={path='foo'}\n"
            } else if override_kind == "legacy-build" {
                "[workspace]\n[package]\nname='app'\nversion='0.1.0'\nedition='2021'\n[build_dependencies]\nstd={path='foo'}\n"
            } else if override_kind == "legacy-target-dev" {
                "[workspace]\n[package]\nname='app'\nversion='0.1.0'\nedition='2021'\n[target.'cfg(unix)'.dev_dependencies]\nstd={path='foo'}\n"
            } else if override_kind == "legacy-target-build" {
                "[workspace]\n[package]\nname='app'\nversion='0.1.0'\nedition='2021'\n[target.'cfg(unix)'.build_dependencies]\nstd={path='foo'}\n"
            } else {
                "[workspace]\n[package]\nname='app'\nversion='0.1.0'\n"
            };
            let config = match override_kind {
                "paths" => "paths=['foo']\n",
                "wrapper" => "[build]\nrustc-wrapper='wrapper'\n",
                _ => "",
            };
            let project = crate::inline_project::InlineTestProject::with_language(Language::Rust)
                .file("Cargo.toml", root)
                .file(".cargo/config.toml", config)
                .file("src/lib.rs", "pub fn app() {}")
                .file("foo/Cargo.toml", "[package]\nname='foo'\nversion='1.0.0'\n")
                .file("foo/src/lib.rs", "pub fn foo() {}")
                .file(
                    "orphan/Cargo.toml",
                    if override_kind == "project-alias" {
                        "[project]\nname='hidden'\nversion='0.1.0'\n"
                    } else {
                        "[dependencies]\nbroken={path='../outside'}\n"
                    },
                )
                .build();
            let workspace = project.certified_workspace_analyzer(Default::default());
            crate::analyzer::rust::test_support::prepare_rust_workspace_for_test(&workspace);
            let analyzer =
                resolve_analyzer::<super::super::RustAnalyzer>(workspace.analyzer()).unwrap();
            let _scope = AnalyzerQueryScope::new(analyzer);
            let cancellation = CancellationToken::default();
            let snapshots = analyzer.inner.selected_workspace_snapshots();
            let languages = [SelectedResolutionLanguage::new("rust", Language::Rust)];
            let input = SelectedResolutionOperationInput::new(
                analyzer.project(),
                analyzer.inner.workspace_id(),
                snapshots.as_ref(),
                &languages,
                &[],
            );
            let SelectedResolutionOperationOpenOutcome::Ready(operation) =
                brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
                    analyzer.analyzer_store().as_ref(),
                )
                .open_selected_resolution_operation(input, &cancellation)
                .unwrap()
            else {
                panic!("operation unavailable")
            };
            let host = analyzer.inner.derivations().unwrap();
            let _lease = operation.ready.inventory.derivation_read().unwrap();
            for (name, path) in [("app", "Cargo.toml"), ("foo", "foo/Cargo.toml")] {
                let key = RustUnitConfigurationKey {
                    manifest_path: path.into(),
                    target_kind: "lib".into(),
                    target_name: name.into(),
                };
                let answer =
                    host.demand_in_operation::<RustUnitConfiguration>(analyzer, &*operation, &key);
                if override_kind == "replace-and-unresolved" {
                    let Demanded::Available { value, .. } = answer else {
                        panic!("ordinary configuration unavailable")
                    };
                    let failure = value.1.as_ref().expect("reachability failure");
                    assert_eq!(failure.class, ReachabilityFailureClass::Content);
                    assert!(
                        failure
                            .gaps
                            .iter()
                            .any(|gap| matches!(gap, RustStandardRootConfigGap::Replace))
                    );
                    continue;
                }
                if matches!(override_kind, "none" | "wrapper") && name == "foo" {
                    let Demanded::Available { value, .. } = answer else {
                        panic!("ordinary configuration unavailable")
                    };
                    assert_eq!(
                        value.1.as_ref().expect("reachability failure").class,
                        ReachabilityFailureClass::Content
                    );
                    continue;
                }
                let Demanded::Available { value, .. } = answer else {
                    panic!("{override_kind}: missing content gap for {name}")
                };
                let gaps = value
                    .0
                    .standard_root_config_gaps
                    .as_ref()
                    .expect("typed config gap");
                if override_kind == "none" {
                    assert!(gaps.is_empty());
                    continue;
                }
                if override_kind == "wrapper" {
                    assert!(
                        gaps.iter()
                            .any(|gap| matches!(gap, RustStandardRootConfigGap::RustcWrapper))
                    );
                    continue;
                }
                assert!(
                    gaps.iter().any(|gap| match override_kind {
                        "replace" => matches!(gap, RustStandardRootConfigGap::Replace),
                        "project-alias" =>
                            matches!(gap, RustStandardRootConfigGap::UnmodeledProjectManifest(_)),
                        "legacy-dev"
                        | "legacy-build"
                        | "legacy-target-dev"
                        | "legacy-target-build" =>
                            matches!(gap, RustStandardRootConfigGap::LegacyDependencySyntax(_)),
                        _ => matches!(gap, RustStandardRootConfigGap::PathsOverride),
                    }),
                    "{override_kind} {name}: {gaps:?}"
                );
                if name == "foo" {
                    assert!(!value.0.extern_names_complete && !value.0.complete);
                    assert!(!value.0.extern_names.contains("std"));
                    let file = brokk_bifrost_core::analyzer::model::ProjectFile::new(
                        analyzer.project().root().to_path_buf(),
                        "foo/src/lib.rs",
                    );
                    assert_eq!(
                        super::super::external_calls::selected_standard_root(
                            analyzer,
                            &*operation,
                            &file,
                            "std",
                            Some(&cancellation),
                        ),
                        None,
                        "an absent extern name in an incomplete set cannot certify std",
                    );
                    assert_eq!(
                        brokk_bifrost_rust::cfg::crate_activation(
                            &value.0.cfg_atoms,
                            &brokk_bifrost_core::analyzer::rust_facts::RustCfgCondition::Atom(
                                "feature = \"x\"".into()
                            ),
                        ),
                        brokk_bifrost_rust::selected_context::RustSelectedActivation::Unknown,
                        "an absent feature is not false when the reaching root is unmodeled",
                    );
                }
            }
        }
    }

    #[test]
    #[hardwon("#14438: an override at one root cannot certify a unit reached by another")]
    fn override_gap_blocks_units_with_another_proven_root() {
        use brokk_bifrost_analysis::IAnalyzer;
        use brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryScope;
        use brokk_bifrost_rust::cargo_config::RustStandardRootConfigGap;
        let project = crate::inline_project::InlineTestProject::with_language(Language::Rust)
            .file(
                "r1/Cargo.toml",
                "[package]\nname='r1'\nversion='0.1.0'\n[dependencies]\nbar={path='../bar'}\n",
            )
            .file("r1/src/lib.rs", "pub fn r1() {}")
            .file(
                "r2/Cargo.toml",
                "[package]\nname='r2'\nversion='0.1.0'\n[replace]\n'bar:1.0.0'={path='../bar'}\n",
            )
            .file("r2/src/lib.rs", "pub fn r2() {}")
            .file(
                "bar/Cargo.toml",
                "[package]\nname='bar'\nversion='1.0.0'\n[features]\nx=[]\n",
            )
            .file("bar/src/lib.rs", "pub fn bar() {}")
            .build();
        let workspace = project.certified_workspace_analyzer(Default::default());
        crate::analyzer::rust::test_support::prepare_rust_workspace_for_test(&workspace);
        let analyzer =
            resolve_analyzer::<super::super::RustAnalyzer>(workspace.analyzer()).unwrap();
        let _scope = AnalyzerQueryScope::new(analyzer);
        let cancellation = CancellationToken::default();
        let snapshots = analyzer.inner.selected_workspace_snapshots();
        let languages = [SelectedResolutionLanguage::new("rust", Language::Rust)];
        let input = SelectedResolutionOperationInput::new(
            analyzer.project(),
            analyzer.inner.workspace_id(),
            snapshots.as_ref(),
            &languages,
            &[],
        );
        let SelectedResolutionOperationOpenOutcome::Ready(operation) =
            brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
                analyzer.analyzer_store().as_ref(),
            )
            .open_selected_resolution_operation(input, &cancellation)
            .unwrap()
        else {
            panic!("operation unavailable")
        };
        let key = RustUnitConfigurationKey {
            manifest_path: "bar/Cargo.toml".into(),
            target_kind: "lib".into(),
            target_name: "bar".into(),
        };
        let host = analyzer.inner.derivations().unwrap();
        let Demanded::Available { value, .. } =
            host.demand_in_operation::<RustUnitConfiguration>(analyzer, &*operation, &key)
        else {
            panic!("missing typed gap")
        };
        assert!(
            value
                .0
                .standard_root_config_gaps
                .as_ref()
                .unwrap()
                .iter()
                .any(|gap| matches!(gap, RustStandardRootConfigGap::Replace))
        );
    }

    #[test]
    #[hardwon(
        "#14438: adding or removing override roots must invalidate the typed configuration gap"
    )]
    fn override_gap_edits_warm_match_fresh() {
        use brokk_bifrost_analysis::IAnalyzer;
        use brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryScope;
        use brokk_bifrost_analysis::analyzer::workspace::WorkspaceAnalyzer;
        use brokk_bifrost_core::analyzer::model::ProjectFile;
        use std::collections::BTreeSet;
        fn gap(workspace: &WorkspaceAnalyzer) -> Option<bool> {
            let analyzer =
                resolve_analyzer::<super::super::RustAnalyzer>(workspace.analyzer()).unwrap();
            let _scope = AnalyzerQueryScope::new(analyzer);
            let cancellation = CancellationToken::default();
            let snapshots = analyzer.inner.selected_workspace_snapshots();
            let languages = [SelectedResolutionLanguage::new("rust", Language::Rust)];
            let input = SelectedResolutionOperationInput::new(
                analyzer.project(),
                analyzer.inner.workspace_id(),
                snapshots.as_ref(),
                &languages,
                &[],
            );
            let SelectedResolutionOperationOpenOutcome::Ready(operation) =
                brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
                    analyzer.analyzer_store().as_ref(),
                )
                .open_selected_resolution_operation(input, &cancellation)
                .unwrap()
            else {
                return None;
            };
            let key = RustUnitConfigurationKey {
                manifest_path: "Cargo.toml".into(),
                target_kind: "lib".into(),
                target_name: "app".into(),
            };
            match analyzer
                .inner
                .derivations()
                .unwrap()
                .demand_in_operation::<RustUnitConfiguration>(analyzer, &*operation, &key)
            {
                Demanded::Available { value, .. } => value
                    .0
                    .standard_root_config_gaps
                    .as_ref()
                    .map(|gaps| !gaps.is_empty()),
                Demanded::Unavailable(_) => None,
            }
        }
        let fixture = crate::inline_project::InlineTestProject::with_language(Language::Rust)
            .file(
                "Cargo.toml",
                "[workspace]\n[package]\nname='app'\nversion='0.1.0'\n",
            )
            .file("src/lib.rs", "pub fn app() {}")
            .file(".cargo/config.toml", "")
            .file("foo/Cargo.toml", "[package]\nname='foo'\nversion='1.0.0'\n")
            .file("foo/src/lib.rs", "pub fn foo() {}")
            .build();
        let mut warm = fixture.certified_workspace_analyzer(Default::default());
        crate::analyzer::rust::test_support::prepare_rust_workspace_for_test(&warm);
        assert_eq!(gap(&warm), Some(false));
        let config = ProjectFile::new(fixture.root().to_path_buf(), ".cargo/config.toml");
        for (source, expected) in [("paths=['foo']\n", true), ("", false)] {
            config.write(source).unwrap();
            warm = warm.update(&BTreeSet::from([config.clone()]));
            crate::analyzer::rust::test_support::prepare_rust_workspace_for_test(&warm);
            let fresh = fixture.certified_workspace_analyzer(Default::default());
            crate::analyzer::rust::test_support::prepare_rust_workspace_for_test(&fresh);
            assert_eq!(gap(&warm), gap(&fresh), "override edit {source:?}");
            assert_eq!(gap(&warm), Some(expected));
        }
    }

    #[test]
    #[hardwon(
        "#14438: creating an absent path dependency must invalidate every reaching-root certificate"
    )]
    fn reaching_root_directory_creation_warm_matches_fresh() {
        use brokk_bifrost_analysis::IAnalyzer;
        use brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryScope;
        use brokk_bifrost_analysis::analyzer::workspace::WorkspaceAnalyzer;
        use brokk_bifrost_core::analyzer::model::ProjectFile;
        use std::collections::BTreeSet;
        fn answer(workspace: &WorkspaceAnalyzer) -> Option<bool> {
            let analyzer =
                resolve_analyzer::<super::super::RustAnalyzer>(workspace.analyzer()).unwrap();
            let _scope = AnalyzerQueryScope::new(analyzer);
            let cancellation = CancellationToken::default();
            let snapshots = analyzer.inner.selected_workspace_snapshots();
            let languages = [SelectedResolutionLanguage::new("rust", Language::Rust)];
            let input = SelectedResolutionOperationInput::new(
                analyzer.project(),
                analyzer.inner.workspace_id(),
                snapshots.as_ref(),
                &languages,
                &[],
            );
            let SelectedResolutionOperationOpenOutcome::Ready(operation) =
                brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
                    analyzer.analyzer_store().as_ref(),
                )
                .open_selected_resolution_operation(input, &cancellation)
                .unwrap()
            else {
                return None;
            };
            let key = RustUnitConfigurationKey {
                manifest_path: "a/Cargo.toml".into(),
                target_kind: "lib".into(),
                target_name: "a".into(),
            };
            let host = analyzer.inner.derivations().unwrap();
            match host.demand_in_operation::<RustUnitConfiguration>(analyzer, &*operation, &key) {
                Demanded::Available { value, .. } => Some(value.0.standard_root_rustflags_extern),
                Demanded::Unavailable(_) => None,
            }
        }
        let fixture = crate::inline_project::InlineTestProject::with_language(Language::Rust)
            .file("a/Cargo.toml", "[package]\nname='a'\nversion='0.1.0'\n")
            .file("a/src/lib.rs", "pub fn a() {}")
            .file("b/Cargo.toml", "[package]\nname='b'\nversion='0.1.0'\n[dependencies]\nc={path='../missing',optional=true}\n")
            .file("b/src/lib.rs", "pub fn b() {}")
            .file("b/.cargo/config.toml", "[build]\nrustflags=['--extern','std=other']\n")
            .build();
        let warm = fixture.certified_workspace_analyzer(Default::default());
        crate::analyzer::rust::test_support::prepare_rust_workspace_for_test(&warm);
        assert_eq!(
            answer(&warm),
            Some(false),
            "recorded in-tree absence must permit the unrelated unit"
        );
        let before = resolve_analyzer::<super::super::RustAnalyzer>(warm.analyzer())
            .unwrap()
            .inner
            .derivations()
            .unwrap()
            .counters(RustUnitConfiguration::ID)
            .recomputed;
        let manifest = ProjectFile::new(fixture.root().to_path_buf(), "missing/Cargo.toml");
        manifest
            .write("[package]\nname='c'\nversion='0.1.0'\n[dependencies]\na={path='../a'}\n")
            .unwrap();
        let source = ProjectFile::new(fixture.root().to_path_buf(), "missing/src/lib.rs");
        source.write("pub fn c() {}").unwrap();
        let warm = warm.update(&BTreeSet::from([manifest, source]));
        crate::analyzer::rust::test_support::prepare_rust_workspace_for_test(&warm);
        let fresh = fixture.certified_workspace_analyzer(Default::default());
        crate::analyzer::rust::test_support::prepare_rust_workspace_for_test(&fresh);
        assert_eq!(
            answer(&warm),
            answer(&fresh),
            "directory creation changed the absence premise"
        );
        assert_eq!(
            answer(&fresh),
            Some(true),
            "the newly reaching build carries --extern"
        );
        let after = resolve_analyzer::<super::super::RustAnalyzer>(warm.analyzer())
            .unwrap()
            .inner
            .derivations()
            .unwrap()
            .counters(RustUnitConfiguration::ID)
            .recomputed;
        assert!(
            after > before,
            "the new request must recompute the absence probe"
        );
    }

    #[cfg(unix)]
    #[test]
    #[hardwon("#14438: ignore, symlink and case-fold changes cannot preserve a stale path absence")]
    fn reaching_root_absence_unknowns_match_fresh_after_edits() {
        use brokk_bifrost_analysis::IAnalyzer;
        use brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryScope;
        use brokk_bifrost_analysis::analyzer::workspace::WorkspaceAnalyzer;
        use brokk_bifrost_core::analyzer::model::ProjectFile;
        use std::collections::BTreeSet;
        // Since 61e8c24a72a a deterministic reaching-root failure leaves
        // ordinary unit configuration Available and carries the typed failure
        // beside it; absence is proven only when no failure is attached. The
        // standard-root certificate is the consumer that must refuse.
        fn answer(workspace: &WorkspaceAnalyzer) -> (bool, bool) {
            let analyzer =
                resolve_analyzer::<super::super::RustAnalyzer>(workspace.analyzer()).unwrap();
            let _scope = AnalyzerQueryScope::new(analyzer);
            let cancel = CancellationToken::default();
            let snapshots = analyzer.inner.selected_workspace_snapshots();
            let languages = [SelectedResolutionLanguage::new("rust", Language::Rust)];
            let input = SelectedResolutionOperationInput::new(
                analyzer.project(),
                analyzer.inner.workspace_id(),
                snapshots.as_ref(),
                &languages,
                &[],
            );
            let SelectedResolutionOperationOpenOutcome::Ready(operation) =
                brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
                    analyzer.analyzer_store().as_ref(),
                )
                .open_selected_resolution_operation(input, &cancel)
                .unwrap()
            else {
                return (false, false);
            };
            let key = RustUnitConfigurationKey {
                manifest_path: "a/Cargo.toml".into(),
                target_kind: "lib".into(),
                target_name: "a".into(),
            };
            let demanded = analyzer
                .inner
                .derivations()
                .unwrap()
                .demand_in_operation::<RustUnitConfiguration>(analyzer, &*operation, &key);
            let absence_proven = match &demanded {
                Demanded::Available { value, .. } => value.1.is_none(),
                Demanded::Unavailable(_) => false,
            };
            let file = brokk_bifrost_core::analyzer::model::ProjectFile::new(
                analyzer.project().root().to_path_buf(),
                "a/src/lib.rs",
            );
            let certificate_refused = super::super::external_calls::selected_standard_root(
                analyzer,
                &*operation,
                &file,
                "std",
                Some(&cancel),
            )
            .is_none();
            (absence_proven, certificate_refused)
        }
        for kind in ["gitignore", "bifrostignore", "symlink", "casefold"] {
            let dep = if kind == "symlink" {
                "../link/missing"
            } else {
                "../missing"
            };
            let fixture = crate::inline_project::InlineTestProject::with_language(Language::Rust)
                .file("a/Cargo.toml", "[package]\nname='a'\nversion='0.1.0'\n")
                .file("a/src/lib.rs", "pub fn a() {}")
                .file("b/Cargo.toml", format!("[package]\nname='b'\nversion='0.1.0'\n[dependencies]\nc={{path='{dep}',optional=true}}\n"))
                .file("b/src/lib.rs", "pub fn b() {}")
                .build();
            if kind == "symlink" {
                std::fs::create_dir(fixture.root().join("link")).unwrap();
                std::fs::create_dir(fixture.root().join("destination")).unwrap();
            }
            let warm = fixture.certified_workspace_analyzer(Default::default());
            crate::analyzer::rust::test_support::prepare_rust_workspace_for_test(&warm);
            let initial = answer(&warm);
            assert!(initial.0, "initial absence for {kind}");
            assert!(
                !initial.1,
                "initial certificate must be certifiable for {kind}"
            );
            let mut changes = BTreeSet::new();
            match kind {
                "gitignore" | "bifrostignore" => {
                    let name = if kind == "gitignore" {
                        ".gitignore"
                    } else {
                        ".bifrostignore"
                    };
                    let file = ProjectFile::new(fixture.root().to_path_buf(), name);
                    file.write("missing/\n").unwrap();
                    changes.insert(file);
                    std::fs::create_dir(fixture.root().join("missing")).unwrap();
                    changes.insert(ProjectFile::new(fixture.root().to_path_buf(), "missing"));
                }
                "symlink" => {
                    std::fs::remove_dir(fixture.root().join("link")).unwrap();
                    std::os::unix::fs::symlink("destination", fixture.root().join("link")).unwrap();
                    changes.insert(ProjectFile::new(fixture.root().to_path_buf(), "link"));
                }
                "casefold" => {
                    std::fs::create_dir(fixture.root().join("MISSING")).unwrap();
                    if fixture.root().join("missing").exists() {
                        continue;
                    }
                    changes.insert(ProjectFile::new(fixture.root().to_path_buf(), "MISSING"));
                }
                _ => unreachable!(),
            }
            let warm = warm.update(&changes);
            crate::analyzer::rust::test_support::prepare_rust_workspace_for_test(&warm);
            let fresh = fixture.certified_workspace_analyzer(Default::default());
            crate::analyzer::rust::test_support::prepare_rust_workspace_for_test(&fresh);
            let warm_answer = answer(&warm);
            let fresh_answer = answer(&fresh);
            assert_eq!(warm_answer, fresh_answer, "warm/fresh disagreement: {kind}");
            assert!(
                !fresh_answer.0,
                "{kind} must leave the path absence unknown"
            );
            assert!(
                fresh_answer.1,
                "{kind} must refuse the standard-root certificate"
            );
            assert!(
                warm_answer.1,
                "warm {kind} must refuse the standard-root certificate"
            );
        }
    }

    #[test]
    #[ignore = "operator manifest/config closure census; reads but never builds the input"]
    fn standard_root_census_path_absence_probes() {
        use brokk_bifrost_core::analyzer::project::{FilesystemProject, Project};
        let root = std::env::var_os("BIFROST_14438_G2_ROOT").expect("set census root");
        let project = FilesystemProject::new(Path::new(&root)).unwrap();
        let listing = project.all_files_with_omissions().unwrap();
        let (files, omissions) = (listing.files(), listing.omissions());
        let unknown = omissions
            .iter()
            .filter(|entry| {
                brokk_bifrost_analysis::analyzer::languages::omission_hides_source(
                    Language::Rust,
                    entry,
                )
            })
            .collect::<Vec<_>>();
        eprintln!(
            "G2_LIST files={} omissions={} possible_source_omissions={}",
            files.len(),
            omissions.len(),
            unknown.len()
        );
        for omission in unknown {
            eprintln!("G2_OMISSION {:?} {:?}", omission.path, omission.reason);
        }
        for path in [
            "scripts/crate-split/tests/fixtures/integration/expected/test-macros",
            "scripts/crate-split/tests/fixtures/integration/input/test-macros",
            "tests/fixtures/golden/rust-route-precedence/explicit-owner-frontier/absent",
        ] {
            eprintln!(
                "G2_ABSENCE {path} {:?}",
                project.probe_exact_path_absence(Path::new(path))
            );
        }
    }

    #[test]
    #[hardwon("#14438: only a proven Cargo-rejected manifest may be excluded from other roots")]
    fn leading_escape_manifest_is_skipped_but_recorded() {
        use brokk_bifrost_core::gitblob::ParseVariant;
        let good = b"[package]\nname='good'\nversion='0.1.0'\n".to_vec();
        let rejected = b"\x1b[31m[package]\x1b[0m\n".to_vec();
        let oid = |bytes: &[u8]| git2::Oid::hash_object(git2::ObjectType::Blob, bytes).unwrap();
        let inputs = vec![
            ("good/Cargo.toml".into(), oid(&good).to_string(), good),
            (
                "broken/Cargo.toml".into(),
                oid(&rejected).to_string(),
                rejected.clone(),
            ),
        ];
        let manifests = selected_manifests(&inputs).unwrap();
        assert_eq!(manifests.len(), 1);
        assert_eq!(manifests[0].relative_path, Path::new("good/Cargo.toml"));
        assert!(configuration_input_reads(&inputs).unwrap().contains(
            &brokk_bifrost_analysis::analyzer::ReadKey::file(
                Language::Rust,
                "broken/Cargo.toml".to_owned(),
                oid(&rejected),
                ParseVariant::Empty
            )
        ));
        let mut other = inputs;
        other[1].2 = b"\n\x1b[31m".to_vec();
        assert!(
            selected_manifests(&other).is_err(),
            "only a leading raw ESC is proven rejected"
        );
    }

    /// Operator-only census: the supplied roots are parsed, never built or run.
    #[test]
    #[hardwon("#14438: unit configuration reparsed the entire workspace for every unit")]
    fn standard_root_configuration_prepares_once_per_selected_fence() {
        use brokk_bifrost_analysis::analyzer::i_analyzer::{AnalyzerQueryScope, QueryReadReceipt};
        let project = crate::inline_project::InlineTestProject::with_language(Language::Rust)
            .file(
                "a/Cargo.toml",
                "[workspace]\n[package]\nname='a'\nversion='0.1.0'\n",
            )
            .file("a/src/lib.rs", "pub fn a() {}")
            .file("a/src/main.rs", "fn main() {}")
            .file(
                "b/Cargo.toml",
                "[workspace]\n[package]\nname='b'\nversion='0.1.0'\n",
            )
            .file("b/src/lib.rs", "pub fn b() {}")
            .file("b/src/main.rs", "fn main() {}")
            .build();
        let workspace = project.certified_workspace_analyzer(Default::default());
        crate::analyzer::rust::test_support::prepare_rust_workspace_for_test(&workspace);
        let analyzer =
            resolve_analyzer::<super::super::RustAnalyzer>(workspace.analyzer()).unwrap();
        let _scope = AnalyzerQueryScope::new(analyzer);
        let cancellation = CancellationToken::default();
        let snapshots = analyzer.inner.selected_workspace_snapshots();
        let languages = [SelectedResolutionLanguage::new("rust", Language::Rust)];
        let input = SelectedResolutionOperationInput::new(
            analyzer.project(),
            analyzer.inner.workspace_id(),
            snapshots.as_ref(),
            &languages,
            &[],
        );
        let SelectedResolutionOperationOpenOutcome::Ready(operation) =
            brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
                analyzer.analyzer_store().as_ref(),
            )
            .open_selected_resolution_operation(input, &cancellation)
            .unwrap()
        else {
            panic!("operation unavailable")
        };
        let keys = [
            RustUnitConfigurationKey {
                manifest_path: "a/Cargo.toml".into(),
                target_kind: "lib".into(),
                target_name: "a".into(),
            },
            RustUnitConfigurationKey {
                manifest_path: "a/Cargo.toml".into(),
                target_kind: "bin".into(),
                target_name: "a".into(),
            },
            RustUnitConfigurationKey {
                manifest_path: "b/Cargo.toml".into(),
                target_kind: "bin".into(),
                target_name: "b".into(),
            },
            RustUnitConfigurationKey {
                manifest_path: "b/Cargo.toml".into(),
                target_kind: "lib".into(),
                target_name: "b".into(),
            },
        ];
        CONFIGURATION_PREPARATIONS.with(|count| count.set(0));
        CONFIGURATION_MANIFEST_PARSES.with(|count| count.set(0));
        REACHING_ROOT_INDEX_BUILDS.with(|count| count.set(0));
        let inventory = &operation.ready.inventory;
        {
            let _lease = inventory.derivation_read().unwrap();
            let snapshot = derivation_host::selected_rust_snapshot(inventory.as_ref()).unwrap();
            let expected_manifests = inventory
                .rust_configuration_inputs(&snapshot)
                .unwrap()
                .into_iter()
                .filter(|(path, _, _)| {
                    Path::new(path)
                        .file_name()
                        .is_some_and(|name| name == "Cargo.toml")
                })
                .count();
            assert!(expected_manifests >= 2);
            let host = AnalyzerDerivations::without_declared_recipes(
                &RetentionBudget::for_test_capacity(1_000_000),
            );
            for key in &keys {
                assert!(
                    matches!(
                        host.demand_in_operation::<RustUnitConfiguration>(
                            analyzer,
                            &*operation,
                            key
                        ),
                        Demanded::Available { .. }
                    ),
                    "{key:?}"
                );
            }
            assert_eq!(CONFIGURATION_PREPARATIONS.with(std::cell::Cell::get), 1);
            assert_eq!(REACHING_ROOT_INDEX_BUILDS.with(std::cell::Cell::get), 1);
            assert_eq!(
                CONFIGURATION_MANIFEST_PARSES.with(std::cell::Cell::get),
                expected_manifests
            );
            let fresh_host = AnalyzerDerivations::without_declared_recipes(
                &RetentionBudget::for_test_capacity(1_000_000),
            );
            let (_, later) = QueryReadReceipt::capture_deferred(analyzer, || {
                fresh_host.demand_in_operation::<RustUnitConfiguration>(
                    analyzer,
                    &*operation,
                    &keys[3],
                )
            });
            drop(_lease);
            let _new_lease = inventory.derivation_read().unwrap();
            let fresh_host = AnalyzerDerivations::without_declared_recipes(
                &RetentionBudget::for_test_capacity(1_000_000),
            );
            let (answer, first) = QueryReadReceipt::capture_deferred(analyzer, || {
                fresh_host.demand_in_operation::<RustUnitConfiguration>(
                    analyzer,
                    &*operation,
                    &keys[3],
                )
            });
            assert!(matches!(answer, Demanded::Available { .. }));
            assert_eq!(later.digest(), first.digest());
            assert_eq!(CONFIGURATION_PREPARATIONS.with(std::cell::Cell::get), 2);
            assert_eq!(REACHING_ROOT_INDEX_BUILDS.with(std::cell::Cell::get), 2);
        }
    }

    #[test]
    #[hardwon(
        "#14438: a malformed selected manifest must not leave partially prepared configuration"
    )]
    fn standard_root_configuration_manifest_preparation_refuses_malformed_input() {
        let inputs = vec![
            (
                "good/Cargo.toml".to_string(),
                String::new(),
                b"[package]\nname='good'\nversion='0.1.0'\n".to_vec(),
            ),
            (
                "bad/Cargo.toml".to_string(),
                String::new(),
                b"[package\n".to_vec(),
            ),
        ];
        let old_error = selected_manifests(&inputs).unwrap_err();
        let mut visited = 0;
        let new_error = selected_manifests_with_check(&inputs, &mut || {
            visited += 1;
            Ok(())
        })
        .unwrap_err();
        assert_eq!(old_error, new_error);
        assert_eq!(visited, 2);
    }

    #[test]
    fn lock_catalog_preserves_unresolved_owner_failure() {
        let mount = RustSelectedManifestMount::from_source(
            "member/Cargo.toml",
            "[package]\nname='member'\nversion='0.1.0'\nworkspace='../missing'\n",
        )
        .unwrap();
        let workspace = RustTargetConfigurationWorkspace::new(vec![mount]);
        let error =
            super::super::file_dependency_evidence::SelectedCargoLockCatalog::from_selected_inputs(
                &[],
                &workspace,
                &Default::default(),
                &mut || Ok(()),
            );
        assert!(
            error.is_err(),
            "an unresolved owner is not a proven invalid workspace"
        );
    }

    #[test]
    #[hardwon(
        "#17094: a rejected workspace must poison its siblings without poisoning an independent workspace"
    )]
    #[expect(
        clippy::disallowed_methods,
        reason = "inspect persisted inventory in the reopen regression"
    )]
    fn workspace_dependency_failure_edits_match_fresh_configuration() {
        use brokk_bifrost_analysis::IAnalyzer;
        use brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryScope;
        use brokk_bifrost_analysis::analyzer::workspace::WorkspaceAnalyzer;
        use brokk_bifrost_core::analyzer::model::ProjectFile;
        use std::collections::BTreeSet;

        fn complete(workspace: &WorkspaceAnalyzer, manifest: &str, name: &str) -> bool {
            let analyzer =
                resolve_analyzer::<super::super::RustAnalyzer>(workspace.analyzer()).unwrap();
            let _scope = AnalyzerQueryScope::new(analyzer);
            let cancellation = CancellationToken::default();
            let snapshots = analyzer.inner.selected_workspace_snapshots();
            let languages = [SelectedResolutionLanguage::new("rust", Language::Rust)];
            let input = SelectedResolutionOperationInput::new(
                analyzer.project(),
                analyzer.inner.workspace_id(),
                snapshots.as_ref(),
                &languages,
                &[],
            );
            let SelectedResolutionOperationOpenOutcome::Ready(operation) =
                brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
                    analyzer.analyzer_store().as_ref(),
                )
                .open_selected_resolution_operation(input, &cancellation)
                .unwrap()
            else {
                return false;
            };
            let key = RustUnitConfigurationKey {
                manifest_path: manifest.into(),
                target_kind: "lib".into(),
                target_name: name.into(),
            };
            match analyzer
                .inner
                .derivations()
                .unwrap()
                .demand_in_operation::<RustUnitConfiguration>(analyzer, &*operation, &key)
            {
                Demanded::Available { value, .. } => value.0.complete && value.1.is_none(),
                Demanded::Unavailable(_) => false,
            }
        }
        fn stored_complete(workspace: &WorkspaceAnalyzer, name: &str) -> Option<bool> {
            let analyzer =
                resolve_analyzer::<super::super::RustAnalyzer>(workspace.analyzer()).unwrap();
            let store = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
                analyzer.analyzer_store().as_ref(),
            );
            let conn = store.read_conn().unwrap();
            conn.query_row(
                "SELECT min(c.inventory_complete) FROM resolution_unit_summary_versions v JOIN rust_resolution_unit_summary_contexts c USING(summary_id) WHERE v.lang='rust' AND v.valid_until IS NULL AND c.target_kind='lib' AND c.crate_name=?1",
                [name], |row| row.get(0),
            ).unwrap()
        }
        const PREFIX: &str =
            "[workspace]\nmembers=['a','b','x']\nresolver='2'\n[workspace.dependencies]\n";
        let root = |entry: &str| format!("{PREFIX}x={entry}\n");
        let fixture = crate::inline_project::InlineTestProject::with_language(Language::Rust)
            .file("w/Cargo.toml", root("{path='x'}"))
            .file("w/a/Cargo.toml", "[package]\nname='a'\nversion='0.1.0'\nedition='2021'\nworkspace='..'\n[dependencies]\nx.workspace=true\n")
            .file("w/a/src/lib.rs", "pub fn a() {}")
            .file("w/b/Cargo.toml", "[package]\nname='b'\nversion='0.1.0'\nedition='2021'\n")
            .file("w/b/src/lib.rs", "pub fn b() {}")
            .file("w/x/Cargo.toml", "[package]\nname='x'\nversion='0.1.0'\nedition='2021'\n")
            .file("w/x/src/lib.rs", "pub fn x() {}")
            .file("other/Cargo.toml", "[workspace]\n[package]\nname='other'\nversion='0.1.0'\nedition='2021'\n")
            .file("other/src/lib.rs", "pub fn other() {}")
            .file("dependent/Cargo.toml", "[workspace]\n[package]\nname='dependent'\nversion='0.1.0'\nedition='2021'\n[dependencies]\na={path='../w/a'}\n")
            .file("dependent/src/lib.rs", "pub fn dependent() {}")
            .build();
        let mut warm = fixture.certified_workspace_analyzer(Default::default());
        crate::analyzer::rust::test_support::prepare_rust_workspace_for_test(&warm);
        let manifest = ProjectFile::new(fixture.root().to_path_buf(), "w/Cargo.toml");
        for (entry, expected) in [
            ("{path='x'}", true),
            ("{}", false),
            ("{path='x'}", true),
            ("{path='x',optional=true}", false),
            ("{path='x'}", true),
        ] {
            manifest.write(root(entry)).unwrap();
            warm = warm.update(&BTreeSet::from([manifest.clone()]));
            crate::analyzer::rust::test_support::prepare_rust_workspace_for_test(&warm);
            let fresh = fixture.certified_workspace_analyzer(Default::default());
            crate::analyzer::rust::test_support::prepare_rust_workspace_for_test(&fresh);
            let reopen = || {
                WorkspaceAnalyzer::build_persisted_for_languages(
                    crate::inline_project::certified_project_at(fixture.root()),
                    Default::default(),
                    &BTreeSet::from([Language::Rust]),
                )
                .unwrap()
            };
            let persisted = reopen();
            crate::analyzer::rust::test_support::prepare_rust_workspace_for_test(&persisted);
            let persisted_answers: Vec<_> = [
                ("w/a/Cargo.toml", "a"),
                ("w/b/Cargo.toml", "b"),
                ("other/Cargo.toml", "other"),
            ]
            .into_iter()
            .map(|(path, name)| complete(&persisted, path, name))
            .collect();
            drop(persisted);
            let reopened = reopen();
            crate::analyzer::rust::test_support::prepare_rust_workspace_for_test(&reopened);
            let reopened_answers: Vec<_> = [
                ("w/a/Cargo.toml", "a"),
                ("w/b/Cargo.toml", "b"),
                ("other/Cargo.toml", "other"),
            ]
            .into_iter()
            .map(|(path, name)| complete(&reopened, path, name))
            .collect();
            assert_eq!(
                persisted_answers, reopened_answers,
                "persisted reopen {entry}"
            );
            for (path, name, wanted) in [
                ("w/a/Cargo.toml", "a", expected),
                ("w/b/Cargo.toml", "b", expected),
                ("other/Cargo.toml", "other", true),
            ] {
                let actual = complete(&warm, path, name);
                assert_eq!(
                    actual,
                    complete(&fresh, path, name),
                    "warm/fresh {entry} {path}"
                );
                assert_eq!(actual, wanted, "{entry} {path}");
                let stored = stored_complete(&warm, name);
                assert_eq!(
                    stored,
                    stored_complete(&fresh, name),
                    "warm/fresh inventory {entry} {name}"
                );
                assert_eq!(
                    stored,
                    stored_complete(&reopened, name),
                    "reopened inventory {entry} {name}"
                );
                if wanted {
                    assert_eq!(stored, Some(true), "complete inventory {entry} {name}");
                } else {
                    assert_ne!(
                        stored,
                        Some(true),
                        "invalid workspace inventory {entry} {name}"
                    );
                }
            }
            assert_eq!(
                reopened_answers,
                [expected, expected, true],
                "reopened {entry}"
            );
            assert_eq!(
                complete(&warm, "dependent/Cargo.toml", "dependent"),
                expected,
                "dependent invocation {entry}"
            );
            assert_eq!(
                complete(&warm, "dependent/Cargo.toml", "dependent"),
                complete(&fresh, "dependent/Cargo.toml", "dependent"),
                "dependent warm/fresh {entry}"
            );
        }
    }

    #[test]
    #[hardwon("#17094: a selected patch cannot stand in for the acquired invocation configuration")]
    fn acquired_patch_controls_rejected_workspace_reach() {
        use brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryScope;
        use brokk_bifrost_rust::selected_context::ReachingClosureFailure;
        use std::collections::BTreeSet;

        // The shallow selected layer and the deeper included layer select
        // opposite patches. Only the included layer is read for the build.
        for (acquired_bad, alternative, uncertain, skip_owner) in [
            (false, false, false, false),
            (true, false, false, false),
            (true, true, false, false),
            (true, false, true, false),
            (true, false, false, true),
        ] {
            let selected = if acquired_bad && !uncertain {
                "app/good"
            } else {
                "app/bad"
            };
            let acquired = if acquired_bad { "bad" } else { "good" };
            let app_config = if uncertain {
                "include='missing.toml'\n"
            } else {
                "include='extra.toml'\n"
            };
            let mut project = crate::inline_project::InlineTestProject::with_language(Language::Rust)
                .file(".cargo/config.toml", format!("[patch.crates-io]\nwidget={{path='{selected}'}}\n"))
                .file("app/.cargo/config.toml", app_config)
                .file("app/.cargo/extra.toml", format!("[patch.crates-io]\nwidget={{path='{acquired}'}}\n"))
                .file("app/Cargo.toml", "[workspace]\nmembers=['.']\n[workspace.dependencies]\nbroken={}\n[package]\nname='app'\nversion='0.1.0'\nedition='2021'\n[dependencies]\nwidget={package='widget',version='1'}\n")
                .file("app/src/lib.rs", "pub fn app() {}")
                .file("app/good/Cargo.toml", "[package]\nname='widget'\nversion='1.0.0'\nedition='2021'\n")
                .file("app/good/src/lib.rs", "pub fn good() {}")
                .file("app/bad/Cargo.toml", "[package]\nname='widget'\nversion='1.0.0'\nedition='2021'\n[dependencies]\nbroken.workspace=true\n")
                .file("app/bad/src/lib.rs", "pub fn bad() {}")
                .file("other/Cargo.toml", "[workspace]\n[package]\nname='other'\nversion='0.1.0'\nedition='2021'\n")
                .file("other/.cargo/config.toml", "[patch.crates-io]\nwidget={path='../app/good'}\n")
                .file("other/src/lib.rs", "pub fn other() {}")
                // This separate valid root contributes a global gap. It must
                // not make a rejected app invocation eligible for lock proof.
                .file("gap/Cargo.toml", "[workspace]\n[package]\nname='gap'\nversion='0.1.0'\nedition='2021'\n[replace]\n'foo:1.0.0'={path='foo'}\n")
                .file("gap/.cargo/config.toml", "[patch.crates-io]\nwidget={path='../app/good'}\n")
                .file("gap/src/lib.rs", "pub fn gap() {}");
            if alternative {
                // This invocation sees the shallow, valid patch and reaches app
                // without using app's rejected acquired configuration.
                project = project
                    .file("caller/Cargo.toml", "[workspace]\n[package]\nname='caller'\nversion='0.1.0'\nedition='2021'\n[dependencies]\napp={path='../app'}\n")
                    .file("caller/src/lib.rs", "pub fn caller() {}");
            }
            let fixture = project.build();
            let workspace = fixture.certified_workspace_analyzer(Default::default());
            crate::analyzer::rust::test_support::prepare_rust_workspace_for_test(&workspace);
            let analyzer =
                resolve_analyzer::<super::super::RustAnalyzer>(workspace.analyzer()).unwrap();
            let _scope = AnalyzerQueryScope::new(analyzer);
            let cancellation = CancellationToken::default();
            let snapshots = analyzer.inner.selected_workspace_snapshots();
            let languages = [SelectedResolutionLanguage::new("rust", Language::Rust)];
            let input = SelectedResolutionOperationInput::new(
                analyzer.project(),
                analyzer.inner.workspace_id(),
                snapshots.as_ref(),
                &languages,
                &[],
            );
            let SelectedResolutionOperationOpenOutcome::Ready(operation) =
                brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
                    analyzer.analyzer_store().as_ref(),
                )
                .open_selected_resolution_operation(input, &cancellation)
                .unwrap()
            else {
                panic!("selected operation unavailable");
            };
            let inventory = &operation.ready.inventory;
            let _lease = inventory.derivation_read().unwrap();
            let snapshot = derivation_host::selected_rust_snapshot(inventory.as_ref()).unwrap();
            let inputs = inventory.rust_configuration_inputs(&snapshot).unwrap();
            let direct = direct_configuration(&inputs);
            let manifests = selected_manifests(&inputs).unwrap();
            let selected_workspace = RustTargetConfigurationWorkspace::new(manifests);
            let failures = selected_workspace
                .workspace_failures(&direct, &BTreeSet::new(), &mut || Ok(()))
                .unwrap();
            assert!(!failures.affects_manifest(Path::new("app/Cargo.toml")));
            let (acquired_config, _) = inventory
                .rust_acquired_configuration_for_standard_root(&snapshot, Path::new("app"))
                .unwrap()
                .unwrap();
            let reach = |config: &RustCargoConfiguration| {
                selected_workspace.reaching_manifests_with_failures(
                    Path::new("app"),
                    config,
                    &failures,
                    &mut |_| true,
                    &mut || Ok(()),
                )
            };
            let selected_result = reach(&direct);
            if acquired_bad && !uncertain {
                assert!(selected_result.is_ok(), "selected: {selected_result:?}");
            } else {
                assert!(
                    matches!(
                        &selected_result,
                        Err(ReachingClosureFailure::WorkspaceUncertain(_))
                    ),
                    "selected: {selected_result:?}"
                );
            }
            let acquired_result = reach(&acquired_config);
            if uncertain {
                assert!(
                    matches!(
                        &acquired_result,
                        Err(ReachingClosureFailure::WorkspaceUncertain(_))
                    ),
                    "acquired: {acquired_result:?}"
                );
            } else if acquired_bad {
                assert!(
                    matches!(
                        &acquired_result,
                        Err(ReachingClosureFailure::InvalidWorkspace(_))
                    ),
                    "acquired: {acquired_result:?}"
                );
            } else {
                assert!(acquired_result.is_ok(), "acquired: {acquired_result:?}");
            }
            let host = analyzer.inner.derivations().unwrap();
            if skip_owner {
                // Simulate an operational gap that prevents the initial scan
                // from checking this owner; fallback must validate it itself.
                FAIL_REACHING_ROOT.with(|value| *value.borrow_mut() = Some("app".into()));
            }
            for (path, name, expected) in [
                ("app/Cargo.toml", "app", !acquired_bad || alternative),
                ("other/Cargo.toml", "other", true),
            ] {
                if (uncertain || skip_owner) && name == "other" {
                    // These cases contribute a global reach gap.
                    continue;
                }
                let key = RustUnitConfigurationKey {
                    manifest_path: path.into(),
                    target_kind: "lib".into(),
                    target_name: name.into(),
                };
                let answer =
                    host.demand_in_operation::<RustUnitConfiguration>(analyzer, &*operation, &key);
                let valid_root = match answer {
                    Demanded::Available { value, .. } => {
                        if !expected {
                            assert!(
                                !value.0.complete && value.1.is_some(),
                                "rejected invocation must remain partial"
                            );
                            assert!(
                                !value.0.extern_names_complete,
                                "rejected owner must not certify extern names"
                            );
                        } else {
                            assert!(
                                value.0.extern_names_complete,
                                "valid reaching invocation must certify extern names for {path}"
                            );
                            assert!(value.0.standard_root_config_gaps.as_ref().is_some_and(|gaps| gaps.iter().any(|gap| matches!(gap, brokk_bifrost_rust::cargo_config::RustStandardRootConfigGap::Replace))), "independent root's global gap is retained");
                        }
                        value.1.is_none()
                    }
                    Demanded::Unavailable(_) => false,
                };
                assert_eq!(
                    valid_root, expected,
                    "{path}: acquired_bad={acquired_bad}, alternative={alternative}, uncertain={uncertain}, skip_owner={skip_owner}"
                );
            }
            FAIL_REACHING_ROOT.with(|value| *value.borrow_mut() = None);
        }
    }

    #[test]
    #[hardwon(
        "#17094: an invalid owner invocation must not poison a valid external build of its package"
    )]
    #[expect(
        clippy::disallowed_methods,
        reason = "inspect fixed-build inventory and its dependency edge"
    )]
    fn invalid_owner_invocation_does_not_hide_external_build() {
        use brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryScope;
        for external in [false, true] {
            let mut project = crate::inline_project::InlineTestProject::with_language(Language::Rust)
                .file("foreign/Cargo.toml", "[workspace]\n[package]\nname='foreign'\nversion='0.1.0'\nedition='2021'\n[dev-dependencies]\nbad={path='../bad'}\n")
                .file("foreign/src/lib.rs", "pub fn foreign() {}")
                .file("bad/Cargo.toml", "[workspace]\n[workspace.dependencies]\nx={}\n[package]\nname='bad'\nversion='0.1.0'\nedition='2021'\n[dependencies]\nx.workspace=true\n")
                .file("bad/src/lib.rs", "pub fn bad() {}")
                .file("other/Cargo.toml", "[workspace]\n[package]\nname='other'\nversion='0.1.0'\nedition='2021'\n")
                .file("other/src/lib.rs", "pub fn other() {}");
            if external {
                project = project.file("caller/Cargo.toml", "[workspace]\n[package]\nname='caller'\nversion='0.1.0'\nedition='2021'\n[dependencies]\nforeign={path='../foreign'}\n")
                    .file("caller/src/lib.rs", "pub fn caller() {}");
            }
            let fixture = project.build();
            let workspace = fixture.certified_workspace_analyzer(Default::default());
            crate::analyzer::rust::test_support::prepare_rust_workspace_for_test(&workspace);
            let analyzer =
                resolve_analyzer::<super::super::RustAnalyzer>(workspace.analyzer()).unwrap();
            {
                let store = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
                    analyzer.analyzer_store().as_ref(),
                );
                let conn = store.read_conn().unwrap();
                let (foreign_key, foreign_complete): (Vec<u8>, bool) = conn.query_row(
                    "SELECT v.unit_key, c.inventory_complete FROM resolution_unit_summary_versions v JOIN rust_resolution_unit_summary_contexts c USING(summary_id) WHERE v.lang='rust' AND v.valid_until IS NULL AND c.target_kind='lib' AND c.crate_name='foreign'",
                    [], |row| Ok((row.get(0)?, row.get(1)?)),
                ).unwrap();
                assert!(
                    !foreign_complete,
                    "the rejected owner's fixed-build placement remains partial"
                );
                if external {
                    let (caller_complete, boundary, dependency_key): (bool, String, Option<Vec<u8>>) = conn.query_row(
                        "SELECT c.inventory_complete, d.boundary, d.dependency_unit_key FROM resolution_unit_summary_versions v JOIN rust_resolution_unit_summary_contexts c USING(summary_id) JOIN resolution_unit_summary_dependencies d USING(summary_id) JOIN resolution_unit_summary_dependency_names n USING(summary_id,dependency_ordinal) WHERE v.lang='rust' AND v.valid_until IS NULL AND c.target_kind='lib' AND c.crate_name='caller' AND n.name='foreign'",
                        [], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
                    ).unwrap();
                    assert!(
                        caller_complete,
                        "the independent caller's fixed build stays complete"
                    );
                    assert_eq!(boundary, "workspace");
                    assert_eq!(dependency_key.as_deref(), Some(foreign_key.as_slice()));
                }
            }
            let _scope = AnalyzerQueryScope::new(analyzer);
            let cancellation = CancellationToken::default();
            let snapshots = analyzer.inner.selected_workspace_snapshots();
            let languages = [SelectedResolutionLanguage::new("rust", Language::Rust)];
            let input = SelectedResolutionOperationInput::new(
                analyzer.project(),
                analyzer.inner.workspace_id(),
                snapshots.as_ref(),
                &languages,
                &[],
            );
            let SelectedResolutionOperationOpenOutcome::Ready(operation) =
                brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
                    analyzer.analyzer_store().as_ref(),
                )
                .open_selected_resolution_operation(input, &cancellation)
                .unwrap()
            else {
                panic!("selected operation unavailable");
            };
            let host = analyzer.inner.derivations().unwrap();
            let key = RustUnitConfigurationKey {
                manifest_path: "foreign/Cargo.toml".into(),
                target_kind: "lib".into(),
                target_name: "foreign".into(),
            };
            let answer =
                host.demand_in_operation::<RustUnitConfiguration>(analyzer, &*operation, &key);
            match answer {
                Demanded::Available { value, .. } if external => assert!(
                    value.0.complete && value.1.is_none(),
                    "the independent invocation should supply a complete foreign configuration"
                ),
                Demanded::Available { value, .. } => assert!(
                    !value.0.complete && value.1.is_some(),
                    "the rejected invocation cannot supply a complete configuration"
                ),
                Demanded::Unavailable(UnavailableCause::Failed(_)) if !external => {}
                _ => panic!("unexpected foreign configuration with external={external}"),
            }
            if external {
                let key = RustUnitConfigurationKey {
                    manifest_path: "caller/Cargo.toml".into(),
                    target_kind: "lib".into(),
                    target_name: "caller".into(),
                };
                let answer =
                    host.demand_in_operation::<RustUnitConfiguration>(analyzer, &*operation, &key);
                assert!(
                    matches!(answer, Demanded::Available { value, .. } if value.0.complete && value.1.is_none()),
                    "caller must remain usable"
                );
            }
            let key = RustUnitConfigurationKey {
                manifest_path: "other/Cargo.toml".into(),
                target_kind: "lib".into(),
                target_name: "other".into(),
            };
            let answer =
                host.demand_in_operation::<RustUnitConfiguration>(analyzer, &*operation, &key);
            assert!(
                matches!(answer, Demanded::Available { value, .. } if value.0.complete && value.1.is_none()),
                "independent root must stay usable"
            );
        }
    }

    #[test]
    #[ignore = "selected-unit standard-root precision census"]
    fn standard_root_selected_unit_census() {
        use brokk_bifrost_analysis::analyzer::IAnalyzer;
        use brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryScope;
        use brokk_bifrost_semantic::analyzer::semantic::derivation::Demanded;
        use std::collections::BTreeMap;
        let root = std::env::var_os("BIFROST_14438_CENSUS_ROOT").expect("set census root");
        let root = Path::new(&root).canonicalize().unwrap();
        let workspace = brokk_bifrost_analysis::analyzer::workspace::WorkspaceAnalyzer::build_ephemeral_for_languages_footgun(
            crate::inline_project::certified_project_at(&root),
            brokk_bifrost_core::analyzer::config::AnalyzerConfig::default(),
            &std::collections::BTreeSet::from([Language::Rust]),
        ).expect("Rust census workspace builds");
        let analyzer = brokk_bifrost_analysis::analyzer::multi_analyzer::resolve_analyzer::<
            super::super::RustAnalyzer,
        >(workspace.analyzer())
        .expect("Rust census analyzer")
        .clone();
        let _scope = AnalyzerQueryScope::new(workspace.analyzer());
        let files = analyzer.get_analyzed_files();
        let cancellation = CancellationToken::default();
        let snapshots = analyzer.inner.selected_workspace_snapshots();
        let languages = [SelectedResolutionLanguage::new("rust", Language::Rust)];
        let input = SelectedResolutionOperationInput::new(
            analyzer.inner.project(),
            analyzer.inner.workspace_id(),
            snapshots.as_ref(),
            &languages,
            &[],
        );
        let SelectedResolutionOperationOpenOutcome::Ready(operation) =
            brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
                analyzer.analyzer_store().as_ref(),
            )
            .open_selected_resolution_operation(input, &cancellation)
            .unwrap()
        else {
            panic!("selected operation unavailable")
        };
        let _frame = analyzer.retained_operation_read_frame(&*operation).unwrap();
        let host = analyzer.inner.derivations().expect("derivations");
        let inventory = &operation.ready.inventory;
        let snapshot = derivation_host::selected_rust_snapshot(inventory.as_ref()).unwrap();
        let inputs = inventory.rust_configuration_inputs(&snapshot).unwrap();
        let mounts = selected_manifests(&inputs)
            .unwrap()
            .into_iter()
            .map(|m| (m.relative_path.clone(), m))
            .collect::<BTreeMap<_, _>>();
        let mut units = BTreeMap::new();
        let mut unmatched = 0;
        let mut incomplete = 0;
        for file in &files {
            if std::env::var_os("BIFROST_14438_ONLY_CRATES").is_some()
                && !file.rel_path().starts_with("crates")
            {
                continue;
            }
            let keys = operation
                .rust_crate_keys_for_file(file.rel_path(), &cancellation)
                .unwrap();
            let targets = operation
                .rust_file_configuration_targets(file.rel_path(), &cancellation)
                .unwrap();
            if std::env::var_os("BIFROST_14438_COMPARE_COMPILATION_TARGETS").is_some() {
                use super::super::route_kinds::RustFileCompilationTargets;
                let path = file.rel_path().to_string_lossy().into_owned();
                let Demanded::Available { value, .. } = host
                    .demand_in_operation::<RustFileCompilationTargets>(
                        &analyzer,
                        &*operation,
                        &path,
                    )
                else {
                    panic!("typed compilation targets unavailable: {path}");
                };
                assert_eq!(value.unit_keys, keys, "keys for {path}");
                assert_eq!(value.targets, targets, "targets for {path}");
            }
            if !targets.membership_complete {
                incomplete += 1;
            }
            if keys.len() != targets.targets.len() {
                unmatched += 1;
                continue;
            }
            for (identity, target) in keys.into_iter().zip(targets.targets) {
                units.entry(identity).or_insert(target);
            }
        }
        println!(
            "CENSUS files_with_incomplete_membership={incomplete} unmatched_files={unmatched} units={}",
            units.len()
        );
        for (identity, target) in units {
            let key = RustUnitConfigurationKey {
                manifest_path: target.manifest_path,
                target_kind: target.target_kind,
                target_name: target.target_name,
            };
            let deps = mounts.get(Path::new(&key.manifest_path)).map(|mount| mount.facts.dependencies.iter().map(|dep| {
                let value = dep.source_value(mount.document());
                serde_json::json!({"key": dep.manifest_name, "kind": format!("{:?}", dep.kind), "target": dep.target_predicate, "optional": value.get("optional").and_then(|v| v.as_bool()).unwrap_or(false)})
            }).collect::<Vec<_>>()).unwrap_or_default();
            let row = match host.demand_in_operation::<RustUnitConfiguration>(
                &analyzer,
                &*operation,
                &key,
            ) {
                Demanded::Available {
                    value, complete, ..
                } => {
                    if std::env::var_os("BIFROST_14438_COMPARE_PREPARATION").is_some() {
                        let old_mounts = mounts.values().cloned().collect::<Vec<_>>();
                        let directory = brokk_bifrost_rust::selected_context::rust_target_configuration_directory(Path::new(&key.manifest_path), &old_mounts).unwrap();
                        let (configuration, _) = inventory
                            .rust_acquired_configuration_for_standard_root(&snapshot, &directory)
                            .unwrap()
                            .unwrap();
                        let old = configuration_from_acquired(
                            &key,
                            &inputs,
                            old_mounts,
                            &configuration,
                            &directory,
                        )
                        .unwrap();
                        assert_eq!(format!("{:?}", value.0), format!("{old:?}"), "{key:?}");
                        let mut actual = CanonicalHasher::new(b"configuration-preparation-test");
                        let mut expected = CanonicalHasher::new(b"configuration-preparation-test");
                        RustUnitConfiguration::output_projection(&value, &mut actual);
                        RustUnitConfiguration::output_projection(
                            &RustUnitConfigurationFacts(old, None),
                            &mut expected,
                        );
                        assert_eq!(actual.finish(), expected.finish(), "{key:?}");
                    }
                    serde_json::json!({"unit": brokk_bifrost_core::analyzer::canonical_hash::lower_hex_string(&identity), "manifest": key.manifest_path, "target_kind": key.target_kind, "target_name": key.target_name, "configuration_complete": complete, "extern_names": value.0.extern_names, "names_complete": value.0.extern_names_complete, "name_gaps": format!("{:?}", value.0.extern_name_gaps), "rustflags_extern": value.0.standard_root_rustflags_extern, "acquisition_complete": value.0.standard_root_acquisition_complete, "config_gaps": format!("{:?}", value.0.standard_root_config_gaps), "reachability_failure": format!("{:?}", value.1), "dependencies": deps})
                }
                Demanded::Unavailable(cause) => {
                    if std::env::var_os("BIFROST_14438_COMPARE_PREPARATION").is_some() {
                        let old_mounts = mounts.values().cloned().collect::<Vec<_>>();
                        let directory = brokk_bifrost_rust::selected_context::rust_target_configuration_directory(Path::new(&key.manifest_path), &old_mounts).unwrap();
                        let original = match inventory
                            .rust_acquired_configuration_for_standard_root(&snapshot, &directory)
                        {
                            Ok(None) => UnavailableCause::ConfigurationOverlaid,
                            Err(error) => UnavailableCause::Failed(error.to_string().into()),
                            Ok(Some((configuration, _))) => UnavailableCause::Failed(
                                configuration_from_acquired(
                                    &key,
                                    &inputs,
                                    old_mounts,
                                    &configuration,
                                    &directory,
                                )
                                .unwrap_err()
                                .into(),
                            ),
                        };
                        assert_eq!(cause, original, "{key:?}");
                    }
                    serde_json::json!({"unit": brokk_bifrost_core::analyzer::canonical_hash::lower_hex_string(&identity), "manifest": key.manifest_path, "target_kind": key.target_kind, "target_name": key.target_name, "unavailable": format!("{cause:?}"), "dependencies": deps})
                }
            };
            println!("UNIT {row}");
        }
        // A call-point Write is produced only by the strict pointer-write
        // admission. Count stopped procedures separately: one procedure may
        // contain several candidates, so this is not a count of unknown calls.
        drop(_frame);
        drop(operation);
        use brokk_bifrost_semantic::analyzer::semantic::{
            PointerAccessKind, SemanticBudget, SemanticRequest,
        };
        let mut strict_write_facts = 0usize;
        let mut stopped_procedures = 0usize;
        let mut provider_procedures = 0usize;
        let mut unavailable_files = 0usize;
        let mut unavailable_procedures = 0usize;
        let mut noncomplete_procedures = 0usize;
        for file in files {
            if std::env::var_os("BIFROST_14438_ONLY_CRATES").is_some()
                && !file.rel_path().starts_with("crates")
            {
                continue;
            }
            let mut file_budget = SemanticBudget::default();
            let artifact = match workspace
                .materialize_program_semantics(
                    &file,
                    &mut SemanticRequest::new(&mut file_budget, &cancellation),
                )
                .unwrap()
                .available_value()
            {
                Some(artifact) => artifact.clone(),
                None => {
                    unavailable_files += 1;
                    continue;
                }
            };
            for procedure in artifact.procedures() {
                let base = artifact
                    .procedure_handle(procedure.id())
                    .expect("artifact procedure");
                let omissions =
                    AnalyzerQueryScope::capturing_read_incompleteness(workspace.analyzer());
                let mut budget = SemanticBudget::default();
                let outcome = brokk_bifrost_analysis::analyzer::semantic::service::select_pointer_closure_ownership(
                    &workspace, &base, &mut SemanticRequest::new(&mut budget, &cancellation),
                ).unwrap();
                if outcome.label() != "complete" {
                    noncomplete_procedures += 1;
                }
                if let Some(selected) = outcome.available_value() {
                    let semantics = selected.semantics();
                    strict_write_facts += semantics
                        .pointer_accesses()
                        .iter()
                        .filter(|access| {
                            access.kind == PointerAccessKind::WriteWithoutDrop
                                && semantics
                                    .call_sites()
                                    .iter()
                                    .any(|call| call.point == access.point)
                        })
                        .count();
                } else {
                    unavailable_procedures += 1;
                }
                let reasons = omissions.captured_read_incompleteness();
                if outcome.available_value().is_none() && unavailable_procedures <= 3 {
                    println!(
                        "WRITE_UNAVAILABLE file={} procedure={:?} outcome={} reasons={reasons:?}",
                        file.rel_path().display(),
                        procedure.id(),
                        outcome.label()
                    );
                }
                if reasons
                    .iter()
                    .any(|reason| format!("{:?}", reason.base_cause()).contains("standard_root_"))
                {
                    stopped_procedures += 1;
                }
                if reasons
                    .iter()
                    .any(|reason| reason.execution_cause().is_some())
                {
                    provider_procedures += 1;
                }
            }
        }
        println!(
            "WRITE_CENSUS strict_write_facts={strict_write_facts} standard_root_stopped_procedures={stopped_procedures} operationally_incomplete_procedures={provider_procedures} unavailable_files={unavailable_files} unavailable_procedures={unavailable_procedures} noncomplete_procedures={noncomplete_procedures}"
        );
    }

    fn with_bridge_fixture(run: impl FnOnce(&super::super::RustAnalyzer, &(String, String))) {
        use brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryScope;
        let source = "mod exports;\nuse crate::exports::*;\npub fn consume(_: &str) {}\n";
        let project = crate::inline_project::InlineTestProject::with_language(Language::Rust)
            .file(
                "Cargo.toml",
                "[package]\nname=\"bridge_failure\"\nversion=\"0.1.0\"\nedition=\"2021\"\n",
            )
            .file("src/lib.rs", source)
            .file("src/exports.rs", "pub struct Other;\n")
            .build();
        let workspace = project.certified_workspace_analyzer(Default::default());
        crate::analyzer::rust::test_support::prepare_rust_workspace_for_test(&workspace);
        let analyzer =
            resolve_analyzer::<super::super::RustAnalyzer>(workspace.analyzer()).unwrap();
        let cancellation = CancellationToken::default();
        let _outer = AnalyzerQueryScope::new(analyzer);
        let snapshots = analyzer.inner.selected_workspace_snapshots();
        let languages = [SelectedResolutionLanguage::new("rust", Language::Rust)];
        let input = SelectedResolutionOperationInput::new(
            analyzer.project(),
            analyzer.inner.workspace_id(),
            snapshots.as_ref(),
            &languages,
            &[],
        );
        let SelectedResolutionOperationOpenOutcome::Ready(operation) =
            brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
                analyzer.analyzer_store().as_ref(),
            )
            .open_selected_resolution_operation(input, &cancellation)
            .unwrap()
        else {
            panic!("operation unavailable");
        };
        let keys = operation
            .rust_crate_keys_for_file(Path::new("src/lib.rs"), &cancellation)
            .unwrap();
        let key = (
            "src/lib.rs".to_owned(),
            serde_json::to_string(&(
                source.find("use crate").unwrap(),
                ["crate", "exports"],
                "type",
                "str",
            ))
            .unwrap(),
        );
        operation
            .with_rust_forward_crate_scope(
                &keys,
                &cancellation,
                |operation| analyzer.operation_read_frame(operation),
                || {
                    run(analyzer, &key);
                    Ok(())
                },
            )
            .unwrap();
    }

    #[test]
    #[hardwon("#12928: cancelled route bridges recorded a provider stop in the read receipt")]
    fn route_bridges_preserve_cancellation_in_receipts() {
        use super::super::RustRouteQuestionKey;
        use brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryScope;
        use brokk_bifrost_analysis::analyzer::read_ledger::DerivationExecutionCause;
        use brokk_bifrost_rust::graph_support::RustCargoRouteError;
        use brokk_bifrost_semantic::analyzer::semantic::derivation::UnavailableCause;
        use brokk_bifrost_store::analyzer::store::StoreError;
        fn check(
            analyzer: &super::super::RustAnalyzer,
            read: impl FnOnce() -> Result<(), RustCargoRouteError>,
        ) {
            let scope = AnalyzerQueryScope::capturing_read_incompleteness(analyzer);
            assert!(matches!(read(), Err(RustCargoRouteError::Cancelled)));
            assert!(scope.store_error().is_none());
            let reasons = scope.captured_read_incompleteness();
            assert!(
                reasons
                    .iter()
                    .any(|reason| reason.execution_cause()
                        == Some(DerivationExecutionCause::Cancelled)),
                "{reasons:?}"
            );
            assert!(
                !reasons
                    .iter()
                    .any(|reason| reason.execution_cause()
                        == Some(DerivationExecutionCause::Provider)),
                "{reasons:?}"
            );
        }
        with_bridge_fixture(|analyzer, key| {
            check(analyzer, || {
                analyzer.with_selected_route_demands(None, |_| Err(UnavailableCause::Cancelled))
            });
            check(analyzer, || {
                analyzer
                    .certified_package_question(
                        |memo| &memo.certified_package_files_of,
                        "bridge_failure".to_owned(),
                        None,
                        |_, _, _| Err(UnavailableCause::Cancelled),
                    )
                    .map(|_| ())
            });
            check(analyzer, || {
                super::super::test_support::with_local_glob_demand_fault(
                    Err(StoreError::cancelled("cancelled glob demand")),
                    || analyzer.local_glob_name_absence_question(key),
                )
                .map(|_| ())
            });
            let cancellation = CancellationToken::default();
            cancellation.cancel();
            let snapshots = analyzer.inner.selected_workspace_snapshots();
            let question = RustRouteQuestionKey {
                nonce: [0; 16],
                snapshot: snapshots.get("rust").unwrap().clone(),
                subject: "src/lib.rs".to_owned(),
            };
            let file = brokk_bifrost_core::analyzer::model::ProjectFile::new(
                analyzer.inner.project().root().to_path_buf(),
                "src/lib.rs",
            );
            check(analyzer, || {
                // File routes report the typed Main-bridge cause (#13196);
                // cancellation must stay cancellation.
                match analyzer.compute_main_file_routes(
                    &question,
                    &snapshots,
                    &file,
                    None,
                    &cancellation,
                ) {
                    Ok(_) => Ok(()),
                    Err(UnavailableCause::Cancelled) => Err(RustCargoRouteError::Cancelled),
                    Err(cause) => panic!("file routes lost typed cancellation: {cause:?}"),
                }
            });
        });
    }

    fn interrupt_sqlite_statement<T>(
        conn: &rusqlite::Connection,
        pattern: &'static str,
        cancellation: &CancellationToken,
        read: impl FnOnce() -> T,
    ) -> T {
        use brokk_bifrost_core::cache_db::sql_profile::{ListenerEvent, attach_statement_listener};

        // SQLite keeps one trace callback per connection and the core SQL
        // profile owns it, so observe statement starts through its listener.
        let target = cancellation.clone();
        let listener = attach_statement_listener(
            conn,
            std::sync::Arc::new(move |event| {
                if let ListenerEvent::Statement { sql: Some(sql), .. } = event
                    && sql.contains(pattern)
                {
                    target.cancel();
                }
            }),
        );
        let token = cancellation.clone();
        let mut interrupted = false;
        conn.progress_handler(
            1,
            Some(move || {
                let interrupt = token.is_cancelled() && !interrupted;
                interrupted |= interrupt;
                interrupt
            }),
        )
        .unwrap();
        let result = read();
        conn.progress_handler(0, None::<fn() -> bool>).unwrap();
        drop(listener);
        assert!(cancellation.is_cancelled(), "SQL never reached {pattern}");
        result
    }

    #[test]
    #[hardwon(
        "#15449: SQLite interrupts in the glob parent and strict inputs must preserve cancellation without recording a store failure"
    )]
    #[expect(
        clippy::disallowed_methods,
        reason = "#15449: interrupt the pinned test reader"
    )]
    fn local_glob_sqlite_interrupt_preserves_cancellation_and_retention() {
        use super::super::route_kinds::RustLocalGlobNameAbsence;
        use brokk_bifrost_analysis::analyzer::QueryReadIncomplete;
        use brokk_bifrost_analysis::analyzer::derivation_host::{
            read_frame, rust_route_question_identity,
        };
        use brokk_bifrost_analysis::analyzer::i_analyzer::{
            AnalyzerQueryScope, IAnalyzer, QueryReadReceipt,
        };
        use brokk_bifrost_semantic::analyzer::semantic::derivation::{Demanded, UnavailableCause};
        with_bridge_fixture(|analyzer, key| {
            assert!(analyzer.local_glob_name_absence_question(key).is_ok());
            let snapshots = analyzer.inner.selected_workspace_snapshots();
            let identity = rust_route_question_identity(
                analyzer,
                analyzer.analyzer_store().as_ref(),
                snapshots.get("rust").unwrap().clone(),
            );
            let host = analyzer.inner.derivations().unwrap();
            for (index, marker) in [
                "BEGIN DEFERRED",
                "PRAGMA main.data_version",
                "SELECT owner.unit_key, owner.summary_id",
                "SELECT x.summary_digest,x.summary_digest",
            ]
            .into_iter()
            .enumerate()
            {
                let cancellation = CancellationToken::default();
                let selected = analyzer
                    .open_selected_rust_inventory(&cancellation)
                    .unwrap();
                let brokk_bifrost_analysis::analyzer::store::resolution_selection::SelectedMountInventoryOpenOutcome::Ready(selected) = selected else {
                    panic!("selected inventory unavailable");
                };
                let nonce =
                    brokk_bifrost_core::cache_db::publication_lineage::require_publication_nonce(
                        brokk_bifrost_analysis::analyzer::store::concrete_inventory(
                            selected.as_ref(),
                        )
                        .expect("selected inventory")
                        .connection(),
                    )
                    .unwrap();
                drop(selected);
                let main = analyzer
                    .open_main_route_inventory(nonce, &snapshots, &cancellation)
                    .unwrap();
                let conn =
                    brokk_bifrost_analysis::analyzer::store::concrete_inventory(main.as_ref())
                        .expect("main route inventory")
                        .connection();
                let scope = AnalyzerQueryScope::with_cancellation(analyzer, &cancellation);
                let mut query: (usize, Vec<String>, String, String) =
                    serde_json::from_str(&key.1).unwrap();
                query.3 = format!("Absent{index}");
                let distinct_key = (key.0.clone(), serde_json::to_string(&query).unwrap());
                let (answer, receipt) = QueryReadReceipt::capture_deferred(analyzer, || {
                    interrupt_sqlite_statement(conn, marker, &cancellation, || {
                        read_frame::with_local_glob_name_absence_main_bridge(
                            identity.clone(),
                            main.as_ref(),
                            || {
                                host.demand::<RustLocalGlobNameAbsence>(
                                    analyzer,
                                    main.as_ref(),
                                    &distinct_key,
                                )
                            },
                        )
                    })
                });
                assert!(
                    matches!(
                        answer,
                        Err(UnavailableCause::Cancelled)
                            | Ok(Demanded::Unavailable(UnavailableCause::Cancelled))
                    ),
                    "{marker}"
                );
                assert!(scope.store_error().is_none(), "{marker}");
                assert!(
                    !receipt.incomplete_reasons().iter().any(|reason| matches!(
                        reason.base_cause(),
                        QueryReadIncomplete::StoreFailure(_)
                    )),
                    "{marker}"
                );
                drop(scope);
            }
            let before = host.counters(RustLocalGlobNameAbsence::ID);
            assert!(analyzer.local_glob_name_absence_question(key).is_ok());
            let after = host.counters(RustLocalGlobNameAbsence::ID);
            assert!(after.verified_unchanged > before.verified_unchanged);
        });
    }

    /// The answer to "does `use crate::a::*` bring `name` into scope" over a
    /// project the caller states: `selected` files of the fixture, with
    /// `omissions` as its listing. `None` selects the whole root.
    fn glob_absence_over(
        selection: Option<(
            &[&str],
            Vec<brokk_bifrost_core::analyzer::project::WorkspaceFileOmission>,
        )>,
        name: &str,
    ) -> brokk_bifrost_rust::graph_support::RustGlobNameAbsence {
        use brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryScope;
        use brokk_bifrost_analysis::analyzer::workspace::WorkspaceAnalyzer;
        use brokk_bifrost_core::analyzer::project::FileSetProject;
        let source = "mod a;\nuse crate::a::*;\npub fn consume(_: &str) {}\n";
        let project = crate::inline_project::InlineTestProject::with_language(Language::Rust)
            .file(
                "Cargo.toml",
                "[package]\nname=\"scoped_glob\"\nversion=\"0.1.0\"\nedition=\"2021\"\n",
            )
            .file("src/lib.rs", source)
            .file("src/a.rs", "pub struct Shadow;\n")
            .build();
        let workspace = match selection {
            None => project.certified_workspace_analyzer(Default::default()),
            Some((selected, omissions)) => WorkspaceAnalyzer::build_ephemeral_footgun(
                std::sync::Arc::new(FileSetProject::from_listing(
                    project.root(),
                    selected.iter().map(std::path::PathBuf::from),
                    omissions,
                )),
                Default::default(),
            )
            .unwrap(),
        };
        crate::analyzer::rust::test_support::prepare_rust_workspace_for_test(&workspace);
        let analyzer =
            resolve_analyzer::<super::super::RustAnalyzer>(workspace.analyzer()).unwrap();
        let cancellation = CancellationToken::default();
        let _outer = AnalyzerQueryScope::new(analyzer);
        let snapshots = analyzer.inner.selected_workspace_snapshots();
        let languages = [SelectedResolutionLanguage::new("rust", Language::Rust)];
        let input = SelectedResolutionOperationInput::new(
            analyzer.project(),
            analyzer.inner.workspace_id(),
            snapshots.as_ref(),
            &languages,
            &[],
        );
        let SelectedResolutionOperationOpenOutcome::Ready(operation) =
            brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
                analyzer.analyzer_store().as_ref(),
            )
            .open_selected_resolution_operation(input, &cancellation)
            .unwrap()
        else {
            panic!("operation unavailable");
        };
        let keys = operation
            .rust_crate_keys_for_file(Path::new("src/lib.rs"), &cancellation)
            .unwrap();
        let key = (
            "src/lib.rs".to_owned(),
            serde_json::to_string(&(
                source.find("use crate").unwrap(),
                ["crate", "a"],
                "type",
                name,
            ))
            .unwrap(),
        );
        let mut answer = None;
        operation
            .with_rust_forward_crate_scope(
                &keys,
                &cancellation,
                |operation| analyzer.operation_read_frame(operation),
                || {
                    answer = Some(analyzer.local_glob_name_absence_question(&key));
                    Ok(())
                },
            )
            .unwrap();
        answer
            .unwrap()
            .unwrap_or(brokk_bifrost_rust::graph_support::RustGlobNameAbsence::Incomplete)
    }

    #[test]
    #[hardwon(
        "#16135: a selection that omits a module must not prove a glob absent over that module"
    )]
    fn a_partial_selection_never_proves_a_glob_name_absent() {
        use brokk_bifrost_core::analyzer::project::{
            WorkspaceFileOmission, WorkspaceFileOmissionReason,
        };
        use brokk_bifrost_rust::graph_support::RustGlobNameAbsence;
        let row = |reason| WorkspaceFileOmission {
            directory_entries: None,
            link_target: None,
            path: std::path::PathBuf::new(),
            reason,
            bounded: None,
        };
        let partial: &[&str] = &["Cargo.toml", "src/lib.rs"];
        for reason in [
            WorkspaceFileOmissionReason::Unknown,
            WorkspaceFileOmissionReason::NotSelected,
        ] {
            for name in ["Shadow", "Absent"] {
                assert_ne!(
                    glob_absence_over(Some((partial, vec![row(reason)])), name),
                    RustGlobNameAbsence::ClosedAbsent,
                    "unselected a.rs declares Shadow: {reason:?} {name}"
                );
            }
        }
        // Whole tree selected with the listing's row withheld: whatever a
        // scoped project proves, a whole-root project proves too.
        let whole: &[&str] = &["Cargo.toml", "src/lib.rs", "src/a.rs"];
        for name in ["Shadow", "Absent"] {
            let root = glob_absence_over(None, name);
            let scoped = glob_absence_over(Some((whole, Vec::new())), name);
            if scoped == RustGlobNameAbsence::ClosedAbsent {
                assert_eq!(root, RustGlobNameAbsence::ClosedAbsent, "{name}");
            }
        }
        // The selection row keeps a whole selection incomplete, as Unknown did.
        for reason in [
            WorkspaceFileOmissionReason::Unknown,
            WorkspaceFileOmissionReason::NotSelected,
        ] {
            assert_ne!(
                glob_absence_over(Some((whole, vec![row(reason)])), "Absent"),
                RustGlobNameAbsence::ClosedAbsent,
                "{reason:?}"
            );
        }
    }

    #[test]
    #[hardwon("#12928: an incomplete local-glob answer aborted evaluation as a store failure")]
    fn incomplete_local_glob_answer_is_scoped() {
        use brokk_bifrost_analysis::analyzer::QueryReadIncomplete;
        use brokk_bifrost_analysis::analyzer::i_analyzer::{
            AnalyzerQueryScope, complete_independent_answer,
        };
        with_bridge_fixture(|analyzer, key| {
            let evaluation = AnalyzerQueryScope::capturing_read_incompleteness(analyzer);
            let outcome = super::super::test_support::with_local_glob_demand_fault(Ok(()), || {
                complete_independent_answer(analyzer, || {
                    analyzer.local_glob_name_absence_question(key)
                })
            });
            let reasons = outcome
                .expect("evaluation continues")
                .expect_err("query is incomplete");
            assert!(reasons.iter().any(|reason| matches!(reason, QueryReadIncomplete::ProofStopped { stop: brokk_bifrost_core::analyzer::query_read_incomplete::ProofStop::Provider(brokk_bifrost_core::analyzer::query_read_incomplete::ProviderProofStop::CertifiedRustLocalGlobNameAbsenceBridgeUnavailable | brokk_bifrost_core::analyzer::query_read_incomplete::ProviderProofStop::RustLocalGlobNameAbsenceBridgeUnavailable), .. })));
            assert!(evaluation.store_error().is_none());
            assert_eq!(
                complete_independent_answer(analyzer, || 42)
                    .unwrap()
                    .unwrap(),
                42
            );
        });
    }

    #[test]
    #[hardwon(
        "#12928: an incomplete package topology answer aborted evaluation as a store failure"
    )]
    fn incomplete_package_topology_answer_is_scoped() {
        use brokk_bifrost_analysis::analyzer::QueryReadIncomplete;
        use brokk_bifrost_analysis::analyzer::i_analyzer::{
            AnalyzerQueryScope, complete_independent_answer,
        };
        with_bridge_fixture(|analyzer, _| {
            let evaluation = AnalyzerQueryScope::capturing_read_incompleteness(analyzer);
            let outcome = complete_independent_answer(analyzer, || {
                analyzer.certified_package_question(
                    |memo| &memo.certified_package_files_of,
                    "bridge_failure".to_owned(),
                    None,
                    |_, _, _| {
                        Ok(super::super::RustRoutedAnswer {
                            value: Vec::new(),
                            complete: false,
                        })
                    },
                )
            });
            let reasons = outcome
                .expect("evaluation continues")
                .expect_err("query is incomplete");
            assert!(reasons.iter().any(|reason| matches!(
                reason,
                QueryReadIncomplete::ProofStopped {
                    stop: brokk_bifrost_core::analyzer::query_read_incomplete::ProofStop::Provider(brokk_bifrost_core::analyzer::query_read_incomplete::ProviderProofStop::RustPackageTopologyBridgeUnavailable),
                    ..
                }
            )));
            assert!(evaluation.store_error().is_none());
            assert_eq!(
                complete_independent_answer(analyzer, || 42)
                    .unwrap()
                    .unwrap(),
                42
            );
        });
    }

    #[test]
    #[hardwon(
        "#12928: keeping incomplete proofs scoped must still propagate a genuine store failure once"
    )]
    fn local_glob_store_failure_still_fails_evaluation_once() {
        use brokk_bifrost_analysis::analyzer::i_analyzer::{
            AnalyzerQueryScope, complete_independent_answer,
        };
        use brokk_bifrost_analysis::analyzer::{QueryReadIncomplete, store::StoreError};
        with_bridge_fixture(|analyzer, key| {
            let owner = std::sync::Arc::new(
                brokk_bifrost_analysis::analyzer::i_analyzer::PolicyCompletionOwner::default(),
            );
            let _owner = owner.install();
            let evaluation = AnalyzerQueryScope::capturing_read_incompleteness(analyzer);
            let original = StoreError::corrupt("broken local-glob publication");
            let outcome = super::super::test_support::with_local_glob_demand_fault(
                Err(original.clone()),
                || {
                    complete_independent_answer(analyzer, || {
                        analyzer.local_glob_name_absence_question(key)
                    })
                },
            );
            assert_eq!(outcome.unwrap_err(), original);
            assert_eq!(evaluation.store_error(), Some(original.clone()));
            let policy_errors = owner.errors();
            assert_eq!(policy_errors.len(), 1);
            assert_eq!(policy_errors[0].error(), &original);
            let errors = evaluation
                .captured_read_incompleteness()
                .into_iter()
                .filter(|reason| matches!(reason, QueryReadIncomplete::StoreFailure(_)))
                .count();
            assert_eq!(
                errors, 1,
                "propagation records the original store failure once"
            );
        });
    }

    #[test]
    fn blocker_count_mismatch_is_an_incomplete_glob_route() {
        use super::super::route_kinds::RustLocalGlobNameAbsence as GlobKind;
        use brokk_bifrost_analysis::analyzer::i_analyzer::{
            AnalyzerQueryScope, IAnalyzer, capture_query_reads,
        };
        use brokk_bifrost_rust::graph_support::RustGlobNameAbsence;
        let source = "mod exports;\nuse crate::exports::*;\npub fn consume(_: &str) {}\n";
        let project = crate::inline_project::InlineTestProject::with_language(Language::Rust)
            .file(
                "Cargo.toml",
                "[package]\nname=\"glob_bridge\"\nversion=\"0.1.0\"\nedition=\"2021\"\n",
            )
            .file("src/lib.rs", source)
            .file("src/exports.rs", "pub struct Other;\n")
            .build();
        let workspace = project.certified_workspace_analyzer(Default::default());
        crate::analyzer::rust::test_support::prepare_rust_workspace_for_test(&workspace);
        let analyzer =
            resolve_analyzer::<super::super::RustAnalyzer>(workspace.analyzer()).unwrap();
        let cancellation = CancellationToken::default();
        let _outer = AnalyzerQueryScope::new(analyzer);
        let snapshots = analyzer.inner.selected_workspace_snapshots();
        let languages = [SelectedResolutionLanguage::new("rust", Language::Rust)];
        brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
            analyzer.analyzer_store().as_ref(),
        )
        .conn
        .execute(|conn| {
            let _fixture =
                brokk_bifrost_store::analyzer::store::sealed_families::Fixture::new(conn);
            conn.execute_batch(
                "INSERT INTO rust_resolution_unit_summary_binding_blockers(
             summary_id,owner_handle,namespace,name,reason,boundary,evidence_unit_key,
             evidence_module_path,evidence_kind,blocker_ordinal,evidence_form,
             evidence_reason,evidence_name,evidence_namespace,evidence_occurrences)
             SELECT o.summary_id,o.owner_handle,'type','','OpenBoundary','workspace_local',
              zeroblob(32),'crate','import',999,'foreign','OpenBoundary','','type',1
             FROM rust_resolution_unit_summary_binding_owners o
             JOIN resolution_unit_summary_versions v USING(summary_id)
             WHERE v.valid_until IS NULL AND o.module_path='crate::exports' AND o.kind='module'",
            )
        })
        .unwrap();
        let input = SelectedResolutionOperationInput::new(
            analyzer.project(),
            analyzer.inner.workspace_id(),
            snapshots.as_ref(),
            &languages,
            &[],
        );
        let SelectedResolutionOperationOpenOutcome::Ready(operation) =
            brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
                analyzer.analyzer_store().as_ref(),
            )
            .open_selected_resolution_operation(input, &cancellation)
            .unwrap()
        else {
            panic!("operation unavailable");
        };
        let keys = operation
            .rust_crate_keys_for_file(Path::new("src/lib.rs"), &cancellation)
            .unwrap();
        assert!(!keys.is_empty());
        let key = (
            "src/lib.rs".to_owned(),
            serde_json::to_string(&(
                source.find("use crate").unwrap(),
                ["crate", "exports"],
                "type",
                "CountMismatchSentinel",
            ))
            .unwrap(),
        );
        operation
            .with_rust_forward_crate_scope(
                &keys,
                &cancellation,
                |operation| analyzer.operation_read_frame(operation),
                || {
                    let host = analyzer.inner.derivations().unwrap();
                    let before = host.counters(GlobKind::ID);
                    for _ in 0..2 {
                        let (answer, ledger) = capture_query_reads(analyzer, || {
                            analyzer.local_glob_name_absence_question(&key)
                        });
                        assert_eq!(answer.unwrap(), RustGlobNameAbsence::Incomplete);
                        assert!(ledger.publishable_keys().is_none());
                    }
                    let after = host.counters(GlobKind::ID);
                    assert_eq!(after.recomputed, before.recomputed + 2);
                    assert_eq!(after.verified_unchanged, before.verified_unchanged);
                    Ok(())
                },
            )
            .unwrap();
    }

    #[test]
    #[hardwon("#12304: local glob proof on a narrowed operation added persistence refusals")]
    fn certified_local_glob_bridge_reuses_and_refuses_changed_target() {
        use super::super::route_kinds::RustLocalGlobNameAbsence as GlobKind;
        use brokk_bifrost_analysis::analyzer::derivation_host::read_frame;
        use brokk_bifrost_analysis::analyzer::i_analyzer::{
            AnalyzerQueryScope, IAnalyzer, capture_query_reads,
        };
        use brokk_bifrost_rust::graph_support::RustGlobNameAbsence;
        use brokk_bifrost_semantic::analyzer::semantic::derivation::Demanded;
        use std::collections::HashSet;
        let source = "mod exports;\nuse crate::exports::*;\npub fn consume(_: &str) {}\n";
        let project = crate::inline_project::InlineTestProject::with_language(Language::Rust)
            .file(
                "Cargo.toml",
                "[package]\nname=\"glob_bridge\"\nversion=\"0.1.0\"\nedition=\"2021\"\n",
            )
            .file("src/lib.rs", source)
            .file("src/exports.rs", "pub struct Other;\n")
            .build();
        let workspace = project.certified_workspace_analyzer(Default::default());
        crate::analyzer::rust::test_support::prepare_rust_workspace_for_test(&workspace);
        let analyzer =
            resolve_analyzer::<super::super::RustAnalyzer>(workspace.analyzer()).unwrap();
        let cancellation = CancellationToken::default();
        let _outer = AnalyzerQueryScope::new(analyzer);
        let snapshots = analyzer.inner.selected_workspace_snapshots();
        let languages = [SelectedResolutionLanguage::new("rust", Language::Rust)];
        let input = SelectedResolutionOperationInput::new(
            analyzer.project(),
            analyzer.inner.workspace_id(),
            snapshots.as_ref(),
            &languages,
            &[],
        );
        let SelectedResolutionOperationOpenOutcome::Ready(operation) =
            brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
                analyzer.analyzer_store().as_ref(),
            )
            .open_selected_resolution_operation(input, &cancellation)
            .unwrap()
        else {
            panic!("operation unavailable");
        };
        let keys = operation
            .rust_crate_keys_for_file(Path::new("src/lib.rs"), &cancellation)
            .unwrap();
        assert!(!keys.is_empty());
        let key = (
            "src/lib.rs".to_owned(),
            serde_json::to_string(&(
                source.find("use crate").unwrap(),
                ["crate", "exports"],
                "type",
                "str",
            ))
            .unwrap(),
        );
        operation.with_rust_forward_crate_scope(&keys,&cancellation,|operation| {
            analyzer.operation_read_frame(operation)
        }, || {
            assert!(!operation.ready.inventory.reader_binding()?.proves_main_selection());
            let read = || analyzer.local_glob_name_absence_question(&key).expect("certified local-glob bridge");
            let (cold, first) = capture_query_reads(analyzer,read);
            assert_eq!(cold,RustGlobNameAbsence::ClosedAbsent);
            assert_eq!(first.persistence_refusals(),0,"{:?}",first.keys());
            assert_eq!(first.execution_dependences(),0,"{:?}",first.keys());
            let first_keys = first.publishable_keys().expect("local-glob receipt is publishable").into_iter().collect::<HashSet<_>>();
            let kind = super::super::route_kinds::RustLocalGlobNameAbsence::ID;
            assert!(first_keys.iter().any(|read| matches!(
                read,
                brokk_bifrost_analysis::analyzer::ReadKey::Lookup {
                    kind: brokk_bifrost_analysis::analyzer::read_ledger::LookupKind::Derivation(found), ..
                } if *found == kind
            )));
            let host = analyzer.inner.derivations().unwrap();
            let before = host.counters(kind);
            let (warm,second) = capture_query_reads(analyzer,read);
            assert_eq!(warm,cold);
            assert_eq!(second.persistence_refusals(),0,"{:?}",second.keys());
            assert_eq!(second.execution_dependences(),0,"{:?}",second.keys());
            assert_eq!(first_keys,second.publishable_keys().unwrap().into_iter().collect::<HashSet<_>>());
            let after = host.counters(kind);
            assert!(after.verified_unchanged > before.verified_unchanged,
                "a new Main lease must verify the recorded answer: {before:?} -> {after:?}");
            let nonce = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
                analyzer.analyzer_store().as_ref(),
            )
            .conn
            .execute(|conn|
                brokk_bifrost_core::cache_db::publication_lineage::require_publication_nonce(conn)
            )?;
            let main = analyzer.open_main_route_inventory(nonce, &snapshots, &cancellation).unwrap();
            let identity = brokk_bifrost_analysis::analyzer::derivation_host::rust_route_question_identity(
                analyzer, analyzer.analyzer_store().as_ref(), snapshots["rust"].clone(),
            );
            read_frame::with_local_glob_name_absence_main_bridge(identity, main.as_ref(), || {
                let demand = || host.demand::<GlobKind>(analyzer, main.as_ref(), &key);
                let Demanded::Available { value, complete: true, identity, .. } = demand() else {
                    panic!("strict absence on a retained frame");
                };
                assert_eq!(value.absence, RustGlobNameAbsence::ClosedAbsent);
                let before = host.counters(kind);
                assert_eq!(host.verify_erased_for_test(analyzer, main.as_ref(), kind, &GlobKind::question(&key)), Some(identity));
                assert_eq!(host.counters(kind).recomputed,before.recomputed);
                assert!(matches!(demand(),Demanded::Available { identity: warm,.. } if warm==identity));
                assert!(host.counters(kind).current_hits > before.current_hits);
            }).unwrap();
            drop(main);
            let changed = git2::Oid::hash_object(git2::ObjectType::Blob,b"pub struct Other;\npub struct str;\n").unwrap();
            operation.ready.inventory.with_owned_temp_write(|conn| {
                conn.execute("INSERT INTO temp.selected_resolution_content_mounts(storage_language,generation,persisted_relative_path,blob_oid,publication_digest,projection_digest) VALUES('rust',?1,'src/exports.rs',?2,zeroblob(32),zeroblob(32))",rusqlite::params![snapshots.get("rust").unwrap().generation.get(),changed.to_string()])?;
                Ok(())
            })?;
            assert!(analyzer.local_glob_name_absence_question(&key).is_err(),"changed target cannot borrow Main absence");
            Ok(())
        }).unwrap();
    }

    #[test]
    #[hardwon(
        "#15449: non-absence answers were refused persistence or inherited unrelated broad inventory gaps"
    )]
    #[expect(
        clippy::disallowed_methods,
        reason = "#15449: inspect the pinned test reader"
    )]
    fn local_glob_non_absence_reuses_with_broad_inventory_incomplete() {
        use super::super::route_kinds::RustLocalGlobNameAbsence as GlobKind;
        use brokk_bifrost_analysis::analyzer::QueryReadIncomplete;
        use brokk_bifrost_analysis::analyzer::derivation_host::read_frame;
        use brokk_bifrost_analysis::analyzer::i_analyzer::{
            AnalyzerQueryScope, IAnalyzer, QueryReadReceipt,
        };
        use brokk_bifrost_analysis::analyzer::read_ledger::{LookupKind, ReadKey};
        use brokk_bifrost_rust::graph_support::RustGlobNameAbsence;
        use brokk_bifrost_semantic::analyzer::semantic::derivation::{Demanded, ReuseValidity};

        let source = "mod exports;\nuse crate::exports::*;\n";
        let project = crate::inline_project::InlineTestProject::with_language(Language::Rust)
            .file(
                "Cargo.toml",
                "[package]\nname='glob_open'\nversion='0.1.0'\nedition='2021'\n",
            )
            .file("src/lib.rs", source)
            .file(
                "src/exports.rs",
                "pub struct Present;\n#[cfg(custom_build_flag)] pub struct Maybe;\n",
            )
            .build();
        let workspace = project.certified_workspace_analyzer(Default::default());
        crate::analyzer::rust::test_support::prepare_rust_workspace_for_test(&workspace);
        let analyzer =
            resolve_analyzer::<super::super::RustAnalyzer>(workspace.analyzer()).unwrap();
        let _scope = AnalyzerQueryScope::new(analyzer);
        brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
            workspace.store().unwrap().as_ref(),
        )
        .execute_selection_publication(|conn| {
            let _fixture = brokk_bifrost_analysis::analyzer::store::sealed_families::Fixture::new(conn);
            assert_eq!(conn.execute(
                "UPDATE rust_resolution_unit_summary_contexts SET broad_complete=0 WHERE crate_name='glob_open'",
                [],
            ).unwrap(), 1);
        });

        let snapshots = analyzer.inner.selected_workspace_snapshots();
        let cancellation = CancellationToken::default();
        let selected = analyzer
            .open_selected_rust_inventory(&cancellation)
            .unwrap();
        let brokk_bifrost_analysis::analyzer::store::resolution_selection::SelectedMountInventoryOpenOutcome::Ready(selected) = selected else {
            panic!("operation inventory unavailable")
        };
        let nonce = brokk_bifrost_core::cache_db::publication_lineage::require_publication_nonce(
            brokk_bifrost_analysis::analyzer::store::concrete_inventory(selected.as_ref())
                .expect("selected inventory")
                .connection(),
        )
        .unwrap();
        drop(selected);

        let host = analyzer.inner.derivations().unwrap();
        for (path, start, name, expected) in [
            (
                "src/lib.rs",
                source.find("use crate").unwrap(),
                "Present",
                RustGlobNameAbsence::Present,
            ),
            (
                "src/lib.rs",
                source.find("use crate").unwrap(),
                "Maybe",
                RustGlobNameAbsence::Incomplete,
            ),
            (
                "src/lib.rs",
                source.len(),
                "Present",
                RustGlobNameAbsence::ExternalGlobInventoryUnavailable,
            ),
            (
                "src/no_owner.rs",
                0,
                "Present",
                RustGlobNameAbsence::ExternalGlobInventoryUnavailable,
            ),
        ] {
            let key = (
                path.to_owned(),
                serde_json::to_string(&(start, ["crate", "exports"], "type", name)).unwrap(),
            );
            {
                let main = analyzer
                    .open_main_route_inventory(nonce, &snapshots, &cancellation)
                    .unwrap();
                let identity =
                    brokk_bifrost_analysis::analyzer::derivation_host::rust_route_question_identity(
                        analyzer,
                        analyzer.analyzer_store().as_ref(),
                        snapshots.get("rust").unwrap().clone(),
                    );
                read_frame::with_local_glob_name_absence_main_bridge(
                    identity,
                    main.as_ref(),
                    || {
                        let before = host.counters(GlobKind::ID);
                        let question = GlobKind::question(&key);
                        let verify = || {
                            host.verify_erased_for_test(
                                analyzer,
                                main.as_ref(),
                                GlobKind::ID,
                                &question,
                            )
                        };
                        assert_eq!(verify(), None);
                        assert_eq!(host.counters(GlobKind::ID).recomputed, before.recomputed);
                        for _ in 0..2 {
                            let (answer, receipt) =
                                QueryReadReceipt::capture_deferred(analyzer, || {
                                    host.demand::<GlobKind>(analyzer, main.as_ref(), &key)
                                });
                            let Demanded::Available {
                                value,
                                complete: true,
                                validity: ReuseValidity::Reusable,
                                identity,
                            } = answer
                            else {
                                panic!("expected reusable {expected:?} for {key:?}");
                            };
                            assert_eq!(value.absence, expected, "{key:?}");
                            let before_verify = host.counters(GlobKind::ID).recomputed;
                            assert_eq!(verify(), Some(identity));
                            assert_eq!(host.counters(GlobKind::ID).recomputed, before_verify);
                            assert!(!receipt.incomplete_reasons().iter().any(|reason| matches!(
                                reason.base_cause(),
                                QueryReadIncomplete::SemanticEvidenceGap(_)
                                    | QueryReadIncomplete::RouteEvidenceGap(_)
                            )));
                        }
                        assert!(host.counters(GlobKind::ID).current_hits > before.current_hits);
                    },
                )
                .unwrap();
            }
            let before = host.counters(GlobKind::ID);
            let (answer, ledger) =
                brokk_bifrost_analysis::analyzer::i_analyzer::capture_query_reads(analyzer, || {
                    analyzer.local_glob_name_absence_question(&key)
                });
            assert_eq!(answer.unwrap(), expected, "{key:?}");
            assert_eq!(ledger.persistence_refusals(), 0);
            assert_eq!(ledger.execution_dependences(), 0);
            assert!(ledger.publishable_keys().unwrap().iter().any(|read| matches!(
                read, ReadKey::Lookup { kind: LookupKind::Derivation(kind), .. } if *kind == GlobKind::ID
            )));
            assert!(host.counters(GlobKind::ID).verified_unchanged > before.verified_unchanged);
        }
    }

    #[test]
    #[hardwon(
        "#12304: an overlay outside the glob's closure refused the name-absence question that a fresh analysis answers"
    )]
    #[expect(
        clippy::disallowed_methods,
        reason = "#15449: interrupt the operation test reader"
    )]
    fn local_glob_bridge_answers_across_an_overlay_outside_its_closure() {
        use super::super::route_kinds::RustLocalGlobNameAbsence as GlobKind;
        use brokk_bifrost_analysis::analyzer::i_analyzer::{
            AnalyzerQueryScope, QueryReadReceipt, capture_query_reads,
        };
        use brokk_bifrost_analysis::analyzer::read_ledger::LookupKind;
        use brokk_bifrost_analysis::analyzer::{QueryReadIncomplete, ReadKey};
        use brokk_bifrost_rust::graph_support::RustCargoRouteError;
        use brokk_bifrost_rust::graph_support::RustGlobNameAbsence;
        const UNRELATED: &str = "pub fn unrelated() {}\n";
        const EDITED: &str = "pub fn unrelated() { let _ = 1; }\n";
        const EXPORTS: &str = "pub struct Other;\n";
        // Crate `b` is a workspace member that neither imports nor is imported
        // by `a`, so no file of `b` is in the closure of the glob in `a`.
        #[derive(Clone, Copy, PartialEq, Eq)]
        enum Target {
            Local,
            Foreign,
            ForeignClaim,
            ForeignGap,
            Absent,
            Unavailable,
            External,
        }
        let answer = |unrelated: &str,
                      overlay: Option<(&str, &str)>,
                      target: Target,
                      warm: bool| {
            let source = "mod exports;\nuse crate::exports::*;\npub fn consume(_: &str) {}\n";
            let manifest = "[package]\nname='glob_b'\nversion='0.1.0'\nedition='2021'\n";
            let b_manifest = if target == Target::Unavailable {
                format!("{manifest}[lib]\npath='../shared.rs'\n")
            } else {
                manifest.to_owned()
            };
            let project = crate::inline_project::InlineTestProject::with_language(Language::Rust)
                .file(
                    "Cargo.toml",
                    "[workspace]\nmembers=['a','b']\nresolver='2'\n",
                )
                .file(
                    "a/Cargo.toml",
                    "[package]\nname=\"glob_a\"\nversion=\"0.1.0\"\nedition=\"2021\"\n",
                )
                .file("a/src/lib.rs", source)
                .file("a/src/exports.rs", EXPORTS)
                .file("b/Cargo.toml", &b_manifest)
                .file("shared.rs", "pub fn shared() {}")
                .file("b/src/lib.rs", unrelated)
                .file("b/src/main.rs", "fn main() {}")
                .build();
            let workspace = project.certified_workspace_analyzer(Default::default());
            crate::analyzer::rust::test_support::prepare_rust_workspace_for_test(&workspace);
            if target != Target::Local {
                // Keep the glob's closure fixed while changing the route lookup.
                brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
                    workspace.store().unwrap().as_ref(),
                )
                .execute_selection_publication(move |conn| {
                    let _fixture = brokk_bifrost_analysis::analyzer::store::sealed_families::Fixture::new(conn);
                    let key: [u8; 32] = match target {
                        Target::Foreign | Target::ForeignClaim | Target::ForeignGap => conn.query_row(
                            "SELECT summary.unit_key FROM resolution_unit_summaries summary
                             JOIN rust_resolution_unit_summary_contexts context USING(summary_id)
                             WHERE context.crate_name='glob_b' AND context.target_kind='lib'",
                            [],
                            |row| row.get(0),
                        ).unwrap(),
                        Target::Unavailable => conn.query_row(
                            "SELECT unit_key FROM rust_package_unavailable_targets
                             WHERE target_name='glob_b' AND target_kind='lib'",
                            [],
                            |row| row.get(0),
                        ).unwrap(),
                        Target::Absent | Target::External => [0; 32],
                        Target::Local => unreachable!(),
                    };
                    assert_eq!(conn.execute(
                        "UPDATE rust_resolution_unit_summary_glob_imports
                         SET target_unit_key=?1,target_module_path='crate'
                         WHERE summary_id IN (SELECT summary_id FROM rust_resolution_unit_summary_contexts
                           WHERE crate_name='glob_a')",
                        [key.as_slice()],
                    ).unwrap(), 1);
                    if target == Target::External {
                        assert_eq!(conn.execute(
                            "INSERT INTO resolution_unit_summary_dependencies
                             SELECT summary_id,999,?1,zeroblob(32),'external',NULL
                             FROM rust_resolution_unit_summary_contexts WHERE crate_name='glob_a'",
                            [key.as_slice()],
                        ).unwrap(), 1);
                        assert_eq!(conn.execute(
                            "INSERT INTO resolution_unit_summary_dependency_names
                             SELECT summary_id,'normal','external_provider',999
                             FROM rust_resolution_unit_summary_contexts WHERE crate_name='glob_a'",
                            [],
                        ).unwrap(), 1);
                    }
                    if target == Target::ForeignClaim {
                        assert_eq!(conn.execute(
                            "INSERT INTO rust_package_target_claims
                             SELECT route_set_id,?1,'shared.rs'
                             FROM rust_package_route_versions
                             WHERE manifest_path='b/Cargo.toml' AND valid_until IS NULL",
                            [key.as_slice()],
                        ).unwrap(), 1);
                    }
                    if target == Target::ForeignGap {
                        assert_eq!(conn.execute(
                            "INSERT INTO rust_resolution_unit_summary_gaps(summary_id,gap_kind,subject,detail)
                             SELECT summary_id,'unknown_activation','crate::ghost',jsonb(?1)
                             FROM resolution_unit_summaries WHERE unit_key=?2",
                            rusqlite::params![r#"{"path":"b/src/ghost.rs"}"#, key.as_slice()],
                        ).unwrap(), 1);
                    }
                });
            }
            let analyzer =
                resolve_analyzer::<super::super::RustAnalyzer>(workspace.analyzer()).unwrap();
            let cancellation = CancellationToken::default();
            let _outer = AnalyzerQueryScope::new(analyzer);
            let snapshots = analyzer.inner.selected_workspace_snapshots();
            let languages = [SelectedResolutionLanguage::new("rust", Language::Rust)];
            let input = SelectedResolutionOperationInput::new(
                analyzer.project(),
                analyzer.inner.workspace_id(),
                snapshots.as_ref(),
                &languages,
                &[],
            );
            let SelectedResolutionOperationOpenOutcome::Ready(operation) =
                brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
                    analyzer.analyzer_store().as_ref(),
                )
                .open_selected_resolution_operation(input, &cancellation)
                .unwrap()
            else {
                panic!("operation unavailable");
            };
            let keys = operation
                .rust_crate_keys_for_file(Path::new("a/src/lib.rs"), &cancellation)
                .unwrap();
            assert!(!keys.is_empty());
            let key = (
                "a/src/lib.rs".to_owned(),
                serde_json::to_string(&(
                    source.find("use crate").unwrap(),
                    ["crate", "exports"],
                    "type",
                    "str",
                ))
                .unwrap(),
            );
            let mut result = None;
            operation
                .with_rust_forward_crate_scope(&keys, &cancellation, |operation| {
                    analyzer.operation_read_frame(operation)
                }, || {
                    if warm {
                        assert!(analyzer.local_glob_name_absence_question(&key).is_ok());
                    }
                    if let Some((path, content)) = overlay {
                        let changed =
                            git2::Oid::hash_object(git2::ObjectType::Blob, content.as_bytes())
                                .unwrap();
                        operation.ready.inventory.with_owned_temp_write(|conn| {
                            conn.execute("INSERT INTO temp.selected_resolution_content_mounts(storage_language,generation,persisted_relative_path,blob_oid,publication_digest,projection_digest) VALUES('rust',?1,?2,?3,zeroblob(32),zeroblob(32))",rusqlite::params![snapshots.get("rust").unwrap().generation.get(),path,changed.to_string()])?;
                            Ok(())
                        })?;
                    }
                    let ((answer, ledger), receipt) = QueryReadReceipt::capture_deferred(analyzer, || {
                        capture_query_reads(analyzer, || analyzer.local_glob_name_absence_question(&key))
                    });
                    if matches!(target, Target::Foreign | Target::ForeignClaim | Target::ForeignGap | Target::Absent | Target::Unavailable) && overlay.is_some() {
                        assert_eq!(answer, Err(RustCargoRouteError::Unavailable));
                        assert!(receipt.incomplete_reasons().iter().any(|reason| matches!(
                            reason.base_cause(), QueryReadIncomplete::ProofStopped { stop: brokk_bifrost_core::analyzer::query_read_incomplete::ProofStop::Provider(brokk_bifrost_core::analyzer::query_read_incomplete::ProviderProofStop::RustMembershipOverlaid), .. }
                        )));
                        assert!(!ledger.keys().iter().any(|read| matches!(
                            read, ReadKey::Lookup { kind: LookupKind::Derivation(id), .. } if *id == GlobKind::ID
                        )), "{:?}", ledger.keys());
                    }
                    if target == Target::External {
                        assert_eq!(answer, Ok(RustGlobNameAbsence::ExternalGlobInventoryUnavailable),
                            "external overlay receipt: {:?}", receipt.incomplete_reasons());
                    }
                    result = answer.ok();
                    if target == Target::Local && overlay.is_some_and(|(path, _)| path == "b/src/lib.rs") {
                        let token = CancellationToken::default();
                        let scope = AnalyzerQueryScope::with_cancellation(analyzer, &token);
                        let ((cancelled, ledger), receipt) = QueryReadReceipt::capture_deferred(analyzer, || {
                            interrupt_sqlite_statement(
                                operation.ready.inventory.connection(),
                                "WITH paths AS (SELECT value FROM json_each(?2))",
                                &token,
                                || capture_query_reads(analyzer, || analyzer.local_glob_name_absence_question(&key)),
                            )
                        });
                        assert_eq!(cancelled, Err(RustCargoRouteError::Cancelled));
                        assert!(scope.store_error().is_none());
                        assert!(receipt.incomplete_reasons().iter().any(|reason| matches!(
                            reason.base_cause(), QueryReadIncomplete::ProofStopped {
                                stop: brokk_bifrost_core::analyzer::query_read_incomplete::ProofStop::Cancelled("RustLocalGlobNameAbsenceBridgeUnavailable"), ..
                            }
                        )));
                        assert!(!receipt.incomplete_reasons().iter().any(|reason| matches!(
                            reason.base_cause(), QueryReadIncomplete::StoreFailure(_)
                        )));
                        assert!(!ledger.keys().iter().any(|read| matches!(
                            read, ReadKey::Lookup { kind: LookupKind::Derivation(id), .. } if *id == GlobKind::ID
                        )));
                        drop(scope);
                        assert_eq!(analyzer.local_glob_name_absence_question(&key).ok(), result);
                    }
                    Ok(())
                })
                .unwrap();
            result
        };
        let fresh_edited = answer(EDITED, None, Target::Local, false);
        assert_eq!(fresh_edited, Some(RustGlobNameAbsence::ClosedAbsent));
        assert_eq!(
            answer(
                UNRELATED,
                Some(("b/src/lib.rs", EDITED)),
                Target::Local,
                false
            ),
            fresh_edited,
            "an overlay of a file the glob's closure does not list agrees with a fresh analysis of the same files"
        );
        assert_eq!(
            answer(
                UNRELATED,
                Some(("a/src/exports.rs", "pub struct Other;\npub struct str;\n")),
                Target::Local,
                false,
            ),
            None,
            "an overlay of a closure file cannot borrow Main's absence"
        );
        for warm in [false, true] {
            assert_eq!(
                answer(
                    UNRELATED,
                    Some(("b/src/lib.rs", EDITED)),
                    Target::Foreign,
                    warm
                ),
                None,
                "an overlay of a consulted out-of-closure member must refuse a Main receipt (warm={warm})"
            );
            assert_eq!(
                answer(
                    UNRELATED,
                    Some(("shared.rs", EDITED)),
                    Target::ForeignClaim,
                    warm
                ),
                None,
                "a consulted unit can list the source only in its target claims"
            );
            assert_eq!(
                answer(
                    UNRELATED,
                    Some(("b/src/main.rs", "fn main() { let _ = 1; }")),
                    Target::ForeignGap,
                    warm
                ),
                None,
                "a member of another unit does not prove independence from a consulted placement gap"
            );
            assert_eq!(
                answer(
                    UNRELATED,
                    Some(("b/src/lib.rs", EDITED)),
                    Target::Absent,
                    warm
                ),
                None,
                "source edits cannot borrow Main's answer for an unclassified negative unit"
            );
            assert_eq!(
                answer(
                    UNRELATED,
                    Some(("shared.rs", EDITED)),
                    Target::Unavailable,
                    warm
                ),
                None,
                "a consulted unavailable carrier cannot certify a source overlay"
            );
            assert_eq!(
                answer(
                    UNRELATED,
                    Some(("b/src/lib.rs", EDITED)),
                    Target::External,
                    warm
                ),
                Some(RustGlobNameAbsence::ExternalGlobInventoryUnavailable),
                "a proved external negative unit can admit an unrelated overlay"
            );
        }
    }

    #[test]
    #[hardwon("#12015: package topology read under a narrowed frame added persistence refusals")]
    fn certified_package_topology_bridge_reuses_and_refuses_changed_inputs() {
        use brokk_bifrost_analysis::analyzer::i_analyzer::capture_query_reads;
        use brokk_bifrost_analysis::analyzer::{AnalyzerQueryScope, IAnalyzer};
        use std::collections::HashSet;
        let project = crate::inline_project::InlineTestProject::with_language(Language::Rust)
            .file(
                "Cargo.toml",
                "[package]\nname = \"package_test\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
            )
            .file("src/lib.rs", "pub fn f() {}\n")
            .build();
        let workspace = project.certified_workspace_analyzer(Default::default());
        crate::analyzer::rust::test_support::prepare_rust_workspace_for_test(&workspace);
        let analyzer =
            resolve_analyzer::<super::super::RustAnalyzer>(workspace.analyzer()).unwrap();
        let cancellation = CancellationToken::default();
        let file = project.file("src/lib.rs");
        let _outer = AnalyzerQueryScope::new(analyzer);
        let snapshots = analyzer.inner.selected_workspace_snapshots();
        let languages = [SelectedResolutionLanguage::new("rust", Language::Rust)];
        let input = SelectedResolutionOperationInput::new(
            analyzer.project(),
            analyzer.inner.workspace_id(),
            snapshots.as_ref(),
            &languages,
            &[],
        );
        let SelectedResolutionOperationOpenOutcome::Ready(operation) =
            brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
                analyzer.analyzer_store().as_ref(),
            )
            .open_selected_resolution_operation(input, &cancellation)
            .unwrap()
        else {
            panic!("operation unavailable")
        };
        let keys = operation
            .rust_crate_keys_for_file(Path::new("src/lib.rs"), &cancellation)
            .unwrap();
        assert!(!keys.is_empty());
        operation.with_rust_forward_crate_scope(&keys, &cancellation, |operation| {
            analyzer.operation_read_frame(operation)
        }, || {
            assert!(!operation.ready.inventory.reader_binding()?.proves_main_selection());
            let read = || {
                let files = analyzer.package_view().certified_files_in_package("package_test", None).unwrap();
                let member = analyzer.package_view().certified_contains(&file, None).unwrap();
                assert!(files.complete && member.complete);
                assert!(member.value);
                assert_eq!(files.value, vec![file.clone()]);
                files.value
            };
            let (cold, first) = capture_query_reads(analyzer, read);
            assert_eq!(first.persistence_refusals(), 0, "{:?}", first.keys());
            assert_eq!(first.execution_dependences(), 0, "{:?}", first.keys());
            let first_keys = first.publishable_keys().expect("package proof must be persistable")
                .into_iter().collect::<HashSet<_>>();
            let host = analyzer.inner.derivations().unwrap();
            let kind = super::super::route_kinds::RustPackageUnits::ID;
            let before = host.counters(kind);
            let (warm, second) = capture_query_reads(analyzer, read);
            assert_eq!(cold, warm);
            assert_eq!(second.persistence_refusals(), 0, "{:?}", second.keys());
            assert_eq!(second.execution_dependences(), 0, "{:?}", second.keys());
            assert_eq!(first_keys, second.publishable_keys().unwrap().into_iter().collect::<HashSet<_>>());
            let after = host.counters(kind);
            assert_eq!(
                (before.current_hits, before.verified_unchanged, before.recomputed),
                (after.current_hits, after.verified_unchanged, after.recomputed),
                "unchanged certified package query must replay its memo, without demanding again",
            );
            // The admission gate runs before hitting that same package memo.
            // Include a non-.rs path: it is outside the old source predicate.
            for (path, source) in [
                ("src/lib.rs", "mod hidden; pub fn f() {}\n"),
                ("Cargo.toml", "[package]\nname='changed'\nversion='0.1.0'\n"),
                ("target-source.txt", "pub fn extra_root() {}\n"),
            ] {
                let oid = git2::Oid::hash_object(git2::ObjectType::Blob, source.as_bytes()).unwrap();
                operation.ready.inventory.with_owned_temp_write(|conn| {
                    conn.execute("INSERT OR REPLACE INTO temp.selected_resolution_content_mounts(storage_language,generation,persisted_relative_path,blob_oid,publication_digest,projection_digest) VALUES('rust',1,?1,?2,zeroblob(32),zeroblob(32))", rusqlite::params![path, oid.to_string()])?;
                    Ok(())
                })?;
                assert!(analyzer.package_view().certified_files_in_package("package_test", None).is_err(), "changed input admitted: {path}");
                assert!(analyzer.package_view().certified_contains(&file, None).is_err(), "changed input admitted: {path}");
                operation.ready.inventory.with_owned_temp_write(|conn| {
                    conn.execute("DELETE FROM temp.selected_resolution_content_mounts WHERE persisted_relative_path=?1", [path])?;
                    Ok(())
                })?;
            }
            Ok(())
        }).unwrap();
    }

    #[test]
    #[hardwon("#11825: narrowed policy units could not replay Main-only route membership")]
    fn main_route_prefill_replays_cold_scoped_configuration_and_external_calls() {
        use brokk_bifrost_analysis::analyzer::{AnalyzerQueryScope, IAnalyzer, ReadLedger};
        use std::sync::Arc;
        let project = crate::inline_project::InlineTestProject::with_language(Language::Rust)
            .file(
                "Cargo.toml",
                "[package]\nname = \"route_test\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
            )
            .file("src/lib.rs", "pub fn f() {}\n")
            .build();
        let workspace = project.certified_workspace_analyzer(Default::default());
        crate::analyzer::rust::test_support::prepare_rust_workspace_for_test(&workspace);
        let analyzer =
            resolve_analyzer::<super::super::RustAnalyzer>(workspace.analyzer()).unwrap();
        let cancellation = CancellationToken::default();
        let file = brokk_bifrost_analysis::analyzer::ProjectFile::new(
            analyzer.project().root(),
            "src/lib.rs",
        );
        let _outer = AnalyzerQueryScope::new(analyzer);

        let ledger = Arc::new(ReadLedger::new());
        let _consumer = AnalyzerQueryScope::with_read_ledger(analyzer, ledger.clone());
        let snapshots = analyzer.inner.selected_workspace_snapshots();
        let languages = [SelectedResolutionLanguage::new("rust", Language::Rust)];
        let input = SelectedResolutionOperationInput::new(
            analyzer.project(),
            analyzer.inner.workspace_id(),
            snapshots.as_ref(),
            &languages,
            &[],
        );
        let SelectedResolutionOperationOpenOutcome::Ready(operation) =
            brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
                analyzer.analyzer_store().as_ref(),
            )
            .open_selected_resolution_operation(input, &cancellation)
            .unwrap()
        else {
            panic!("operation unavailable")
        };
        let keys = operation
            .rust_crate_keys_for_file(Path::new("src/lib.rs"), &cancellation)
            .unwrap();
        operation
            .with_rust_forward_crate_scope(&keys, &cancellation, |operation| {
                analyzer.operation_read_frame(operation)
            }, || {
                assert!(analyzer.file_routes(&file, None).unwrap().is_complete());
                let key = RustUnitConfigurationKey {
                    manifest_path: "Cargo.toml".into(),
                    target_kind: "lib".into(),
                    target_name: "route_test".into(),
                };
                let answer = analyzer
                    .inner
                    .derivations()
                    .unwrap()
                    .demand_in_operation::<RustUnitConfiguration>(analyzer, &*operation, &key);
                assert!(matches!(
                    answer,
                    Demanded::Available {
                        value: Handle::Retained(_),
                        ..
                    }
                ));
                assert!(matches!(super::super::external_calls::selected_absolute_root(
                        analyzer,
                        &*operation,
                        &file,
                        "std",
                        brokk_bifrost_core::analyzer::resolution_facts::ResolutionNamespace::Type,
                        Some(&cancellation)
                    ), Some(brokk_bifrost_store::analyzer::store::resolution_operation::rust_crate_rows::RustAbsoluteRoot::Standard(path)) if path == ["std"]));
                Ok(())
            })
            .unwrap();
        let reads = ledger
            .publishable_keys()
            .expect("cold narrowed consumer must publish reusable reads");
        assert!(
            reads
                .iter()
                .any(|read| format!("{read:?}").contains("rust_unit_configuration")),
            "configuration read absent: {reads:?}"
        );
    }

    #[test]
    #[hardwon("#11825: an existing Main route memo replayed under changed source or configuration")]
    fn route_content_oid_comparison_rejects_replacements_and_allows_identical_stage() {
        use brokk_bifrost_analysis::analyzer::AnalyzerQueryScope;
        let project = crate::inline_project::InlineTestProject::with_language(Language::Rust)
            .file(
                "Cargo.toml",
                "[package]\nname = \"route_test\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
            )
            .file("src/lib.rs", "pub fn f() {}\n")
            .build();
        let workspace = project.certified_workspace_analyzer(Default::default());
        crate::analyzer::rust::test_support::prepare_rust_workspace_for_test(&workspace);
        let analyzer =
            resolve_analyzer::<super::super::RustAnalyzer>(workspace.analyzer()).unwrap();
        let cancellation = CancellationToken::default();
        let file = brokk_bifrost_analysis::analyzer::ProjectFile::new(
            analyzer.project().root(),
            "src/lib.rs",
        );
        let _outer = AnalyzerQueryScope::new(analyzer);
        analyzer
            .file_routes(&file, Some(&|| !cancellation.is_cancelled()))
            .unwrap();
        let snapshots = analyzer.inner.selected_workspace_snapshots();
        let languages = [SelectedResolutionLanguage::new("rust", Language::Rust)];
        let input = SelectedResolutionOperationInput::new(
            analyzer.project(),
            analyzer.inner.workspace_id(),
            snapshots.as_ref(),
            &languages,
            &[],
        );
        let SelectedResolutionOperationOpenOutcome::Ready(operation) =
            brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
                analyzer.analyzer_store().as_ref(),
            )
            .open_selected_resolution_operation(input, &cancellation)
            .unwrap()
        else {
            panic!("operation unavailable")
        };
        let inventory = &*operation.ready.inventory;
        assert!(analyzer.route_replay_content(inventory).is_ok());
        let stage_before = inventory.staged_read_epoch();
        inventory.with_owned_temp_transaction(|conn| {
            conn.execute("INSERT INTO temp.selected_resolution_stage_producers(host_ordinal,bridge_identity,content_digest) SELECT mount_ordinal,zeroblob(32),zeroblob(32) FROM temp.selected_resolution_mounts WHERE persisted_relative_path='src/lib.rs'", [])?;
            Ok(brokk_bifrost_store::analyzer::store::resolution_selection::SelectedResolutionTempTransaction::Commit(()))
        }).unwrap();
        assert_eq!(
            inventory.staged_read_epoch(),
            stage_before,
            "producer-only metadata does not publish fact content"
        );
        let replay = analyzer.route_replay_content(inventory);
        assert!(
            replay.is_ok(),
            "same-content producer metadata must admit: {replay:?}"
        );
        let recorded = replay.unwrap();
        inventory.with_owned_temp_transaction(|conn| {
            conn.execute("DELETE FROM temp.selected_resolution_stage_producers", [])?;
            Ok(brokk_bifrost_store::analyzer::store::resolution_selection::SelectedResolutionTempTransaction::Commit(()))
        }).unwrap();
        assert_eq!(inventory.staged_read_epoch(), stage_before);
        assert!(
            inventory
                .selected_content_comparisons(
                    &[],
                    brokk_bifrost_rust::cargo_routes::is_rust_source_path
                )
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            analyzer.route_replay_content(inventory).unwrap(),
            recorded,
            "a disappearing producer must not erase its recorded comparison path"
        );
        let mut absent = recorded[0].clone();
        absent.path = Some("src/not-in-main.rs".into());
        let absent_rows = inventory
            .selected_content_comparisons(
                &[absent],
                brokk_bifrost_rust::cargo_routes::is_rust_source_path,
            )
            .unwrap();
        assert!(
            absent_rows
                .iter()
                .any(|row| row.main_oid.is_none() && !row.unchanged()),
            "a recorded path absent from current rows must still re-read Main: {absent_rows:?}"
        );
        let mut unknown = recorded[0].clone();
        unknown.selected_oid = None;
        let unknown_rows = inventory
            .selected_content_comparisons(
                &[unknown],
                brokk_bifrost_rust::cargo_routes::is_rust_source_path,
            )
            .unwrap();
        assert!(
            unknown_rows.iter().any(|row| !row.unchanged()),
            "recorded unknown OIDs fail closed: {unknown_rows:?}"
        );

        // An extension-style freeze overlays every selected file with its Main OID.
        inventory.with_owned_temp_write(|conn| {
            conn.execute("INSERT INTO temp.selected_resolution_content_mounts(storage_language,generation,persisted_relative_path,blob_oid,publication_digest,projection_digest) SELECT lang,generation,rel_path,blob_oid,zeroblob(32),zeroblob(32) FROM main.workspace_file_versions WHERE workspace_id=?1 AND lang='rust' AND (input_kind='source' OR file_present=1) AND valid_until IS NULL", [analyzer.inner.workspace_id().as_str()])?;

            Ok(())
        }).unwrap();
        assert!(analyzer.route_replay_content(inventory).is_ok());
        assert!(inventory.proves_configuration_only_selection().unwrap());
        assert!(
            matches!(super::super::external_calls::selected_absolute_root(
                analyzer,
                &*operation,
                &file,
                "std",
                brokk_bifrost_core::analyzer::resolution_facts::ResolutionNamespace::Type,
                Some(&cancellation)
            ), Some(brokk_bifrost_store::analyzer::store::resolution_operation::rust_crate_rows::RustAbsoluteRoot::Standard(path)) if path == ["std"])
        );
        // A non-Rust overlay does not change the Main route answer.
        inventory.with_owned_temp_write(|conn| {
            conn.execute("INSERT INTO temp.selected_resolution_overlay_masks(storage_language,persisted_relative_path,intent) VALUES('rust','README.md','removal')", [])?;
            Ok(())
        }).unwrap();
        assert!(
            matches!(super::super::external_calls::selected_absolute_root(
                analyzer,
                &*operation,
                &file,
                "std",
                brokk_bifrost_core::analyzer::resolution_facts::ResolutionNamespace::Type,
                Some(&cancellation)
            ), Some(brokk_bifrost_store::analyzer::store::resolution_operation::rust_crate_rows::RustAbsoluteRoot::Standard(path)) if path == ["std"])
        );
        for (path, source, expected) in [
            (
                "Cargo.toml",
                "[package]\nname='route_test'\nversion='0.1.0'\nedition='2015'\n",
                UnavailableCause::ConfigurationOverlaid,
            ),
            (
                "src/lib.rs",
                "mod newly_added; pub fn f() {}\n",
                UnavailableCause::RustMembershipOverlaid,
            ),
            (
                "src/added.rs",
                "pub fn added() {}\n",
                UnavailableCause::RustMembershipOverlaid,
            ),
        ] {
            let oid = git2::Oid::hash_object(git2::ObjectType::Blob, source.as_bytes()).unwrap();
            inventory.with_owned_temp_write(|conn| {
                conn.execute("UPDATE temp.selected_resolution_content_mounts SET blob_oid=?2 WHERE persisted_relative_path=?1", rusqlite::params![path, oid.to_string()])?;
                conn.execute("INSERT OR IGNORE INTO temp.selected_resolution_content_mounts(storage_language,generation,persisted_relative_path,blob_oid,publication_digest,projection_digest) VALUES('rust',1,?1,?2,zeroblob(32),zeroblob(32))", rusqlite::params![path,oid.to_string()])?;
                Ok(())
            }).unwrap();
            let hits_before = analyzer.walk_caches.route_memo_hits();
            assert_eq!(analyzer.route_replay_content(inventory), Err(expected));
            assert!(
                super::super::external_calls::selected_absolute_root(
                    analyzer,
                    &*operation,
                    &file,
                    "std",
                    brokk_bifrost_core::analyzer::resolution_facts::ResolutionNamespace::Type,
                    Some(&cancellation)
                )
                .is_none()
            );
            assert_eq!(
                analyzer.walk_caches.route_memo_hits(),
                hits_before,
                "changed content must not replay the existing Main memo"
            );
            inventory.with_owned_temp_write(|conn| {
                conn.execute("DELETE FROM temp.selected_resolution_content_mounts WHERE persisted_relative_path=?1", [path])?;
                Ok(())
            }).unwrap();
        }
        // A replacement mask without a source OID cannot certify membership.
        inventory.with_owned_temp_write(|conn| {
            conn.execute("INSERT INTO temp.selected_resolution_overlay_masks(storage_language,persisted_relative_path,intent) VALUES('rust','src/lib.rs','replacement')", [])?;
            Ok(())
        }).unwrap();
        assert_eq!(
            analyzer.route_replay_content(inventory),
            Err(UnavailableCause::RustMembershipOverlaid)
        );
    }

    thread_local! { static REPLAY_CONFIGURATION_OVERLAY: std::cell::Cell<bool> = const { std::cell::Cell::new(false) }; }

    fn scoped_replay_opener(
        analyzer: &dyn brokk_bifrost_analysis::analyzer::IAnalyzer,
        snapshots: &brokk_bifrost_store::analyzer::store::WorkspaceSnapshots,
        visit: &mut dyn FnMut(
            &dyn brokk_bifrost_analysis::analyzer::inventory::SelectedMountInventory,
        ),
    ) -> Result<(), UnavailableCause> {
        let analyzer =
            resolve_analyzer::<super::super::RustAnalyzer>(analyzer).expect("Rust replay analyzer");
        let cancellation = CancellationToken::default();
        let languages = [SelectedResolutionLanguage::new("rust", Language::Rust)];
        let input = SelectedResolutionOperationInput::new(
            analyzer.inner.project(),
            analyzer.inner.workspace_id(),
            snapshots,
            &languages,
            &[],
        );
        let failed = |error: brokk_bifrost_store::analyzer::store::StoreError| {
            UnavailableCause::Failed(error.to_string().into())
        };
        let SelectedResolutionOperationOpenOutcome::Ready(operation) =
            brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
                analyzer.analyzer_store().as_ref(),
            )
            .open_selected_resolution_operation(input, &cancellation)
            .map_err(failed)?
        else {
            return Err(UnavailableCause::ValidationFailed);
        };
        let keys = operation
            .rust_crate_keys_for_file(Path::new("src/lib.rs"), &cancellation)
            .map_err(failed)?;
        // Stamps the route recipe and visits the inventory. It asks no route
        // question, so it deliberately enters no read frame.
        operation.with_rust_forward_crate_scope(&keys, &cancellation, |_| Ok(()), || {
            let inventory = &*operation.ready.inventory;
            if REPLAY_CONFIGURATION_OVERLAY.get() {
                inventory.with_owned_temp_write(|conn| {
                    conn.execute("INSERT INTO temp.selected_resolution_overlay_masks(storage_language,persisted_relative_path,intent) VALUES('rust','Cargo.toml','removal')", [])?;
                    Ok(())
                })?;
            }
            inventory.stamp_declared_rust_route_recipe();
            visit(inventory);
            Ok(())
        }).map_err(failed)
    }

    #[test]
    #[hardwon("#13102: an equal reader binding skipped live configuration File verification")]
    fn configuration_current_hits_recheck_live_files_in_one_binding() {
        use brokk_bifrost_analysis::analyzer::AnalyzerQueryScope;
        use brokk_bifrost_core::analyzer::project_reads::measure_project_io;
        let config = "[build]\nrustflags = [\"--cfg\", \"configuration_test\"]\n";
        let project = crate::inline_project::InlineTestProject::with_language(Language::Rust)
            .file(
                "Cargo.toml",
                "[package]\nname = \"config_test\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
            )
            .file("src/lib.rs", "pub fn f() {}")
            .file(".cargo/config.toml", config)
            .build();
        let workspace = project.certified_workspace_analyzer(Default::default());
        crate::analyzer::rust::test_support::prepare_rust_workspace_for_test(&workspace);
        let analyzer =
            resolve_analyzer::<super::super::RustAnalyzer>(workspace.analyzer()).unwrap();
        let _scope = AnalyzerQueryScope::new(analyzer);
        let cancellation = CancellationToken::default();
        let snapshots = analyzer.inner.selected_workspace_snapshots();
        let languages = [SelectedResolutionLanguage::new("rust", Language::Rust)];
        let input = SelectedResolutionOperationInput::new(
            analyzer.project(),
            analyzer.inner.workspace_id(),
            snapshots.as_ref(),
            &languages,
            &[],
        );
        let SelectedResolutionOperationOpenOutcome::Ready(operation) =
            brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
                analyzer.analyzer_store().as_ref(),
            )
            .open_selected_resolution_operation(input, &cancellation)
            .unwrap()
        else {
            panic!("operation unavailable")
        };
        let keys = operation
            .rust_crate_keys_for_file(Path::new("src/lib.rs"), &cancellation)
            .unwrap();
        assert!(!keys.is_empty());
        let host = AnalyzerDerivations::without_declared_recipes(
            &RetentionBudget::for_test_capacity(1_000_000),
        );
        operation.with_rust_forward_crate_scope(&keys, &cancellation, |_| Ok(()), || {
            let inventory = &*operation.ready.inventory;
            let _lease = inventory.derivation_read()?;
            assert!(_lease.is_some());
            let binding = inventory.reader_binding()?;
            let key = RustUnitConfigurationKey {
                manifest_path: "Cargo.toml".into(),
                target_kind: "lib".into(),
                target_name: "config_test".into(),
            };
            let demand = || host.demand_in_operation::<RustUnitConfiguration>(analyzer, &*operation, &key);
            assert!(matches!(demand(), Demanded::Available { value: Handle::Retained(_), .. }));
            let before = host.counters(RustUnitConfiguration::ID);
            let snapshot = derivation_host::selected_rust_snapshot(inventory).unwrap();
            let inputs = inventory.rust_configuration_inputs(&snapshot)?;
            assert!(inputs.iter().any(|(path, _, _)| path == ".cargo/config.toml"));
            let expected_bytes: usize = inputs.iter().map(|(_, _, bytes)| bytes.len()).sum();
            let (answer, io) = measure_project_io(demand);
            assert!(matches!(answer, Demanded::Available { value: Handle::Retained(_), .. }));
            let warm = host.counters(RustUnitConfiguration::ID);
            assert_eq!(warm.current_hits, before.current_hits + 1);
            assert_eq!(warm.recomputed, before.recomputed);
            assert_eq!(io.source_reads, inputs.len(), "{io:?}; inputs={inputs:?}");
            std::fs::write(analyzer.project().root().join(".cargo/config.toml"), config).unwrap();
            assert_eq!(inventory.reader_binding()?, binding);
            let (answer, equal_io) = measure_project_io(demand);
            assert!(matches!(answer, Demanded::Available { value: Handle::Retained(_), .. }));
            let equal = host.counters(RustUnitConfiguration::ID);
            assert_eq!(equal.current_hits, warm.current_hits + 1);
            assert_eq!(equal.recomputed, warm.recomputed);
            assert_eq!(equal_io.source_reads, inputs.len(), "{equal_io:?}; inputs={inputs:?}");
            println!("config_test: verified_hits=2, inputs_per_hit={}, bytes_per_hit={expected_bytes}, live_file_checks={}, verified_input_bytes={}", inputs.len(), io.source_reads + equal_io.source_reads, 2 * expected_bytes);

            // A disk-only change moves neither selected SQL nor the read lease.
            std::fs::write(analyzer.project().root().join(".cargo/config.toml"), "[build]\nrustflags = [\"--cfg\", \"changed_configuration\"]\n").unwrap();
            assert_eq!(inventory.reader_binding()?, binding);
            let (answer, changed_io) = measure_project_io(demand);
            assert!(matches!(answer, Demanded::Available { .. }));
            assert!(changed_io.source_reads > 0);
            let changed = host.counters(RustUnitConfiguration::ID);
            assert_eq!(changed.current_hits, equal.current_hits);
            assert_eq!(changed.recomputed, equal.recomputed + 1);
            assert_eq!(inventory.reader_binding()?, binding);
            // Recompute still reads the pinned SQL snapshot. Its output may be
            // identical, but it cannot mint a current proof for stale file OIDs.
            assert!(matches!(demand(), Demanded::Available { .. }));
            assert_eq!(host.counters(RustUnitConfiguration::ID).recomputed, changed.recomputed + 1);
            Ok(())
        }).unwrap();
    }

    #[test]
    #[hardwon("#14438: selected dependency evidence changes must invalidate warm configuration")]
    // This test inspects the temporary store to simulate a missing publication.
    #[allow(clippy::disallowed_methods)]
    fn configuration_reuses_only_unchanged_dependency_evidence() {
        configuration_dependency_evidence_case(false);
    }

    #[test]
    #[hardwon("#14438: stored Windows paths must not hide included configuration overlays")]
    fn configuration_refuses_backslash_evidence_overlay() {
        configuration_dependency_evidence_case(true);
    }

    // The fixture inspects and mutates its temporary store to model persisted evidence.
    #[allow(clippy::disallowed_methods)]
    fn configuration_dependency_evidence_case(backslash_evidence: bool) {
        use brokk_bifrost_analysis::analyzer::AnalyzerQueryScope;
        use brokk_bifrost_core::analyzer::model::ProjectFile;
        use std::collections::BTreeSet;
        let manifest = "[package]\nname='config_test'\nversion='0.1.0'\nedition='2021'\n";
        let project = crate::inline_project::InlineTestProject::with_language(Language::Rust)
            .file("Cargo.toml", manifest)
            .file("src/lib.rs", "pub fn f() {}")
            .file(".cargo/config.toml", "include='overrides.toml'\n")
            .file(
                ".cargo/overrides.toml",
                "[build]\nrustflags=['--cfg','included_flag']\n",
            )
            .build();
        let mut workspace = project.certified_workspace_analyzer(Default::default());
        crate::analyzer::rust::test_support::prepare_rust_workspace_for_test(&workspace);
        let host = AnalyzerDerivations::without_declared_recipes(
            &RetentionBudget::for_test_capacity(1_000_000),
        );
        let demand = |workspace: &crate::analyzer::workspace::WorkspaceAnalyzer,
                      previous: Option<
            brokk_bifrost_analysis::analyzer::semantic::ids::StableDigest,
        >| {
            let analyzer =
                resolve_analyzer::<super::super::RustAnalyzer>(workspace.analyzer()).unwrap();
            let _scope = AnalyzerQueryScope::new(analyzer);
            let cancellation = CancellationToken::default();
            let snapshots = analyzer.inner.selected_workspace_snapshots();
            let languages = [SelectedResolutionLanguage::new("rust", Language::Rust)];
            let input = SelectedResolutionOperationInput::new(
                analyzer.project(),
                analyzer.inner.workspace_id(),
                snapshots.as_ref(),
                &languages,
                &[],
            );
            let SelectedResolutionOperationOpenOutcome::Ready(operation) =
                brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
                    analyzer.analyzer_store().as_ref(),
                )
                .open_selected_resolution_operation(input, &cancellation)
                .unwrap()
            else {
                panic!("operation unavailable")
            };
            let inventory = &*operation.ready.inventory;
            let bound = brokk_bifrost_analysis::analyzer::inventory::SelectedMountInventory::selected_dependency_evidence_digest(inventory, Language::Rust).unwrap();
            let published = analyzer.analyzer_store().selected_dependency_evidence_digest(
                snapshots.as_ref(), Language::Rust,
                &brokk_bifrost_analysis::analyzer::workspace_authority::QueryEvidenceReadRecorder,
            ).unwrap();
            if previous.is_none() {
                let empty = analyzer.analyzer_store().dependency_file_evidence(
                    snapshots.as_ref(), Language::Rust,
                    &brokk_bifrost_analysis::analyzer::workspace_authority::QueryEvidenceReadRecorder,
                ).unwrap();
                assert!(
                    empty.rows.iter().any(|row| row
                        .conditions
                        .iter()
                        .any(|condition| condition.kind == "rust.toolchain_evidence"
                            && condition.value == "no_toolchain_file")),
                    "the dependency-free crate still publishes toolchain evidence: {empty:?}"
                );
            }
            assert!(bound.is_some());
            assert_eq!(bound, published);
            assert_eq!(brokk_bifrost_analysis::analyzer::inventory::SelectedMountInventory::selected_dependency_evidence_digest(inventory, Language::Go).unwrap(), None);
            let keys = operation
                .rust_crate_keys_for_file(Path::new("src/lib.rs"), &cancellation)
                .unwrap();
            operation
                .with_rust_forward_crate_scope(
                    &keys,
                    &cancellation,
                    |_| Ok(()),
                    || {
                        let _lease = operation.ready.inventory.derivation_read()?;
                        use brokk_bifrost_analysis::analyzer::i_analyzer::QueryReadReceipt;
                        use brokk_bifrost_analysis::analyzer::read_ledger::{FactSubject, LookupKind, LookupQuestion, ReadKey, WorkspaceFactFamily};
                        let recorded = previous.unwrap_or(bound.unwrap());
                        let (_, receipt) = QueryReadReceipt::capture_deferred(analyzer, || {
                            analyzer.record_read(ReadKey::lookup(
                                LookupKind::WorkspaceFact,
                                LookupQuestion::WorkspaceFact { family: WorkspaceFactFamily::SelectedDependencyEvidence, language: Language::Rust, subject: FactSubject::Whole },
                                recorded,
                            ));
                        });
                        assert_eq!(host.verify_receipt_in_operation(analyzer, &*operation, &receipt), previous.is_none(), "selected evidence receipt must verify only the current digest");
                        let key = RustUnitConfigurationKey {
                            manifest_path: "Cargo.toml".into(),
                            target_kind: "lib".into(),
                            target_name: "config_test".into(),
                        };
                        assert!(matches!(
                            host.demand_in_operation::<RustUnitConfiguration>(
                                analyzer,
                                &*operation,
                                &key
                            ),
                            Demanded::Available { .. }
                        ));
                        let before = host.counters(RustUnitConfiguration::ID);
                        let (answer, counts) = brokk_bifrost_analysis::analyzer::derivation_host::measure_base_verification_unattributed(|| host.demand_in_operation::<RustUnitConfiguration>(analyzer, &*operation, &key));
                        assert!(matches!(answer, Demanded::Available { .. }));
                        assert!(!counts.is_empty(), "verification capture must run");
                        println!("base verification unattributed counts: {counts:?}");
                        assert!(counts.iter().all(|count| *count == 0), "verification capture counts: {counts:?}");
                        let after = host.counters(RustUnitConfiguration::ID);
                        assert_eq!(after.current_hits, before.current_hits + 1);
                        if previous.is_none() {
                            let snapshot = snapshots.get("rust").unwrap();
                            let changed = git2::Oid::hash_object(git2::ObjectType::Blob, b"[build]\nrustflags=['--cfg','changed_include']\n").unwrap();
                            inventory.with_owned_temp_write(|conn| {
                                conn.execute("INSERT INTO temp.selected_resolution_content_mounts(storage_language,generation,persisted_relative_path,blob_oid,publication_digest,projection_digest) VALUES('rust',?1,'.cargo/overrides.toml',?2,zeroblob(32),zeroblob(32))", rusqlite::params![snapshot.generation.get(), changed.to_string()])?;
                                Ok(())
                            })?;
                            assert_eq!(brokk_bifrost_analysis::analyzer::inventory::SelectedMountInventory::selected_dependency_evidence_digest(inventory, Language::Rust)?, None, "included configuration overlay must refuse the published digest");
                            let before_overlay = host.counters(RustUnitConfiguration::ID);
                            let _answer = host.demand_in_operation::<RustUnitConfiguration>(analyzer, &*operation, &key);
                            assert_eq!(host.counters(RustUnitConfiguration::ID).current_hits, before_overlay.current_hits, "included configuration overlay must not hit");
                        }
                        Ok(())
                    },
                )
                .unwrap();
            bound.unwrap()
        };
        let original = demand(&workspace, None);
        if backslash_evidence {
            use brokk_bifrost_analysis::analyzer::i_analyzer::QueryReadReceipt;
            use brokk_bifrost_analysis::analyzer::read_ledger::{
                FactSubject, LookupKind, LookupQuestion, ReadKey, WorkspaceFactFamily,
            };
            let analyzer =
                resolve_analyzer::<super::super::RustAnalyzer>(workspace.analyzer()).unwrap();
            let _scope = AnalyzerQueryScope::new(analyzer);
            let (_, receipt) = QueryReadReceipt::capture_deferred(analyzer, || {
                analyzer.record_read(ReadKey::lookup(
                    LookupKind::WorkspaceFact,
                    LookupQuestion::WorkspaceFact {
                        family: WorkspaceFactFamily::SelectedDependencyEvidence,
                        language: Language::Rust,
                        subject: FactSubject::Whole,
                    },
                    original,
                ));
            });
            let cancellation = CancellationToken::default();
            assert!(
                brokk_bifrost_analysis::analyzer::derivation_host::verify_query_receipt_for_test(
                    Some(&workspace),
                    analyzer,
                    &receipt,
                    &cancellation
                ),
                "unframed evidence receipt must still verify"
            );
            let concrete = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
                analyzer.analyzer_store().as_ref(),
            );
            let reader = concrete.read_conn().unwrap();
            let db_path: String = reader
                .query_row(
                    "SELECT file FROM pragma_database_list WHERE name='main'",
                    [],
                    |row| row.get(0),
                )
                .unwrap();
            drop(reader);
            let writer = rusqlite::Connection::open(db_path).unwrap();
            let snapshots = analyzer.inner.selected_workspace_snapshots();
            let snapshot = snapshots.get("rust").unwrap();
            let update = |old_path: &str, new_path: &str| {
                writer.execute("UPDATE dependency_file_evidence SET id=?1, build_file=?2, conditions=json_set(conditions,'$.path',?2) WHERE id=?3 AND set_id IN (SELECT set_id FROM dependency_evidence_sets WHERE workspace_id=?4 AND lang='rust' AND generation=?5 AND input_digest LIKE 'bifrost.acquired-cargo-config.v2:%')", rusqlite::params![format!("local/{new_path}"), new_path, format!("local/{old_path}"), snapshot.workspace_id.as_str(), snapshot.generation.get()]).unwrap()
            };
            assert_eq!(update(".cargo/overrides.toml", r".cargo\overrides.toml"), 1);
            let languages = [SelectedResolutionLanguage::new("rust", Language::Rust)];
            let input = SelectedResolutionOperationInput::new(
                analyzer.project(),
                analyzer.inner.workspace_id(),
                snapshots.as_ref(),
                &languages,
                &[],
            );
            let SelectedResolutionOperationOpenOutcome::Ready(operation) = concrete
                .open_selected_resolution_operation(input, &cancellation)
                .unwrap()
            else {
                panic!("operation unavailable")
            };
            let keys = operation
                .rust_crate_keys_for_file(Path::new("src/lib.rs"), &cancellation)
                .unwrap();
            operation.with_rust_forward_crate_scope(&keys, &cancellation, |_| Ok(()), || {
                let inventory = &*operation.ready.inventory;
                let _lease = inventory.derivation_read()?;
                let changed = git2::Oid::hash_object(git2::ObjectType::Blob, b"[build]\nrustflags=['--cfg','changed_include']\n").unwrap();
                inventory.with_owned_temp_write(|conn| {
                    conn.execute("INSERT INTO temp.selected_resolution_content_mounts(storage_language,generation,persisted_relative_path,blob_oid,publication_digest,projection_digest) VALUES('rust',?1,'.cargo/overrides.toml',?2,zeroblob(32),zeroblob(32))", rusqlite::params![snapshot.generation.get(), changed.to_string()])?;
                    Ok(())
                })?;
                assert!(!brokk_bifrost_analysis::analyzer::derivation_host::verify_query_receipt_for_test(
                    Some(&workspace), analyzer, &receipt, &cancellation
                ), "standalone replay must refuse mounted operation content");
                assert_eq!(brokk_bifrost_analysis::analyzer::inventory::SelectedMountInventory::selected_dependency_evidence_digest(inventory, Language::Rust)?, None, "backslash evidence must not hide a slash-form overlay");
                let before = host.counters(RustUnitConfiguration::ID);
                let key = RustUnitConfigurationKey { manifest_path: "Cargo.toml".into(), target_kind: "lib".into(), target_name: "config_test".into() };
                let _answer = host.demand_in_operation::<RustUnitConfiguration>(analyzer, &*operation, &key);
                assert_eq!(host.counters(RustUnitConfiguration::ID).current_hits, before.current_hits, "backslash evidence must not permit a warm hit");
                Ok(())
            }).unwrap();
            drop(operation);
            assert_eq!(update(r".cargo\overrides.toml", ".cargo/overrides.toml"), 1);
        }
        // Removing the selected publication simulates an unavailable witness;
        // unlike a published empty set, it must not certify a warm answer.
        {
            let analyzer =
                resolve_analyzer::<super::super::RustAnalyzer>(workspace.analyzer()).unwrap();
            let concrete = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
                analyzer.analyzer_store().as_ref(),
            );
            let reader = concrete.read_conn().unwrap();
            let db_path: String = reader
                .query_row(
                    "SELECT file FROM pragma_database_list WHERE name='main'",
                    [],
                    |row| row.get(0),
                )
                .unwrap();
            drop(reader);
            let writer = rusqlite::Connection::open(db_path).unwrap();
            let snapshots = analyzer.inner.selected_workspace_snapshots();
            let snapshot = snapshots.get("rust").unwrap();
            let generation = snapshot.generation.get();
            let params = rusqlite::params![
                snapshot.workspace_id.as_str(),
                snapshot.lang,
                generation,
                snapshot.revision
            ];
            let set_id: i64 = writer.query_row("SELECT set_id FROM dependency_evidence_selections WHERE workspace_id=?1 AND lang=?2 AND generation=?3 AND revision=?4", params, |row| row.get(0)).unwrap();
            assert_eq!(writer.execute("DELETE FROM dependency_evidence_selections WHERE workspace_id=?1 AND lang=?2 AND generation=?3 AND revision=?4", params).unwrap(), 1);
            let cancellation = CancellationToken::default();
            let languages = [SelectedResolutionLanguage::new("rust", Language::Rust)];
            let input = SelectedResolutionOperationInput::new(
                analyzer.project(),
                analyzer.inner.workspace_id(),
                snapshots.as_ref(),
                &languages,
                &[],
            );
            let SelectedResolutionOperationOpenOutcome::Ready(operation) = concrete
                .open_selected_resolution_operation(input, &cancellation)
                .unwrap()
            else {
                panic!("operation unavailable")
            };
            let keys = operation
                .rust_crate_keys_for_file(Path::new("src/lib.rs"), &cancellation)
                .unwrap();
            let before_missing = host.counters(RustUnitConfiguration::ID);
            let _scope = AnalyzerQueryScope::new(analyzer);
            operation.with_rust_forward_crate_scope(&keys, &cancellation, |_| Ok(()), || {
                let _lease = operation.ready.inventory.derivation_read()?;
                assert_eq!(brokk_bifrost_analysis::analyzer::inventory::SelectedMountInventory::selected_dependency_evidence_digest(&*operation.ready.inventory, Language::Rust)?, None);
                use brokk_bifrost_analysis::analyzer::i_analyzer::QueryReadReceipt;
                use brokk_bifrost_analysis::analyzer::read_ledger::{FactSubject, LookupKind, LookupQuestion, ReadKey, WorkspaceFactFamily};
                let (_, receipt) = QueryReadReceipt::capture_deferred(analyzer, || {
                    analyzer.record_read(ReadKey::lookup(LookupKind::WorkspaceFact, LookupQuestion::WorkspaceFact { family: WorkspaceFactFamily::SelectedDependencyEvidence, language: Language::Rust, subject: FactSubject::Whole }, original));
                });
                assert!(!host.verify_receipt_in_operation(analyzer, &*operation, &receipt), "missing evidence must not verify the old receipt");
                let key = RustUnitConfigurationKey { manifest_path: "Cargo.toml".into(), target_kind: "lib".into(), target_name: "config_test".into() };
                let answer = host.demand_in_operation::<RustUnitConfiguration>(analyzer, &*operation, &key);
                // The intentionally deleted publication also contained owner-root
                // evidence, so fresh evaluation is unavailable in this fixture.
                assert!(matches!(answer, Demanded::Unavailable(UnavailableCause::Failed(_))));
                Ok(())
            }).unwrap();
            let after_missing = host.counters(RustUnitConfiguration::ID);
            assert_eq!(after_missing.current_hits, before_missing.current_hits);
            drop(operation);
            writer.execute("INSERT INTO dependency_evidence_selections(workspace_id,lang,generation,revision,set_id) VALUES(?1,?2,?3,?4,?5)", rusqlite::params![snapshot.workspace_id.as_str(), snapshot.lang, snapshot.generation.get(), snapshot.revision, set_id]).unwrap();
        }
        let before = host.counters(RustUnitConfiguration::ID);
        let file = ProjectFile::new(project.root().to_path_buf(), "Cargo.toml");
        file.write(format!("{manifest}\n[dependencies]\nnew_dep = '1'\n"))
            .unwrap();
        workspace = workspace.update(&BTreeSet::from([file]));
        crate::analyzer::rust::test_support::prepare_rust_workspace_for_test(&workspace);
        let changed = demand(&workspace, Some(original));
        assert_ne!(
            changed, original,
            "manifest edit must change selected dependency evidence"
        );
        let after = host.counters(RustUnitConfiguration::ID);
        assert_eq!(after.recomputed, before.recomputed + 1);
    }

    #[test]
    #[hardwon("#14438: a request project clone reads the selected dependency publication")]
    fn cloned_project_configuration_bytes_keep_selected_evidence_and_receipt() {
        use brokk_bifrost_analysis::analyzer::AnalyzerQueryScope;
        use brokk_bifrost_analysis::analyzer::i_analyzer::QueryReadReceipt;
        use brokk_bifrost_analysis::analyzer::read_ledger::{
            FactSubject, LookupKind, LookupQuestion, ReadKey, WorkspaceFactFamily,
        };
        use brokk_bifrost_core::analyzer::model::ProjectFile;
        let project = crate::inline_project::InlineTestProject::with_language(Language::Rust)
            .file(
                "Cargo.toml",
                "[package]\nname='config_test'\nversion='0.1.0'\nedition='2021'\n",
            )
            .file("src/lib.rs", "pub fn f() {}")
            .build();
        let workspace = project.certified_workspace_analyzer(Default::default());
        crate::analyzer::rust::test_support::prepare_rust_workspace_for_test(&workspace);
        let rust = resolve_analyzer::<super::super::RustAnalyzer>(workspace.analyzer()).unwrap();
        let (original_evidence, original_digest, original_snapshots) = {
            let _scope = AnalyzerQueryScope::new(rust);
            let snapshots = rust.inner.selected_workspace_snapshots();
            let evidence = rust.dependency_file_evidence().unwrap();
            let digest = rust.analyzer_store().selected_dependency_evidence_digest(
                &snapshots, Language::Rust,
                &brokk_bifrost_analysis::analyzer::workspace_authority::QueryEvidenceReadRecorder,
            ).unwrap();
            assert!(digest.is_some());
            (evidence, digest, snapshots)
        };
        let cloned = workspace
            .pin_current_view(&CancellationToken::new())
            .unwrap();
        let manifest = ProjectFile::new(project.root().to_path_buf(), "Cargo.toml");
        manifest.write("[package]\nname='changed'\nversion='0.1.0'\nedition='2021'\n[dependencies]\nnew_dep='1'\n").unwrap();
        let raw = project.project_dyn();
        raw.invalidate_cached_file_listing();
        assert!(raw.read_source(&manifest).unwrap().contains("new_dep"));
        let rust =
            resolve_analyzer::<super::super::RustAnalyzer>(cloned.analyzer().analyzer()).unwrap();
        let _scope = AnalyzerQueryScope::new(rust);
        let snapshots = rust.inner.selected_workspace_snapshots();
        assert_eq!(snapshots.as_ref(), original_snapshots.as_ref());
        assert_eq!(rust.dependency_file_evidence().unwrap(), original_evidence);
        assert_eq!(rust.analyzer_store().selected_dependency_evidence_digest(
            &snapshots, Language::Rust,
            &brokk_bifrost_analysis::analyzer::workspace_authority::QueryEvidenceReadRecorder,
        ).unwrap(), original_digest);
        let (_, receipt) = QueryReadReceipt::capture_deferred(rust, || {
            rust.record_read(ReadKey::lookup(
                LookupKind::WorkspaceFact,
                LookupQuestion::WorkspaceFact {
                    family: WorkspaceFactFamily::SelectedDependencyEvidence,
                    language: Language::Rust,
                    subject: FactSubject::Whole,
                },
                original_digest.unwrap(),
            ));
        });
        let cancellation = CancellationToken::default();
        assert!(
            brokk_bifrost_analysis::analyzer::derivation_host::verify_query_receipt_for_test(
                Some(cloned.analyzer()),
                rust,
                &receipt,
                &cancellation,
            ),
            "the evidence-only warm receipt must verify against the selected publication"
        );

        let host = AnalyzerDerivations::without_declared_recipes(
            &RetentionBudget::for_test_capacity(1_000_000),
        );
        let languages = [SelectedResolutionLanguage::new("rust", Language::Rust)];
        let input = SelectedResolutionOperationInput::new(
            rust.project(),
            rust.inner.workspace_id(),
            snapshots.as_ref(),
            &languages,
            &[],
        );
        let SelectedResolutionOperationOpenOutcome::Ready(operation) =
            brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
                rust.analyzer_store().as_ref(),
            )
            .open_selected_resolution_operation(input, &cancellation)
            .unwrap()
        else {
            panic!("operation unavailable")
        };
        let keys = operation
            .rust_crate_keys_for_file(Path::new("src/lib.rs"), &cancellation)
            .unwrap();
        operation
            .with_rust_forward_crate_scope(
                &keys,
                &cancellation,
                |_| Ok(()),
                || {
                    let _lease = operation.ready.inventory.derivation_read()?;
                    let key = RustUnitConfigurationKey {
                        manifest_path: "Cargo.toml".into(),
                        target_kind: "lib".into(),
                        target_name: "config_test".into(),
                    };
                    let Demanded::Available {
                        identity: fresh, ..
                    } = host.demand_in_operation::<RustUnitConfiguration>(rust, &*operation, &key)
                    else {
                        panic!("fresh configuration unavailable")
                    };
                    let before = host.counters(RustUnitConfiguration::ID);
                    let Demanded::Available { identity: warm, .. } =
                        host.demand_in_operation::<RustUnitConfiguration>(rust, &*operation, &key)
                    else {
                        panic!("warm configuration unavailable")
                    };
                    assert_eq!(warm, fresh);
                    // The configuration receipt also records a file read of
                    // Cargo.toml, whose live content differs in this view.
                    assert_eq!(
                        host.counters(RustUnitConfiguration::ID).current_hits,
                        before.current_hits
                    );
                    Ok(())
                },
            )
            .unwrap();
    }

    #[test]
    fn selected_evidence_cancellation_precedes_missing_or_partial_selection() {
        use brokk_bifrost_analysis::analyzer::inventory::SelectedMountInventory;

        let project = crate::inline_project::InlineTestProject::with_language(Language::Rust)
            .file(
                "Cargo.toml",
                "[package]\nname='cancel_test'\nversion='0.1.0'\nedition='2021'\n",
            )
            .file("src/lib.rs", "pub fn f() {}")
            .build();
        let workspace = project.certified_workspace_analyzer(Default::default());
        crate::analyzer::rust::test_support::prepare_rust_workspace_for_test(&workspace);
        let analyzer =
            resolve_analyzer::<super::super::RustAnalyzer>(workspace.analyzer()).unwrap();
        for partial in [false, true] {
            let cancellation = CancellationToken::default();
            let snapshots = analyzer.inner.selected_workspace_snapshots();
            let languages = [SelectedResolutionLanguage::new("rust", Language::Rust)];
            let input = SelectedResolutionOperationInput::new(
                analyzer.project(),
                analyzer.inner.workspace_id(),
                snapshots.as_ref(),
                &languages,
                &[],
            );
            let SelectedResolutionOperationOpenOutcome::Ready(operation) =
                brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
                    analyzer.analyzer_store().as_ref(),
                )
                .open_selected_resolution_operation(input, &cancellation)
                .unwrap()
            else {
                panic!("operation unavailable")
            };
            let inventory = &*operation.ready.inventory;
            assert!(
                !inventory
                    .languages()
                    .unwrap()
                    .iter()
                    .any(|selected| selected.semantic_language() == Language::Go)
            );
            if partial {
                inventory.with_owned_temp_write(|connection| {
                    connection.execute("INSERT INTO temp.selected_resolution_overlay_masks(storage_language,persisted_relative_path,intent) VALUES('rust','Cargo.toml','removal')", [])?;
                    Ok(())
                }).unwrap();
            }
            assert_eq!(
                inventory.proves_configuration_only_selection().unwrap(),
                !partial
            );
            cancellation.cancel();
            for language in [Language::Rust, Language::Go] {
                let error = SelectedMountInventory::selected_dependency_evidence_digest(
                    inventory, language,
                )
                .unwrap_err();
                assert!(
                    error.is_cancelled(),
                    "partial={partial}, language={language:?}: {error}"
                );
            }
        }
    }

    // Real selected operation, narrowed by the same scope guard as policy consumers.
    fn scoped_configuration_case(path: &str, reusable: bool) {
        let project = crate::inline_project::InlineTestProject::with_language(Language::Rust)
            .file(
                "Cargo.toml",
                "[package]\nname = \"config_test\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
            )
            .file("src/lib.rs", "pub fn f() {}")
            .file("build.rs", "fn main() {}")
            .file("Cargo.lock", "version = 3\n")
            .file(
                ".cargo/config.toml",
                "[build]\nrustflags = [\"--cfg\", \"configuration_test\"]\n",
            )
            .build();
        let workspace = project.certified_workspace_analyzer(Default::default());
        crate::analyzer::rust::test_support::prepare_rust_workspace_for_test(&workspace);
        let analyzer =
            resolve_analyzer::<super::super::RustAnalyzer>(workspace.analyzer()).unwrap();
        let cancellation = CancellationToken::default();
        let snapshots = analyzer.inner.selected_workspace_snapshots();
        let languages = [SelectedResolutionLanguage::new("rust", Language::Rust)];
        let input = SelectedResolutionOperationInput::new(
            analyzer.inner.project(),
            analyzer.inner.workspace_id(),
            snapshots.as_ref(),
            &languages,
            &[],
        );
        let SelectedResolutionOperationOpenOutcome::Ready(operation) =
            brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
                analyzer.analyzer_store().as_ref(),
            )
            .open_selected_resolution_operation(input, &cancellation)
            .unwrap()
        else {
            panic!("operation unavailable")
        };
        let keys = operation
            .rust_crate_keys_for_file(Path::new("src/lib.rs"), &cancellation)
            .unwrap();
        assert!(!keys.is_empty());
        let host = AnalyzerDerivations::without_declared_recipes(
            &RetentionBudget::for_test_capacity(1_000_000),
        );
        host.register_declared_route_recipe_opener(Language::Rust, scoped_replay_opener);
        // Holds its own derivation-read lease and then demands configuration.
        // It asks no route question, so it deliberately enters no read frame.
        operation.with_rust_forward_crate_scope(&keys, &cancellation, |_| Ok(()), || {
            let inventory = &*operation.ready.inventory;
            let _lease = inventory.derivation_read()?;
            assert!(!inventory.reader_binding()?.proves_main_selection(), "test must be scoped");
            inventory.stamp_declared_rust_route_recipe();
            let membership = operation.rust_file_configuration_targets(Path::new("src/lib.rs"), &cancellation)?;
            assert!(!membership.targets.is_empty());
            assert!(membership.targets.iter().all(|target| target.cfg_authority == brokk_bifrost_store::analyzer::store::resolution_operation::rust_crate_context::RustCfgAuthority::IncompleteBuildScript));
            let key = RustUnitConfigurationKey { manifest_path: "Cargo.toml".into(), target_kind: "lib".into(), target_name: "config_test".into() };
            let answer = host.demand_in_operation::<RustUnitConfiguration>(analyzer, &*operation, &key);
            assert!(matches!(answer, Demanded::Available { value: Handle::Retained(_), .. }));
            let mut hashed_inputs = Vec::new();
            let snapshot = derivation_host::selected_rust_snapshot(inventory).unwrap();
            let inputs = inventory.rust_configuration_inputs(&snapshot)?;
            for read in configuration_input_reads(&inputs).unwrap() {
                if let brokk_bifrost_analysis::analyzer::ReadKey::File { rel_path, blob, .. } = read {
                    assert!(brokk_bifrost_store::analyzer::store::WorkspaceConfigurationInput::is_native_input(Language::Rust, Path::new(rel_path.as_ref())));
                    hashed_inputs.push(format!("{rel_path} {blob}"));
                }
            }
            hashed_inputs.sort();
            let actual = format!("{}\n", hashed_inputs.join("\n"));
            let golden = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/unit-configuration/expected.txt");
            if std::env::var_os("BIFROST_BLESS").is_some_and(|value| value == "1") { std::fs::write(&golden, &actual).unwrap(); }
            assert_eq!(std::fs::read_to_string(golden).unwrap(), actual, "configuration input golden");
            inventory.with_owned_temp_write(|conn| {
                if path == ".cargo/config.toml" {
                    let changed = git2::Oid::hash_object(git2::ObjectType::Blob, b"[build]\nrustflags = [\"--cfg\", \"changed_configuration\"]\n").unwrap();
                    conn.execute("INSERT INTO temp.selected_resolution_content_mounts(storage_language,generation,persisted_relative_path,blob_oid,publication_digest,projection_digest) VALUES('rust',?1,?2,?3,zeroblob(32),zeroblob(32))", rusqlite::params![snapshot.generation.get(), path, changed.to_string()])?;
                } else {
                    conn.execute("INSERT INTO temp.selected_resolution_overlay_masks(storage_language,persisted_relative_path,intent) VALUES('rust',?1,'removal')", [path])?;
                }
                Ok(())
            })?;
            inventory.stamp_declared_rust_route_recipe();
            let binding = inventory.reader_binding()?;
            assert_eq!(inventory.proves_configuration_route_recipe(&binding), reusable);
            let answer = host.demand_in_operation::<RustUnitConfiguration>(analyzer, &*operation, &key);
            if reusable {
                assert!(matches!(answer, Demanded::Available { value: Handle::Retained(_), .. }));
            } else {
                assert!(matches!(answer, Demanded::Unavailable(UnavailableCause::ConfigurationOverlaid)), "configuration overlays must not return stale configuration");
            }
            Ok(())
        }).unwrap();
        drop(operation);
        let key = RustUnitConfigurationKey {
            manifest_path: "Cargo.toml".into(),
            target_kind: "lib".into(),
            target_name: "config_test".into(),
        };
        use brokk_bifrost_analysis::analyzer::derivation_host::ReplayResult;
        REPLAY_CONFIGURATION_OVERLAY.set(false);
        let _replay_scope = brokk_bifrost_analysis::analyzer::AnalyzerQueryScope::new(analyzer);
        assert!(matches!(
            host.replay(
                analyzer,
                RustUnitConfiguration::ID,
                &RustUnitConfiguration::question(&key)
            ),
            ReplayResult::Identity(_)
        ));
        REPLAY_CONFIGURATION_OVERLAY.set(true);
        let replay = host.replay(
            analyzer,
            RustUnitConfiguration::ID,
            &RustUnitConfiguration::question(&key),
        );
        REPLAY_CONFIGURATION_OVERLAY.set(false);
        assert!(
            matches!(replay, ReplayResult::Missing(_)),
            "new configuration overlay must refuse replay"
        );
    }

    #[test]
    #[hardwon("#11825: scoped operations refused configuration-only derivations as UnprovedStage")]
    fn scoped_source_overlay_reuses_configuration() {
        scoped_configuration_case("src/lib.rs", true);
    }
    #[test]
    #[hardwon("#11825: scoped operations refused configuration-only derivations as UnprovedStage")]
    fn scoped_manifest_overlay_refuses_configuration() {
        scoped_configuration_case("Cargo.toml", false);
    }
    #[test]
    #[hardwon("#11825: scoped operations refused configuration-only derivations as UnprovedStage")]
    fn scoped_cargo_config_overlay_refuses_configuration() {
        scoped_configuration_case(".cargo/config", false);
    }
    #[test]
    #[hardwon("#11825: scoped operations refused configuration-only derivations as UnprovedStage")]
    fn scoped_cargo_config_toml_overlay_refuses_configuration() {
        scoped_configuration_case(".cargo/config.toml", false);
    }
    #[test]
    #[hardwon("#11825: scoped operations refused configuration-only derivations as UnprovedStage")]
    fn scoped_build_script_cfg_is_incomplete() {
        scoped_configuration_case("src/lib.rs", true);
    }
    #[test]
    #[hardwon("#11825: scoped operations refused configuration-only derivations as UnprovedStage")]
    fn scoped_replay_new_configuration_overlay_refuses() {
        scoped_configuration_case("src/lib.rs", true);
    }

    #[test]
    #[hardwon("#13299: enum variant under unknown cfg cannot close its enum owner")]
    #[expect(
        clippy::disallowed_methods,
        reason = "test inspects published summary rows"
    )]
    fn enum_variant_unknown_cfg_keeps_enum_owner_and_reexports_open() {
        use brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryScope;
        use brokk_bifrost_rust::graph_support::RustGlobNameAbsence;

        struct EnumCfgProbe {
            glob_maybe: RustGlobNameAbsence,
            glob_other: RustGlobNameAbsence,
            owners_closed: std::collections::BTreeMap<String, bool>,
            unnamed_blockers: std::collections::BTreeMap<String, Vec<(String, String, String)>>,
            named_bindings: std::collections::BTreeMap<(String, String, String), bool>,
            named_blockers: std::collections::BTreeMap<(String, String, String), Vec<String>>,
            gaps: Vec<(String, String)>,
        }

        let probe_fixture_names = |source: &str,
                                   use_anchor: &str,
                                   path: &[&str],
                                   first_name: &str,
                                   second_name: &str|
         -> EnumCfgProbe {
            let project = crate::inline_project::InlineTestProject::with_language(Language::Rust)
                .file(
                    "Cargo.toml",
                    "[package]\nname=\"enum_cfg_glob\"\nversion=\"0.1.0\"\nedition=\"2021\"\n",
                )
                .file("src/lib.rs", source)
                .build();
            let workspace = project.certified_workspace_analyzer(Default::default());
            crate::analyzer::rust::test_support::prepare_rust_workspace_for_test(&workspace);
            let analyzer =
                resolve_analyzer::<super::super::RustAnalyzer>(workspace.analyzer()).unwrap();
            let cancellation = CancellationToken::default();
            let _outer = AnalyzerQueryScope::new(analyzer);
            let snapshots = analyzer.inner.selected_workspace_snapshots();
            let languages = [SelectedResolutionLanguage::new("rust", Language::Rust)];
            let input = SelectedResolutionOperationInput::new(
                analyzer.project(),
                analyzer.inner.workspace_id(),
                snapshots.as_ref(),
                &languages,
                &[],
            );
            let SelectedResolutionOperationOpenOutcome::Ready(operation) =
                brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
                    analyzer.analyzer_store().as_ref(),
                )
                .open_selected_resolution_operation(input, &cancellation)
                .unwrap()
            else {
                panic!("operation unavailable");
            };
            let keys = operation
                .rust_crate_keys_for_file(Path::new("src/lib.rs"), &cancellation)
                .unwrap();
            assert!(!keys.is_empty());
            let anchor = source.find(use_anchor).expect("use anchor");
            let key_maybe = (
                "src/lib.rs".to_owned(),
                serde_json::to_string(&(anchor, path, "type", first_name)).unwrap(),
            );
            let key_other = (
                "src/lib.rs".to_owned(),
                serde_json::to_string(&(anchor, path, "type", second_name)).unwrap(),
            );
            let mut glob_maybe = None;
            let mut glob_other = None;
            let mut owners_closed = std::collections::BTreeMap::new();
            let mut unnamed_blockers: std::collections::BTreeMap<
                String,
                Vec<(String, String, String)>,
            > = std::collections::BTreeMap::new();
            let mut named_bindings = std::collections::BTreeMap::new();
            let mut named_blockers: std::collections::BTreeMap<
                (String, String, String),
                Vec<String>,
            > = std::collections::BTreeMap::new();
            let mut gaps = Vec::new();
            operation
                .with_rust_forward_crate_scope(
                    &keys,
                    &cancellation,
                    |operation| analyzer.operation_read_frame(operation),
                    || {
                        glob_maybe = Some(
                            analyzer
                                .local_glob_name_absence_question(&key_maybe)
                                .expect("local-glob absence question (Maybe)"),
                        );
                        glob_other = Some(
                            analyzer
                                .local_glob_name_absence_question(&key_other)
                                .expect("local-glob absence question (Other)"),
                        );
                        let conn = operation.ready.inventory.connection();
                        {
                            let mut stmt = conn.prepare(
                                "SELECT owner.module_path, owner.closed
                                 FROM selected_rust_unit_summaries unit
                                 JOIN rust_resolution_unit_summary_binding_owners owner USING(summary_id)
                                 WHERE owner.kind='module'
                                 ORDER BY owner.module_path",
                            )?;
                            for row in stmt.query_map([], |row| {
                                Ok((row.get::<_, String>(0)?, row.get::<_, bool>(1)?))
                            })? {
                                let (module_path, closed) = row?;
                                owners_closed.insert(module_path, closed);
                            }
                        }
                        {
                            let mut stmt = conn.prepare(
                                "SELECT owner.module_path, blocker.namespace, blocker.reason, blocker.evidence_form
                                 FROM selected_rust_unit_summaries unit
                                 JOIN rust_resolution_unit_summary_binding_owners owner USING(summary_id)
                                 JOIN rust_resolution_unit_summary_binding_blockers blocker
                                   USING(summary_id, owner_handle)
                                 WHERE owner.kind='module' AND blocker.name=''
                                 ORDER BY owner.module_path, blocker.namespace, blocker.reason, blocker.evidence_form",
                            )?;
                            for row in stmt.query_map([], |row| {
                                Ok((
                                    row.get::<_, String>(0)?,
                                    row.get::<_, String>(1)?,
                                    row.get::<_, String>(2)?,
                                    row.get::<_, String>(3)?,
                                ))
                            })? {
                                let (module_path, namespace, reason, form) = row?;
                                unnamed_blockers
                                    .entry(module_path)
                                    .or_default()
                                    .push((namespace, reason, form));
                            }
                        }
                        {
                            let mut stmt = conn.prepare(
                                "SELECT owner.module_path, binding.namespace, binding.name, binding.complete
                                 FROM selected_rust_unit_summaries unit
                                 JOIN rust_resolution_unit_summary_binding_owners owner USING(summary_id)
                                 JOIN rust_resolution_unit_summary_binding_names binding
                                   USING(summary_id, owner_handle)
                                 WHERE owner.kind='module'",
                            )?;
                            for row in stmt.query_map([], |row| {
                                Ok((
                                    row.get::<_, String>(0)?,
                                    row.get::<_, String>(1)?,
                                    row.get::<_, String>(2)?,
                                    row.get::<_, bool>(3)?,
                                ))
                            })? {
                                let (module_path, namespace, name, complete) = row?;
                                named_bindings.insert((module_path, namespace, name), complete);
                            }
                        }
                        {
                            let mut stmt = conn.prepare(
                                "SELECT owner.module_path, blocker.namespace, blocker.name, blocker.reason
                                 FROM selected_rust_unit_summaries unit
                                 JOIN rust_resolution_unit_summary_binding_owners owner USING(summary_id)
                                 JOIN rust_resolution_unit_summary_binding_blockers blocker
                                   USING(summary_id, owner_handle)
                                 WHERE owner.kind='module' AND blocker.name<>''
                                 ORDER BY owner.module_path, blocker.namespace, blocker.name, blocker.reason",
                            )?;
                            for row in stmt.query_map([], |row| {
                                Ok((
                                    row.get::<_, String>(0)?,
                                    row.get::<_, String>(1)?,
                                    row.get::<_, String>(2)?,
                                    row.get::<_, String>(3)?,
                                ))
                            })? {
                                let (module_path, namespace, name, reason) = row?;
                                named_blockers
                                    .entry((module_path, namespace, name))
                                    .or_default()
                                    .push(reason);
                            }
                        }
                        {
                            let mut stmt = conn.prepare(
                                "SELECT gap.gap_kind, gap.subject
                                 FROM selected_rust_unit_summaries unit
                                 JOIN rust_resolution_unit_summary_gaps gap USING(summary_id)
                                 ORDER BY gap.gap_kind, gap.subject",
                            )?;
                            for row in stmt.query_map([], |row| {
                                Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
                            })? {
                                gaps.push(row?);
                            }
                        }
                        Ok(())
                    },
                )
                .unwrap();
            EnumCfgProbe {
                glob_maybe: glob_maybe.expect("glob Maybe answer"),
                glob_other: glob_other.expect("glob Other answer"),
                owners_closed,
                unnamed_blockers,
                named_bindings,
                named_blockers,
                gaps,
            }
        };
        let probe_fixture = |source: &str, use_anchor: &str, path: &[&str]| -> EnumCfgProbe {
            probe_fixture_names(source, use_anchor, path, "Maybe", "Other")
        };

        // 1. Direct `use Mode::*;` matrix under always-on, always-off, and unknown cfg.
        let cfg_all = probe_fixture(
            "pub enum Mode { #[cfg(all())] Maybe }\nuse Mode::*;\n",
            "use Mode::*;",
            &["Mode"],
        );
        assert_eq!(cfg_all.owners_closed.get("crate::Mode"), Some(&true));
        assert_eq!(cfg_all.owners_closed.get("crate"), Some(&true));
        assert!(!cfg_all.unnamed_blockers.contains_key("crate::Mode"));
        assert_eq!(
            cfg_all
                .named_bindings
                .get(&("crate::Mode".into(), "value".into(), "Maybe".into())),
            Some(&true)
        );
        assert_eq!(cfg_all.glob_other, RustGlobNameAbsence::ClosedAbsent);

        let cfg_any = probe_fixture(
            "pub enum Mode { #[cfg(any())] Maybe }\nuse Mode::*;\n",
            "use Mode::*;",
            &["Mode"],
        );
        assert_eq!(cfg_any.owners_closed.get("crate::Mode"), Some(&true));
        assert!(!cfg_any.unnamed_blockers.contains_key("crate::Mode"));
        assert!(!cfg_any.named_bindings.contains_key(&(
            "crate::Mode".into(),
            "value".into(),
            "Maybe".into()
        )));
        assert_eq!(cfg_any.glob_maybe, RustGlobNameAbsence::ClosedAbsent);
        assert_eq!(cfg_any.glob_other, RustGlobNameAbsence::ClosedAbsent);

        let cfg_mystery = probe_fixture(
            "pub enum Mode { #[cfg(mystery)] Maybe }\nuse Mode::*;\n",
            "use Mode::*;",
            &["Mode"],
        );
        assert_eq!(
            cfg_mystery.owners_closed.get("crate::Mode"),
            Some(&false),
            "unknown-cfg variant must keep enum owner open"
        );
        let mode_blockers = cfg_mystery
            .unnamed_blockers
            .get("crate::Mode")
            .expect("crate::Mode must carry unnamed unknown_activation blockers");
        for ns in ["value", "type", "macro"] {
            assert!(
                mode_blockers.iter().any(|(b_ns, reason, form)| b_ns == ns
                    && reason == "unknown_activation"
                    && form == "local"),
                "expected local unknown_activation blocker in {ns} namespace on crate::Mode: {mode_blockers:?}"
            );
        }
        assert!(
            cfg_mystery
                .gaps
                .contains(&("unknown_activation".into(), "crate::Mode".into())),
            "expected unknown_activation gap on crate::Mode: {:?}",
            cfg_mystery.gaps
        );
        assert!(
            !cfg_mystery
                .gaps
                .contains(&("unknown_activation".into(), "crate::Maybe".into())),
            "enum variant must not emit a module-level crate::Maybe gap: {:?}",
            cfg_mystery.gaps
        );
        assert_eq!(
            cfg_mystery.glob_maybe,
            RustGlobNameAbsence::ExternalGlobInventoryUnavailable
        );
        assert_eq!(
            cfg_mystery.glob_other,
            RustGlobNameAbsence::ExternalGlobInventoryUnavailable
        );

        // 2. Unbridged variant under unknown cfg (attribute macro prevents bridging; A3).
        let unbridged_mystery = probe_fixture(
            "pub enum Mode { #[cfg(mystery)] #[unknown_attr_macro] Maybe(u8) }\nuse Mode::*;\n",
            "use Mode::*;",
            &["Mode"],
        );
        assert_eq!(
            unbridged_mystery.owners_closed.get("crate::Mode"),
            Some(&false),
            "unbridged unknown-cfg variant must keep enum owner open"
        );
        let unbridged_blockers = unbridged_mystery
            .unnamed_blockers
            .get("crate::Mode")
            .expect("unbridged variant must emit unnamed blockers on crate::Mode");
        for ns in ["value", "type", "macro"] {
            assert!(
                unbridged_blockers
                    .iter()
                    .any(|(b_ns, reason, _)| b_ns == ns && reason == "unknown_activation"),
                "expected unknown_activation blocker in {ns} namespace for unbridged variant: {unbridged_blockers:?}"
            );
        }
        assert_eq!(
            unbridged_mystery.glob_maybe,
            RustGlobNameAbsence::ExternalGlobInventoryUnavailable
        );
        assert_eq!(
            unbridged_mystery.glob_other,
            RustGlobNameAbsence::ExternalGlobInventoryUnavailable
        );

        // 3. Re-exports through a module: named `pub use super::Mode::Maybe;` and glob `pub use super::Mode::*;`.
        let reexport_named_all = probe_fixture(
            "pub enum Mode { #[cfg(all())] Maybe }\nmod m { pub use super::Mode::Maybe; }\nuse m::*;\n",
            "use m::*;",
            &["m"],
        );
        assert_eq!(
            reexport_named_all.owners_closed.get("crate::m"),
            Some(&true)
        );
        assert_eq!(
            reexport_named_all.named_bindings.get(&(
                "crate::m".into(),
                "value".into(),
                "Maybe".into()
            )),
            Some(&true)
        );
        assert_eq!(
            reexport_named_all.glob_other,
            RustGlobNameAbsence::ClosedAbsent
        );

        let reexport_named_mystery = probe_fixture(
            "pub enum Mode { #[cfg(mystery)] Maybe }\nmod m { pub use super::Mode::Maybe; }\nuse m::*;\n",
            "use m::*;",
            &["m"],
        );
        assert_eq!(
            reexport_named_mystery.owners_closed.get("crate::Mode"),
            Some(&false)
        );
        assert_ne!(
            reexport_named_mystery.named_bindings.get(&(
                "crate::m".into(),
                "value".into(),
                "Maybe".into()
            )),
            Some(&true),
            "named re-export of unknown-cfg variant must not be closed complete"
        );
        assert!(
            reexport_named_mystery.named_blockers.contains_key(&(
                "crate::m".into(),
                "value".into(),
                "Maybe".into()
            )) || reexport_named_mystery.owners_closed.get("crate::m") == Some(&false),
            "named re-export of unknown-cfg variant must record a blocker on crate::m::Maybe: {:?}",
            reexport_named_mystery.named_blockers
        );

        let reexport_glob_mystery = probe_fixture(
            "pub enum Mode { #[cfg(mystery)] Maybe }\nmod m { pub use super::Mode::*; }\nuse m::*;\n",
            "use m::*;",
            &["m"],
        );
        assert_eq!(
            reexport_glob_mystery.owners_closed.get("crate::Mode"),
            Some(&false)
        );
        assert_eq!(
            reexport_glob_mystery.owners_closed.get("crate::m"),
            Some(&false),
            "glob re-export of enum with unknown-cfg variant must keep re-exporting module open"
        );
        let m_blockers = reexport_glob_mystery
            .unnamed_blockers
            .get("crate::m")
            .expect("crate::m must inherit unnamed blockers across glob re-export");
        for ns in ["value", "type", "macro"] {
            assert!(
                m_blockers
                    .iter()
                    .any(|(b_ns, reason, _)| b_ns == ns && reason == "unknown_activation"),
                "expected propagated unknown_activation blocker in {ns} on crate::m: {m_blockers:?}"
            );
        }
        assert_eq!(
            reexport_glob_mystery.glob_maybe,
            RustGlobNameAbsence::ExternalGlobInventoryUnavailable
        );
        assert_eq!(
            reexport_glob_mystery.glob_other,
            RustGlobNameAbsence::ExternalGlobInventoryUnavailable
        );

        // 4. Unknown cfg on the enum itself (existing kind-1 arm).
        let enum_mystery = probe_fixture(
            "#[cfg(mystery)] pub enum Mode { Maybe }\nuse Mode::*;\n",
            "use Mode::*;",
            &["Mode"],
        );
        for answer in [enum_mystery.glob_maybe, enum_mystery.glob_other] {
            assert!(answer.is_inventory_unavailable());
            assert_eq!(answer, RustGlobNameAbsence::SelectedGlobRouteMissing);
        }

        // 5. Unknown cfg inside `#[cfg(all(mystery, not(any())))]` compound predicate on a variant.
        let variant_compound_cfg = probe_fixture(
            "pub enum Mode { #[cfg(all(mystery, not(any())))] Maybe }\nuse Mode::*;\n",
            "use Mode::*;",
            &["Mode"],
        );
        assert_eq!(
            variant_compound_cfg.owners_closed.get("crate::Mode"),
            Some(&false),
            "compound unknown cfg condition on variant must keep enum owner open"
        );
        assert_eq!(
            variant_compound_cfg.glob_maybe,
            RustGlobNameAbsence::ExternalGlobInventoryUnavailable
        );
        assert_eq!(
            variant_compound_cfg.glob_other,
            RustGlobNameAbsence::ExternalGlobInventoryUnavailable
        );

        // 6. Macro invocation inside enum body (invalid Rust syntax; parser recovers
        // without treating it as an active variant).
        let macro_variant = probe_fixture(
            "pub enum Mode { make_variant!(); }\nuse Mode::*;\n",
            "use Mode::*;",
            &["Mode"],
        );
        assert_ne!(
            macro_variant.glob_other,
            RustGlobNameAbsence::Present,
            "macro inside enum body must not synthesize a Present variant: {:?}",
            macro_variant.glob_other
        );

        // 7. Unknown-cfg variant must NOT taint the enclosing module's unconditional
        // binding of the enum name itself (`provider::Mode` stays Present / closed),
        // while `use provider::Mode::*;` still keeps the enum container open (#13299).
        let provider_glob = probe_fixture_names(
            "mod provider { pub enum Mode { #[cfg(mystery)] Maybe } }\nuse provider::*;\n",
            "use provider::*;",
            &["provider"],
            "Mode",
            "Missing",
        );
        assert_eq!(
            provider_glob.owners_closed.get("crate::provider"),
            Some(&true)
        );
        assert_eq!(
            provider_glob.owners_closed.get("crate::provider::Mode"),
            Some(&false)
        );
        assert_eq!(
            provider_glob.named_bindings.get(&(
                "crate::provider".into(),
                "type".into(),
                "Mode".into()
            )),
            Some(&true),
            "unconditional enum binding in provider must stay complete"
        );
        assert!(
            !provider_glob.named_blockers.contains_key(&(
                "crate::provider".into(),
                "type".into(),
                "Mode".into()
            )),
            "variant unknown_activation must not attach a named blocker to provider::Mode: {:?}",
            provider_glob.named_blockers
        );
        assert_eq!(
            provider_glob.glob_maybe,
            RustGlobNameAbsence::Present,
            "glob from provider must preserve unconditional type Mode as Present"
        );
        assert_eq!(
            provider_glob.glob_other,
            RustGlobNameAbsence::ClosedAbsent,
            "provider itself remains closed for unrelated absent names"
        );

        let provider_with_unrelated_cfg = probe_fixture_names(
            "mod provider { pub enum Mode { #[cfg(mystery)] Maybe } #[cfg(other_flag)] pub struct Unrelated; }\nuse provider::*;\n",
            "use provider::*;",
            &["provider"],
            "Mode",
            "Missing",
        );
        assert_eq!(
            provider_with_unrelated_cfg.glob_maybe,
            RustGlobNameAbsence::Present,
            "unrelated conditional item in provider must not cause variant gap to taint provider::Mode"
        );

        let provider_private_enum = probe_fixture_names(
            "mod provider { enum Mode { #[cfg(mystery)] Maybe } }\nuse provider::*;\n",
            "use provider::*;",
            &["provider"],
            "Mode",
            "Missing",
        );
        assert_eq!(
            provider_private_enum.glob_maybe,
            RustGlobNameAbsence::ClosedAbsent,
            "private unconditional enum with unknown-cfg variant must stay ClosedAbsent from external glob"
        );

        let provider_enum_glob = probe_fixture(
            "mod provider { pub enum Mode { #[cfg(mystery)] Maybe } }\nuse provider::Mode::*;\n",
            "use provider::Mode::*;",
            &["provider", "Mode"],
        );
        assert_eq!(
            provider_enum_glob.glob_maybe,
            RustGlobNameAbsence::ExternalGlobInventoryUnavailable
        );
        assert_eq!(
            provider_enum_glob.glob_other,
            RustGlobNameAbsence::ExternalGlobInventoryUnavailable
        );

        // 8. Conditional out-of-line module (`#[cfg(mystery)] pub mod child;`) keeps
        // `use provider::*;` from proving `child` ClosedAbsent.
        let conditional_out_of_line_mod = {
            let project = crate::inline_project::InlineTestProject::with_language(Language::Rust)
                .file(
                    "Cargo.toml",
                    "[package]\nname=\"enum_cfg_glob\"\nversion=\"0.1.0\"\nedition=\"2021\"\n",
                )
                .file(
                    "src/lib.rs",
                    "mod provider { #[cfg(mystery)] pub mod child; }\nuse provider::*;\n",
                )
                .file("src/provider/child.rs", "pub struct T;\n")
                .build();
            let workspace = project.certified_workspace_analyzer(Default::default());
            crate::analyzer::rust::test_support::prepare_rust_workspace_for_test(&workspace);
            let analyzer =
                resolve_analyzer::<super::super::RustAnalyzer>(workspace.analyzer()).unwrap();
            let cancellation = CancellationToken::default();
            let _outer = AnalyzerQueryScope::new(analyzer);
            let snapshots = analyzer.inner.selected_workspace_snapshots();
            let languages = [SelectedResolutionLanguage::new("rust", Language::Rust)];
            let input = SelectedResolutionOperationInput::new(
                analyzer.project(),
                analyzer.inner.workspace_id(),
                snapshots.as_ref(),
                &languages,
                &[],
            );
            let SelectedResolutionOperationOpenOutcome::Ready(operation) =
                brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
                    analyzer.analyzer_store().as_ref(),
                )
                .open_selected_resolution_operation(input, &cancellation)
                .unwrap()
            else {
                panic!("operation unavailable");
            };
            let keys = operation
                .rust_crate_keys_for_file(Path::new("src/lib.rs"), &cancellation)
                .unwrap();
            let src = "mod provider { #[cfg(mystery)] pub mod child; }\nuse provider::*;\n";
            let key_child = (
                "src/lib.rs".to_owned(),
                serde_json::to_string(&(
                    src.find("use provider::*;").unwrap(),
                    &["provider"][..],
                    "type",
                    "child",
                ))
                .unwrap(),
            );
            let mut ans = None;
            operation
                .with_rust_forward_crate_scope(
                    &keys,
                    &cancellation,
                    |operation| analyzer.operation_read_frame(operation),
                    || {
                        ans = Some(
                            analyzer
                                .local_glob_name_absence_question(&key_child)
                                .expect("conditional child mod glob question"),
                        );
                        Ok(())
                    },
                )
                .unwrap();
            ans.unwrap()
        };
        assert_ne!(
            conditional_out_of_line_mod,
            RustGlobNameAbsence::ClosedAbsent,
            "conditional out-of-line module must never be dropped to ClosedAbsent"
        );
    }

    struct RustUnavailableOptIn;
    impl brokk_bifrost_store::analyzer::store::StoreLanguageSupport for RustUnavailableOptIn {
        fn captures_unavailable_configuration_inputs(&self) -> bool {
            true
        }

        fn is_configuration_input_path(&self, path: &Path) -> bool {
            super::super::file_dependency_evidence::cargo_input(path)
                || super::super::toolchain_evidence::rust_toolchain_input(path)
        }
    }

    struct RustUnavailableOptOut;
    impl brokk_bifrost_store::analyzer::store::StoreLanguageSupport for RustUnavailableOptOut {
        fn captures_unavailable_configuration_inputs(&self) -> bool {
            false
        }

        fn is_configuration_input_path(&self, path: &Path) -> bool {
            RustUnavailableOptIn.is_configuration_input_path(path)
        }
    }

    type SelectedConfigurationAndUnavailable = (
        Vec<(String, String, Vec<u8>)>,
        Vec<brokk_bifrost_store::analyzer::store::UnavailableConfigurationInput>,
    );

    fn selected_configuration_and_unavailable(
        analyzer: &super::super::RustAnalyzer,
    ) -> SelectedConfigurationAndUnavailable {
        let snapshot = analyzer
            .inner
            .selected_workspace_snapshots()
            .get("rust")
            .cloned()
            .unwrap();
        analyzer
            .with_rust_route_inventory_cancellable(
                snapshot.clone(),
                &CancellationToken::default(),
                |inventory| {
                    let inputs = inventory
                        .rust_configuration_inputs(&snapshot)
                        .map_err(|_| UnavailableCause::StoreFailure)?;
                    let unavailable = inventory
                        .rust_unavailable_configuration_inputs(&snapshot)
                        .map_err(|_| UnavailableCause::StoreFailure)?;
                    Ok((inputs, unavailable))
                },
            )
            .unwrap()
    }

    fn seed_unavailable_configuration(analyzer: &super::super::RustAnalyzer, path: Option<&str>) {
        const HIDDEN_OFFSET: i64 = 1 << 40;
        let snapshot = analyzer
            .inner
            .selected_workspace_snapshots()
            .get("rust")
            .cloned()
            .unwrap();
        let path = path.map(str::to_owned);
        brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
            analyzer.analyzer_store().as_ref(),
        )
        .conn
        .execute(move |connection| {
            // Hidden rows sit at a `valid_from` with no revision row, so the
            // revision foreign key is off while the rows are moved.
            connection.pragma_update(None, "foreign_keys", false)?;
            connection.execute(
                "DELETE FROM workspace_unavailable_configuration_inputs
                 WHERE workspace_id=?1 AND lang='rust' AND generation=?2",
                rusqlite::params![snapshot.workspace_id.as_str(), snapshot.generation.get()],
            )?;
            connection.execute(
                // A row is hidden by moving `valid_from` past the pinned
                // revision (the schema forbids `valid_until <= valid_from`).
                "UPDATE workspace_file_versions
                 SET valid_from=valid_from-?3
                 WHERE workspace_id=?1 AND lang='rust' AND generation=?2
                   AND input_kind='configuration' AND valid_from>=?3",
                rusqlite::params![
                    snapshot.workspace_id.as_str(),
                    snapshot.generation.get(),
                    HIDDEN_OFFSET
                ],
            )?;
            if let Some(path) = path {
                let hidden = connection.execute(
                    "UPDATE workspace_file_versions
                     SET valid_from=valid_from+?4
                     WHERE workspace_id=?1 AND lang='rust' AND generation=?2
                       AND input_kind='configuration' AND rel_path=?3
                       AND valid_until IS NULL AND valid_from<=?5",
                    rusqlite::params![
                        snapshot.workspace_id.as_str(),
                        snapshot.generation.get(),
                        &path,
                        HIDDEN_OFFSET,
                        snapshot.revision
                    ],
                )?;
                assert_eq!(hidden, 1, "expected one selected row to omit for {path}");
                connection.execute(
                    "INSERT INTO workspace_unavailable_configuration_inputs(
                        workspace_id,lang,generation,rel_path,cause,valid_from)
                     VALUES(?1,'rust',?2,?3,'refused',?4)",
                    rusqlite::params![
                        snapshot.workspace_id.as_str(),
                        snapshot.generation.get(),
                        &path,
                        snapshot.revision
                    ],
                )?;
            }
            connection.pragma_update(None, "foreign_keys", true)?;
            Ok::<(), brokk_bifrost_analysis::analyzer::store::StoreError>(())
        })
        .unwrap();
    }

    fn unavailable_configuration_answer(
        analyzer: &super::super::RustAnalyzer,
        manifest_path: &str,
        target_name: &str,
    ) -> Demanded<RustUnitConfigurationFacts> {
        let host = analyzer.inner.derivations().unwrap();
        let key = RustUnitConfigurationKey {
            manifest_path: manifest_path.to_owned(),
            target_kind: "lib".to_owned(),
            target_name: target_name.to_owned(),
        };
        super::super::native_graph::with_rust_graph_operation(
            analyzer,
            &CancellationToken::default(),
            |operation| {
                let _frame = analyzer
                    .retained_operation_read_frame(&*operation)
                    .expect("selected operation read frame");
                Ok(host.demand_in_operation::<RustUnitConfiguration>(analyzer, &*operation, &key))
            },
        )
        .unwrap()
        .unwrap_or_else(|_| panic!("selected Rust graph operation unavailable"))
    }

    fn configuration_answer_summary(answer: &Demanded<RustUnitConfigurationFacts>) -> String {
        match answer {
            Demanded::Available {
                value, complete, ..
            } => format!("available:{complete}:{:?}:{:?}", value.0, value.1),
            Demanded::Unavailable(UnavailableCause::Failed(error)) => {
                format!("failed:{error}")
            }
            Demanded::Unavailable(_) => "unavailable".to_owned(),
        }
    }

    #[test]
    #[hardwon("#22308: Rust selected configuration ignored unavailable captured inputs")]
    fn unavailable_configuration_fails_closed_for_siblings_and_preserves_empty_reads() {
        let project = crate::inline_project::InlineTestProject::with_language(Language::Rust)
            .file(
                "a/Cargo.toml",
                "[workspace]\n[package]\nname='a'\nversion='0.1.0'\nedition='2021'\n",
            )
            .file("a/src/lib.rs", "pub fn a() {}")
            .file(
                "b/Cargo.toml",
                "[workspace]\n[package]\nname='b'\nversion='0.1.0'\nedition='2021'\n",
            )
            .file("b/src/lib.rs", "pub fn b() {}")
            .file("Cargo.lock", "version = 3\n")
            .file(".cargo/config.toml", "[build]\n")
            .file("rust-toolchain.toml", "[toolchain]\nchannel = '1.80.0'\n")
            .build();
        let workspace = project.certified_workspace_analyzer(Default::default());
        crate::analyzer::rust::test_support::prepare_rust_workspace_for_test(&workspace);
        let analyzer =
            resolve_analyzer::<super::super::RustAnalyzer>(workspace.analyzer()).unwrap();
        let _scope = brokk_bifrost_analysis::analyzer::AnalyzerQueryScope::new(analyzer);

        let (inputs, unavailable) = selected_configuration_and_unavailable(analyzer);
        assert!(unavailable.is_empty());
        let baseline_reads = configuration_input_reads(&inputs).unwrap();
        let baseline = configuration_answer_summary(&unavailable_configuration_answer(
            analyzer,
            "a/Cargo.toml",
            "a",
        ));

        use brokk_bifrost_store::analyzer::store::language_support::neutral_fixture;
        let _rules =
            neutral_fixture::demand_installer_fixture(Language::Rust, &RustUnavailableOptIn);
        for path in ["a/Cargo.toml", "Cargo.lock", ".cargo/config.toml"] {
            seed_unavailable_configuration(analyzer, Some(path));
            for (manifest, target) in [("a/Cargo.toml", "a"), ("b/Cargo.toml", "b")] {
                let answer = unavailable_configuration_answer(analyzer, manifest, target);
                let detail = configuration_answer_summary(&answer);
                assert!(
                    matches!(answer, Demanded::Unavailable(_))
                        && detail.contains("is unavailable (refused)"),
                    "{path} -> {manifest}: {detail}"
                );
            }
        }

        // Non-Cargo unavailable inputs (such as a toolchain file) do not
        // invalidate Cargo configuration derivation.
        seed_unavailable_configuration(analyzer, Some("rust-toolchain.toml"));
        for (manifest, target) in [("a/Cargo.toml", "a"), ("b/Cargo.toml", "b")] {
            let answer = unavailable_configuration_answer(analyzer, manifest, target);
            assert!(
                matches!(answer, Demanded::Available { ref value, .. } if value.0.complete),
                "rust-toolchain.toml affected {manifest}: {}",
                configuration_answer_summary(&answer)
            );
        }

        // Mid-scan cancellation stops the unavailable-configuration read.
        struct CancelOnUnavailableSql(CancellationToken);
        impl brokk_bifrost_core::attribution::StatementObserver for CancelOnUnavailableSql {
            fn statement(&self, sql: &str) {
                if sql.contains("workspace_unavailable_configuration_inputs") {
                    self.0.cancel();
                }
            }
        }
        let snapshot = analyzer
            .inner
            .selected_workspace_snapshots()
            .get("rust")
            .cloned()
            .unwrap();
        let cancel = CancellationToken::new();
        let _observer = brokk_bifrost_core::attribution::observe_statements(std::sync::Arc::new(
            CancelOnUnavailableSql(cancel.clone()),
        ));
        let cancelled_read = analyzer.with_rust_route_inventory_cancellable(
            snapshot.clone(),
            &cancel,
            |inventory| {
                let error = inventory
                    .rust_unavailable_configuration_inputs(&snapshot)
                    .unwrap_err();
                assert!(
                    error.is_cancelled(),
                    "expected cancelled error, got {error:?}"
                );
                Ok(())
            },
        );
        drop(_observer);
        assert!(cancelled_read.is_ok(), "{cancelled_read:?}");

        seed_unavailable_configuration(analyzer, None);
        assert_eq!(
            baseline,
            configuration_answer_summary(&unavailable_configuration_answer(
                analyzer,
                "a/Cargo.toml",
                "a",
            ))
        );
        let (inputs, unavailable) = selected_configuration_and_unavailable(analyzer);
        assert!(unavailable.is_empty());
        assert_eq!(baseline_reads, configuration_input_reads(&inputs).unwrap());
        drop(_rules);
        let _opt_out =
            neutral_fixture::demand_installer_fixture(Language::Rust, &RustUnavailableOptOut);

        brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
            analyzer.analyzer_store().as_ref(),
        )
        .conn
        .execute(|connection| {
            connection.execute("DROP TABLE workspace_unavailable_configuration_inputs", [])
        })
        .unwrap();
        let (_, unavailable) = selected_configuration_and_unavailable(analyzer);
        assert!(
            unavailable.is_empty(),
            "opted-out Rust queried the dropped unavailable table"
        );
    }
}
