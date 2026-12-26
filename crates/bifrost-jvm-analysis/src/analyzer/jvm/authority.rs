//! Every primitive JVM authority accessor crosses a named recording funnel.
//! Scope-tier answers include the entire JVM source realm; dependency-backed
//! answers additionally name manifests and negative build-file probes.
use brokk_bifrost_analysis::analyzer::workspace_authority::{
    AuthorityInputs, record_workspace_authority_read, workspace_authority_file_input,
};
use brokk_bifrost_analysis::analyzer::{
    FactSubject, IAnalyzer, ReadKey, WorkspaceFactFamily, capture_query_reads,
};
use brokk_bifrost_core::analyzer::canonical_hash::CanonicalHasher;
use brokk_bifrost_core::analyzer::model::Language;
use brokk_bifrost_jvm::proof::JvmRetainedExternalIndex;

pub(crate) fn source_read(analyzer: &dyn IAnalyzer, family: WorkspaceFactFamily) {
    record_workspace_authority_read(
        analyzer,
        family,
        AuthorityInputs::SourceOf(&[Language::Java, Language::Kotlin, Language::Scala]),
    );
}

/// What the carry compares: a fixed-size digest of the recorded input keys
/// (the tree inputs and the artifact fact), not the keys themselves, so a filled
/// slot retains a few dozen bytes however many keys the receipt names.
type JvmCarrySample = [u8; 32];

type ExternalFill = brokk_bifrost_analysis::analyzer::external_carry::ExternalFill<
    std::sync::Arc<super::external::JvmExternalDeclarationIndex>,
    JvmCarrySample,
>;

type ExternalCarry = brokk_bifrost_analysis::analyzer::external_carry::ExternalCarry<
    std::sync::Arc<super::external::JvmExternalDeclarationIndex>,
    JvmCarrySample,
>;

type ExternalIndexCell = brokk_bifrost_analysis::analyzer::common::QueryCacheCell<
    brokk_bifrost_analysis::analyzer::common::ReplayableQueryCacheValue<
        std::sync::Arc<ExternalFill>,
    >,
>;

use brokk_bifrost_analysis::analyzer::query_content::QueryContentInputs;
use brokk_bifrost_analysis::analyzer::store::cache_budget::RetainedHeap;
use brokk_bifrost_analysis::analyzer::workspace_authority::{ReplayingMemoEntry, memo_attribution};
use std::sync::{Arc, OnceLock, RwLock, Weak};

type GapInputsCell = OnceLock<Arc<JvmGapInputs>>;
type ExternalReceipt = ReplayingMemoEntry<Arc<GapInputsCell>, ReadKey>;

/// The result of one acquisition, including only the winning registered fill's
/// evidence. An unregistered/request-only index still answers normally.
pub(crate) struct JvmExternalAcquisition {
    pub(crate) index: Arc<super::external::JvmExternalDeclarationIndex>,
    pub(crate) inputs: Option<Arc<dyn QueryContentInputs>>,
}

/// Owned evidence, never a connection, transaction, analyzer or read guard.
/// Weak identities do not keep an evicted registration or old slot alive.
pub(crate) struct JvmGapInputs {
    registration: Weak<RwLock<Arc<ExternalIndexCell>>>,
    cell: Weak<ExternalIndexCell>,
    fill: Weak<ExternalFill>,
    receipt: Weak<ExternalReceipt>,
    selection: Weak<brokk_bifrost_analysis::analyzer::store::WorkspaceSnapshots>,
    language: Language,
    family: WorkspaceFactFamily,
    expected_inputs: JvmCarrySample,
    read_digest: brokk_bifrost_analysis::analyzer::read_ledger::ReadSetDigest,
}

impl std::fmt::Debug for JvmGapInputs {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("JvmGapInputs")
            .field("language", &self.language)
            .field("family", &self.family)
            .field("expected_inputs", &self.expected_inputs)
            .finish_non_exhaustive()
    }
}

impl JvmGapInputs {
    /// Compare registration before any probe, and again after all probes. An
    /// old strong receipt Arc cannot substitute for the bounded cache entry.
    pub(crate) fn registered(&self, analyzer: &dyn IAnalyzer, slot: &JvmExternalIndexSlot) -> bool {
        let Some(registration) = self.registration.upgrade() else {
            return false;
        };
        if !Arc::ptr_eq(&registration, &slot.index) {
            return false;
        }
        let cell = slot.index.read().unwrap();
        let Some(expected_cell) = self.cell.upgrade() else {
            return false;
        };
        let Some(expected_fill) = self.fill.upgrade() else {
            return false;
        };
        if !Arc::ptr_eq(&cell, &expected_cell)
            || !cell
                .get_cloned()
                .is_some_and(|entry| Arc::ptr_eq(entry.value(), &expected_fill))
        {
            return false;
        }
        let entry = slot
            .receipt
            .read(&memo_attribution(analyzer), |cache, capture| {
                Ok::<_, std::convert::Infallible>(cache.get(&()).unwrap_or_else(|| {
                    Arc::new(capture.build(|| {
                        analyzer.record_unattributed_read();
                        Arc::new(GapInputsCell::new())
                    }))
                }))
            })
            .expect("external receipt lookup is infallible")
            .into_entry();
        self.receipt
            .upgrade()
            .is_some_and(|expected| Arc::ptr_eq(&entry, &expected))
    }

    /// The live checks of [`Self::current_for_owner`] without the archive
    /// sample: registration, selection, configuration and the store's JVM
    /// inventory generation. A verification-pass memo hit reuses only the
    /// byte sample, so it must still observe another provider's publication
    /// to the shared inventory since the acquisition.
    pub(crate) fn registration_current_for_owner(
        &self,
        analyzer: &dyn IAnalyzer,
        slot: &JvmExternalIndexSlot,
        store: &brokk_bifrost_analysis::analyzer::store::AnalyzerStore,
    ) -> bool {
        // Registration is checked last: a receipt eviction leaves the fill
        // and the inventory generation intact, so one concurrent with the
        // earlier checks must still be observed before the verdict is reused.
        self.selection
            .upgrade()
            .zip(analyzer.request_workspace_snapshots_for_reads())
            .is_some_and(|(expected, current)| Arc::ptr_eq(&expected, &current))
            && analyzer.configuration_external_inputs_unchanged()
            && self.fill.upgrade().is_some_and(|fill| {
                match store.jvm_external_inventory_generation() {
                    Ok(generation) => fill.value().inventory_generation == Some(generation),
                    Err(error) => {
                        analyzer.record_query_failure(error);
                        false
                    }
                }
            })
            && self.registered(analyzer, slot)
    }

    pub(crate) fn current_for_owner(
        &self,
        analyzer: &dyn IAnalyzer,
        slot: &JvmExternalIndexSlot,
        config: &brokk_bifrost_core::analyzer::config::JvmAnalyzerConfig,
        store: &brokk_bifrost_analysis::analyzer::store::AnalyzerStore,
    ) -> bool {
        if !self.registered(analyzer, slot) {
            return false;
        }
        let selection_matches = self
            .selection
            .upgrade()
            .zip(analyzer.request_workspace_snapshots_for_reads())
            .is_some_and(|(expected, current)| Arc::ptr_eq(&expected, &current));
        if !selection_matches || !analyzer.configuration_external_inputs_unchanged() {
            return false;
        }
        let Some(fill) = self.fill.upgrade() else {
            return false;
        };
        let index = fill.value();
        let inventory_matches = || match store.jvm_external_inventory_generation() {
            Ok(generation) => index.inventory_generation == Some(generation),
            Err(error) => {
                analyzer.record_query_failure(error);
                false
            }
        };
        if !inventory_matches() {
            return false;
        }
        let project =
            brokk_bifrost_analysis::analyzer::workspace::generation_dependency_discovery_project(
                analyzer,
            );
        let ((inputs, reusable), reads) = capture_query_reads(analyzer, || {
            let (artifacts, sample) = capture_query_reads(analyzer, || {
                record_external_inputs(analyzer, self.language, self.family, || {
                    super::external::fresh_dependency_discovery_sample(
                        analyzer,
                        config,
                        project.as_ref(),
                    )
                })
            });
            let mut carry = CanonicalHasher::new(b"bifrost-jvm-carry-with-stat:v1");
            carry.field("reads", &carry_sample_digest(&sample.keys()));
            carry.field("stat", &artifacts.2);
            super::external::record_index_provider_inputs(analyzer, store, index);
            record_workspace_authority_read(
                analyzer,
                WorkspaceFactFamily::JvmExternalGaps,
                AuthorityInputs::Fact {
                    language: Language::None,
                    subject: FactSubject::Whole,
                    answer: index.gap_identity(),
                },
            );
            (carry.finish(), artifacts.1 && sample.is_bounded())
        });
        if self.receipt.upgrade().is_none() {
            return false;
        }
        reusable
            && reads.is_bounded()
            && inputs == self.expected_inputs
            && brokk_bifrost_analysis::analyzer::read_ledger::read_set_digest(&reads.keys())
                == self.read_digest
            && selection_matches
            && inventory_matches()
            && self.registered(analyzer, slot)
    }
}

impl QueryContentInputs for JvmGapInputs {
    fn current(&self, analyzer: &dyn IAnalyzer) -> bool {
        use brokk_bifrost_analysis::analyzer::multi_analyzer::resolve_analyzer;
        // Each callback supplies its own language's slot/config/store. In a
        // mixed JVM workspace, Java's convenience config is not Kotlin's owner.
        match self.language {
            Language::Java => resolve_analyzer::<crate::analyzer::java::JavaAnalyzer>(analyzer)
                .is_some_and(|owner| owner.jvm_gap_inputs_current(self)),
            Language::Kotlin => {
                resolve_analyzer::<crate::analyzer::kotlin::KotlinAnalyzer>(analyzer)
                    .is_some_and(|owner| owner.jvm_gap_inputs_current(self))
            }
            Language::Scala => resolve_analyzer::<crate::analyzer::scala::ScalaAnalyzer>(analyzer)
                .is_some_and(|owner| owner.jvm_gap_inputs_current(self)),
            _ => unreachable!("a JVM witness always names a JVM language"),
        }
    }

    fn registration_current(&self, analyzer: &dyn IAnalyzer) -> bool {
        use brokk_bifrost_analysis::analyzer::multi_analyzer::resolve_analyzer;
        match self.language {
            Language::Java => resolve_analyzer::<crate::analyzer::java::JavaAnalyzer>(analyzer)
                .is_some_and(|owner| owner.jvm_gap_inputs_registered(self)),
            Language::Kotlin => {
                resolve_analyzer::<crate::analyzer::kotlin::KotlinAnalyzer>(analyzer)
                    .is_some_and(|owner| owner.jvm_gap_inputs_registered(self))
            }
            Language::Scala => resolve_analyzer::<crate::analyzer::scala::ScalaAnalyzer>(analyzer)
                .is_some_and(|owner| owner.jvm_gap_inputs_registered(self)),
            _ => unreachable!("a JVM witness always names a JVM language"),
        }
    }

    fn retained_heap(&self, heap: &mut RetainedHeap) {
        heap.weak_allocation(
            self.receipt.as_ptr() as usize,
            std::mem::size_of::<ExternalReceipt>() + 2 * std::mem::size_of::<usize>(),
        );
        // Weak references retain only their allocation's inline storage; they
        // cannot keep its heap payload alive. Census them as weak records so a later
        // visit of the live Arc still expands its children.
        heap.weak_allocation(
            self.registration.as_ptr() as usize,
            std::mem::size_of::<RwLock<Arc<ExternalIndexCell>>>()
                + 2 * std::mem::size_of::<usize>(),
        );
        heap.weak_allocation(
            self.cell.as_ptr() as usize,
            std::mem::size_of::<ExternalIndexCell>() + 2 * std::mem::size_of::<usize>(),
        );
        heap.weak_allocation(
            self.fill.as_ptr() as usize,
            std::mem::size_of::<ExternalFill>() + 2 * std::mem::size_of::<usize>(),
        );
        heap.weak_allocation(
            self.selection.as_ptr() as usize,
            std::mem::size_of::<brokk_bifrost_analysis::analyzer::store::WorkspaceSnapshots>()
                + 2 * std::mem::size_of::<usize>(),
        );
    }
}

/// One JVM analyzer's external declaration index together with the bounded
/// receipt of the inputs its build read. Java, Kotlin and Scala each hold one.
///
/// The slot is unbuilt until a first read fills it, which inserts the receipt
/// in the same step. A new analyzer generation never shares its predecessor's
/// cell. [`Self::updated`] hands the predecessor's fill to the new slot as a
/// candidate, and the first read of the new generation decides, in the cell's
/// single fill, whether the candidate still holds: it samples the dependency
/// inputs at the new generation and carries the index only when they equal the
/// inputs the candidate recorded (see [`record_external_inputs`]). Either way
/// the fill records a receipt of the new generation, so a carried index is
/// attributed exactly like a rebuilt one. A cancelled or refused fill leaves the
/// candidate in place for the next reader.
///
/// A built index can still outlive its receipt: the bounded receipt memo evicts
/// it. A read of an index without its receipt never samples new inputs for the
/// old value: it records an unattributed read, which refuses certification.
/// Eviction is the memo's, so the receipt state is observed on each read, not
/// stored.
#[derive(Clone)]
pub(crate) struct JvmExternalIndexSlot {
    index: std::sync::Arc<std::sync::RwLock<std::sync::Arc<ExternalIndexCell>>>,
    receipt: super::hierarchy::RawDerivedMemo<(), GapInputsCell>,
    carry: ExternalCarry,
    budget: brokk_bifrost_core::retention_budget::RetentionBudget,
    memo_budget: u64,
    _memo_handles: Arc<super::external::ExternalMemoHandles>,
    _veto_memo_handles: Arc<super::dead_code_vetoes::DeadCodeVetoMemoHandles>,
}

impl JvmExternalIndexSlot {
    pub(crate) fn new(
        budget: &brokk_bifrost_core::retention_budget::RetentionBudget,
        memo_budget: u64,
    ) -> Self {
        Self::with_carry(budget, memo_budget, ExternalCarry::default())
    }

    fn make_cell(
        budget: &brokk_bifrost_core::retention_budget::RetentionBudget,
        memo_budget: u64,
    ) -> ExternalIndexCell {
        ExternalIndexCell::new_budgeted_with_byte_cap(
            budget,
            "jvm.external_index_slot",
            memo_budget / 8,
            |entry| {
                entry.allocated_receipt_bytes()
                    + std::mem::size_of::<ExternalFill>()
                    + 2 * std::mem::size_of::<usize>()
            },
        )
    }

    fn with_carry(
        budget: &brokk_bifrost_core::retention_budget::RetentionBudget,
        memo_budget: u64,
        carry: ExternalCarry,
    ) -> Self {
        Self {
            index: Arc::new(RwLock::new(Arc::new(Self::make_cell(budget, memo_budget)))),
            receipt: super::hierarchy::raw_derived_memo(
                budget,
                "jvm.external_index_receipt",
                memo_budget / 8,
            ),
            carry,
            budget: budget.clone(),
            memo_budget,
            _memo_handles: Arc::new(super::external::external_memo_handles(budget)),
            _veto_memo_handles: super::dead_code_vetoes::memo_handles(budget),
        }
    }

    /// The next generation starts empty and may carry the predecessor's fill.
    pub(crate) fn updated(
        &self,
        budget: &brokk_bifrost_core::retention_budget::RetentionBudget,
        memo_budget: u64,
    ) -> Self {
        let cell = self.index.read().unwrap();
        let filled = cell.get_cloned();
        Self::with_carry(
            budget,
            memo_budget,
            self.carry
                .successor(filled.as_ref().map(|entry| entry.value())),
        )
    }

    /// Whether a fill has completed. A slot whose predecessor's index awaits
    /// its first read is not built. Records no read.
    pub(crate) fn is_built(&self) -> bool {
        self.index.read().unwrap().is_resident()
    }

    #[cfg(test)]
    pub(crate) fn shares_index_with(&self, other: &Self) -> bool {
        match (
            self.index.read().unwrap().get_cloned(),
            other.index.read().unwrap().get_cloned(),
        ) {
            (Some(left), Some(right)) => {
                std::sync::Arc::ptr_eq(left.value().value(), right.value().value())
            }
            _ => false,
        }
    }

    /// The built index, read through its receipt, without building it.
    pub(crate) fn retained(
        &self,
        analyzer: &dyn IAnalyzer,
    ) -> Option<std::sync::Arc<super::external::JvmExternalDeclarationIndex>> {
        self.record_read(analyzer);
        self.index
            .read()
            .unwrap()
            .get_cloned()
            .map(|entry| std::sync::Arc::clone(entry.replay().value()))
    }

    /// Classify the retained index for the proof-gated diagnostic ladder.
    pub(crate) fn retained_state(&self, analyzer: &dyn IAnalyzer) -> JvmRetainedExternalIndex {
        super::retained_external_index_state(self.retained(analyzer).as_deref())
    }

    /// Record the read of a built index through its receipt. Reading an
    /// unbuilt slot consumes no external index and records nothing, except
    /// that a slot still holding a predecessor's index has not yet decided
    /// whether that index applies: that read is unattributed.
    pub(crate) fn record_read(&self, analyzer: &dyn IAnalyzer) {
        if !self.is_built() {
            if self.carry.pending().is_some() {
                analyzer.record_unattributed_read();
            }
            return;
        }
        self.receipt
            .read(
                &brokk_bifrost_analysis::analyzer::workspace_authority::memo_attribution(analyzer),
                |cache, capture| {
                    Ok::<_, std::convert::Infallible>(cache.get(&()).unwrap_or_else(|| {
                        std::sync::Arc::new(capture.build(|| {
                            analyzer.record_unattributed_read();
                            std::sync::Arc::new(GapInputsCell::new())
                        }))
                    }))
                },
            )
            .expect("external receipt lookup is infallible");
        if let Some(entry) = self.index.read().unwrap().get_cloned() {
            super::external::QueryGapRecorder::new(analyzer)
                .whole_index(entry.replay().value().as_ref());
        }
    }

    pub(crate) fn invalidate_inventory_generation(&self, generation: i64) {
        let mut cell = self.index.write().unwrap();
        if cell
            .get_cloned()
            .is_some_and(|entry| entry.value().value().inventory_generation != Some(generation))
        {
            // The generation is global, so each first-bind publication of a
            // provider discards every retained JVM external-index cell once.
            // Publications happen once per provider per store; this is accepted.
            *cell = Arc::new(Self::make_cell(&self.budget, self.memo_budget));
        }
        if self
            .carry
            .pending()
            .is_some_and(|candidate| candidate.value().inventory_generation != Some(generation))
        {
            self.carry.settle();
        }
    }

    /// The index, built by `build` on first use unless the predecessor's index
    /// still holds. The fill records the external inputs under `authority` into
    /// the receipt it inserts.
    #[cfg(test)]
    pub(crate) fn get_or_build(
        &self,
        analyzer: &dyn IAnalyzer,
        authority: (Language, WorkspaceFactFamily),
        sample_artifacts: impl Fn() -> (
            brokk_bifrost_analysis::analyzer::semantic::StableDigest,
            bool,
            [u8; 32],
        ),
        verify_artifacts: impl FnOnce() -> (
            brokk_bifrost_analysis::analyzer::semantic::StableDigest,
            bool,
            [u8; 32],
        ),
        record_carried: impl FnOnce(&super::external::JvmExternalDeclarationIndex),
        build: impl FnOnce() -> std::sync::Arc<super::external::JvmExternalDeclarationIndex>,
    ) -> std::sync::Arc<super::external::JvmExternalDeclarationIndex> {
        self.get_or_build_with_inputs(
            analyzer,
            authority,
            sample_artifacts,
            verify_artifacts,
            record_carried,
            build,
        )
        .index
    }

    pub(crate) fn get_or_build_with_inputs(
        &self,
        analyzer: &dyn IAnalyzer,
        authority: (Language, WorkspaceFactFamily),
        sample_artifacts: impl Fn() -> (
            brokk_bifrost_analysis::analyzer::semantic::StableDigest,
            bool,
            [u8; 32],
        ),
        verify_artifacts: impl FnOnce() -> (
            brokk_bifrost_analysis::analyzer::semantic::StableDigest,
            bool,
            [u8; 32],
        ),
        record_carried: impl FnOnce(&super::external::JvmExternalDeclarationIndex),
        build: impl FnOnce() -> std::sync::Arc<super::external::JvmExternalDeclarationIndex>,
    ) -> JvmExternalAcquisition {
        // Bind selection before this acquisition consumes any inputs.
        // Artifact inputs do not depend on the separately consumed model surface.
        let selection = analyzer.request_workspace_snapshots_for_reads();
        // Keep replacement behind this read guard until the winning receipt
        // has been installed, so an older fill cannot overwrite a newer receipt.
        let cell = self.index.read().unwrap();
        let index = &**cell;
        let mut result = None;
        let mut winning_fill = None;
        let mut registered = false;
        let receipt = self.receipt
            .read(
                &brokk_bifrost_analysis::analyzer::workspace_authority::memo_attribution(analyzer),
                |cache, capture| {
                    let mut built = None;
                    let value =
                        brokk_bifrost_analysis::analyzer::common::replayable_query_cache_cell(
                            analyzer,
                            index,
                            || {
                                let mut value = None;
                                let receipt = capture.build_weighted(|| {
                                    // Name the initial sample in the receipt whether
                                    // the predecessor index is carried or rebuilt.
                                    let (artifact_sample, sample) = capture_query_reads(analyzer, || {
                                        record_external_inputs(
                                            analyzer,
                                            authority.0,
                                            authority.1,
                                            &sample_artifacts,
                                        )
                                    });
                                    let mut carry = CanonicalHasher::new(b"bifrost-jvm-carry-with-stat:v1");
                                    carry.field("reads", &carry_sample_digest(&sample.keys()));
                                    carry.field("stat", &artifact_sample.2);
                                    let inputs = carry.finish();
                                    // The build's own project reads are not recorded a
                                    // second time: recording them would make a
                                    // rebuilt receipt differ from a carried one.
                                    let fill = self.carry.resolve(inputs, sample.is_bounded(), || {
                                        brokk_bifrost_analysis::analyzer::external_carry::build_with_verified_inputs(
                                            &artifact_sample,
                                            build,
                                            || {
                                                let after = verify_artifacts();
                                                after.1.then_some(after)
                                            },
                                        ).into_value(analyzer)
                                    });
                                    if !fill.value().charge_to_budget(&self.budget) {
                                        analyzer.refuse_read_reuse();
                                    }
                                    // A carried index did not run the build that records
                                    // the inventory it was decoded with; record it so the
                                    // carried receipt names what a rebuilt one does.
                                    if self.carry.pending().is_some_and(|candidate| {
                                        std::sync::Arc::ptr_eq(&candidate, &fill)
                                    }) {
                                        record_carried(fill.value().as_ref());
                                    }
                                    // Vacuous for a carried index: it names the
                                    // retained index's own gaps. What decides the
                                    // carry is the artifact sample above.
                                    record_workspace_authority_read(
                                        analyzer,
                                        WorkspaceFactFamily::JvmExternalGaps,
                                        AuthorityInputs::Fact {
                                            language: Language::None,
                                            subject: FactSubject::Whole,
                                            answer: fill.value().gap_identity(),
                                        },
                                    );
                                    value = Some(fill);
                                    (std::sync::Arc::new(GapInputsCell::new()),
                                        std::mem::size_of::<GapInputsCell>() + std::mem::size_of::<JvmGapInputs>()
                                            + 4 * std::mem::size_of::<usize>())
                                });
                                let value = value.expect("builder produced an index");
                                built = Some((std::sync::Arc::clone(&value), receipt));
                                value
                            },
                        );
                    let retained = index
                        .get_cloned()
                        .is_some_and(|retained| std::sync::Arc::ptr_eq(retained.value(), &value));
                    if retained {
                        // The decision is made; the predecessor's index is no
                        // longer a candidate, and its memory can go.
                        self.carry.settle();
                    }
                    result = Some(std::sync::Arc::clone(value.value()));
                    winning_fill = Some(Arc::clone(&value));
                    let receipt = match built {
                        Some((built_value, receipt)) if retained && Arc::ptr_eq(&built_value, &value) => Some(cache.insert((), receipt)),
                        Some((_, receipt)) if !retained => Some(Arc::new(receipt)),
                        _ => cache.get(&()),
                    };
                    registered = retained && receipt.as_ref().is_some_and(|entry| {
                        cache.get(&()).is_some_and(|resident| Arc::ptr_eq(entry, &resident))
                    });
                    Ok::<_, std::convert::Infallible>(receipt.unwrap_or_else(|| {
                        std::sync::Arc::new(capture.build(|| {
                            // A winning index whose bounded receipt was evicted
                            // cannot be certified from freshly sampled inputs.
                            analyzer.record_unattributed_read();
                            std::sync::Arc::new(GapInputsCell::new())
                        }))
                    }))
                },
            )
            .expect("external index initialization is infallible").into_entry();
        let index = result.expect("external lookup produced an owned index");
        #[cfg(test)]
        tests::observe_acquisition_selection();
        let inputs = if registered && receipt.captured_reads().channels.is_bounded() {
            selection.map(|selection| {
                let fill = winning_fill
                    .as_ref()
                    .expect("winning acquisition has a fill");
                // The receipt owns one witness for its acquisition. Repeated
                // lookups share it, and its back-reference is weak (no cycle).
                Arc::clone(receipt.value().get_or_init(|| {
                    Arc::new(JvmGapInputs {
                        registration: Arc::downgrade(&self.index),
                        cell: Arc::downgrade(&cell),
                        fill: Arc::downgrade(fill),
                        receipt: Arc::downgrade(&receipt),
                        selection: Arc::downgrade(&selection),
                        language: authority.0,
                        family: authority.1,
                        expected_inputs: *fill.inputs(),
                        read_digest: brokk_bifrost_analysis::analyzer::read_ledger::read_set_digest(
                            &receipt.captured_reads().materialize_keys(),
                        ),
                    })
                }))
            })
        } else {
            None
        };
        let inputs = inputs.map(|inputs| inputs as Arc<dyn QueryContentInputs>);
        JvmExternalAcquisition { index, inputs }
    }
}

/// The visible JVM dependency inputs of the analyzer's workspace (#12745): the
/// files of the listing, after ignore rules and overlays, that
/// [`is_jvm_dependency_input`] accepts. Artifacts are covered by the content
/// digests of `JvmArtifactInputs`.
pub(crate) struct VisibleDependencyInputs {
    manifests: Vec<brokk_bifrost_core::analyzer::model::ProjectFile>,
    answer: brokk_bifrost_analysis::analyzer::semantic::StableDigest,
}

pub(crate) fn visible_dependency_inputs(
    analyzer: &dyn IAnalyzer,
) -> std::io::Result<VisibleDependencyInputs> {
    use brokk_bifrost_core::analyzer::canonical_hash::CanonicalHasher;
    // The generation's own listing, the view the build reads (#12745).
    let generation =
        brokk_bifrost_analysis::analyzer::workspace::generation_dependency_discovery_project(
            analyzer,
        );
    let files = brokk_bifrost_core::analyzer::project_reads::without_project_reads(|| {
        generation.all_files()
    })?;
    let mut manifests = Vec::new();
    // Only the visible manifests' paths: they detect an ignore-rule or overlay
    // change that shows or hides one. Artifact identity is the content digests
    // of `JvmArtifactInputs`, never a stat identity (#13404).
    let mut entries = Vec::new();
    for file in files {
        if super::dependency_discovery::is_jvm_dependency_input(&file) {
            entries.push(
                brokk_bifrost_analysis::path_utils::workspace_relative_slash_path(file.rel_path()),
            );
            manifests.push(file);
        }
    }
    entries.sort_unstable();
    let mut hash = CanonicalHasher::new(b"bifrost-jvm-dependency-inputs:v3");
    hash.sequence("paths", &entries, |hash, path| {
        hash.field("rel_path", path.as_bytes());
    });
    Ok(VisibleDependencyInputs {
        manifests,
        answer: brokk_bifrost_analysis::analyzer::semantic::StableDigest::from_array(hash.finish()),
    })
}

/// The answer to the `JvmDependencyInputs` fact at the analyzer's generation.
pub(crate) fn visible_dependency_inputs_answer(
    analyzer: &dyn IAnalyzer,
) -> Option<brokk_bifrost_analysis::analyzer::semantic::StableDigest> {
    visible_dependency_inputs(analyzer)
        .ok()
        .map(|visible| visible.answer)
}

/// The answer to the `JvmArtifactInputs` fact at the analyzer's generation.
/// `None` when the sample is not reusable, which invalidates the recorded key.
pub(crate) fn artifact_inputs_answer(
    analyzer: &dyn IAnalyzer,
) -> Option<brokk_bifrost_analysis::analyzer::semantic::StableDigest> {
    let config = crate::analyzer::java::jvm_analyzer_config(analyzer)?;
    let project =
        brokk_bifrost_analysis::analyzer::workspace::generation_dependency_discovery_project(
            analyzer,
        );
    let (digest, reusable, _) =
        brokk_bifrost_core::analyzer::project_reads::without_project_reads(|| {
            super::external::dependency_discovery_sample(analyzer, config, project.as_ref())
        });
    reusable.then_some(digest)
}

/// A fixed-size digest of the recorded input keys, without the source-realm
/// `Scope` key (it changes on every source edit and is not an index input).
fn carry_sample_digest(keys: &[ReadKey]) -> JvmCarrySample {
    use brokk_bifrost_core::analyzer::canonical_hash::CanonicalHasher;
    let keys: Vec<_> = keys
        .iter()
        .filter(|key| !matches!(key, ReadKey::Scope { .. }))
        .collect();
    let mut hash = CanonicalHasher::new(b"bifrost-jvm-external-carry-sample:v1");
    hash.sequence("keys", &keys, |hash, key| {
        hash.field("key", key.canonical_digest().as_bytes())
    });
    hash.finish()
}

#[cfg(test)]
thread_local! {
    static EXTERNAL_INPUT_PROBES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Name every tree input that a JVM external index build reads: the visible
/// dependency inputs as one fact, the content of each visible manifest, and the
/// absence of each conventional manifest path. A manifest that appears,
/// disappears or changes, and an ignore-rule or overlay change that shows or
/// hides one, all change a recorded key.
fn record_external_inputs(
    analyzer: &dyn IAnalyzer,
    language: Language,
    family: WorkspaceFactFamily,
    sample_artifacts: impl Fn() -> (
        brokk_bifrost_analysis::analyzer::semantic::StableDigest,
        bool,
        [u8; 32],
    ),
) -> (
    brokk_bifrost_analysis::analyzer::semantic::StableDigest,
    bool,
    [u8; 32],
) {
    #[cfg(test)]
    EXTERNAL_INPUT_PROBES.set(EXTERNAL_INPUT_PROBES.get() + 1);
    let visible = match visible_dependency_inputs(analyzer) {
        Ok(visible) => visible,
        Err(error) => {
            analyzer.record_query_failure(
                brokk_bifrost_analysis::analyzer::store::StoreError::new(format!(
                    "JVM dependency inventory IO: {error}"
                )),
            );
            return (
                brokk_bifrost_analysis::analyzer::semantic::StableDigest::from_array([0; 32]),
                false,
                [0; 32],
            );
        }
    };
    record_workspace_authority_read(
        analyzer,
        WorkspaceFactFamily::JvmDependencyInputs,
        AuthorityInputs::Fact {
            language: Language::None,
            subject: FactSubject::Whole,
            answer: visible.answer,
        },
    );
    // The jars the index decodes, wherever they live, and the scan that found
    // them: a verifiable fact, recomputed on replay by the same sampler. An
    // unreadable artifact or probe, or an incomplete discovery, is not a fact:
    // the read is unattributed and the receipt is unbounded.
    let (artifacts, artifacts_reusable, stat_sample) =
        brokk_bifrost_core::analyzer::project_reads::without_project_reads(sample_artifacts);
    if artifacts_reusable {
        record_workspace_authority_read(
            analyzer,
            WorkspaceFactFamily::JvmArtifactInputs,
            AuthorityInputs::Fact {
                language: Language::None,
                subject: FactSubject::Whole,
                answer: artifacts,
            },
        );
    } else {
        analyzer.record_unattributed_read();
        analyzer.refuse_read_reuse();
    }
    let project =
        brokk_bifrost_analysis::analyzer::workspace::generation_dependency_discovery_project(
            analyzer,
        );
    let full_build = crate::analyzer::java::jvm_analyzer_config(analyzer).is_some_and(|config| {
        super::dependency_discovery::manifest_scope(project.as_ref(), config).uses_project_build()
    });
    if full_build {
        // A source subset does not own its full-build manifests. The fresh
        // JvmArtifactInputs fact above replays discovery under the independently
        // approved build provider, including its typed metadata failures. Do not
        // demand source-projection File keys for that separate input domain.
        return (artifacts, artifacts_reusable, stat_sample);
    }
    let mut paths = visible
        .manifests
        .iter()
        .map(|file| file.rel_path().to_path_buf())
        .collect::<Vec<_>>();
    paths.extend(
        [
            "pom.xml",
            "settings.xml",
            "build.gradle",
            "build.gradle.kts",
            "settings.gradle",
            "settings.gradle.kts",
            "gradle.properties",
            "gradle.lockfile",
            "gradle/libs.versions.toml",
            "gradle/wrapper/gradle-wrapper.properties",
            ".mvn/maven.config",
            ".mvn/jvm.config",
            ".mvn/extensions.xml",
            ".mvn/wrapper/maven-wrapper.properties",
        ]
        .map(std::path::PathBuf::from),
    );
    paths.sort();
    paths.dedup();
    let keys = paths
        .iter()
        .filter_map(|path| {
            let key = workspace_authority_file_input(
                analyzer,
                language,
                &brokk_bifrost_analysis::path_utils::workspace_relative_slash_path(path),
            );
            if key.is_none() {
                analyzer.record_unattributed_read();
            }
            key
        })
        .collect::<Vec<_>>();
    record_workspace_authority_read(
        analyzer,
        family,
        AuthorityInputs::SourceAndFiles {
            languages: &[Language::Java, Language::Kotlin, Language::Scala],
            files: keys.into(),
        },
    );
    (artifacts, artifacts_reusable, stat_sample)
}

#[cfg(test)]
mod tests {
    thread_local! {
        static ACQUISITION_SELECTION_OBSERVER: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
            const { std::cell::RefCell::new(None) };
    }

    pub(super) fn observe_acquisition_selection() {
        let observer = ACQUISITION_SELECTION_OBSERVER.with(|slot| slot.borrow_mut().take());
        if let Some(observer) = observer {
            observer();
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#12820: JVM acquisition sampled mutable workspace selection twice across one request"
    )]
    fn acquisition_keeps_request_selection_across_publication() {
        use crate::analyzer::java::JavaAnalyzer;
        use brokk_bifrost_analysis::analyzer::AnalyzerQueryScope;
        use brokk_bifrost_analysis::analyzer::multi_analyzer::resolve_analyzer;
        let project = InlineTestProject::with_language(Language::Java)
            .file("App.java", "class App {}")
            .file("pom.xml", "<project/>")
            .build();
        let mut config = AnalyzerConfig::default();
        config.jvm.standard_library_discovery.discover_java_home = false;
        let workspace = project.workspace_analyzer(config);
        let java = resolve_analyzer::<JavaAnalyzer>(workspace.analyzer()).unwrap();
        let _scope = AnalyzerQueryScope::new(workspace.analyzer());
        let pinned = java.inner().request_workspace_snapshots().unwrap();
        struct ClearObserver;
        impl Drop for ClearObserver {
            fn drop(&mut self) {
                ACQUISITION_SELECTION_OBSERVER.with(|slot| {
                    slot.borrow_mut().take();
                });
            }
        }
        let _clear_observer = ClearObserver;
        let published = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let publication = Arc::clone(&java.inner().relational_workspace_snapshots);
        let observer_published = Arc::clone(&published);
        ACQUISITION_SELECTION_OBSERVER.with(|slot| {
            *slot.borrow_mut() = Some(Box::new(move || {
                // Start the publication from the hook itself on a second thread
                // so a skipped hook fails promptly instead of hanging a barrier.
                std::thread::spawn(move || {
                    publication.store(Arc::default());
                })
                .join()
                .expect("publisher thread panicked");
                observer_published.store(true, std::sync::atomic::Ordering::Release);
            }));
        });
        let acquired = java
            .external_declaration_acquisition()
            .expect("external provider available");
        assert!(
            published.load(std::sync::atomic::Ordering::Acquire),
            "expected ACQUISITION_SELECTION_OBSERVER hook to run during acquisition"
        );
        assert!(
            acquired.inputs.is_some(),
            "one request must keep its owned acquisition after publication"
        );
        assert!(
            java.external_declaration_acquisition()
                .expect("external provider available")
                .inputs
                .is_some()
        );
        assert!(Arc::ptr_eq(
            &pinned,
            &java.inner().request_workspace_snapshots().unwrap()
        ));
        assert!(java.inner().selected_workspace_snapshots().is_empty());
    }

    use super::*;
    use crate::inline_project::InlineTestProject;
    use brokk_bifrost_analysis::analyzer::{
        AnalyzerConfig, ChangedFacts, LookupMemo, LookupReplayLimits, NoSummaryAnswers, ReadKey,
        ReadVerdict, capture_query_reads,
    };

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#10470: a completion witness must retain the real winning input receipt across separate requests without adding model reads"
    )]
    fn winning_acquisition_receipt_matches_fresh_consumption_across_closed_requests() {
        use crate::analyzer::java::JavaAnalyzer;
        use brokk_bifrost_analysis::analyzer::multi_analyzer::resolve_analyzer;
        use brokk_bifrost_analysis::analyzer::{AnalyzerQueryScope, current_outer_request};
        let project = InlineTestProject::with_language(Language::Java)
            .file("App.java", "class App {}")
            .file("pom.xml", "<project/>")
            .build();
        let mut config = AnalyzerConfig::default();
        config.jvm.standard_library_discovery.discover_java_home = false;
        let workspace = project.workspace_analyzer(config);
        let java = resolve_analyzer::<JavaAnalyzer>(workspace.analyzer()).unwrap();
        assert!(
            !java.external_index.is_built(),
            "fixture must exercise an actual fresh fill"
        );
        let ((fresh, first_request), fresh_reads) =
            capture_query_reads(workspace.analyzer(), || {
                let request = current_outer_request().expect("fresh producer request");
                (
                    java.external_declaration_acquisition()
                        .expect("external provider available"),
                    request,
                )
            });
        assert!(
            first_request.is_closed(),
            "fresh producer request must be over"
        );
        let witness = fresh.inputs.expect("fresh winning acquisition witness");
        let actual = java
            .external_index
            .receipt
            .read(&memo_attribution(java), |cache, _| {
                Ok::<_, std::convert::Infallible>(
                    cache.get(&()).expect("actual registered winning receipt"),
                )
            })
            .unwrap()
            .into_entry();
        let input = actual.captured_reads();
        let mut expected_keys = input.materialize_keys().to_vec();
        expected_keys.sort();
        let expected_channels = input.channels;
        assert_eq!(
            fresh_reads.keys(),
            expected_keys,
            "fresh winning build-input receipt differs from consumed reads; fresh={:?}, input={:?}",
            fresh_reads.keys(),
            expected_keys
        );
        assert_eq!(fresh_reads.channels(), expected_channels);
        let model_keys = |keys: &[ReadKey]| {
            keys.iter()
                .filter(|key| matches!(key, ReadKey::Models(_)))
                .cloned()
                .collect::<Vec<_>>()
        };
        let expected_models = model_keys(&expected_keys);
        assert_eq!(model_keys(&fresh_reads.keys()), expected_models);
        assert!(
            expected_models.is_empty(),
            "an artifact-index acquisition alone must not consume the model overlay: {expected_models:?}"
        );
        let mut previous_request = first_request;
        for _ in 0..2 {
            let scope = AnalyzerQueryScope::capturing_read_incompleteness(workspace.analyzer());
            let request = current_outer_request().expect("new consuming request");
            assert!(!Arc::ptr_eq(&previous_request, &request));
            assert!(previous_request.is_closed());
            assert!(!request.is_closed());
            let (consumed, reads) = capture_query_reads(workspace.analyzer(), || {
                java.external_declaration_acquisition()
                    .expect("external provider available")
            });
            assert!(Arc::ptr_eq(&fresh.index, &consumed.index));
            assert!(Arc::ptr_eq(
                &witness,
                consumed.inputs.as_ref().expect("same live registration")
            ));
            assert_eq!(
                reads.keys(),
                expected_keys,
                "consumed full input set changed between requests: {:?}",
                reads.keys()
            );
            assert_eq!(reads.channels(), expected_channels);
            assert_eq!(model_keys(&reads.keys()), expected_models);
            assert!(
                witness.current(workspace.analyzer()),
                "held witness must validate in the new current binding"
            );
            assert!(scope.read_completion().is_ok());
            assert!(scope.store_error().is_none());
            // The witness/receipt own data; no request, borrow or read guard
            // has to remain open for the next consumer.
            drop(scope);
            assert!(request.is_closed());
            previous_request = request;
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#10470: a retained JVM completion witness must not outlive its bounded receipt or original fill"
    )]
    fn registered_gap_witness_refuses_eviction_and_cell_replacement_without_probing() {
        use crate::analyzer::java::JavaAnalyzer;
        use brokk_bifrost_analysis::analyzer::multi_analyzer::resolve_analyzer;
        let project = InlineTestProject::new()
            .file("App.java", "class App {}")
            .file("Other.kt", "class Other")
            .file("Third.scala", "class Third")
            .file("pom.xml", "<project/>")
            .build();
        let mut config = AnalyzerConfig::default();
        config.jvm.standard_library_discovery.discover_java_home = false;
        let workspace = project.workspace_analyzer(config);
        let java = resolve_analyzer::<JavaAnalyzer>(workspace.analyzer()).unwrap();
        let _scope =
            brokk_bifrost_analysis::analyzer::AnalyzerQueryScope::new(workspace.analyzer());
        let acquire = || {
            super::super::external::acquire_external_declaration_index(
                java,
                &java.external_index,
                (
                    Language::Java,
                    WorkspaceFactFamily::JavaExternalDeclarations,
                ),
                crate::analyzer::java::jvm_analyzer_config(java).unwrap(),
                brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
                    java.inner().analyzer_store().as_ref(),
                ),
            )
            .expect("external provider available")
        };
        let first = acquire();
        let witness = first
            .inputs
            .expect("real bounded acquisition has a witness");
        let repeated = acquire();
        assert!(
            Arc::ptr_eq(&witness, repeated.inputs.as_ref().unwrap()),
            "repeated reads must share the acquisition witness"
        );
        assert!(witness.current(workspace.analyzer()));
        let actual_receipt = java
            .external_index
            .receipt
            .read(&memo_attribution(java), |cache, _| {
                Ok::<_, std::convert::Infallible>(cache.get(&()).expect("registered receipt"))
            })
            .unwrap()
            .into_entry();
        let owned = actual_receipt.value().get().unwrap();
        let wrong_language = JvmGapInputs {
            registration: owned.registration.clone(),
            cell: owned.cell.clone(),
            fill: owned.fill.clone(),
            receipt: owned.receipt.clone(),
            selection: owned.selection.clone(),
            language: Language::Kotlin,
            family: owned.family,
            expected_inputs: owned.expected_inputs,
            read_digest: owned.read_digest,
        };
        assert!(
            !wrong_language.current(workspace.analyzer()),
            "a Java fill is not Kotlin's authority"
        );
        let kotlin =
            resolve_analyzer::<crate::analyzer::kotlin::KotlinAnalyzer>(workspace.analyzer())
                .unwrap();
        let scala = resolve_analyzer::<crate::analyzer::scala::ScalaAnalyzer>(workspace.analyzer())
            .unwrap();
        for witness in [
            kotlin
                .external_declaration_acquisition()
                .expect("external provider available")
                .inputs
                .unwrap(),
            scala
                .external_declaration_acquisition()
                .expect("external provider available")
                .inputs
                .unwrap(),
        ] {
            assert!(
                witness.current(workspace.analyzer()),
                "the same language owner must validate in a mixed JVM workspace"
            );
        }
        let probes = EXTERNAL_INPUT_PROBES.get();
        java.external_index.receipt.retire_with(|cache| {
            cache.invalidate_all();
            cache.run_pending_tasks();
        });
        for _ in 0..2 {
            assert!(!witness.current(workspace.analyzer()));
            assert_eq!(
                EXTERNAL_INPUT_PROBES.get(),
                probes,
                "eviction must refuse before sampling even while old receipt and witness Arcs live"
            );
        }
        assert!(
            java.external_index.is_built(),
            "eviction leaves the original index alive"
        );
        assert!(
            acquire().inputs.is_none(),
            "a missing receipt is never reconstructed"
        );
        assert_eq!(EXTERNAL_INPUT_PROBES.get(), probes);
        // Restore the actual old receipt, then replace only its cell. Holding
        // the old fill and receipt still cannot certify the new registration.
        java.external_index
            .receipt
            .read(&memo_attribution(java), |cache, _| {
                cache.insert_shared_for_test((), Arc::clone(&actual_receipt));
                Ok::<_, std::convert::Infallible>(Arc::clone(&actual_receipt))
            })
            .unwrap();
        *java.external_index.index.write().unwrap() = Arc::new(ExternalIndexCell::new());
        assert!(!witness.current(workspace.analyzer()));
        assert_eq!(EXTERNAL_INPUT_PROBES.get(), probes);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#10470: a witness census must not hide the heap of a live pointee visited after it"
    )]
    fn witness_weak_census_keeps_live_pointee_children_in_both_visit_orders() {
        use crate::analyzer::java::JavaAnalyzer;
        use brokk_bifrost_analysis::analyzer::multi_analyzer::resolve_analyzer;
        const CHILD_BYTES: usize = 1 << 20;
        let project = InlineTestProject::with_language(Language::Java)
            .file("App.java", "class App {}")
            .file("pom.xml", "<project/>")
            .build();
        let mut config = AnalyzerConfig::default();
        config.jvm.standard_library_discovery.discover_java_home = false;
        let workspace = project.workspace_analyzer(config);
        let java = resolve_analyzer::<JavaAnalyzer>(workspace.analyzer()).unwrap();
        let _scope =
            brokk_bifrost_analysis::analyzer::AnalyzerQueryScope::new(workspace.analyzer());
        let acquired = super::super::external::acquire_external_declaration_index(
            java,
            &java.external_index,
            (
                Language::Java,
                WorkspaceFactFamily::JavaExternalDeclarations,
            ),
            crate::analyzer::java::jvm_analyzer_config(java).unwrap(),
            brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
                java.inner().analyzer_store().as_ref(),
            ),
        )
        .expect("external provider available");
        acquired.inputs.expect("registered witness");
        let receipt = java
            .external_index
            .receipt
            .read(&memo_attribution(java), |cache, _| {
                Ok::<_, std::convert::Infallible>(cache.get(&()).expect("registered receipt"))
            })
            .unwrap()
            .into_entry();
        let witness = receipt.value().get().unwrap();
        // Each pointee is also owned live elsewhere with heap of its own.
        let fill = witness.fill.upgrade().unwrap();
        let cell = witness.cell.upgrade().unwrap();
        let selection = witness.selection.upgrade().unwrap();
        let live_children = |heap: &mut RetainedHeap| {
            heap.arc(&fill, |_, heap| heap.add(CHILD_BYTES));
            heap.arc(&cell, |_, heap| heap.add(CHILD_BYTES));
            heap.arc(&selection, |_, heap| heap.add(CHILD_BYTES));
        };
        let mut witness_only = RetainedHeap::default();
        witness.retained_heap(&mut witness_only);
        let mut witness_first = RetainedHeap::default();
        witness.retained_heap(&mut witness_first);
        live_children(&mut witness_first);
        let mut live_first = RetainedHeap::default();
        live_children(&mut live_first);
        witness.retained_heap(&mut live_first);
        assert_eq!(
            witness_first.bytes(),
            live_first.bytes(),
            "visit order must not change the complete charge"
        );
        assert!(
            witness_first.bytes() >= witness_only.bytes() + 3 * CHILD_BYTES,
            "a live pointee visited after the witness must still charge its children"
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#10470: JVM gap currentness must probe the recorded dependency and negative-manifest inputs"
    )]
    fn registered_gap_witness_refuses_dependency_and_negative_probe_changes() {
        use crate::analyzer::java::JavaAnalyzer;
        use brokk_bifrost_analysis::analyzer::multi_analyzer::resolve_analyzer;
        for (path, after) in [
            ("pom.xml", "<project><!-- changed --></project>"),
            ("gradle.lockfile", "# new lockfile"),
        ] {
            let project = InlineTestProject::with_language(Language::Java)
                .file("App.java", "class App {}")
                .file("pom.xml", "<project/>")
                .build();
            let mut config = AnalyzerConfig::default();
            config.jvm.standard_library_discovery.discover_java_home = false;
            let workspace = project.workspace_analyzer(config);
            let java = resolve_analyzer::<JavaAnalyzer>(workspace.analyzer()).unwrap();
            let _scope =
                brokk_bifrost_analysis::analyzer::AnalyzerQueryScope::new(workspace.analyzer());
            let acquired = super::super::external::acquire_external_declaration_index(
                java,
                &java.external_index,
                (
                    Language::Java,
                    WorkspaceFactFamily::JavaExternalDeclarations,
                ),
                crate::analyzer::java::jvm_analyzer_config(java).unwrap(),
                brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
                    java.inner().analyzer_store().as_ref(),
                ),
            )
            .expect("external provider available");
            let witness = acquired.inputs.expect("registered witness");
            assert!(witness.current(workspace.analyzer()));
            project.file(path).write(after).unwrap();
            assert!(!witness.current(workspace.analyzer()), "changed {path}");
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#12820: JVM NotSelected model read used the library-none digest under a bound host, so the owned gap never validated"
    )]
    fn not_selected_gap_receipt_verifies_under_bound_host() {
        use brokk_bifrost_analysis::analyzer::i_analyzer::QueryReadReceipt;
        use brokk_bifrost_analysis::analyzer::semantic_model::{
            HostActivationContext, VerifiedFirstPartyReleaseInventory,
        };
        use brokk_bifrost_analysis::analyzer::usages::call_relations::CallRelationService;
        use brokk_bifrost_analysis::analyzer::{AnalyzerQueryScope, QueryScope};

        let project = InlineTestProject::with_language(Language::Java)
            .file(
                "App.java",
                "import support.*; import enclosing.*; class App { void first() { Helper.help(); } }",
            )
            .file(
                "support/Helper.java",
                "package support; public class Helper { public static void help() {} }",
            )
            .file(
                "pom.xml",
                "<project><modelVersion>4.0.0</modelVersion><groupId>test</groupId><artifactId>gaps</artifactId><version>1</version><dependencies><dependency><groupId>org.example</groupId><artifactId>staged</artifactId><version>1.0</version></dependency></dependencies></project>",
            )
            .build();
        let mut config = AnalyzerConfig::default();
        config.jvm.standard_library_discovery.discover_java_home = false;
        config.jvm.external_dependencies.repository_roots =
            vec![project.root().join("empty-repository")];
        let workspace = project.workspace_analyzer(config);
        let analyzer = workspace.analyzer();
        let host = HostActivationContext::from_inventory(
            VerifiedFirstPartyReleaseInventory::compiled_default().unwrap(),
            &brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests(),
        )
        .unwrap();
        assert_ne!(
            host.no_model_digest(),
            HostActivationContext::library_none().no_model_digest()
        );
        workspace
            .bind_host_activation_context(Arc::clone(&host))
            .unwrap();
        let declarations = analyzer.get_declarations(&project.file("App.java"));
        let caller = declarations
            .iter()
            .find(|unit| unit.fq_name() == "App.first")
            .unwrap();
        let scope = AnalyzerQueryScope::capturing_read_incompleteness(analyzer);
        let (answer, receipt) = QueryReadReceipt::capture(analyzer, || {
            CallRelationService::outgoing_bounded(
                analyzer,
                scope.token(),
                caller,
                LookupReplayLimits::default().call_relations,
                None,
            )
        });
        assert!(!answer.sites.is_empty(), "workspace target must resolve");
        assert!(scope.read_completion().is_err(), "missing dependency gap");
        drop(scope);
        assert!(
            LookupMemo::new().receipt_inputs_current_for_test(analyzer, &receipt),
            "the owned JVM gap and its canonical model read must verify under the bound host"
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#12820: a per-pass memo hit reused a JVM gap verdict after its registration was replaced"
    )]
    #[brokk_bifrost_test_macros::hardwon(
        "#12820: a per-pass Callees answer-memo hit skipped the live JVM registration recheck"
    )]
    #[brokk_bifrost_test_macros::hardwon(
        "#12820: result-only outgoing calls captured and hashed discarded ledger answers"
    )]
    fn registered_gap_memo_hit_refuses_replaced_registration() {
        use crate::analyzer::java::JavaAnalyzer;
        use brokk_bifrost_analysis::analyzer::i_analyzer::QueryReadReceipt;
        use brokk_bifrost_analysis::analyzer::multi_analyzer::resolve_analyzer;
        use brokk_bifrost_analysis::analyzer::usages::call_relations::CallRelationService;
        use brokk_bifrost_analysis::analyzer::{AnalyzerQueryScope, QueryScope};

        let mut verdicts = Vec::new();
        for evict_receipt in [false, true] {
            let project = InlineTestProject::with_language(Language::Java)
                .file(
                    "App.java",
                    "import support.*; import enclosing.*; class App { void first() { Helper.help(); } void second() { Helper.help(); } }",
                )
                .file(
                    "support/Helper.java",
                    "package support; public class Helper { public static void help() {} }",
                )
                .file(
                    "pom.xml",
                    "<project><modelVersion>4.0.0</modelVersion><groupId>test</groupId><artifactId>gaps</artifactId><version>1</version><dependencies><dependency><groupId>org.example</groupId><artifactId>staged</artifactId><version>1.0</version></dependency></dependencies></project>",
                )
                .build();
            let mut config = AnalyzerConfig::default();
            config.jvm.standard_library_discovery.discover_java_home = false;
            config.jvm.external_dependencies.repository_roots =
                vec![project.root().join("empty-repository")];
            let workspace = project.workspace_analyzer(config);
            let analyzer = workspace.analyzer();
            let java = resolve_analyzer::<JavaAnalyzer>(analyzer).unwrap();
            let declarations = analyzer.get_declarations(&project.file("App.java"));
            let scope = AnalyzerQueryScope::capturing_read_incompleteness(analyzer);
            let receipts = ["App.first", "App.second"].map(|name| {
                let caller = declarations
                    .iter()
                    .find(|unit| unit.fq_name() == name)
                    .unwrap();
                let plain = CallRelationService::outgoing_bounded(
                    analyzer,
                    scope.token(),
                    caller,
                    LookupReplayLimits::default().call_relations,
                    None,
                );
                let (answer, receipt) = QueryReadReceipt::capture(analyzer, || {
                    CallRelationService::outgoing_bounded(
                        analyzer,
                        scope.token(),
                        caller,
                        LookupReplayLimits::default().call_relations,
                        None,
                    )
                });
                assert_eq!(
                    brokk_bifrost_analysis::analyzer::usages::call_relations::call_relation_answer_digest(&plain),
                    brokk_bifrost_analysis::analyzer::usages::call_relations::call_relation_answer_digest(&answer),
                    "result-only and ledger consumers must receive identical call answers",
                );
                assert!(!answer.sites.is_empty(), "workspace target must resolve");
                receipt
            });
            assert!(scope.read_completion().is_err(), "missing dependency gap");
            drop(scope);
            let _inspection_scope = AnalyzerQueryScope::new(analyzer);
            let acquired = java
                .external_declaration_acquisition()
                .expect("external provider available");
            let witness = acquired.inputs.expect("registered acquisition");
            let receipt = java
                .external_index
                .receipt
                .read(&memo_attribution(java), |cache, _| {
                    Ok::<_, std::convert::Infallible>(cache.get(&()).unwrap())
                })
                .unwrap()
                .into_entry();
            let mut memo = LookupMemo::new();
            let before = EXTERNAL_INPUT_PROBES.get();
            assert!(memo.receipt_inputs_current_for_test(analyzer, &receipts[0]));
            let probes = EXTERNAL_INPUT_PROBES.get();
            assert!(
                probes > before,
                "first coverage must verify acquisition inputs"
            );
            let question = brokk_bifrost_analysis::analyzer::LookupQuestion::declaration(
                declarations
                    .iter()
                    .find(|unit| unit.fq_name() == "App.first")
                    .unwrap(),
            );
            let mut outgoing_memo = LookupMemo::new();
            let answer = outgoing_memo.outgoing_answer_for_test(
                &workspace,
                &question,
                LookupReplayLimits::default(),
            );
            assert!(
                matches!(
                    answer,
                    brokk_bifrost_analysis::analyzer::read_verification::LookupReplayAnswer::Answer(
                        Some(_)
                    )
                ),
                "owned outgoing answer must be admitted: {answer:?}"
            );
            let outgoing_probes = EXTERNAL_INPUT_PROBES.get();
            assert_eq!(
                outgoing_memo.outgoing_answer_for_test(
                    &workspace,
                    &question,
                    LookupReplayLimits::default(),
                ),
                answer
            );
            assert_eq!(
                EXTERNAL_INPUT_PROBES.get(),
                outgoing_probes,
                "answer hit must not rehash archives"
            );
            // The second caller's recorded coverage owns the original shared
            // acquisition, even after its registration ceases to back it.
            if evict_receipt {
                java.external_index.receipt.retire_with(|cache| {
                    cache.invalidate_all();
                    cache.run_pending_tasks();
                });
            } else {
                *java.external_index.index.write().unwrap() = Arc::new(ExternalIndexCell::new());
            }
            assert_eq!(
                outgoing_memo.outgoing_answer_for_test(&workspace, &question, LookupReplayLimits::default()),
                brokk_bifrost_analysis::analyzer::read_verification::LookupReplayAnswer::Unavailable,
                "a second unit asking the same Callees question must recheck live registration",
            );
            assert_eq!(
                EXTERNAL_INPUT_PROBES.get(),
                outgoing_probes,
                "refusal must not rehash archives"
            );
            let probes = outgoing_probes;
            assert!(!witness.registration_current(analyzer));
            verdicts.push((
                evict_receipt,
                memo.receipt_inputs_current_for_test(analyzer, &receipts[1]),
            ));
            assert_eq!(
                EXTERNAL_INPUT_PROBES.get(),
                probes,
                "memo hit must not rehash inputs"
            );
            // Keep the old receipt alive through refusal: only its registered
            // bounded cache entry can authorize reuse, never a held Arc.
            drop(receipt);
        }
        assert_eq!(
            verdicts,
            [(false, false), (true, false)],
            "both cell replacement and receipt-only eviction must refuse memo reuse",
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#12820: a failed Callees memo recheck left the stale witness cached forever, blocking re-caching after registration replacement"
    )]
    fn stale_outgoing_coverage_invalidates_on_failed_recheck_and_recaches_new_acquisition() {
        use crate::analyzer::java::JavaAnalyzer;
        use brokk_bifrost_analysis::analyzer::multi_analyzer::resolve_analyzer;
        use brokk_bifrost_analysis::analyzer::read_verification::LookupReplayAnswer;

        let project = InlineTestProject::with_language(Language::Java)
            .file(
                "App.java",
                "import support.*; import enclosing.*; class App { void first() { Helper.help(); } }",
            )
            .file(
                "support/Helper.java",
                "package support; public class Helper { public static void help() {} }",
            )
            .file(
                "pom.xml",
                "<project><modelVersion>4.0.0</modelVersion><groupId>test</groupId><artifactId>gaps</artifactId><version>1</version><dependencies><dependency><groupId>org.example</groupId><artifactId>staged</artifactId><version>1.0</version></dependency></dependencies></project>",
            )
            .build();
        let mut config = AnalyzerConfig::default();
        config.jvm.standard_library_discovery.discover_java_home = false;
        config.jvm.external_dependencies.repository_roots =
            vec![project.root().join("empty-repository")];
        let workspace = project.workspace_analyzer(config);
        let analyzer = workspace.analyzer();
        let java = resolve_analyzer::<JavaAnalyzer>(analyzer).unwrap();
        let declarations = analyzer.get_declarations(&project.file("App.java"));
        let caller = declarations
            .iter()
            .find(|unit| unit.fq_name() == "App.first")
            .unwrap();
        let question = brokk_bifrost_analysis::analyzer::LookupQuestion::declaration(caller);
        let limits = LookupReplayLimits::default();

        let mut outgoing_memo = LookupMemo::new();
        let first = outgoing_memo.outgoing_answer_for_test(&workspace, &question, limits);
        assert!(
            matches!(first, LookupReplayAnswer::Answer(Some(_))),
            "initial outgoing lookup must be admitted: {first:?}"
        );
        assert_eq!(outgoing_memo.lookups_replayed(), 1);
        let probes_after_first = EXTERNAL_INPUT_PROBES.get();
        assert_eq!(
            outgoing_memo.outgoing_answer_for_test(&workspace, &question, limits),
            first
        );
        assert_eq!(outgoing_memo.lookups_replayed(), 1);
        assert_eq!(EXTERNAL_INPUT_PROBES.get(), probes_after_first);

        // Replace the JVM external index registration so the cached witness can
        // never validate again.
        *java.external_index.index.write().unwrap() = Arc::new(ExternalIndexCell::new());

        // The stale-hit recheck refuses without rehashing archives and evicts
        // the stale coverage entry from the memo region.
        assert_eq!(
            outgoing_memo.outgoing_answer_for_test(&workspace, &question, limits),
            LookupReplayAnswer::Unavailable,
            "failed recheck must refuse the stale witness"
        );
        assert_eq!(outgoing_memo.lookups_replayed(), 1);
        assert_eq!(EXTERNAL_INPUT_PROBES.get(), probes_after_first);

        // The next lookup in the same pass misses the evicted entry, recomputes
        // against the fresh registration, and caches the new acquisition.
        let recomputed = outgoing_memo.outgoing_answer_for_test(&workspace, &question, limits);
        assert_eq!(
            recomputed, first,
            "recomputed lookup after eviction must admit the fresh acquisition"
        );
        assert_eq!(
            outgoing_memo.lookups_replayed(),
            2,
            "first lookup after invalidation must miss and recompute"
        );
        let probes_after_recompute = EXTERNAL_INPUT_PROBES.get();

        // The following identical lookup in the same pass hits the newly cached
        // entry without replaying or rehashing archives.
        assert_eq!(
            outgoing_memo.outgoing_answer_for_test(&workspace, &question, limits),
            recomputed
        );
        assert_eq!(
            outgoing_memo.lookups_replayed(),
            2,
            "following identical lookup must hit the new memo entry"
        );
        assert_eq!(
            EXTERNAL_INPUT_PROBES.get(),
            probes_after_recompute,
            "hit on the new memo entry must not rehash archives"
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#12820: Callees memo retained owned completion witnesses without charging their bytes"
    )]
    fn outgoing_coverage_budget_refusal_recomputes_complete_answers() {
        use brokk_bifrost_analysis::analyzer::usages::call_relations::CallRelationService;
        use brokk_bifrost_analysis::analyzer::{AnalyzerQueryScope, QueryScope};
        let project = InlineTestProject::with_language(Language::Java)
            .file(
                "App.java",
                "class App { void first() { second(); second(); } void second() {} }",
            )
            .build();
        let mut config = AnalyzerConfig {
            retention_budget_bytes: Some(0),
            ..AnalyzerConfig::default()
        };
        config.jvm.standard_library_discovery.discover_java_home = false;
        let workspace = project.workspace_analyzer(config);
        let analyzer = workspace.analyzer();
        let declarations = analyzer.get_declarations(&project.file("App.java"));
        let caller = declarations
            .iter()
            .find(|unit| unit.fq_name() == "App.first")
            .unwrap();
        let scope = AnalyzerQueryScope::new(analyzer);
        let plain = CallRelationService::outgoing_bounded(
            analyzer,
            scope.token(),
            caller,
            LookupReplayLimits::default().call_relations,
            None,
        );
        assert!(!plain.sites.is_empty());
        let question = brokk_bifrost_analysis::analyzer::LookupQuestion::declaration(caller);
        let limits = LookupReplayLimits::default();
        let mut memo = LookupMemo::new();
        let first = memo.outgoing_answer_for_test(&workspace, &question, limits);
        assert!(
            matches!(
                first,
                brokk_bifrost_analysis::analyzer::read_verification::LookupReplayAnswer::Answer(
                    Some(_)
                )
            ),
            "low-budget computation must still answer: {first:?}"
        );
        assert!(
            memo.is_empty(),
            "refused coverage must not leave an answer memo entry"
        );
        assert_eq!(
            memo.outgoing_answer_for_test(&workspace, &question, limits),
            first
        );
        assert!(
            memo.is_empty(),
            "refused coverage must not leave an answer memo entry"
        );
        let regions = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
            workspace.store().unwrap().as_ref(),
        )
        .retention_budget()
        .snapshot()
        .regions;
        assert!(
            regions
                .iter()
                .any(|region| region.name == "lookup-outgoing-coverage"),
            "coverage must use the existing store budget: {regions:?}"
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#12820: VerifiedInputs held a strong Arc to the acquisition witness across eviction and refused admission"
    )]
    fn verified_inputs_keeps_weak_identity_so_eviction_drops_gap_witness() {
        use crate::analyzer::java::JavaAnalyzer;
        use brokk_bifrost_analysis::analyzer::AnalyzerQueryScope;
        use brokk_bifrost_analysis::analyzer::multi_analyzer::resolve_analyzer;
        use brokk_bifrost_analysis::analyzer::workspace::WorkspaceAnalyzer;

        for retention_budget_bytes in [None, Some(0)] {
            let project = InlineTestProject::with_language(Language::Java)
                .file(
                    "App.java",
                    "import support.*; import enclosing.*; class App { void first() { Helper.help(); } void second() { Helper.help(); } }",
                )
                .file(
                    "support/Helper.java",
                    "package support; public class Helper { public static void help() {} }",
                )
                .file(
                    "pom.xml",
                    "<project><modelVersion>4.0.0</modelVersion><groupId>test</groupId><artifactId>gaps</artifactId><version>1</version><dependencies><dependency><groupId>org.example</groupId><artifactId>staged</artifactId><version>1.0</version></dependency></dependencies></project>",
                )
                .build();
            let mut config = AnalyzerConfig::default();
            config.jvm.standard_library_discovery.discover_java_home = false;
            config.jvm.external_dependencies.repository_roots =
                vec![project.root().join("empty-repository")];
            let store_budget =
                brokk_bifrost_core::retention_budget::RetentionBudget::for_test_capacity(
                    retention_budget_bytes.unwrap_or_else(|| config.retention_budget_bytes()),
                );
            let workspace = WorkspaceAnalyzer::build_ephemeral_footgun_with_budget(
                project.project_dyn(),
                config,
                &store_budget,
            )
            .expect("ephemeral inline workspace should build");
            let analyzer = workspace.analyzer();
            let java = resolve_analyzer::<JavaAnalyzer>(analyzer).unwrap();
            let declarations = analyzer.get_declarations(&project.file("App.java"));
            let first_q = brokk_bifrost_analysis::analyzer::LookupQuestion::declaration(
                declarations
                    .iter()
                    .find(|unit| unit.fq_name() == "App.first")
                    .unwrap(),
            );
            let second_q = brokk_bifrost_analysis::analyzer::LookupQuestion::declaration(
                declarations
                    .iter()
                    .find(|unit| unit.fq_name() == "App.second")
                    .unwrap(),
            );
            if retention_budget_bytes == Some(0) {
                // With the JVM external index slot budgeted on the store's
                // retention budget, a 0-byte store budget refuses both slot
                // and receipt retention, so no gap witness is retained at all.
                let before = store_budget.accounted_bytes();
                let _scope = AnalyzerQueryScope::new(analyzer);
                assert!(
                    java.external_declaration_acquisition()
                        .expect("external provider available")
                        .inputs
                        .is_none(),
                    "0-byte budget must refuse retaining a JVM gap witness"
                );
                assert!(!java.external_index.is_built());
                assert_eq!(store_budget.accounted_bytes(), before);
                continue;
            }
            let weak_witness = {
                let _scope = AnalyzerQueryScope::new(analyzer);
                std::sync::Arc::downgrade(
                    &java
                        .external_declaration_acquisition()
                        .expect("external provider available")
                        .inputs
                        .expect("registered JVM gap witness"),
                )
            };
            assert!(weak_witness.strong_count() >= 1);

            let mut memo = LookupMemo::new();
            let limits = LookupReplayLimits::default();
            let first = memo.outgoing_answer_for_test(&workspace, &first_q, limits);
            assert!(
                matches!(
                    first,
                    brokk_bifrost_analysis::analyzer::read_verification::LookupReplayAnswer::Answer(
                        Some(_)
                    )
                ),
                "retention_budget_bytes={retention_budget_bytes:?}: {first:?}"
            );
            let probes_after_first = EXTERNAL_INPUT_PROBES.get();
            let second = memo.outgoing_answer_for_test(&workspace, &second_q, limits);
            assert!(
                matches!(
                    second,
                    brokk_bifrost_analysis::analyzer::read_verification::LookupReplayAnswer::Answer(
                        Some(_)
                    )
                ),
                "retention_budget_bytes={retention_budget_bytes:?}: {second:?}"
            );
            assert_eq!(
                EXTERNAL_INPUT_PROBES.get(),
                probes_after_first,
                "second caller in the same pass must share the verified acquisition verdict"
            );

            assert_eq!(
                memo.outgoing_answer_for_test(&workspace, &first_q, limits),
                first
            );
            assert_eq!(EXTERNAL_INPUT_PROBES.get(), probes_after_first);
            memo.evict_outgoing_coverage_for_test();
            let budget = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
                workspace.store().unwrap().as_ref(),
            )
            .retention_budget();
            let _reclaim_all_optional =
                brokk_bifrost_core::retention_budget::AllocationCharge::acquire_required(
                    budget,
                    usize::try_from(budget.capacity_bytes()).unwrap_or(usize::MAX),
                );
            budget.run_pending_tasks();

            java.external_index.receipt.retire_with(|cache| {
                cache.invalidate_all();
                cache.run_pending_tasks();
            });
            brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
                workspace.store().unwrap().as_ref(),
            )
            .retention_budget()
            .run_pending_tasks();
            assert_eq!(
                weak_witness.strong_count(),
                0,
                "retention_budget_bytes={retention_budget_bytes:?}: VerifiedInputs must not keep a strong Arc after coverage and receipt eviction"
            );
            drop(memo);
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#12820: a verification memo hit accepted a JVM gap after another provider advanced the shared inventory generation"
    )]
    #[brokk_bifrost_test_macros::hardwon(
        "#12820: a per-pass Callees answer-memo hit skipped the live JVM registration recheck"
    )]
    fn registered_gap_memo_hit_refuses_advanced_inventory_generation() {
        use crate::analyzer::java::JavaAnalyzer;
        use brokk_bifrost_analysis::analyzer::i_analyzer::QueryReadReceipt;
        use brokk_bifrost_analysis::analyzer::multi_analyzer::resolve_analyzer;
        use brokk_bifrost_analysis::analyzer::usages::call_relations::CallRelationService;
        use brokk_bifrost_analysis::analyzer::{AnalyzerQueryScope, QueryScope};

        let project = InlineTestProject::with_language(Language::Java)
            .file(
                "App.java",
                "import support.*; import enclosing.*; class App { void first() { Helper.help(); } void second() { Helper.help(); } }",
            )
            .file(
                "support/Helper.java",
                "package support; public class Helper { public static void help() {} }",
            )
            .file(
                "pom.xml",
                "<project><modelVersion>4.0.0</modelVersion><groupId>test</groupId><artifactId>gaps</artifactId><version>1</version><dependencies><dependency><groupId>org.example</groupId><artifactId>staged</artifactId><version>1.0</version></dependency></dependencies></project>",
            )
            .build();
        let mut config = AnalyzerConfig::default();
        config.jvm.standard_library_discovery.discover_java_home = false;
        config.jvm.external_dependencies.repository_roots =
            vec![project.root().join("empty-repository")];
        let workspace = project.workspace_analyzer(config);
        let analyzer = workspace.analyzer();
        let java = resolve_analyzer::<JavaAnalyzer>(analyzer).unwrap();
        let declarations = analyzer.get_declarations(&project.file("App.java"));
        let scope = AnalyzerQueryScope::capturing_read_incompleteness(analyzer);
        let receipts = ["App.first", "App.second"].map(|name| {
            let caller = declarations
                .iter()
                .find(|unit| unit.fq_name() == name)
                .unwrap();
            let (answer, receipt) = QueryReadReceipt::capture(analyzer, || {
                CallRelationService::outgoing_bounded(
                    analyzer,
                    scope.token(),
                    caller,
                    LookupReplayLimits::default().call_relations,
                    None,
                )
            });
            assert!(!answer.sites.is_empty(), "workspace target must resolve");
            receipt
        });
        assert!(scope.read_completion().is_err(), "missing dependency gap");
        drop(scope);
        let _inspection_scope = AnalyzerQueryScope::new(analyzer);
        let acquired = java
            .external_declaration_acquisition()
            .expect("external provider available");
        let witness = acquired.inputs.expect("registered acquisition");
        let receipt = java
            .external_index
            .receipt
            .read(&memo_attribution(java), |cache, _| {
                Ok::<_, std::convert::Infallible>(cache.get(&()).unwrap())
            })
            .unwrap()
            .into_entry();
        let mut memo = LookupMemo::new();
        let before = EXTERNAL_INPUT_PROBES.get();
        assert!(memo.receipt_inputs_current_for_test(analyzer, &receipts[0]));
        let probes = EXTERNAL_INPUT_PROBES.get();
        assert!(
            probes > before,
            "first coverage must verify acquisition inputs"
        );
        let question = brokk_bifrost_analysis::analyzer::LookupQuestion::declaration(
            declarations
                .iter()
                .find(|unit| unit.fq_name() == "App.first")
                .unwrap(),
        );
        let mut outgoing_memo = LookupMemo::new();
        let answer = outgoing_memo.outgoing_answer_for_test(
            &workspace,
            &question,
            LookupReplayLimits::default(),
        );
        assert!(
            matches!(
                answer,
                brokk_bifrost_analysis::analyzer::read_verification::LookupReplayAnswer::Answer(
                    Some(_)
                )
            ),
            "owned outgoing answer must be admitted: {answer:?}"
        );
        let outgoing_probes = EXTERNAL_INPUT_PROBES.get();
        assert_eq!(
            outgoing_memo.outgoing_answer_for_test(
                &workspace,
                &question,
                LookupReplayLimits::default(),
            ),
            answer
        );
        assert_eq!(
            EXTERNAL_INPUT_PROBES.get(),
            outgoing_probes,
            "answer hit must not rehash archives"
        );
        let store = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
            java.inner().analyzer_store().as_ref(),
        );
        let generation = store.jvm_external_inventory_generation().unwrap();
        let types: Vec<brokk_bifrost_analysis::analyzer::semantic_model::TypeFact> =
            serde_json::from_value(serde_json::json!([{
                "id": "other-owner", "name": "other.Provider", "type_kind": "class",
                "visibility": "public",
                "locator": {"kind": "artifact", "path": "other.jar", "symbol": "other.Provider"}
            }]))
            .unwrap();
        store
            .publish_jvm_external_inventory_facts("other-provider".into(), &types, &[], true)
            .unwrap();
        assert!(store.jvm_external_inventory_generation().unwrap() > generation);
        // Only the shared store changed: the acquisition still has its original
        // registered cell, fill and receipt, which remain alive throughout.
        assert!(
            receipt
                .value()
                .get()
                .unwrap()
                .registered(java, &java.external_index)
        );
        assert_eq!(
            outgoing_memo.outgoing_answer_for_test(
                &workspace,
                &question,
                LookupReplayLimits::default()
            ),
            brokk_bifrost_analysis::analyzer::read_verification::LookupReplayAnswer::Unavailable,
            "a second unit asking the same Callees question must recheck live registration",
        );
        assert_eq!(
            EXTERNAL_INPUT_PROBES.get(),
            outgoing_probes,
            "refusal must not rehash archives"
        );
        let probes = outgoing_probes;
        assert!(!memo.receipt_inputs_current_for_test(analyzer, &receipts[1]));
        assert_eq!(
            EXTERNAL_INPUT_PROBES.get(),
            probes,
            "memo hit must refuse the changed inventory without rehashing inputs"
        );
        assert!(!witness.current(analyzer));
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#8148: a binary .mvn/wrapper/maven-wrapper.jar authority input refused every JVM external index fill"
    )]
    fn binary_wrapper_inputs_retain_external_index_and_properties_invalidate() {
        let project = InlineTestProject::with_language(Language::Java)
            .file("App.java", "class App {}")
            .file("pom.xml", "<project/>")
            .file(".mvn/wrapper/maven-wrapper.jar", "PK\0\0")
            .file("buildSrc/resource.bin", "binary\0resource")
            .file(
                ".mvn/wrapper/maven-wrapper.properties",
                "distributionUrl=first",
            )
            .build();
        for path in [".mvn/wrapper/maven-wrapper.jar", "buildSrc/resource.bin"] {
            std::fs::write(project.file(path).abs_path(), b"PK\0\xff").unwrap();
        }
        let base = project.workspace_analyzer(AnalyzerConfig::default());
        let java = brokk_bifrost_analysis::analyzer::multi_analyzer::resolve_analyzer::<
            crate::analyzer::java::JavaAnalyzer,
        >(base.analyzer())
        .unwrap();
        let (first, reads) = capture_query_reads(base.analyzer(), || {
            java.external_declaration_index()
                .expect("external provider available")
        });
        let (second, warm) = capture_query_reads(base.analyzer(), || {
            java.external_declaration_index()
                .expect("external provider available")
        });
        assert!(
            std::sync::Arc::ptr_eq(&first, &second),
            "external index rebuilt"
        );
        assert_eq!(reads.unattributed_reads(), 0, "{reads:?}");
        assert_eq!(warm.unattributed_reads(), 0, "{warm:?}");
        assert_eq!(reads.keys(), warm.keys());
        assert!(
            warm.keys()
                .iter()
                .any(|key| matches!(key, ReadKey::File { rel_path, .. }
            if rel_path.as_ref() == "buildSrc/resource.bin")),
            "{warm:?}"
        );
        assert!(
            !warm
                .keys()
                .iter()
                .any(|key| matches!(key, ReadKey::File { rel_path, .. }
            if rel_path.as_ref() == ".mvn/wrapper/maven-wrapper.jar")),
            "{warm:?}"
        );
        let verify = |head: &brokk_bifrost_analysis::analyzer::workspace::WorkspaceAnalyzer| {
            brokk_bifrost_analysis::analyzer::read_verification::verify_read_set(
                head,
                &ChangedFacts::between(&base, head),
                &brokk_bifrost_analysis::test_support::read_ledger_test_inputs(),
                &warm.keys(),
                LookupReplayLimits::default(),
                &NoSummaryAnswers,
                &mut LookupMemo::new(),
            )
        };
        assert_eq!(verify(&base), ReadVerdict::Unchanged);
        project
            .file(".mvn/wrapper/maven-wrapper.properties")
            .write("distributionUrl=second")
            .unwrap();
        let edited = project.workspace_analyzer(AnalyzerConfig::default());
        assert_ne!(verify(&edited), ReadVerdict::Unchanged);
    }

    const VERSIONED_POM: &str = "<project><dependencies><dependency><groupId>com.example</groupId><artifactId>missing-lib</artifactId><version>1.2.3</version></dependency></dependencies></project>";

    fn jvm_source(language: Language) -> (&'static str, &'static str) {
        match language {
            Language::Java => ("App.java", "class App {}"),
            Language::Kotlin => ("App.kt", "class App"),
            Language::Scala => ("App.scala", "class App"),
            _ => unreachable!(),
        }
    }

    fn external_index_of(
        workspace: &brokk_bifrost_analysis::analyzer::workspace::WorkspaceAnalyzer,
        language: Language,
    ) -> std::sync::Arc<super::super::external::JvmExternalDeclarationIndex> {
        use brokk_bifrost_analysis::analyzer::multi_analyzer::resolve_analyzer;
        let analyzer = workspace.analyzer();
        match language {
            Language::Java => resolve_analyzer::<crate::analyzer::java::JavaAnalyzer>(analyzer)
                .unwrap()
                .external_declaration_index()
                .expect("external provider available"),
            Language::Kotlin => {
                resolve_analyzer::<crate::analyzer::kotlin::KotlinAnalyzer>(analyzer)
                    .unwrap()
                    .external_declaration_index()
                    .expect("external provider available")
            }
            Language::Scala => resolve_analyzer::<crate::analyzer::scala::ScalaAnalyzer>(analyzer)
                .unwrap()
                .external_declaration_index()
                .expect("external provider available"),
            _ => unreachable!(),
        }
    }

    /// Assert that `updated` answers like a from-scratch analyzer over the same
    /// tree: same gaps and same dispatch behavior.
    fn assert_equals_from_scratch(
        project: &crate::inline_project::BuiltInlineTestProject,
        updated: &std::sync::Arc<super::super::external::JvmExternalDeclarationIndex>,
        language: Language,
        config: AnalyzerConfig,
    ) {
        let scratch = project.workspace_analyzer(config);
        let scratch = external_index_of(&scratch, language);
        assert_eq!(
            updated.gap_identity(),
            scratch.gap_identity(),
            "{language:?}"
        );
        assert_eq!(
            updated.dispatch_behavior_identity(),
            scratch.dispatch_behavior_identity(),
            "{language:?}"
        );
    }

    /// An ignore-file edit changes which manifests `all_files()` shows, but
    /// `changed_files` holds only the ignore file.
    fn ignore_edit_probe(language: Language, initially_ignored: bool) {
        let (name, source) = jvm_source(language);
        let mut builder = InlineTestProject::with_language(language)
            .file(name, source)
            .file("pom.xml", VERSIONED_POM);
        if initially_ignored {
            builder = builder.file(".gitignore", "pom.xml\n");
        }
        let project = builder.build();
        let base = project.workspace_analyzer(AnalyzerConfig::default());
        let before = external_index_of(&base, language);
        let ignore = project.file(".gitignore");
        ignore
            .write(if initially_ignored {
                "# reveal\n"
            } else {
                "pom.xml\n"
            })
            .unwrap();
        let updated = base.update(&std::collections::BTreeSet::from([ignore]));
        let after = external_index_of(&updated, language);
        assert!(
            !std::sync::Arc::ptr_eq(&before, &after),
            "an ignore edit carried a stale external index for {language:?}"
        );
        assert_equals_from_scratch(&project, &after, language, AnalyzerConfig::default());
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#12745: a .gitignore edit carried a stale JVM external index"
    )]
    fn gitignore_edit_hiding_or_revealing_a_manifest_does_not_carry_the_index() {
        for language in [Language::Java, Language::Kotlin, Language::Scala] {
            ignore_edit_probe(language, false);
            ignore_edit_probe(language, true);
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#12745: a carried JVM external index lost its receipt, so warm reads were unattributed"
    )]
    fn edit_touching_no_dependency_carries_the_index_with_the_from_scratch_receipt() {
        for language in [Language::Java, Language::Kotlin, Language::Scala] {
            let (name, source) = jvm_source(language);
            let project = InlineTestProject::with_language(language)
                .file(name, source)
                .file("pom.xml", VERSIONED_POM)
                .file("build.gradle.kts", "plugins {}")
                .build();
            let base = project.workspace_analyzer(AnalyzerConfig::default());
            let (before, _) =
                capture_query_reads(base.analyzer(), || external_index_of(&base, language));
            let app = project.file(name);
            app.write(format!("{source}\nclass Other")).unwrap();
            // A new source file changes the workspace listing but no dependency.
            let added = project.file("Added.txt");
            added.write("not a manifest").unwrap();
            let updated = base.update(&std::collections::BTreeSet::from([app, added]));
            let (first, first_reads) =
                capture_query_reads(updated.analyzer(), || external_index_of(&updated, language));
            let (second, second_reads) =
                capture_query_reads(updated.analyzer(), || external_index_of(&updated, language));
            let scratch = project.workspace_analyzer(AnalyzerConfig::default());
            let (_, scratch_reads) =
                capture_query_reads(scratch.analyzer(), || external_index_of(&scratch, language));
            assert!(
                std::sync::Arc::ptr_eq(&before, &first),
                "{language:?}: an edit touching no dependency rebuilt the index"
            );
            assert!(std::sync::Arc::ptr_eq(&first, &second));
            for reads in [&first_reads, &second_reads] {
                assert_eq!(reads.unattributed_reads(), 0, "{language:?}: {reads:?}");
                assert_eq!(reads.keys(), scratch_reads.keys(), "{language:?}");
            }
            assert_eq!(scratch_reads.unattributed_reads(), 0);
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#12745: a jar rewritten in place under an in-workspace root left a stale JVM external index"
    )]
    fn jar_rewritten_in_place_under_a_workspace_root_does_not_carry_the_index() {
        use super::super::external::{TestClassFile, TestClassMethod, write_test_class_jar};
        for language in [Language::Java, Language::Kotlin, Language::Scala] {
            let (name, source) = jvm_source(language);
            let project = InlineTestProject::with_language(language)
                .file(name, source)
                .file("libs/readme.txt", "jars live here")
                .build();
            let jar = project.file("libs/dep.jar");
            let write_jar = |methods: &[TestClassMethod<'_>]| {
                write_test_class_jar(
                    &jar.abs_path(),
                    &[TestClassFile {
                        internal_name: "org/example/Dep",
                        super_internal_name: "java/lang/Object",
                        methods,
                        private_nested: false,
                    }],
                );
            };
            write_jar(&[]);
            let config = || AnalyzerConfig {
                jvm: brokk_bifrost_core::analyzer::config::JvmAnalyzerConfig {
                    external_dependencies:
                        brokk_bifrost_core::analyzer::config::JvmExternalDependencies {
                            artifact_paths: vec![
                                brokk_bifrost_core::analyzer::config::JvmExternalArtifact {
                                    artifact_path: jar.abs_path(),
                                    ..Default::default()
                                },
                            ],
                            ..Default::default()
                        },
                    ..Default::default()
                },
                ..AnalyzerConfig::default()
            };
            let base = project.workspace_analyzer(config());
            let before = external_index_of(&base, language);
            // Same path, different bytes: the content digest moves.
            write_jar(&[TestClassMethod {
                name: "added",
                descriptor: "()V",
                is_static: false,
            }]);
            let updated = base.update(&std::collections::BTreeSet::from([jar.clone()]));
            let after = external_index_of(&updated, language);
            assert!(
                !std::sync::Arc::ptr_eq(&before, &after),
                "{language:?}: a jar rewritten in place carried a stale index"
            );
            assert_ne!(
                before.dispatch_behavior_identity(),
                after.dispatch_behavior_identity(),
                "{language:?}: the rewrite must change what the index answers"
            );
            assert_equals_from_scratch(&project, &after, language, config());
            // The rebuild published the new jar's inventory, so the next read
            // rebuilds once more (#13384); the carry is tested from that
            // settled index.
            let after = external_index_of(&updated, language);
            // Nothing changed since: the index is carried and still equals it.
            let again = base_update_again(&updated);
            assert!(
                std::sync::Arc::ptr_eq(&after, &external_index_of(&again, language)),
                "{language:?}: an unchanged jar must keep the index"
            );
        }
    }

    const REPO_POM: &str = "<project><dependencies><dependency><groupId>com.example</groupId><artifactId>lib</artifactId><version>1.2.3</version></dependency></dependencies></project>";

    fn repo_jar(repo: &std::path::Path) -> std::path::PathBuf {
        repo.join("com/example/lib/1.2.3/lib-1.2.3.jar")
    }

    fn write_repo_jar(repo: &std::path::Path, extra_method: bool) {
        use super::super::external::{TestClassFile, TestClassMethod, write_test_class_jar};
        let jar = repo_jar(repo);
        std::fs::create_dir_all(jar.parent().unwrap()).unwrap();
        let methods = [TestClassMethod {
            name: "added",
            descriptor: "()V",
            is_static: false,
        }];
        write_test_class_jar(
            &jar,
            &[TestClassFile {
                internal_name: "org/example/Dep",
                super_internal_name: "java/lang/Object",
                methods: if extra_method { &methods } else { &[] },
                private_nested: false,
            }],
        );
    }

    fn repo_config(repo: &std::path::Path) -> AnalyzerConfig {
        AnalyzerConfig {
            jvm: brokk_bifrost_core::analyzer::config::JvmAnalyzerConfig {
                external_dependencies:
                    brokk_bifrost_core::analyzer::config::JvmExternalDependencies {
                        repository_roots: vec![repo.to_path_buf()],
                        ..Default::default()
                    },
                ..Default::default()
            },
            ..AnalyzerConfig::default()
        }
    }

    /// Edit a workspace source file so the next generation exists, leaving every
    /// dependency input alone.
    fn edit_source(
        project: &crate::inline_project::BuiltInlineTestProject,
        base: &brokk_bifrost_analysis::analyzer::workspace::WorkspaceAnalyzer,
        name: &str,
        source: &str,
    ) -> brokk_bifrost_analysis::analyzer::workspace::WorkspaceAnalyzer {
        let file = project.file(name);
        file.write(format!("{source}\nclass Edited")).unwrap();
        base.update(&std::collections::BTreeSet::from([file]))
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#19428: bounded JVM probes must not become store failures"
    )]
    fn bounded_live_fileset_optional_jvm_input() {
        // #18888 (5b71084f288) already recognizes the direct containment refusal.
        use brokk_bifrost_analysis::analyzer::multi_analyzer::resolve_analyzer;
        use brokk_bifrost_analysis::analyzer::{
            AnalyzerQueryScope, Project, ProjectFile, workspace::WorkspaceAnalyzer,
        };
        use brokk_bifrost_core::analyzer::project::{FileSetProject, metadata_project};
        use std::path::{Path, PathBuf};
        for present in [false, true] {
            let root = tempfile::tempdir().unwrap();
            std::fs::write(root.path().join("Example.java"), "class Example {}\n").unwrap();
            if present {
                std::fs::create_dir(root.path().join(".mvn")).unwrap();
                std::fs::write(root.path().join(".mvn/extensions.xml"), "<extensions/>").unwrap();
            }
            let project = Arc::new(FileSetProject::new(
                root.path(),
                [PathBuf::from("Example.java")],
            ));
            let workspace = WorkspaceAnalyzer::build_ephemeral_footgun(
                project as Arc<dyn Project>,
                AnalyzerConfig::default(),
            )
            .unwrap();
            let analyzer = workspace.analyzer();
            let java = resolve_analyzer::<crate::analyzer::java::JavaAnalyzer>(analyzer).unwrap();
            let rel = Path::new(".mvn/extensions.xml");
            let meta = metadata_project(analyzer.project(), rel);
            let file = ProjectFile::new(meta.root().to_path_buf(), rel);
            let error = meta.read_file_snapshot(&file).unwrap_err();
            assert!(brokk_bifrost_core::contained_read::refusal(&error).is_some());
            let _scope = AnalyzerQueryScope::new(analyzer);
            let (acquired, reads) =
                capture_query_reads(analyzer, || java.external_declaration_acquisition());
            assert!(reads.unattributed_reads() > 0);
            assert!(!reads.keys().iter().any(|key| matches!(key, ReadKey::PathAbsent { rel_path, .. } if rel_path.as_ref() == ".mvn/extensions.xml")));
            assert!(
                analyzer
                    .get_all_declarations()
                    .iter()
                    .any(|unit| unit.identifier() == "Example")
            );
            assert!(
                !reads.store_failed(),
                "optional probe generated StoreFailure"
            );
            assert!(!reads.is_bounded());
            assert!(acquired.expect("acquisition completes").inputs.is_none());
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#19428: bounded JVM probes must not become store failures"
    )]
    fn pinned_bounded_fileset_optional_jvm_input() {
        use brokk_bifrost_analysis::analyzer::multi_analyzer::resolve_analyzer;
        use brokk_bifrost_analysis::analyzer::{
            AnalyzerQueryScope, Project, ProjectFile, workspace::WorkspaceAnalyzer,
        };
        use brokk_bifrost_core::analyzer::project::{FileSetProject, metadata_project};
        use std::path::{Path, PathBuf};
        for present in [false, true] {
            let root = tempfile::tempdir().unwrap();
            std::fs::write(root.path().join("Example.java"), "class Example {}\n").unwrap();
            if present {
                std::fs::create_dir(root.path().join(".mvn")).unwrap();
                std::fs::write(root.path().join(".mvn/extensions.xml"), "<extensions/>").unwrap();
            }
            let project = Arc::new(FileSetProject::new(
                root.path(),
                [PathBuf::from("Example.java")],
            ));
            let workspace = WorkspaceAnalyzer::build_ephemeral_footgun(
                project as Arc<dyn Project>,
                AnalyzerConfig::default(),
            )
            .unwrap();
            let view = workspace
                .pin_current_view(&brokk_bifrost_analysis::CancellationToken::new())
                .unwrap();
            let analyzer = view.analyzer().analyzer();
            let java = resolve_analyzer::<crate::analyzer::java::JavaAnalyzer>(analyzer).unwrap();
            let rel = Path::new(".mvn/extensions.xml");
            let meta = metadata_project(analyzer.project(), rel);
            let file = ProjectFile::new(meta.root().to_path_buf(), rel);
            let error = meta.read_file_snapshot(&file).unwrap_err();
            assert!(brokk_bifrost_core::analyzer::project_reads::pinned_bytes_unavailable(&error));
            let _scope = AnalyzerQueryScope::new(analyzer);
            let ((acquired, receipt), reads) = capture_query_reads(analyzer, || {
                brokk_bifrost_analysis::analyzer::i_analyzer::QueryReadReceipt::capture(
                    analyzer,
                    || java.external_declaration_acquisition(),
                )
            });
            assert!(
                receipt.incomplete_reasons().iter().any(|reason| matches!(
                    reason,
                    brokk_bifrost_analysis::analyzer::QueryReadIncomplete::StructureUnavailable(_)
                )),
                "{:?}",
                receipt.incomplete_reasons()
            );
            assert!(reads.unattributed_reads() > 0);
            assert!(!reads.keys().iter().any(|key| matches!(key, ReadKey::PathAbsent { rel_path, .. } if rel_path.as_ref() == ".mvn/extensions.xml")));
            assert!(
                analyzer
                    .get_all_declarations()
                    .iter()
                    .any(|unit| unit.identifier() == "Example")
            );
            assert!(
                !reads.store_failed(),
                "optional probe generated StoreFailure"
            );
            assert!(!reads.is_bounded());
            assert!(acquired.expect("acquisition completes").inputs.is_none());
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#19515: ledger-free JVM authority reads lost unavailable manifests"
    )]
    fn pinned_ledger_free_manifest_on_repeated_acquisition() {
        use brokk_bifrost_analysis::analyzer::multi_analyzer::resolve_analyzer;
        use brokk_bifrost_analysis::analyzer::{AnalyzerQueryScope, workspace::WorkspaceAnalyzer};
        use brokk_bifrost_core::analyzer::project::{
            FileSetProject, WorkspaceFileOmission, WorkspaceFileOmissionReason,
        };
        use std::path::{Path, PathBuf};

        let root = tempfile::tempdir().unwrap();
        std::fs::write(root.path().join("Example.java"), "class Example {}\n").unwrap();
        std::fs::write(root.path().join("pom.xml"), "<project/>").unwrap();
        let project = Arc::new(FileSetProject::from_listing(
            root.path(),
            [PathBuf::from("Example.java")],
            vec![WorkspaceFileOmission {
                directory_entries: None,
                link_target: None,
                path: PathBuf::from("pom.xml"),
                reason: WorkspaceFileOmissionReason::Unknown,
                bounded: None,
            }],
        ));
        let mut config = AnalyzerConfig::default();
        config.jvm.standard_library_discovery.discover_java_home = false;
        let workspace = WorkspaceAnalyzer::build_ephemeral_footgun(project, config).unwrap();
        let view = workspace
            .pin_current_view(&brokk_bifrost_analysis::CancellationToken::new())
            .unwrap();
        let analyzer = view.analyzer().analyzer();
        let java = resolve_analyzer::<crate::analyzer::java::JavaAnalyzer>(analyzer).unwrap();
        assert!(!java.external_index.is_built());
        for _ in 0..2 {
            let _scope = AnalyzerQueryScope::new(analyzer);
            assert!(!analyzer.read_ledger_attached());
            java.external_declaration_acquisition()
                .expect("acquisition completes");
            assert!(
                java.external_index.is_built(),
                "fixture must retain the index"
            );
            let completion = analyzer.current_query_read_completion();
            assert!(
                matches!(
                    &completion,
                    Err(
                        brokk_bifrost_analysis::analyzer::QueryReadIncomplete::StructureUnavailable(
                            file
                        )
                    ) if file.rel_path() == Path::new("pom.xml")
                ),
                "{completion:?}"
            );
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#19428: absent and operational authority reads remain distinct"
    )]
    fn authority_read_absence_and_io_failure_controls() {
        use brokk_bifrost_analysis::analyzer::AnalyzerQueryScope;
        let project = InlineTestProject::with_language(Language::Java)
            .file("Example.java", "class Example {}")
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        let analyzer = workspace.analyzer();
        let _scope = AnalyzerQueryScope::new(analyzer);
        let (absent, reads) = capture_query_reads(analyzer, || {
            workspace_authority_file_input(analyzer, Language::Java, "definitely-absent.xml")
        });
        assert!(matches!(absent, Some(ReadKey::PathAbsent { .. })));
        assert!(!reads.store_failed());
        // The raw file read fails, then a later lookup observes a directory.
        // The failure must not be masked by this subsequent observation.
        struct FailingRead(brokk_bifrost_core::analyzer::project::FilesystemProject);
        impl brokk_bifrost_analysis::analyzer::Project for FailingRead {
            fn root(&self) -> &std::path::Path {
                self.0.root()
            }
            fn analyzer_languages(&self) -> std::collections::BTreeSet<Language> {
                self.0.analyzer_languages()
            }
            fn all_files(
                &self,
            ) -> std::io::Result<
                std::collections::BTreeSet<brokk_bifrost_analysis::analyzer::ProjectFile>,
            > {
                self.0.all_files()
            }
            fn analyzable_files(
                &self,
                language: Language,
            ) -> std::io::Result<
                std::collections::BTreeSet<brokk_bifrost_analysis::analyzer::ProjectFile>,
            > {
                self.0.analyzable_files(language)
            }
            fn file_by_rel_path(
                &self,
                rel_path: &std::path::Path,
            ) -> Option<brokk_bifrost_analysis::analyzer::ProjectFile> {
                self.0.file_by_rel_path(rel_path)
            }
            fn lookup_literal(
                &self,
                rel_path: &std::path::Path,
            ) -> (
                Option<brokk_bifrost_analysis::analyzer::ProjectFile>,
                brokk_bifrost_core::analyzer::project_reads::WorkspacePathKind,
            ) {
                if rel_path == std::path::Path::new("unreadable.xml") {
                    return (
                        None,
                        brokk_bifrost_core::analyzer::project_reads::WorkspacePathKind::Directory,
                    );
                }
                self.0.lookup_literal(rel_path)
            }
            fn read_file_snapshot(
                &self,
                file: &brokk_bifrost_analysis::analyzer::ProjectFile,
            ) -> std::io::Result<brokk_bifrost_core::analyzer::project::ProjectFileSnapshot>
            {
                if file.rel_path() == std::path::Path::new("unreadable.xml") {
                    return Err(std::io::Error::other("injected operational read failure"));
                }
                self.0.read_file_snapshot(file)
            }
        }
        std::fs::write(project.root().join("unreadable.xml"), "data").unwrap();
        let failing = FailingRead(
            brokk_bifrost_core::analyzer::project::FilesystemProject::new(project.root()).unwrap(),
        );
        let failed_workspace = brokk_bifrost_analysis::analyzer::workspace::WorkspaceAnalyzer::build_ephemeral_footgun(Arc::new(failing), AnalyzerConfig::default()).unwrap();
        let failed_analyzer = failed_workspace.analyzer();
        let _failed_scope = AnalyzerQueryScope::new(failed_analyzer);
        let (unreadable, reads) = capture_query_reads(failed_analyzer, || {
            workspace_authority_file_input(failed_analyzer, Language::Java, "unreadable.xml")
        });
        assert!(unreadable.is_none());
        assert!(reads.store_failed());
    }

    /// An authority input the bounded view cannot read must refuse the
    /// external index certificate rather than certify without its key.
    #[test]
    fn bounded_wrapper_refuses_external_index_certificate() {
        use brokk_bifrost_analysis::analyzer::multi_analyzer::resolve_analyzer;
        use brokk_bifrost_analysis::analyzer::{
            AnalyzerQueryScope, Project, workspace::WorkspaceAnalyzer,
        };
        use brokk_bifrost_analysis::revision_input::image::{
            RevisionImageProject, RevisionObjectDatabase,
        };
        use brokk_bifrost_core::analyzer::project_reads::WorkspacePathKind;
        use brokk_bifrost_core::analyzer::tree_identity::HostExternalContext;
        use std::path::{Path, PathBuf};

        let root = tempfile::tempdir().unwrap();
        let repo = git2::Repository::init(root.path()).unwrap();
        let java_oid = repo.blob(b"class Example {}\n").unwrap();
        let wrapper_oid = repo.blob(b"distributionUrl=example\n").unwrap();
        let mut wrapper = repo.treebuilder(None).unwrap();
        wrapper
            .insert("gradle-wrapper.properties", wrapper_oid, 0o100644)
            .unwrap();
        let wrapper_tree = wrapper.write().unwrap();
        let mut gradle = repo.treebuilder(None).unwrap();
        gradle.insert("wrapper", wrapper_tree, 0o040000).unwrap();
        let gradle_tree = gradle.write().unwrap();
        let mut tree = repo.treebuilder(None).unwrap();
        tree.insert("Example.java", java_oid, 0o100644).unwrap();
        tree.insert("gradle", gradle_tree, 0o040000).unwrap();
        let tree_oid = tree.write().unwrap();
        let project = Arc::new(
            RevisionImageProject::from_bounded_tree(
                Arc::new(RevisionObjectDatabase::new(&repo, &[])),
                tree_oid.into(),
                root.path().to_path_buf(),
                vec![(PathBuf::from("Example.java"), java_oid)],
                Vec::new(),
                HostExternalContext::default(),
                None,
            )
            .unwrap(),
        );
        assert_eq!(
            project
                .lookup_literal(Path::new("gradle/wrapper/gradle-wrapper.properties"))
                .1,
            WorkspacePathKind::Indeterminate
        );
        let wrapper = brokk_bifrost_analysis::analyzer::ProjectFile::new(
            root.path(),
            "gradle/wrapper/gradle-wrapper.properties",
        );
        let error = project.read_file_snapshot(&wrapper).unwrap_err();
        assert!(brokk_bifrost_core::analyzer::project_reads::revision_view_unavailable(&error));
        let workspace = WorkspaceAnalyzer::build_ephemeral_footgun(
            project as Arc<dyn Project>,
            AnalyzerConfig::default(),
        )
        .unwrap();
        assert!(
            workspace.source_publication_error().is_none(),
            "indeterminate toolchain config must be captured without a publication error"
        );
        let analyzer = workspace.analyzer();
        let java = resolve_analyzer::<crate::analyzer::java::JavaAnalyzer>(analyzer).unwrap();
        // Per #8826 / #19515, an unattributed fill is retained with its
        // unattributed receipt and must refuse witnesses and enclosing ledgers
        // on both the cold fill and repeated warm hits without a store failure.
        for _ in 0..2 {
            let _scope = AnalyzerQueryScope::new(analyzer);
            let (acquired, reads) =
                capture_query_reads(analyzer, || java.external_declaration_acquisition());
            assert!(
                java.external_index.is_built(),
                "unattributed fill retains its replayable receipt"
            );
            assert!(
                acquired.expect("acquisition completes").inputs.is_none(),
                "unavailable wrapper must not produce a reusable witness"
            );
            assert!(
                !reads.is_bounded(),
                "unavailable wrapper must refuse the enclosing ledger"
            );
            assert!(
                !reads.store_failed(),
                "indeterminate wrapper must not record a store failure"
            );
        }
    }

    #[test]
    fn artifact_rewrite_during_decode_is_not_retained_or_carried_after_restore() {
        use super::super::external::{
            JvmExternalDeclarationIndex, TestClassFile, TestClassMethod,
            dependency_discovery_sample, fresh_dependency_discovery_sample, write_test_class_jar,
        };
        for language in [Language::Java, Language::Kotlin, Language::Scala] {
            let (name, source) = jvm_source(language);
            let project = InlineTestProject::with_language(language)
                .file(name, source)
                .build();
            let artifacts = tempfile::tempdir().unwrap();
            let jar = artifacts.path().join("dep.jar");
            let write = |method| {
                write_test_class_jar(
                    &jar,
                    &[TestClassFile {
                        internal_name: "org/example/Dep",
                        super_internal_name: "java/lang/Object",
                        methods: &[TestClassMethod {
                            name: method,
                            descriptor: "()V",
                            is_static: false,
                        }],
                        private_nested: false,
                    }],
                )
            };
            write("first");
            let original = std::fs::read(&jar).unwrap();
            let config = AnalyzerConfig {
                jvm: brokk_bifrost_core::analyzer::config::JvmAnalyzerConfig {
                    external_dependencies:
                        brokk_bifrost_core::analyzer::config::JvmExternalDependencies {
                            artifact_paths: vec![
                                brokk_bifrost_core::analyzer::config::JvmExternalArtifact {
                                    artifact_path: jar.clone(),
                                    ..Default::default()
                                },
                            ],
                            ..Default::default()
                        },
                    ..Default::default()
                },
                ..AnalyzerConfig::default()
            };
            let base = project.workspace_analyzer(config.clone());
            // Let supported devices admit the first sample, so verification
            // also runs with that memo entry alive during the decode.
            std::thread::sleep(std::time::Duration::from_millis(1100));
            let builds = std::cell::Cell::new(0);
            // Publication and the slot charge must share an owner: an index
            // memoized under another budget once the jar leaves the racy-stat
            // window can never be charged to this slot.
            let budget =
                brokk_bifrost_core::retention_budget::RetentionBudget::for_test_capacity(64 << 20);
            let slot = JvmExternalIndexSlot::new(&budget, 64 << 20);
            let authority = (
                language,
                match language {
                    Language::Java => WorkspaceFactFamily::JavaExternalDeclarations,
                    Language::Kotlin => WorkspaceFactFamily::KotlinExternalDeclarations,
                    Language::Scala => WorkspaceFactFamily::ScalaExternalIndex,
                    _ => unreachable!(),
                },
            );
            // Model a coarse-tick/Windows metadata collision without relying on
            // the host filesystem's precision: only the transient stat sample
            // is held equal. Both outcome/content samples are production reads.
            let same_stat = |mut sample: (
                brokk_bifrost_analysis::analyzer::semantic::StableDigest,
                bool,
                [u8; 32],
            )| {
                sample.2 = [0; 32];
                sample
            };
            let (wrong, reads) = capture_query_reads(base.analyzer(), || {
                slot.get_or_build(
                    base.analyzer(),
                    authority,
                    || {
                        same_stat(dependency_discovery_sample(
                            base.analyzer(),
                            &config.jvm,
                            base.analyzer().project(),
                        ))
                    },
                    || {
                        same_stat(fresh_dependency_discovery_sample(
                            base.analyzer(),
                            &config.jvm,
                            base.analyzer().project(),
                        ))
                    },
                    |_| {},
                    || {
                        builds.set(builds.get() + 1);
                        write("other");
                        assert_eq!(
                            std::fs::metadata(&jar).unwrap().len(),
                            original.len() as u64
                        );
                        JvmExternalDeclarationIndex::build_for_project_budgeted(
                            &config.jvm,
                            base.analyzer().project(),
                            &budget,
                        )
                    },
                )
            });
            assert!(reads.unattributed_reads() > 0, "{language:?}: {reads:?}");
            assert!(!slot.is_built(), "{language:?}: raced fill retained");
            std::fs::write(&jar, &original).unwrap();
            let updated = edit_source(&project, &base, name, source);
            let successor = slot.updated(&slot.budget, 64 << 20);
            assert!(
                successor.carry.pending().is_none(),
                "{language:?}: raced fill carried"
            );
            let restored = successor.get_or_build(
                updated.analyzer(),
                authority,
                || {
                    same_stat(dependency_discovery_sample(
                        updated.analyzer(),
                        &config.jvm,
                        base.analyzer().project(),
                    ))
                },
                || {
                    same_stat(fresh_dependency_discovery_sample(
                        updated.analyzer(),
                        &config.jvm,
                        base.analyzer().project(),
                    ))
                },
                |_| {},
                || {
                    builds.set(builds.get() + 1);
                    JvmExternalDeclarationIndex::build_for_project_budgeted(
                        &config.jvm,
                        base.analyzer().project(),
                        &budget,
                    )
                },
            );
            assert_eq!(
                builds.get(),
                2,
                "{language:?}: restored inputs must rebuild"
            );
            assert!(
                successor.is_built(),
                "{language:?}: stable fill not retained"
            );
            assert!(!std::sync::Arc::ptr_eq(&wrong, &restored));
            assert_ne!(
                wrong.dispatch_behavior_identity(),
                restored.dispatch_behavior_identity()
            );
            let cold = JvmExternalDeclarationIndex::build_for_project(
                &config.jvm,
                base.analyzer().project(),
            );
            assert_eq!(
                restored.dispatch_behavior_identity(),
                cold.dispatch_behavior_identity()
            );
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#12745: a jar outside the workspace rewritten in place left a carried JVM index with a bounded receipt"
    )]
    fn jar_outside_the_workspace_rewritten_in_place_does_not_carry_the_index() {
        for language in [Language::Java, Language::Kotlin, Language::Scala] {
            let (name, source) = jvm_source(language);
            let repo = tempfile::tempdir().unwrap();
            write_repo_jar(repo.path(), false);
            let project = InlineTestProject::with_language(language)
                .file(name, source)
                .file("pom.xml", REPO_POM)
                .build();
            let base = project.workspace_analyzer(repo_config(repo.path()));
            let before = external_index_of(&base, language);
            // No workspace file reports this change.
            write_repo_jar(repo.path(), true);
            let updated = edit_source(&project, &base, name, source);
            let after = external_index_of(&updated, language);
            assert!(
                !std::sync::Arc::ptr_eq(&before, &after),
                "{language:?}: a jar rewritten outside the workspace was carried"
            );
            assert_ne!(
                before.dispatch_behavior_identity(),
                after.dispatch_behavior_identity(),
                "{language:?}: the rewrite must change what the index answers"
            );
            assert_equals_from_scratch(&project, &after, language, repo_config(repo.path()));
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#12745: a jar in an ignored workspace directory rewritten in place left a carried JVM index"
    )]
    fn jar_under_an_ignored_workspace_directory_rewritten_in_place_does_not_carry_the_index() {
        use super::super::external::{TestClassFile, TestClassMethod, write_test_class_jar};
        for language in [Language::Java, Language::Kotlin, Language::Scala] {
            let (name, source) = jvm_source(language);
            let project = InlineTestProject::with_language(language)
                .file(name, source)
                .file(".gitignore", "*.jar\n")
                .file("buildSrc/readme.txt", "ignored jars live here")
                .build();
            let jar = project.file("buildSrc/dep.jar");
            let write_jar = |methods: &[TestClassMethod<'_>]| {
                write_test_class_jar(
                    &jar.abs_path(),
                    &[TestClassFile {
                        internal_name: "org/example/Dep",
                        super_internal_name: "java/lang/Object",
                        methods,
                        private_nested: false,
                    }],
                );
            };
            write_jar(&[]);
            let config = || AnalyzerConfig {
                jvm: brokk_bifrost_core::analyzer::config::JvmAnalyzerConfig {
                    external_dependencies:
                        brokk_bifrost_core::analyzer::config::JvmExternalDependencies {
                            artifact_paths: vec![
                                brokk_bifrost_core::analyzer::config::JvmExternalArtifact {
                                    artifact_path: jar.abs_path(),
                                    ..Default::default()
                                },
                            ],
                            ..Default::default()
                        },
                    ..Default::default()
                },
                ..AnalyzerConfig::default()
            };
            let base = project.workspace_analyzer(config());
            let before = external_index_of(&base, language);
            write_jar(&[TestClassMethod {
                name: "added",
                descriptor: "()V",
                is_static: false,
            }]);
            let updated = edit_source(&project, &base, name, source);
            let after = external_index_of(&updated, language);
            assert!(
                !std::sync::Arc::ptr_eq(&before, &after),
                "{language:?}: an ignored jar rewritten in place was carried"
            );
            assert_ne!(
                before.dispatch_behavior_identity(),
                after.dispatch_behavior_identity()
            );
            assert_equals_from_scratch(&project, &after, language, config());
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#12745: a jar added under a scanned repository root left a carried JVM index"
    )]
    fn jar_added_under_a_scanned_root_does_not_carry_the_index() {
        for language in [Language::Java, Language::Kotlin, Language::Scala] {
            let (name, source) = jvm_source(language);
            let repo = tempfile::tempdir().unwrap();
            let project = InlineTestProject::with_language(language)
                .file(name, source)
                .file("pom.xml", REPO_POM)
                .build();
            let base = project.workspace_analyzer(repo_config(repo.path()));
            let before = external_index_of(&base, language);
            write_repo_jar(repo.path(), false);
            let updated = edit_source(&project, &base, name, source);
            let after = external_index_of(&updated, language);
            assert!(
                !std::sync::Arc::ptr_eq(&before, &after),
                "{language:?}: a jar added under a scanned root was carried"
            );
            assert_ne!(before.gap_identity(), after.gap_identity());
            assert_equals_from_scratch(&project, &after, language, repo_config(repo.path()));
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#12745: every generation rehashed all dependency artifacts"
    )]
    fn edit_outside_all_inputs_still_carries_with_a_bounded_receipt() {
        for language in [Language::Java, Language::Kotlin, Language::Scala] {
            let (name, source) = jvm_source(language);
            let repo = tempfile::tempdir().unwrap();
            write_repo_jar(repo.path(), false);
            let project = InlineTestProject::with_language(language)
                .file(name, source)
                .file("pom.xml", REPO_POM)
                .build();
            // Leave the conservative one-second racy interval before the
            // initial read, so supported devices can admit the digest.
            std::thread::sleep(std::time::Duration::from_millis(1100));
            let base = project.workspace_analyzer(repo_config(repo.path()));
            let _ = external_index_of(&base, language);
            // The first build publishes its inventory, which moves the store's
            // inventory generation past the one the build sampled; the next read
            // rebuilds once (#13384). Settle that before testing the carry.
            let (before, _) =
                capture_query_reads(base.analyzer(), || external_index_of(&base, language));
            let memo = &base.analyzer().snapshot_caches().unwrap().artifact_digests;
            let original = artifact_inputs_answer(base.analyzer());
            assert!(
                original.is_some(),
                "{language:?}: artifact fact unavailable"
            );
            let before_replay = memo.bytes_hashed();
            assert_eq!(artifact_inputs_answer(base.analyzer()), original);
            let warm_bytes = memo.bytes_hashed() - before_replay;
            let updated = edit_source(&project, &base, name, source);
            let updated_memo = &updated
                .analyzer()
                .snapshot_caches()
                .unwrap()
                .artifact_digests;
            let before_update_replay = updated_memo.bytes_hashed();
            assert_eq!(artifact_inputs_answer(updated.analyzer()), original);
            assert_eq!(
                updated_memo.bytes_hashed() - before_update_replay,
                warm_bytes,
                "{language:?}: a source edit must preserve warm artifact hashing cost"
            );
            let (after, reads) =
                capture_query_reads(updated.analyzer(), || external_index_of(&updated, language));
            let scratch = project.workspace_analyzer(repo_config(repo.path()));
            let (_, scratch_reads) =
                capture_query_reads(scratch.analyzer(), || external_index_of(&scratch, language));
            assert!(
                std::sync::Arc::ptr_eq(&before, &after),
                "{language:?}: an edit outside all inputs rebuilt the index"
            );
            assert_eq!(reads.unattributed_reads(), 0, "{language:?}: {reads:?}");
            assert_eq!(reads.keys(), scratch_reads.keys(), "{language:?}");
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#12745: a persisted result survived an outside jar replaced by one with other declarations and the same diagnostics"
    )]
    fn persisted_receipt_misses_when_an_outside_jar_changes_declarations_not_diagnostics() {
        for language in [Language::Java, Language::Kotlin, Language::Scala] {
            let (name, source) = jvm_source(language);
            let repo = tempfile::tempdir().unwrap();
            write_repo_jar(repo.path(), false);
            let project = InlineTestProject::with_language(language)
                .file(name, source)
                .file("pom.xml", REPO_POM)
                .build();
            let base = project.workspace_analyzer(repo_config(repo.path()));
            let (before, reads) =
                capture_query_reads(base.analyzer(), || external_index_of(&base, language));
            assert_eq!(reads.unattributed_reads(), 0, "{language:?}: {reads:?}");
            let verify = |head: &brokk_bifrost_analysis::analyzer::workspace::WorkspaceAnalyzer| {
                brokk_bifrost_analysis::analyzer::read_verification::verify_read_set(
                    head,
                    &ChangedFacts::between(&base, head),
                    &brokk_bifrost_analysis::test_support::read_ledger_test_inputs(),
                    &reads.keys(),
                    LookupReplayLimits::default(),
                    &NoSummaryAnswers,
                    &mut LookupMemo::new(),
                )
            };
            assert_eq!(verify(&base), ReadVerdict::Unchanged, "{language:?}");
            // Other declarations, no new gap: the gap identity cannot see it.
            write_repo_jar(repo.path(), true);
            let head = project.workspace_analyzer(repo_config(repo.path()));
            let after = external_index_of(&head, language);
            assert_eq!(
                before.gap_identity(),
                after.gap_identity(),
                "{language:?}: the diagnostics must not change"
            );
            assert_ne!(
                before.dispatch_behavior_identity(),
                after.dispatch_behavior_identity(),
                "{language:?}: the declarations must change"
            );
            assert_ne!(
                verify(&head),
                ReadVerdict::Unchanged,
                "{language:?}: a persisted result was reused over a replaced jar"
            );
            let updated = edit_source(&project, &base, name, source);
            assert_equals_from_scratch(
                &project,
                &external_index_of(&updated, language),
                language,
                repo_config(repo.path()),
            );
        }
    }

    /// The index's read receipt over a repository root that lies inside the
    /// workspace, checked against heads built after each filesystem change.
    /// Artifact identity is content (`JvmArtifactInputs`), never stat (#13404).
    struct InWorkspaceRepo {
        project: crate::inline_project::BuiltInlineTestProject,
        repo: std::path::PathBuf,
        base: brokk_bifrost_analysis::analyzer::workspace::WorkspaceAnalyzer,
        keys: Vec<brokk_bifrost_analysis::analyzer::ReadKey>,
        before: std::sync::Arc<super::super::external::JvmExternalDeclarationIndex>,
    }

    impl InWorkspaceRepo {
        fn new(jar_present: bool) -> Self {
            let project = InlineTestProject::with_language(Language::Java)
                .file("App.java", "class App {}")
                .file("pom.xml", REPO_POM)
                .file("repo/readme.txt", "repository")
                .build();
            let repo = project.root().join("repo");
            if jar_present {
                write_repo_jar(&repo, false);
                // The conservative racy interval: the digest memo admits a
                // file only once it is old enough.
                std::thread::sleep(std::time::Duration::from_millis(1100));
            }
            let base = project.workspace_analyzer(repo_config(&repo));
            let (before, reads) =
                capture_query_reads(base.analyzer(), || external_index_of(&base, Language::Java));
            assert_eq!(reads.unattributed_reads(), 0, "{reads:?}");
            Self {
                keys: reads.keys(),
                project,
                repo,
                base,
                before,
            }
        }

        fn verify(
            &self,
            head: &brokk_bifrost_analysis::analyzer::workspace::WorkspaceAnalyzer,
        ) -> ReadVerdict {
            brokk_bifrost_analysis::analyzer::read_verification::verify_read_set(
                head,
                &ChangedFacts::between(&self.base, head),
                &brokk_bifrost_analysis::test_support::read_ledger_test_inputs(),
                &self.keys,
                LookupReplayLimits::default(),
                &NoSummaryAnswers,
                &mut LookupMemo::new(),
            )
        }

        fn scratch(&self) -> brokk_bifrost_analysis::analyzer::workspace::WorkspaceAnalyzer {
            self.project.workspace_analyzer(repo_config(&self.repo))
        }

        /// The receipt must be `Changed`, and the incremental index must equal
        /// a from-scratch one.
        fn assert_changed_and_converged(&self, what: &str) {
            let scratch = self.scratch();
            assert_ne!(self.verify(&scratch), ReadVerdict::Unchanged, "{what}");
            let updated = edit_source(&self.project, &self.base, "App.java", "class App {}");
            let after = external_index_of(&updated, Language::Java);
            assert!(
                !std::sync::Arc::ptr_eq(&self.before, &after),
                "{what}: carried a stale index"
            );
            assert_equals_from_scratch(
                &self.project,
                &after,
                Language::Java,
                repo_config(&self.repo),
            );
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#13404: stat churn of unlisted or byte-identical files under an in-workspace repository root invalidated persisted receipts"
    )]
    fn in_workspace_repository_churn_without_content_change_keeps_the_receipt() {
        let fixture = InWorkspaceRepo::new(true);
        assert_eq!(fixture.verify(&fixture.base), ReadVerdict::Unchanged);
        // A byte-identical rewrite: new inode and mtime, same sha256.
        let jar = repo_jar(&fixture.repo);
        let bytes = std::fs::read(&jar).unwrap();
        std::fs::remove_file(&jar).unwrap();
        std::fs::write(&jar, &bytes).unwrap();
        // Unlisted files: one added, one touched.
        std::fs::write(fixture.repo.join("unlisted.bin"), b"new").unwrap();
        std::fs::write(fixture.repo.join("readme.txt"), b"touched repository").unwrap();
        // The head publishes its provider inventory before verification, as
        // a real head's build would.
        let head = fixture.scratch();
        let _ = external_index_of(&head, Language::Java);
        assert_eq!(
            fixture.verify(&head),
            ReadVerdict::Unchanged,
            "stat churn without a content change must keep the receipt"
        );
    }

    #[test]
    fn in_workspace_listed_jar_content_change_invalidates_the_receipt() {
        let fixture = InWorkspaceRepo::new(true);
        write_repo_jar(&fixture.repo, true);
        fixture.assert_changed_and_converged("changed jar bytes");
    }

    #[test]
    fn in_workspace_listed_jar_removal_invalidates_the_receipt() {
        let fixture = InWorkspaceRepo::new(true);
        std::fs::remove_file(repo_jar(&fixture.repo)).unwrap();
        fixture.assert_changed_and_converged("removed jar");
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#13404: a missing coordinate whose jar later appears under an in-workspace repository root stayed masked (#10470)"
    )]
    fn missing_coordinate_jar_added_under_an_in_workspace_root_invalidates_the_receipt() {
        let fixture = InWorkspaceRepo::new(false);
        assert_eq!(fixture.verify(&fixture.base), ReadVerdict::Unchanged);
        write_repo_jar(&fixture.repo, false);
        fixture.assert_changed_and_converged("added jar");
    }

    fn base_update_again(
        workspace: &brokk_bifrost_analysis::analyzer::workspace::WorkspaceAnalyzer,
    ) -> brokk_bifrost_analysis::analyzer::workspace::WorkspaceAnalyzer {
        workspace.update(&std::collections::BTreeSet::new())
    }

    #[test]
    fn dependency_shaped_edit_does_not_carry_the_index() {
        for language in [Language::Java, Language::Kotlin, Language::Scala] {
            for (manifest, contents) in [
                ("pom.xml", VERSIONED_POM),
                (
                    "build.gradle.kts",
                    "dependencies { implementation(\"a:b:1\") }",
                ),
                ("sub/pom.xml", VERSIONED_POM),
            ] {
                let (name, source) = jvm_source(language);
                let project = InlineTestProject::with_language(language)
                    .file(name, source)
                    .build();
                let base = project.workspace_analyzer(AnalyzerConfig::default());
                let before = external_index_of(&base, language);
                let builds_before = super::super::external::external_index_build_count_for_test();
                let created = project.file(manifest);
                created.write(contents).unwrap();
                let updated = base.update(&std::collections::BTreeSet::from([created]));
                let after = external_index_of(&updated, language);
                assert!(
                    super::super::external::external_index_build_count_for_test() > builds_before,
                    "{language:?}: creating {manifest} carried the index instead of rebuilding"
                );
                let _ = before;
                assert_equals_from_scratch(&project, &after, language, AnalyzerConfig::default());
            }
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#7496: warm JVM authority hits omitted their inputs from policy read sets"
    )]
    fn warm_external_indexes_record_build_files_and_absent_candidates() {
        for language in [Language::Java, Language::Kotlin, Language::Scala] {
            let (name, source) = match language {
                Language::Java => ("App.java", "class App {}"),
                Language::Kotlin => ("App.kt", "class App"),
                Language::Scala => ("App.scala", "class App"),
                _ => unreachable!(),
            };
            let project = InlineTestProject::with_language(language)
                .file(name, source)
                .file("pom.xml", "<project/>")
                .file("build.gradle.kts", "plugins {}")
                .build();
            let base = project.workspace_analyzer(AnalyzerConfig::default());
            let read = || match language {
                Language::Java => {
                    let java =
                        brokk_bifrost_analysis::analyzer::multi_analyzer::resolve_analyzer::<
                            crate::analyzer::java::JavaAnalyzer,
                        >(base.analyzer())
                        .unwrap();
                    java.external_declaration_index()
                        .expect("external provider available")
                        .dispatch_behavior_identity()
                }
                Language::Kotlin => {
                    let kotlin =
                        brokk_bifrost_analysis::analyzer::multi_analyzer::resolve_analyzer::<
                            crate::analyzer::kotlin::KotlinAnalyzer,
                        >(base.analyzer())
                        .unwrap();
                    kotlin
                        .external_declaration_index()
                        .expect("external provider available")
                        .dispatch_behavior_identity()
                }
                Language::Scala => {
                    let scala =
                        brokk_bifrost_analysis::analyzer::multi_analyzer::resolve_analyzer::<
                            crate::analyzer::scala::ScalaAnalyzer,
                        >(base.analyzer())
                        .unwrap();
                    scala
                        .external_declaration_index()
                        .expect("external provider available")
                        .dispatch_behavior_identity()
                }
                _ => unreachable!(),
            };
            let warmed = read();
            // The receipt belongs to the uncaptured fill. Deliberately edit
            // the mutable project before attaching a capture, and require the
            // old blob rather than certifying the old index with new inputs.
            project
                .file("pom.xml")
                .write("<project><!-- before capture --></project>")
                .unwrap();
            let (identity, reads) = capture_query_reads(base.analyzer(), read);
            let (again_identity, again) = capture_query_reads(base.analyzer(), read);
            assert_eq!(warmed, identity);
            assert_eq!(identity, again_identity);
            let filled_blob =
                git2::Oid::hash_object(git2::ObjectType::Blob, b"<project/>").unwrap();
            assert!(
                reads.keys().iter().any(|key| matches!(key,
                ReadKey::File { rel_path, blob, .. }
                if rel_path.as_ref() == "pom.xml" && *blob == filled_blob)),
                "{reads:?}"
            );
            project.file("pom.xml").write("<project/>").unwrap();
            assert_eq!(reads.unattributed_reads(), 0, "{reads:?}");
            assert_eq!(reads.keys(), again.keys());
            for input in ["pom.xml", "build.gradle.kts"] {
                assert!(
                    reads.keys().iter().any(|key| matches!(key,
                    ReadKey::File { rel_path, .. } if rel_path.as_ref() == input)),
                    "{reads:?}"
                );
            }
            assert!(
                reads.keys().iter().any(|key| matches!(key,
                ReadKey::PathAbsent { rel_path, .. } if rel_path.as_ref() == "gradle.lockfile")),
                "{reads:?}"
            );
            let verify = |head: &brokk_bifrost_analysis::analyzer::workspace::WorkspaceAnalyzer| {
                brokk_bifrost_analysis::analyzer::read_verification::verify_read_set(
                    head,
                    &ChangedFacts::between(&base, head),
                    &brokk_bifrost_analysis::test_support::read_ledger_test_inputs(),
                    &reads.keys(),
                    LookupReplayLimits::default(),
                    &NoSummaryAnswers,
                    &mut LookupMemo::new(),
                )
            };
            assert_eq!(verify(&base), ReadVerdict::Unchanged);
            project
                .file("pom.xml")
                .write("<project><!-- changed --></project>")
                .unwrap();
            let edited = project.workspace_analyzer(AnalyzerConfig::default());
            assert_ne!(verify(&edited), ReadVerdict::Unchanged);
            project.file("pom.xml").write("<project/>").unwrap();
            project
                .file("build.gradle.kts")
                .write("plugins {} // changed")
                .unwrap();
            let gradle_edit = project.workspace_analyzer(AnalyzerConfig::default());
            assert_ne!(verify(&gradle_edit), ReadVerdict::Unchanged);
            project
                .file("build.gradle.kts")
                .write("plugins {}")
                .unwrap();
            project
                .file("gradle.lockfile")
                .write("# lockfile created")
                .unwrap();
            let added = project.workspace_analyzer(AnalyzerConfig::default());
            assert_ne!(verify(&added), ReadVerdict::Unchanged);
        }
    }
}

#[cfg(test)]
pub(crate) fn assert_receipt_loss_refuses_live_index(
    analyzer: &dyn IAnalyzer,
    slot: &JvmExternalIndexSlot,
    read: impl Fn(),
) {
    use brokk_bifrost_analysis::analyzer::{ReadKey, capture_query_reads};
    read();
    let built = slot
        .index
        .read()
        .unwrap()
        .get_cloned()
        .expect("must build the real language index");
    slot.receipt.retire_with(|cache| {
        cache.invalidate_all();
        cache.run_pending_tasks();
    });
    assert_eq!(
        slot.receipt.account(|cache| {
            cache.run_pending_tasks();
            usize::from(cache.get(&()).is_none())
        }),
        1,
        "the receipt eviction must actually discard the receipt"
    );
    std::fs::write(
        analyzer.project().root().join("pom.xml"),
        "<project><!-- changed after build --></project>",
    )
    .unwrap();
    for _ in 0..2 {
        let (_, reads) = capture_query_reads(analyzer, &read);
        assert!(
            reads.unattributed_reads() > 0,
            "a live index without its receipt must refuse: {reads:?}"
        );
        assert!(
            !reads.keys().iter().any(|key| matches!(key,
            ReadKey::File { rel_path, .. } if rel_path.as_ref() == "pom.xml")),
            "a lost receipt must never be recreated from current manifests: {reads:?}"
        );
        assert!(
            std::sync::Arc::ptr_eq(
                built.value(),
                slot.index.read().unwrap().get_cloned().unwrap().replay()
            ),
            "must keep the original index"
        );
    }
}

#[cfg(test)]
mod failed_input_tests {
    use super::*;
    use crate::analyzer::scala::ScalaAnalyzer;
    use crate::inline_project::InlineTestProject;
    use brokk_bifrost_analysis::analyzer::{LookupQuestion, ReadKey, capture_query_reads};

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#2445: Scala external inputs omitted the dependency inputs and absent manifests"
    )]
    fn scala_external_index_build_records_dependency_inputs_and_absent_manifests() {
        let project = InlineTestProject::with_language(Language::Scala)
            .file("App.scala", "class App")
            .build();
        let scala = ScalaAnalyzer::new(project.project_arc());
        scala
            .external_declaration_index()
            .expect("external provider available");
        let (_, reads) = capture_query_reads(&scala, || {
            scala
                .external_declaration_index()
                .expect("external provider available");
        });
        assert_eq!(reads.unattributed_reads(), 0, "{reads:?}");
        assert!(
            reads.keys().iter().any(|key| matches!(
                key,
                ReadKey::Lookup {
                    question: LookupQuestion::WorkspaceFact {
                        family: WorkspaceFactFamily::JvmDependencyInputs,
                        ..
                    },
                    ..
                }
            )),
            "{reads:?}"
        );
        for candidate in ["pom.xml", "build.gradle", "gradle.lockfile"] {
            assert!(reads.keys().iter().any(|key| matches!(key,
                ReadKey::PathAbsent { language: Language::Scala, rel_path } if rel_path.as_ref() == candidate)), "{reads:?}");
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#2445: failed Scala manifest snapshots were silently dropped from receipts"
    )]
    fn failed_manifest_snapshot_refuses_subsequent_external_index_hits() {
        let project = InlineTestProject::with_language(Language::Scala)
            .file("App.scala", "class App")
            .build();
        std::fs::create_dir(project.root().join("pom.xml")).unwrap();
        let scala = ScalaAnalyzer::new(project.project_arc());
        scala
            .external_declaration_index()
            .expect("external provider available");
        for _ in 0..2 {
            let (_, reads) = capture_query_reads(&scala, || {
                scala
                    .external_declaration_index()
                    .expect("external provider available");
            });
            assert!(
                reads.unattributed_reads() > 0,
                "failed snapshots must remain a refusal: {reads:?}"
            );
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#12820: building workspace B's icfg_provider inside workspace A's query panicked on missing selection binding for B"
    )]
    fn icfg_provider_binds_workspace_b_inside_workspace_a_query() {
        use brokk_bifrost_analysis::analyzer::semantic::IcfgProvider;
        use brokk_bifrost_analysis::analyzer::{
            AnalyzerConfig, AnalyzerQueryScope, WorkspaceAnalyzer,
        };

        let project_a = InlineTestProject::with_language(Language::Java)
            .file("src/A.java", "public class A { public void a() {} }")
            .build();
        let project_b = InlineTestProject::with_language(Language::Java)
            .file("src/B.java", "public class B { public void b() {} }")
            .build();
        let workspace_a = WorkspaceAnalyzer::build_ephemeral_footgun(
            project_a.project_arc(),
            AnalyzerConfig::default(),
        )
        .unwrap();
        let workspace_b = WorkspaceAnalyzer::build_ephemeral_footgun(
            project_b.project_arc(),
            AnalyzerConfig::default(),
        )
        .unwrap();

        let standalone_identity = workspace_b.icfg_provider().behavior_identity();

        let _scope_a = AnalyzerQueryScope::new(workspace_a.analyzer());
        let nested_identity = workspace_b.icfg_provider().behavior_identity();

        assert_eq!(
            nested_identity, standalone_identity,
            "workspace B's ICFG behavior identity inside workspace A's query must match standalone"
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#12820: calling workspace B's external_dispatch_behavior_identity inside workspace A's query panicked on missing selection binding for B"
    )]
    fn external_dispatch_behavior_identity_binds_workspace_b_inside_workspace_a_query() {
        use crate::analyzer::java::JavaAnalyzer;
        use crate::analyzer::kotlin::KotlinAnalyzer;
        use crate::analyzer::scala::ScalaAnalyzer;
        use brokk_bifrost_analysis::analyzer::{AnalyzerQueryScope, IAnalyzer};

        let project_a = InlineTestProject::with_language(Language::Java)
            .file("src/A.java", "public class A { public void a() {} }")
            .build();
        let workspace_a = JavaAnalyzer::new(project_a.project_dyn());

        let project_java_b = InlineTestProject::with_language(Language::Java)
            .file("src/B.java", "public class B { public void b() {} }")
            .build();
        let java_b = JavaAnalyzer::new(project_java_b.project_dyn());

        let project_kotlin_b = InlineTestProject::with_language(Language::Kotlin)
            .file("src/B.kt", "class B { fun b() {} }")
            .build();
        let kotlin_b = KotlinAnalyzer::new(project_kotlin_b.project_dyn());

        let project_scala_b = InlineTestProject::with_language(Language::Scala)
            .file("src/B.scala", "class B { def b(): Unit = () }")
            .build();
        let scala_b = ScalaAnalyzer::new(project_scala_b.project_dyn());

        let standalone_java = java_b.external_dispatch_behavior_identity();
        let standalone_kotlin = kotlin_b.external_dispatch_behavior_identity();
        let standalone_scala = scala_b.external_dispatch_behavior_identity();
        assert!(standalone_java.is_some());
        assert!(standalone_kotlin.is_some());
        assert!(standalone_scala.is_some());

        let _scope_a = AnalyzerQueryScope::new(&workspace_a);
        assert_eq!(
            java_b.external_dispatch_behavior_identity(),
            standalone_java,
            "Java workspace B external_dispatch_behavior_identity inside A's query must match standalone"
        );
        assert_eq!(
            kotlin_b.external_dispatch_behavior_identity(),
            standalone_kotlin,
            "Kotlin workspace B external_dispatch_behavior_identity inside A's query must match standalone"
        );
        assert_eq!(
            scala_b.external_dispatch_behavior_identity(),
            standalone_scala,
            "Scala workspace B external_dispatch_behavior_identity inside A's query must match standalone"
        );
    }
}
