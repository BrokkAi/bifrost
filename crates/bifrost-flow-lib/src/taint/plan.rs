use std::{
    collections::{BTreeMap, HashMap},
    mem::size_of_val,
    sync::Arc,
};

use crate::value_flow::{
    ValueFlowCarrierId, ValueFlowCarrierKey, ValueFlowEventKind, ValueFlowIncompleteCause,
    ValueFlowObservationPhase, ValueFlowPlan, ValueFlowSinkId, ValueFlowSinkSpec,
    ValueFlowSourceId, ValueFlowSourceSpec,
};
use brokk_bifrost_analysis::analyzer::semantic::{ProgramPointHandle, StableDigest};

use super::summary_result::TaintWriteGapId;

#[cfg(any(test, feature = "test-support"))]
thread_local! { static OMIT_WRITE_GAPS_FOR_TEST: std::cell::Cell<bool> = const { std::cell::Cell::new(false) }; }

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn write_gap_test_override() -> bool {
    OMIT_WRITE_GAPS_FOR_TEST.get()
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn install_write_gap_test_override(value: bool) {
    OMIT_WRITE_GAPS_FOR_TEST.set(value);
}

/// Evaluate the same test-only plan with gap observations absent.
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn without_write_gaps_for_test<T>(run: impl FnOnce() -> T) -> T {
    struct Restore(bool);
    impl Drop for Restore {
        fn drop(&mut self) {
            OMIT_WRITE_GAPS_FOR_TEST.set(self.0);
        }
    }
    let restore = Restore(OMIT_WRITE_GAPS_FOR_TEST.replace(true));
    let result = run();
    drop(restore);
    result
}
use super::{SourceEventKey, TaintClassSet, TaintEdgeFunction, TaintUniverse, TaintUniverseHash};

/// A terminal observation of a modeled transfer's input, separate from sinks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TaintWriteGapBinding {
    pub point: ProgramPointHandle,
    pub carrier: ValueFlowCarrierId,
    pub function: TaintEdgeFunction,
    pub cause: ValueFlowIncompleteCause,
}

impl TaintWriteGapBinding {
    fn cause_heap_bytes(&self) -> usize {
        use brokk_bifrost_analysis::analyzer::semantic::PatternProjectionStep;
        let ValueFlowIncompleteCause::OutputWritebackUnproven { port, .. } = &self.cause else {
            return 0;
        };
        port.projection().map_or(0, |path| {
            std::mem::size_of::<crate::dataflow::SummaryPort>()
                .saturating_add(size_of_val(path.as_ref()))
                .saturating_add(
                    path.iter()
                        .map(|step| match step {
                            PatternProjectionStep::Named(name) => name.len(),
                            PatternProjectionStep::Variant { declaration } => declaration.len(),
                            _ => 0,
                        })
                        .sum::<usize>(),
                )
        })
    }
}

use brokk_bifrost_flow_api::taint::plan::TaintStableBindingContext;
pub use brokk_bifrost_flow_api::taint::plan::{
    ProvenStoreIdentities, TaintBatchCompatibilityKey, TaintLocalTransformBinding, TaintPlanError,
    TaintPropagationSemanticsId, TaintSanitizerBinding, TaintSinkBinding, TaintSourceBinding,
    TaintStoreChannel, TaintStoreDimension, TaintStoreReadBinding, TaintStoreWriteBinding,
    TaintTransformBinding,
};

impl TaintStableBindingContext for ValueFlowPlan {
    fn stable_carrier_key(&self, carrier: ValueFlowCarrierId) -> Option<&ValueFlowCarrierKey> {
        self.carrier_key(carrier)
    }

    fn stable_program_point_digest(&self, point: &ProgramPointHandle) -> StableDigest {
        ValueFlowPlan::stable_program_point_digest(point)
    }
}

/// One already-resolved, policy-neutral taint fixed-point input.
#[derive(Debug, Clone)]
pub struct TaintAnalysisPlan {
    value_type_barriers: Box<
        [(
            Box<str>,
            brokk_bifrost_analysis::analyzer::semantic::ValueTypePredicate,
        )],
    >,
    value_flow: ValueFlowPlan,
    universe: TaintUniverse,
    sources: Box<[TaintSourceBinding]>,
    sinks: Box<[TaintSinkBinding]>,
    write_gaps: Box<[TaintWriteGapBinding]>,
    write_gap_index: HashMap<ProgramPointHandle, Box<[usize]>>,
    proven_write_ports: std::collections::HashSet<(
        brokk_bifrost_analysis::analyzer::semantic::CallSiteHandle,
        crate::dataflow::SummaryPort,
        brokk_bifrost_analysis::analyzer::semantic::IcfgEdgeKind,
    )>,
    observed_write_ports: std::collections::HashSet<(
        brokk_bifrost_analysis::analyzer::semantic::CallSiteHandle,
        crate::dataflow::SummaryPort,
        brokk_bifrost_analysis::analyzer::semantic::IcfgEdgeKind,
    )>,
    sanitizers: Box<[TaintSanitizerBinding]>,
    transforms: Box<[TaintTransformBinding]>,
    local_transforms: Box<[TaintLocalTransformBinding]>,
    store_writes: Box<[TaintStoreWriteBinding]>,
    store_reads: Box<[TaintStoreReadBinding]>,
    identity: TaintEdgeFunction,
    phase_transfers: Box<[ResolvedTaintTransfer]>,
    sanitizers_resolved: bool,
    owner: Arc<()>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ResolvedTaintTransfer {
    point: ProgramPointHandle,
    phase: ValueFlowObservationPhase,
    carrier: ValueFlowCarrierId,
    function: TaintEdgeFunction,
    complete: bool,
}

#[derive(Clone, Copy)]
enum OrderedTaintTransfer<'binding> {
    Sanitizer(&'binding TaintSanitizerBinding),
    Transform(&'binding TaintTransformBinding),
}

impl<'binding> OrderedTaintTransfer<'binding> {
    fn point(self) -> &'binding ProgramPointHandle {
        match self {
            Self::Sanitizer(binding) => binding.point(),
            Self::Transform(binding) => binding.point(),
        }
    }

    const fn phase(self) -> ValueFlowObservationPhase {
        match self {
            Self::Sanitizer(binding) => binding.phase(),
            Self::Transform(binding) => binding.phase(),
        }
    }

    const fn event_index(self) -> u32 {
        match self {
            Self::Sanitizer(binding) => binding.event_index(),
            Self::Transform(binding) => binding.event_index(),
        }
    }

    const fn carrier(self) -> ValueFlowCarrierId {
        match self {
            Self::Sanitizer(binding) => binding.carrier(),
            Self::Transform(binding) => binding.carrier(),
        }
    }

    fn same_ordering_slot(self, other: Self) -> bool {
        self.point() == other.point()
            && self.phase() == other.phase()
            && self.event_index() == other.event_index()
            && self.carrier() == other.carrier()
    }

    const fn kind_rank(self) -> u8 {
        match self {
            Self::Sanitizer(_) => 0,
            Self::Transform(_) => 1,
        }
    }
}

fn compare_ordered_transfers(
    left: &OrderedTaintTransfer<'_>,
    right: &OrderedTaintTransfer<'_>,
) -> std::cmp::Ordering {
    compare_transfer_position(left.point(), left.phase(), right.point(), right.phase())
        .then_with(|| left.event_index().cmp(&right.event_index()))
        .then_with(|| left.carrier().cmp(&right.carrier()))
        .then_with(|| left.kind_rank().cmp(&right.kind_rank()))
}

fn compare_transfer_position(
    left_point: &ProgramPointHandle,
    left_phase: ValueFlowObservationPhase,
    right_point: &ProgramPointHandle,
    right_phase: ValueFlowObservationPhase,
) -> std::cmp::Ordering {
    left_point
        .procedure()
        .semantics()
        .locator()
        .cmp(right_point.procedure().semantics().locator())
        .then_with(|| left_point.id().cmp(&right_point.id()))
        .then_with(|| left_phase.cmp(&right_phase))
}

impl TaintAnalysisPlan {
    /// Compare actual inputs of a plan with those of its kill-free counterpart.
    /// This is content correspondence, not admission of either executable or
    /// evidence that either solve completed. Callers must establish both.
    pub fn has_same_inputs_without_sanitizers(&self, other: &Self) -> bool {
        if !self
            .sanitizers
            .iter()
            .all(|kill| kill.is_proven() && kill.is_resolved())
            || !other.sanitizers.is_empty()
            || self.universe != other.universe
            || self.sources.len() != other.sources.len()
            || self.sinks != other.sinks
            || self.value_type_barriers != other.value_type_barriers
            || !same_stores(self, other)
            || !same_transforms(self, other)
            || !same_local_transforms(self, other)
            || !self
                .value_flow
                .has_same_non_source_inputs(&other.value_flow)
        {
            return false;
        }
        // Source IDs are local to each executed plan. Match the unique active
        // bindings through their event keys, then compare each plan's own input.
        for binding in &self.sources {
            let Ok(other_id) = remapped_source_id(self, &other.value_flow, binding.source()) else {
                return false;
            };
            let Some(other_binding) = other.source(other_id) else {
                return false;
            };
            if binding.classes() != other_binding.classes()
                || binding.origin() != other_binding.origin()
                || !self.value_flow.has_same_source_input(
                    binding.source(),
                    &other.value_flow,
                    other_id,
                )
            {
                return false;
            }
        }
        // TaintClient skips an ordinary unbound observer before generating any
        // fact, class or origin. With unchanged non-source inputs, a proven,
        // complete observer without authority or activation is therefore passive;
        // it need not be at a sanitizer's input point (a return is observed later).
        // This proves semantic correspondence, not equal work: callbacks can be
        // charged before that filter. Both actual executions must independently
        // complete, as the caller requires. Common observers still compare fully,
        // including activation lists by event key, never by local list IDs.
        for (id, source) in self.value_flow.sources() {
            if let Some((other_id, _)) = other
                .value_flow
                .sources()
                .find(|(_, candidate)| candidate.key() == source.key())
            {
                if !self
                    .value_flow
                    .has_same_source_input(id, &other.value_flow, other_id)
                {
                    return false;
                }
            } else if self.sources.iter().any(|binding| binding.source() == id)
                || source.selected_entry().is_some()
                || source.activation_triggers().is_some()
                || !source.dispatch_obligations().is_empty()
                || !matches!(
                    source.proof(),
                    brokk_bifrost_analysis::analyzer::semantic::ProofStatus::Proven
                )
                || !matches!(
                    source.completeness(),
                    brokk_bifrost_analysis::analyzer::semantic::EvidenceCompleteness::Complete
                )
            {
                return false;
            }
        }
        other.value_flow.sources().all(|(_, source)| {
            self.value_flow
                .sources()
                .any(|(_, candidate)| candidate.key() == source.key())
        })
    }

    pub fn new(
        value_flow: ValueFlowPlan,
        universe: TaintUniverse,
        mut sources: Vec<TaintSourceBinding>,
        mut sinks: Vec<TaintSinkBinding>,
        mut sanitizers: Vec<TaintSanitizerBinding>,
        mut transforms: Vec<TaintTransformBinding>,
    ) -> Result<Self, TaintPlanError> {
        sources.sort_by_key(TaintSourceBinding::source);
        sinks.sort_by_key(TaintSinkBinding::sink);
        sanitizers.sort_by(compare_sanitizers);
        transforms.sort_by(compare_transforms);
        if sources
            .windows(2)
            .any(|pair| pair[0].source() == pair[1].source())
            || sinks
                .windows(2)
                .any(|pair| pair[0].sink() == pair[1].sink())
        {
            return Err(TaintPlanError::DuplicateBinding);
        }
        if value_flow.edge_kill_label_sets().any(|labels| {
            labels.universe() != universe.hash() || labels.class_count() != universe.classes().len()
        }) {
            return Err(TaintPlanError::InvalidCarrierBinding);
        }
        for source in &sources {
            if value_flow.source(source.source()).is_none()
                || source.classes().universe() != universe.hash()
                || source.classes().is_empty()
                || value_flow.source(source.source()).is_none_or(|spec| {
                    source.origin().value_flow_key() != spec.key()
                        || spec.key().kind() != ValueFlowEventKind::Source
                })
            {
                return Err(TaintPlanError::InvalidSource);
            }
        }
        for sink in &sinks {
            if value_flow.sink(sink.sink()).is_none()
                || sink.accepted().universe() != universe.hash()
                || sink.accepted().is_empty()
            {
                return Err(TaintPlanError::InvalidSink);
            }
        }
        for sanitizer in &sanitizers {
            validate_carrier_binding(
                &value_flow,
                sanitizer.point(),
                sanitizer.carrier(),
                sanitizer.removed().universe(),
                universe.hash(),
            )?;
            validate_carrier_binding(
                &value_flow,
                sanitizer.point(),
                sanitizer.output(),
                sanitizer.removed().universe(),
                universe.hash(),
            )?;
        }
        for transform in &transforms {
            validate_carrier_binding(
                &value_flow,
                transform.point(),
                transform.carrier(),
                transform.function().universe(),
                universe.hash(),
            )?;
        }
        let identity = TaintEdgeFunction::identity(&universe);
        // Only in-place bindings are phase transfers. A distinct input/output
        // pair is consumed by the call/return boundary mapping in the taint
        // client; putting it in a phase slot would kill the caller's original
        // value even when the sanitizer result is unused.
        let mut ordered = sanitizers
            .iter()
            .filter(|sanitizer| sanitizer.carrier() == sanitizer.output())
            .map(OrderedTaintTransfer::Sanitizer)
            .chain(transforms.iter().map(OrderedTaintTransfer::Transform))
            .collect::<Vec<_>>();
        ordered.sort_by(compare_ordered_transfers);
        if ordered
            .windows(2)
            .any(|pair| pair[0].same_ordering_slot(pair[1]))
        {
            return Err(TaintPlanError::AmbiguousTransferOrder);
        }
        let mut phase_transfers = Vec::new();
        for event in ordered {
            let transfer = transfer_entry(
                &mut phase_transfers,
                event.point(),
                event.phase(),
                event.carrier(),
                &identity,
            );
            match event {
                OrderedTaintTransfer::Sanitizer(sanitizer) if sanitizer.is_proven() => {
                    transfer.function = transfer
                        .function
                        .compose(&TaintEdgeFunction::kill(sanitizer.removed()));
                }
                OrderedTaintTransfer::Sanitizer(_) => {}
                OrderedTaintTransfer::Transform(transform) => {
                    transfer.function = transfer.function.compose(transform.function());
                }
            }
            if let OrderedTaintTransfer::Sanitizer(sanitizer) = event
                && !sanitizer.is_resolved()
            {
                transfer.complete = false;
            }
        }
        phase_transfers.sort_by(compare_resolved_transfers);
        let sanitizers_resolved = sanitizers.iter().all(TaintSanitizerBinding::is_resolved);
        Self {
            value_type_barriers: Box::default(),
            value_flow,
            universe,
            sources: sources.into_boxed_slice(),
            sinks: sinks.into_boxed_slice(),
            write_gaps: Box::default(),
            write_gap_index: HashMap::new(),
            proven_write_ports: std::collections::HashSet::new(),
            observed_write_ports: std::collections::HashSet::new(),
            sanitizers: sanitizers.into_boxed_slice(),
            transforms: transforms.into_boxed_slice(),
            local_transforms: Box::default(),
            store_writes: Box::default(),
            store_reads: Box::default(),
            identity,
            phase_transfers: phase_transfers.into_boxed_slice(),
            sanitizers_resolved,
            owner: Arc::new(()),
        }
        .with_modeled_write_gaps()
    }

    /// Declared predicates are request metadata, never native classifications
    /// or filtered summaries. Plain, backward, and reusable solve APIs reject
    /// these plans instead of silently ignoring the predicates.
    pub fn with_value_type_barriers(
        mut self,
        barriers: Vec<(
            Box<str>,
            brokk_bifrost_analysis::analyzer::semantic::ValueTypePredicate,
        )>,
    ) -> Self {
        assert!(
            barriers.iter().all(|(id, _)| !id.is_empty()),
            "a barrier has a nonempty ID"
        );
        self.value_type_barriers = barriers.into_boxed_slice();
        self
    }

    pub fn value_type_barriers(
        &self,
    ) -> &[(
        Box<str>,
        brokk_bifrost_analysis::analyzer::semantic::ValueTypePredicate,
    )] {
        &self.value_type_barriers
    }

    /// Attach label functions to the exact policy-local relations already
    /// installed in the value-flow plan.
    pub fn with_local_transforms(
        mut self,
        mut transforms: Vec<TaintLocalTransformBinding>,
    ) -> Result<Self, TaintPlanError> {
        transforms.sort_by(compare_local_transforms);
        if transforms.windows(2).any(|pair| {
            pair[0].point() == pair[1].point()
                && pair[0].input() == pair[1].input()
                && pair[0].output() == pair[1].output()
        }) {
            return Err(TaintPlanError::DuplicateLocalTransform);
        }
        for transform in &transforms {
            validate_carrier_binding(
                &self.value_flow,
                transform.point(),
                transform.input(),
                transform.function().universe(),
                self.universe.hash(),
            )?;
            validate_carrier_binding(
                &self.value_flow,
                transform.point(),
                transform.output(),
                transform.function().universe(),
                self.universe.hash(),
            )?;
            if !self.value_flow.has_policy_local_rule(
                transform.point(),
                transform.input(),
                transform.output(),
            ) {
                return Err(TaintPlanError::InvalidLocalTransform);
            }
        }
        self.local_transforms = transforms.into_boxed_slice();
        Ok(self)
    }

    /// Attach persistence-boundary bindings to this plan.
    ///
    /// Every write must name a value-flow sink of this plan and every read a
    /// value-flow source, each at most once. The driver seeds each read's
    /// taint source binding with the classes observed at the writes whose
    /// channel may alias the read's channel; the plan itself only carries the
    /// linkage identity.
    pub fn with_stores(
        mut self,
        mut store_writes: Vec<TaintStoreWriteBinding>,
        mut store_reads: Vec<TaintStoreReadBinding>,
    ) -> Result<Self, TaintPlanError> {
        store_writes.sort_by(|left, right| {
            left.sink()
                .cmp(&right.sink())
                .then_with(|| left.channel().cmp(right.channel()))
        });
        store_reads.sort_by(|left, right| {
            self.value_flow
                .source(left.source())
                .map(ValueFlowSourceSpec::key)
                .cmp(
                    &self
                        .value_flow
                        .source(right.source())
                        .map(ValueFlowSourceSpec::key),
                )
                .then_with(|| left.source().cmp(&right.source()))
                .then_with(|| left.channel().cmp(right.channel()))
        });
        if store_writes
            .windows(2)
            .any(|pair| pair[0].sink() == pair[1].sink())
            || store_reads
                .windows(2)
                .any(|pair| pair[0].source() == pair[1].source())
        {
            return Err(TaintPlanError::DuplicateBinding);
        }
        for write in &store_writes {
            if self.value_flow.sink(write.sink()).is_none() {
                return Err(TaintPlanError::InvalidSink);
            }
        }
        for read in &store_reads {
            if self.value_flow.source(read.source()).is_none() {
                return Err(TaintPlanError::InvalidSource);
            }
        }
        self.store_writes = store_writes.into_boxed_slice();
        self.store_reads = store_reads.into_boxed_slice();
        Ok(self)
    }

    /// Derive the plan the store-seeding driver solves to observe which
    /// classes reach each declared store write: the same plan with every
    /// write's value-flow sink bound to accept the full universe. The caller
    /// discards the resulting findings after reading the per-sink classes;
    /// this variant never projects policy findings.
    pub fn with_store_write_observations(&self) -> Result<Self, TaintPlanError> {
        let full = self
            .universe
            .class_set(self.universe.classes().iter())
            .expect("a universe accepts its own classes");
        let mut sinks = self.sinks.to_vec();
        for write in &self.store_writes {
            if sinks.iter().any(|sink| sink.sink() == write.sink()) {
                return Err(TaintPlanError::DuplicateBinding);
            }
            sinks.push(TaintSinkBinding::new(write.sink(), full.clone()));
        }
        self.rebuild_with_bindings(self.sources.to_vec(), sinks)
    }

    /// Derive the plan with the given store reads seeded as taint sources.
    /// Each seed names one of this plan's store-read sources and the classes
    /// the linked writes were observed to receive; the origin key is the
    /// read's own source event. A read with no seed stays inert.
    pub fn with_seeded_store_reads(
        &self,
        seeds: &[(ValueFlowSourceId, TaintClassSet)],
    ) -> Result<Self, TaintPlanError> {
        let mut sources = self.sources.to_vec();
        for (source, classes) in seeds {
            if classes.is_empty() {
                continue;
            }
            if !self.store_reads.iter().any(|read| read.source() == *source) {
                return Err(TaintPlanError::InvalidSource);
            }
            if sources.iter().any(|binding| binding.source() == *source) {
                return Err(TaintPlanError::DuplicateBinding);
            }
            let spec = self
                .value_flow
                .source(*source)
                .ok_or(TaintPlanError::InvalidSource)?;
            sources.push(TaintSourceBinding::new(
                *source,
                classes.clone(),
                SourceEventKey::new(spec.key().clone()),
            ));
        }
        self.rebuild_with_bindings(sources, self.sinks.to_vec())
    }

    fn rebuild_with_bindings(
        &self,
        sources: Vec<TaintSourceBinding>,
        sinks: Vec<TaintSinkBinding>,
    ) -> Result<Self, TaintPlanError> {
        let rebuilt = Self::new(
            self.value_flow.clone(),
            self.universe.clone(),
            sources,
            sinks,
            self.sanitizers.to_vec(),
            self.transforms.to_vec(),
        )?
        .with_local_transforms(self.local_transforms.to_vec())?
        .with_value_type_barriers(self.value_type_barriers.to_vec());
        let mut rebuilt =
            rebuilt.with_stores(self.store_writes.to_vec(), self.store_reads.to_vec())?;
        rebuilt.write_gaps = self.write_gaps.clone();
        rebuilt.write_gap_index = self.write_gap_index.clone();
        rebuilt.proven_write_ports = self.proven_write_ports.clone();
        rebuilt.observed_write_ports = self.observed_write_ports.clone();
        Ok(rebuilt)
    }

    pub fn store_writes(&self) -> &[TaintStoreWriteBinding] {
        &self.store_writes
    }

    pub fn store_reads(&self) -> &[TaintStoreReadBinding] {
        &self.store_reads
    }

    /// Whether every store binding this plan compiled resolved completely.
    /// Mirrors [`Self::sanitizers_resolved`]: an incomplete store binding must
    /// keep the run from reporting a complete verdict.
    pub fn stores_resolved(&self) -> bool {
        self.store_writes
            .iter()
            .all(TaintStoreWriteBinding::is_complete)
            && self
                .store_reads
                .iter()
                .all(TaintStoreReadBinding::is_complete)
    }

    pub const fn value_flow(&self) -> &ValueFlowPlan {
        &self.value_flow
    }

    pub const fn universe(&self) -> &TaintUniverse {
        &self.universe
    }

    pub const fn sources(&self) -> &[TaintSourceBinding] {
        &self.sources
    }

    pub const fn sinks(&self) -> &[TaintSinkBinding] {
        &self.sinks
    }

    #[doc(hidden)]
    pub fn write_gaps(&self) -> impl Iterator<Item = (TaintWriteGapId, &TaintWriteGapBinding)> {
        self.write_gaps.iter().enumerate().map(|(index, binding)| {
            (
                TaintWriteGapId(u32::try_from(index).expect("gap IDs fit u32")),
                binding,
            )
        })
    }

    #[doc(hidden)]
    pub fn write_gap(&self, id: TaintWriteGapId) -> Option<&TaintWriteGapBinding> {
        self.write_gaps.get(id.0 as usize)
    }

    #[doc(hidden)]
    pub fn write_gaps_at<'a>(
        &'a self,
        point: &ProgramPointHandle,
    ) -> impl Iterator<Item = (TaintWriteGapId, &'a TaintWriteGapBinding)> + 'a {
        self.write_gap_index
            .get(point)
            .into_iter()
            .flat_map(|indices| indices.iter())
            .map(|index| {
                (
                    TaintWriteGapId(u32::try_from(*index).expect("gap IDs fit u32")),
                    &self.write_gaps[*index],
                )
            })
    }

    /// Install separate terminal observations under the plan's observer limit.
    #[doc(hidden)]
    pub fn with_write_gaps(
        mut self,
        bindings: Vec<TaintWriteGapBinding>,
    ) -> Result<Self, TaintPlanError> {
        let max_observers = self.value_flow.observer_limit();
        if self.value_flow.sinks().len().saturating_add(bindings.len()) > max_observers
            || u32::try_from(bindings.len()).is_err()
        {
            return Err(TaintPlanError::WriteGapLimit);
        }
        let mut seen = std::collections::HashSet::with_capacity(bindings.len());
        for binding in &bindings {
            validate_carrier_binding(
                &self.value_flow,
                &binding.point,
                binding.carrier,
                binding.function.universe(),
                self.universe.hash(),
            )?;
            if !matches!(
                &binding.cause,
                ValueFlowIncompleteCause::OutputWritebackUnproven { port, .. }
                    if matches!(port.root(), crate::dataflow::SummaryPort::Receiver | crate::dataflow::SummaryPort::Parameter(_))
            ) {
                return Err(TaintPlanError::InvalidPolicy);
            }
            if !seen.insert((&binding.cause, binding.carrier)) {
                return Err(TaintPlanError::DuplicateBinding);
            }
        }
        let mut indexes: HashMap<ProgramPointHandle, Vec<usize>> = HashMap::new();
        for (index, binding) in bindings.iter().enumerate() {
            indexes
                .entry(binding.point.clone())
                .or_default()
                .push(index);
        }
        self.write_gap_index = indexes
            .into_iter()
            .map(|(point, indices)| (point, indices.into_boxed_slice()))
            .collect();
        {
            let ports: std::collections::HashSet<_> = bindings
                .iter()
                .filter_map(|binding| match &binding.cause {
                    ValueFlowIncompleteCause::OutputWritebackUnproven { call, port } => {
                        Some((call.clone(), port.clone()))
                    }
                    _ => None,
                })
                .collect();
            self.observed_write_ports
                .retain(|(call, port, _)| ports.contains(&(call.clone(), port.clone())));
        }
        self.write_gaps = bindings.into_boxed_slice();
        self.owner = Arc::new(());
        Ok(self)
    }

    /// Bind discovery observations for modeled writes. The boundary label
    /// function uses the same sanitizer selection as the forward client.
    /// Barrier refinement is intentionally not applied here: admitting a
    /// path that a later value-type barrier blocks can only add a gap.
    #[doc(hidden)]
    pub fn with_modeled_write_gaps(mut self) -> Result<Self, TaintPlanError> {
        #[cfg(any(test, feature = "test-support"))]
        if write_gap_test_override() {
            return self.with_write_gaps(Vec::new());
        }
        let mut bindings: Vec<TaintWriteGapBinding> = Vec::new();
        let mut indexes = std::collections::HashMap::new();
        let mut candidates = self
            .value_flow
            .curated_write_candidates()
            .map_err(|_| TaintPlanError::WriteGapLimit)?;
        candidates.extend(
            self.value_flow
                .external_write_candidates()
                .map_err(|_| TaintPlanError::WriteGapLimit)?,
        );
        for candidate in candidates {
            if candidate.writeback_proven {
                self.proven_write_ports.insert((
                    candidate.call.clone(),
                    candidate
                        .transfer
                        .output_port
                        .as_ref()
                        .expect("modeled write port")
                        .clone(),
                    candidate.kind,
                ));
                continue;
            }
            self.observed_write_ports.insert((
                candidate.call.clone(),
                candidate
                    .transfer
                    .output_port
                    .as_ref()
                    .expect("modeled write port")
                    .clone(),
                candidate.kind,
            ));
            let row = candidate
                .call
                .procedure()
                .semantics()
                .call_site(candidate.call.id())
                .expect("a bound model retains its call");
            let point = candidate
                .call
                .procedure()
                .point_handle(row.point)
                .expect("a validated call retains its invoke point");
            let port = candidate
                .transfer
                .output_port
                .expect("a modeled write has an output port");
            let cause = ValueFlowIncompleteCause::OutputWritebackUnproven {
                call: candidate.call,
                port,
            };
            let input = candidate.transfer.policy_input.unwrap_or(candidate.input);
            let output = candidate
                .transfer
                .policy_output
                .unwrap_or(candidate.transfer.target);
            let mut function = TaintEdgeFunction::identity(&self.universe);
            for sanitizer in self.boundary_sanitizers(&point, input, output) {
                if sanitizer.is_proven() {
                    function = function.compose(&TaintEdgeFunction::kill(sanitizer.removed()));
                }
            }
            let removed = self.removed_boundary_classes(&candidate.transfer.removed_labels);
            if !removed.is_empty() {
                function = function.compose(&TaintEdgeFunction::kill(&removed));
            }
            let key = (cause.clone(), candidate.input);
            if let Some(index) = indexes.get(&key).copied() {
                let binding: &mut TaintWriteGapBinding = &mut bindings[index];
                binding.function = binding.function.meet(&function);
            } else {
                indexes.insert(key, bindings.len());
                bindings.push(TaintWriteGapBinding {
                    point,
                    carrier: candidate.input,
                    function,
                    cause,
                });
            }
        }
        self.with_write_gaps(bindings)
    }

    /// Every modeled write must be proven or observed.
    #[doc(hidden)]
    pub fn modeled_write_is_covered(
        &self,
        call: &brokk_bifrost_analysis::analyzer::semantic::CallSiteHandle,
        port: &crate::dataflow::SummaryPort,
        kind: brokk_bifrost_analysis::analyzer::semantic::IcfgEdgeKind,
    ) -> bool {
        #[cfg(any(test, feature = "test-support"))]
        if write_gap_test_override() {
            return true;
        }
        self.proven_write_ports
            .contains(&(call.clone(), port.clone(), kind))
            || self
                .observed_write_ports
                .contains(&(call.clone(), port.clone(), kind))
    }

    /// The actual immutable kill bindings retained by this executed plan.
    #[doc(hidden)]
    pub const fn sanitizers(&self) -> &[TaintSanitizerBinding] {
        &self.sanitizers
    }

    #[doc(hidden)]
    pub fn boundary_sanitizers<'a>(
        &'a self,
        point: &'a ProgramPointHandle,
        input: ValueFlowCarrierId,
        output: ValueFlowCarrierId,
    ) -> impl Iterator<Item = &'a TaintSanitizerBinding> + 'a {
        self.sanitizers.iter().filter(move |sanitizer| {
            sanitizer.point() == point
                && sanitizer.carrier() == input
                && sanitizer.output() == output
        })
    }

    #[doc(hidden)]
    pub fn removed_boundary_classes(&self, labels: &[Box<str>]) -> TaintClassSet {
        let mut removed = self.universe.empty_set();
        for label in labels {
            if let Ok(class) = super::SourceClassId::new(label.as_ref())
                && let Some(id) = self.universe.class_id(&class)
            {
                removed.insert_dense(id);
            }
        }
        removed
    }

    #[doc(hidden)]
    pub const fn transforms(&self) -> &[TaintTransformBinding] {
        &self.transforms
    }

    #[doc(hidden)]
    pub const fn local_transforms(&self) -> &[TaintLocalTransformBinding] {
        &self.local_transforms
    }

    #[doc(hidden)]
    pub fn summary_key_rows(&self) -> usize {
        let Self {
            value_flow,
            sources,
            sinks,
            write_gaps: _,
            sanitizers,
            transforms,
            local_transforms,
            store_writes,
            store_reads,
            universe: _,
            write_gap_index: _,
            value_type_barriers: _,
            identity: _,
            phase_transfers: _,
            sanitizers_resolved: _,
            owner: _,
            proven_write_ports: _,
            observed_write_ports: _,
        } = self;
        [
            sources.len(),
            sinks.len(),
            sanitizers.len(),
            transforms.len(),
            local_transforms.len(),
            store_writes.len(),
            store_reads.len(),
        ]
        .into_iter()
        .fold(
            value_flow.carrier_summary_identity_total_rows(),
            usize::saturating_add,
        )
    }

    /// Whether every sanitizer this plan compiled resolved to a model.
    ///
    /// This is the only discovery input the taint layer owns. Value-flow
    /// discovery is not re-asked here: `ValueFlowPlan::execution_result_complete`
    /// already asks it over the solved result, and asks it in the #1952 sense,
    /// which accepts a snapshot left open only by call-target refinement whose
    /// residual calls this result fully modeled. The plan-time
    /// `ValueFlowPlan::discovery_complete` flag is strictly stronger than that:
    /// it demands every snapshot be complete outright. Conjoining it here
    /// withheld both `Complete` and `ProvenBySummary` from exactly the runs a
    /// boundary model exists to close (#2342).
    pub const fn sanitizers_resolved(&self) -> bool {
        self.sanitizers_resolved
    }

    #[doc(hidden)]
    pub fn owner(&self) -> &Arc<()> {
        &self.owner
    }

    #[doc(hidden)]
    pub fn for_each_retained_artifact(
        &self,
        visit: impl FnMut(&Arc<brokk_bifrost_analysis::analyzer::semantic::SemanticArtifact>),
    ) {
        self.value_flow.for_each_retained_artifact(visit);
    }

    #[doc(hidden)]
    pub fn for_each_retained_artifact_key(
        &self,
        visit: impl FnMut(&brokk_bifrost_analysis::analyzer::semantic::SemanticArtifactKey),
    ) {
        self.value_flow.for_each_retained_artifact_key(visit);
    }

    /// Input-plan children only; its enclosing root pays inline storage.
    #[doc(hidden)]
    pub fn retained_heap(
        &self,
        heap: &mut brokk_bifrost_analysis::analyzer::store::cache_budget::RetainedHeap,
    ) {
        use brokk_bifrost_analysis::analyzer::semantic::service::{
            ArtifactRetentionVisitor, RetainedArtifactWalker,
        };
        self.value_flow.retained_heap(heap);
        self.universe.retained_heap(heap);
        heap.arc(&self.owner, |_, _| {});
        heap.owned_slice(self.sources.as_ref());
        heap.owned_slice(self.sinks.as_ref());
        heap.owned_slice(self.write_gaps.as_ref());
        heap.map(&self.write_gap_index);
        heap.hash_set(&self.proven_write_ports);
        heap.hash_set(&self.observed_write_ports);
        for (_, port, _) in self
            .proven_write_ports
            .iter()
            .chain(&self.observed_write_ports)
        {
            heap.add_allocation(port.retained_heap_bytes());
        }
        for indices in self.write_gap_index.values() {
            heap.owned_slice(indices);
        }
        heap.owned_slice(self.sanitizers.as_ref());
        heap.owned_slice(self.transforms.as_ref());
        heap.owned_slice(self.local_transforms.as_ref());
        heap.owned_slice(self.store_writes.as_ref());
        heap.owned_slice(self.store_reads.as_ref());
        heap.owned_slice(self.phase_transfers.as_ref());
        heap.owned_slice(self.value_type_barriers.as_ref());
        for (id, _) in &self.value_type_barriers {
            heap.owned_slice(id.as_bytes());
        }
        for source in &self.sources {
            source.classes().retained_heap(heap);
        }
        for sink in &self.sinks {
            sink.accepted().retained_heap(heap);
        }
        for gap in &self.write_gaps {
            gap.function.retained_heap(heap);
            heap.add(gap.cause_heap_bytes());
        }
        for sanitizer in &self.sanitizers {
            sanitizer.removed().retained_heap(heap);
        }
        for transform in &self.transforms {
            transform.function().retained_heap(heap);
        }
        for transform in &self.local_transforms {
            transform.function().retained_heap(heap);
        }
        for transfer in &self.phase_transfers {
            transfer.function.retained_heap(heap);
        }
        self.identity.retained_heap(heap);
        for channel in self
            .store_writes
            .iter()
            .map(TaintStoreWriteBinding::channel)
            .chain(self.store_reads.iter().map(TaintStoreReadBinding::channel))
        {
            heap.owned_slice(channel.store().as_bytes());
            for dimension in [&channel.instance(), &channel.key()] {
                if let TaintStoreDimension::ProvenSet(identities) = dimension {
                    heap.owned_slice(identities.digests());
                }
            }
        }
        let mut census = RetainedArtifactWalker::new(heap);
        for source in &self.sources {
            census.locator(source.origin().value_flow_key().site());
        }
        census.finish();
    }

    #[doc(hidden)]
    pub fn retained_bytes(&self) -> usize {
        std::mem::size_of::<Self>()
            .saturating_add(self.value_flow.retained_bytes())
            .saturating_add(self.universe.retained_bytes())
            .saturating_add(size_of_val(&*self.sources))
            .saturating_add(size_of_val(&*self.sinks))
            .saturating_add(size_of_val(&*self.write_gaps))
            .saturating_add(
                self.proven_write_ports
                    .capacity()
                    .saturating_add(self.observed_write_ports.capacity())
                    .saturating_mul(
                        std::mem::size_of::<(
                            brokk_bifrost_analysis::analyzer::semantic::CallSiteHandle,
                            crate::dataflow::SummaryPort,
                            brokk_bifrost_analysis::analyzer::semantic::IcfgEdgeKind,
                        )>() + 1,
                    ),
            )
            .saturating_add(
                self.proven_write_ports
                    .iter()
                    .chain(&self.observed_write_ports)
                    .fold(0usize, |total, (_, port, _)| {
                        total.saturating_add(port.retained_heap_bytes())
                    }),
            )
            .saturating_add(
                self.write_gap_index
                    .capacity()
                    .saturating_mul(std::mem::size_of::<(ProgramPointHandle, Box<[usize]>)>() + 1),
            )
            .saturating_add(
                self.write_gap_index
                    .values()
                    .map(|indices| size_of_val(indices.as_ref()))
                    .sum::<usize>(),
            )
            .saturating_add(size_of_val(&*self.sanitizers))
            .saturating_add(size_of_val(&*self.transforms))
            .saturating_add(size_of_val(&*self.local_transforms))
            .saturating_add(size_of_val(&*self.store_writes))
            .saturating_add(size_of_val(&*self.store_reads))
            .saturating_add(
                self.store_writes
                    .iter()
                    .map(TaintStoreWriteBinding::channel)
                    .chain(self.store_reads.iter().map(TaintStoreReadBinding::channel))
                    .map(|channel| {
                        [&channel.instance(), &channel.key()]
                            .into_iter()
                            .map(|dimension| match dimension {
                                TaintStoreDimension::ProvenSet(identities) => {
                                    size_of_val(identities.digests())
                                }
                                _ => 0,
                            })
                            .fold(channel.store().len(), usize::saturating_add)
                    })
                    .fold(0usize, usize::saturating_add),
            )
            .saturating_add(size_of_val(&*self.phase_transfers))
            .saturating_add(size_of_val(&*self.value_type_barriers))
            .saturating_add(
                self.value_type_barriers
                    .iter()
                    .map(|(id, _)| id.len())
                    .fold(0usize, usize::saturating_add),
            )
            .saturating_add(
                self.sources
                    .iter()
                    .map(|source| {
                        source
                            .classes()
                            .retained_heap_bytes()
                            .saturating_add(source.origin().value_flow_key().retained_bytes())
                    })
                    .fold(0usize, usize::saturating_add),
            )
            .saturating_add(
                self.sinks
                    .iter()
                    .map(|sink| sink.accepted().retained_heap_bytes())
                    .fold(0usize, usize::saturating_add),
            )
            .saturating_add(
                self.write_gaps
                    .iter()
                    .map(|gap| {
                        gap.function
                            .retained_heap_bytes()
                            .saturating_add(gap.cause_heap_bytes())
                    })
                    .fold(0usize, usize::saturating_add),
            )
            .saturating_add(
                self.sanitizers
                    .iter()
                    .map(|sanitizer| sanitizer.removed().retained_heap_bytes())
                    .fold(0usize, usize::saturating_add),
            )
            .saturating_add(
                self.transforms
                    .iter()
                    .map(|transform| transform.function().retained_heap_bytes())
                    .fold(0usize, usize::saturating_add),
            )
            .saturating_add(
                self.local_transforms
                    .iter()
                    .map(|transform| transform.function().retained_heap_bytes())
                    .fold(0usize, usize::saturating_add),
            )
            .saturating_add(self.identity.retained_heap_bytes())
            .saturating_add(
                self.phase_transfers
                    .iter()
                    .map(|transfer| transfer.function.retained_heap_bytes())
                    .fold(0usize, usize::saturating_add),
            )
    }

    #[doc(hidden)]
    pub fn source(&self, id: ValueFlowSourceId) -> Option<&TaintSourceBinding> {
        binding_by_id(&self.sources, id, TaintSourceBinding::source)
    }

    #[doc(hidden)]
    pub fn sink(&self, id: ValueFlowSinkId) -> Option<&TaintSinkBinding> {
        binding_by_id(&self.sinks, id, TaintSinkBinding::sink)
    }

    #[doc(hidden)]
    pub fn identity(&self) -> &TaintEdgeFunction {
        &self.identity
    }

    #[doc(hidden)]
    pub fn transfer_function(
        &self,
        point: &ProgramPointHandle,
        phase: ValueFlowObservationPhase,
        carrier: ValueFlowCarrierId,
    ) -> (&TaintEdgeFunction, bool) {
        self.phase_transfers
            .iter()
            .find(|transfer| {
                &transfer.point == point && transfer.phase == phase && transfer.carrier == carrier
            })
            .map_or((&self.identity, true), |transfer| {
                (&transfer.function, transfer.complete)
            })
    }

    #[doc(hidden)]
    pub fn local_transform_function(
        &self,
        point: &ProgramPointHandle,
        input: ValueFlowCarrierId,
        output: ValueFlowCarrierId,
    ) -> Option<&TaintEdgeFunction> {
        self.local_transforms
            .iter()
            .find(|binding| {
                binding.point() == point && binding.input() == input && binding.output() == output
            })
            .map(TaintLocalTransformBinding::function)
    }

    /// Conservative directional transfer fan-out inputs for snapshot
    /// planning. Value-flow relations account for local, call, fallback, and
    /// endpoint transfer work; taint's phase-composed sanitizer and transform
    /// relations add one cost for each retained transfer slot and authored
    /// event. The result is an upper-bound proxy, not a propagation count.
    #[doc(hidden)]
    pub fn directional_transfer_fanout_estimates(&self) -> (usize, usize) {
        let taint_transfer_work = self
            .phase_transfers
            .len()
            .saturating_add(self.sanitizers.len())
            .saturating_add(self.transforms.len())
            .saturating_add(self.local_transforms.len());
        (
            self.value_flow
                .forward_transfer_fanout_estimate()
                .saturating_add(taint_transfer_work),
            self.value_flow
                .backward_transfer_fanout_estimate()
                .saturating_add(taint_transfer_work),
        )
    }
}

fn transfer_entry<'a>(
    transfers: &'a mut Vec<ResolvedTaintTransfer>,
    point: &ProgramPointHandle,
    phase: ValueFlowObservationPhase,
    carrier: ValueFlowCarrierId,
    identity: &TaintEdgeFunction,
) -> &'a mut ResolvedTaintTransfer {
    if let Some(index) = transfers.iter().position(|transfer| {
        &transfer.point == point && transfer.phase == phase && transfer.carrier == carrier
    }) {
        return &mut transfers[index];
    }
    transfers.push(ResolvedTaintTransfer {
        point: point.clone(),
        phase,
        carrier,
        function: identity.clone(),
        complete: true,
    });
    transfers.last_mut().expect("just inserted transfer")
}

fn compare_resolved_transfers(
    left: &ResolvedTaintTransfer,
    right: &ResolvedTaintTransfer,
) -> std::cmp::Ordering {
    compare_transfer_position(&left.point, left.phase, &right.point, right.phase)
        .then_with(|| left.carrier.cmp(&right.carrier))
}

fn validate_carrier_binding(
    plan: &ValueFlowPlan,
    point: &ProgramPointHandle,
    carrier: ValueFlowCarrierId,
    actual_universe: TaintUniverseHash,
    expected_universe: TaintUniverseHash,
) -> Result<(), TaintPlanError> {
    let Some(bound) = plan.carrier(carrier) else {
        return Err(TaintPlanError::InvalidCarrierBinding);
    };
    if actual_universe != expected_universe
        || bound
            .procedure()
            .is_some_and(|procedure| procedure != point.procedure())
    {
        return Err(TaintPlanError::InvalidCarrierBinding);
    }
    Ok(())
}

fn compare_sanitizers(
    left: &TaintSanitizerBinding,
    right: &TaintSanitizerBinding,
) -> std::cmp::Ordering {
    compare_transfer_position(left.point(), left.phase(), right.point(), right.phase())
        .then_with(|| left.event_index().cmp(&right.event_index()))
        .then_with(|| left.carrier().cmp(&right.carrier()))
        .then_with(|| left.output().cmp(&right.output()))
        .then_with(|| left.removed().cmp(right.removed()))
        .then_with(|| left.is_proven().cmp(&right.is_proven()))
        .then_with(|| left.is_resolved().cmp(&right.is_resolved()))
}

fn compare_transforms(
    left: &TaintTransformBinding,
    right: &TaintTransformBinding,
) -> std::cmp::Ordering {
    compare_transfer_position(left.point(), left.phase(), right.point(), right.phase())
        .then_with(|| left.event_index().cmp(&right.event_index()))
        .then_with(|| left.carrier().cmp(&right.carrier()))
        .then_with(|| left.function().cmp(right.function()))
}

fn compare_local_transforms(
    left: &TaintLocalTransformBinding,
    right: &TaintLocalTransformBinding,
) -> std::cmp::Ordering {
    left.point()
        .procedure()
        .semantics()
        .locator()
        .cmp(right.point().procedure().semantics().locator())
        .then_with(|| left.point().id().cmp(&right.point().id()))
        .then_with(|| left.input().cmp(&right.input()))
        .then_with(|| left.output().cmp(&right.output()))
        .then_with(|| left.function().cmp(right.function()))
}

#[derive(Debug, Clone)]
pub struct TaintPolicyPlan {
    policy_id: Box<str>,
    compatibility: TaintBatchCompatibilityKey,
    analysis: TaintAnalysisPlan,
}

impl TaintPolicyPlan {
    pub fn new(
        policy_id: impl Into<String>,
        compatibility: TaintBatchCompatibilityKey,
        analysis: TaintAnalysisPlan,
    ) -> Result<Self, TaintPlanError> {
        let policy_id = policy_id.into();
        if policy_id.is_empty()
            || compatibility.universe() != analysis.universe().hash()
            || compatibility.unmodeled_call_behavior()
                != analysis.value_flow().unmodeled_call_behavior()
        {
            return Err(TaintPlanError::InvalidPolicy);
        }
        Ok(Self {
            policy_id: policy_id.into_boxed_str(),
            compatibility,
            analysis,
        })
    }

    pub const fn analysis(&self) -> &TaintAnalysisPlan {
        &self.analysis
    }
}

#[derive(Debug, Clone)]
pub struct TaintBatch {
    compatibility: TaintBatchCompatibilityKey,
    projections: Box<[TaintPolicyProjection]>,
    analysis: TaintAnalysisPlan,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TaintPolicyProjection {
    policy_id: Box<str>,
    sources: Box<[TaintSourceBinding]>,
    sinks: Box<[TaintSinkBinding]>,
}

impl TaintPolicyProjection {
    pub const fn policy_id(&self) -> &str {
        &self.policy_id
    }

    pub const fn sources(&self) -> &[TaintSourceBinding] {
        &self.sources
    }

    pub const fn sinks(&self) -> &[TaintSinkBinding] {
        &self.sinks
    }
}

impl TaintBatch {
    /// Children of one moved batch. The caller funds and visits its owning
    /// Vec/Box once; inline Self belongs to that root allocation.
    #[doc(hidden)]
    pub fn retained_heap(
        &self,
        heap: &mut brokk_bifrost_analysis::analyzer::store::cache_budget::RetainedHeap,
    ) {
        use brokk_bifrost_analysis::analyzer::semantic::service::{
            ArtifactRetentionVisitor, RetainedArtifactWalker,
        };
        self.analysis.retained_heap(heap);
        heap.owned_slice(self.projections.as_ref());
        for projection in &self.projections {
            heap.owned_slice(projection.policy_id.as_bytes());
            heap.owned_slice(projection.sources.as_ref());
            heap.owned_slice(projection.sinks.as_ref());
            for source in &projection.sources {
                source.classes().retained_heap(heap);
            }
            for sink in &projection.sinks {
                sink.accepted().retained_heap(heap);
            }
        }
        let mut census = RetainedArtifactWalker::new(heap);
        for projection in &self.projections {
            for source in &projection.sources {
                census.locator(source.origin().value_flow_key().site());
            }
        }
        census.finish();
    }

    /// Derive the batch whose analysis has the given store-read seeds bound
    /// as taint sources. Seeding changes bindings, never propagation
    /// semantics, so the compatibility key and per-policy projections carry
    /// over unchanged.
    pub fn with_seeded_store_reads(
        &self,
        seeds: &[(ValueFlowSourceId, TaintClassSet)],
    ) -> Result<Self, TaintPlanError> {
        Ok(Self {
            compatibility: self.compatibility,
            projections: self.projections.clone(),
            analysis: self.analysis.with_seeded_store_reads(seeds)?,
        })
    }

    pub const fn compatibility(&self) -> &TaintBatchCompatibilityKey {
        &self.compatibility
    }

    pub fn policy_ids(&self) -> impl ExactSizeIterator<Item = &str> {
        self.projections
            .iter()
            .map(TaintPolicyProjection::policy_id)
    }

    pub const fn projections(&self) -> &[TaintPolicyProjection] {
        &self.projections
    }

    pub const fn analysis(&self) -> &TaintAnalysisPlan {
        &self.analysis
    }
}

pub struct TaintBatchPlanner;

impl TaintBatchPlanner {
    /// Partition policies into batches that each share one propagation solve.
    ///
    /// Stable IDs carry no pointers, so plans from independent materializations
    /// of the same input can share a compatibility key while holding different
    /// executable owners (handles). Each such group is split into first-fit
    /// subgroups, over policy IDs in ascending order, whose members have equal
    /// executable owners. A batch never mixes owners.
    pub fn partition(policies: Vec<TaintPolicyPlan>) -> Result<Vec<TaintBatch>, TaintPlanError> {
        let mut groups: BTreeMap<TaintBatchCompatibilityKey, Vec<TaintPolicyPlan>> =
            BTreeMap::new();
        for policy in policies {
            groups.entry(policy.compatibility).or_default().push(policy);
        }
        let mut batches = Vec::new();
        for (compatibility, mut policies) in groups {
            policies.sort_by(|left, right| left.policy_id.cmp(&right.policy_id));
            if policies
                .windows(2)
                .any(|pair| pair[0].policy_id == pair[1].policy_id)
            {
                return Err(TaintPlanError::DuplicatePolicyId);
            }
            let first = policies.first().ok_or(TaintPlanError::EmptyBatch)?;
            for policy in policies.iter().skip(1) {
                ensure_same_stable_semantics(&first.analysis, &policy.analysis)?;
            }
            let mut owner_groups: Vec<Vec<&TaintPolicyPlan>> = Vec::new();
            for policy in &policies {
                let policy_flow = policy.analysis.value_flow();
                let owner_group = owner_groups.iter().position(|group| {
                    group[0]
                        .analysis
                        .value_flow()
                        .has_same_executable_owners(policy_flow)
                        && group[0].analysis.write_gaps == policy.analysis.write_gaps
                });
                match owner_group {
                    Some(index) => owner_groups[index].push(policy),
                    None => owner_groups.push(vec![policy]),
                }
            }
            for group in &owner_groups {
                let max_sinks = group[0]
                    .analysis
                    .value_flow()
                    .observer_limit()
                    .saturating_sub(group[0].analysis.write_gaps.len());
                let indices = ValueFlowPlan::partition_observation_compatibility_with_sink_limit(
                    &group
                        .iter()
                        .map(|policy| policy.analysis.value_flow())
                        .collect::<Vec<_>>(),
                    max_sinks,
                );
                for subgroup in indices {
                    let policies = subgroup
                        .iter()
                        .map(|&index| group[index])
                        .collect::<Vec<_>>();
                    batches.push(build_batch(compatibility, &policies)?);
                }
            }
        }
        Ok(batches)
    }
}

/// Build one batch from policies that share a coarse group and executable
/// owners, so every owner-bound comparison below is between like handles.
fn build_batch(
    compatibility: TaintBatchCompatibilityKey,
    policies: &[&TaintPolicyPlan],
) -> Result<TaintBatch, TaintPlanError> {
    let first = policies.first().ok_or(TaintPlanError::EmptyBatch)?;
    for policy in policies.iter().skip(1) {
        ensure_same_bound_semantics(&first.analysis, &policy.analysis)?;
    }
    let value_flow = ValueFlowPlan::union_observations(
        &policies
            .iter()
            .map(|policy| policy.analysis.value_flow())
            .collect::<Vec<_>>(),
    )
    .map_err(|_| TaintPlanError::IncompatibleBatchMember)?;
    let projections = policies
        .iter()
        .map(|policy| {
            Ok(TaintPolicyProjection {
                policy_id: policy.policy_id.clone(),
                sources: remap_sources(&policy.analysis, &value_flow)?.into_boxed_slice(),
                sinks: remap_sinks(&policy.analysis, &value_flow)?.into_boxed_slice(),
            })
        })
        .collect::<Result<Vec<_>, TaintPlanError>>()?
        .into_boxed_slice();
    let mut sources = Vec::new();
    let mut sinks = Vec::new();
    for projection in &projections {
        merge_sources(&mut sources, &projection.sources)?;
        merge_sinks(&mut sinks, &projection.sinks)?;
    }
    let analysis = TaintAnalysisPlan::new(
        value_flow.clone(),
        first.analysis.universe.clone(),
        sources,
        sinks,
        remap_sanitizers(&first.analysis, &value_flow)?,
        remap_transforms(&first.analysis, &value_flow)?,
    )?
    .with_local_transforms(remap_local_transforms(&first.analysis, &value_flow)?)?
    .with_value_type_barriers(first.analysis.value_type_barriers.to_vec())
    .with_stores(
        remap_store_writes(&first.analysis, &value_flow)?,
        remap_store_reads(&first.analysis, &value_flow)?,
    )?;
    Ok(TaintBatch {
        compatibility,
        projections,
        analysis,
    })
}

/// Comparisons that use only stable keys and values. They hold across
/// executable owners, so the planner applies them to a whole coarse group
/// before splitting it: a stable mismatch is an error, never a reason to
/// split.
fn ensure_same_stable_semantics(
    left: &TaintAnalysisPlan,
    right: &TaintAnalysisPlan,
) -> Result<(), TaintPlanError> {
    if left.universe != right.universe
        || left.value_type_barriers != right.value_type_barriers
        || !left
            .value_flow
            .has_same_propagation_semantics(&right.value_flow)
        || !same_stores(left, right)
        || !same_stable_bindings(left, right)
    {
        return Err(TaintPlanError::IncompatibleBatchMember);
    }
    Ok(())
}

/// Comparisons that include program-point handles, which are equal only
/// within one executable owner. Call these only for plans whose value flows
/// have the same executable owners; across owners they would always fail.
fn ensure_same_bound_semantics(
    left: &TaintAnalysisPlan,
    right: &TaintAnalysisPlan,
) -> Result<(), TaintPlanError> {
    if !same_sanitizers(left, right)
        || !same_transforms(left, right)
        || !same_local_transforms(left, right)
    {
        return Err(TaintPlanError::IncompatibleBatchMember);
    }
    Ok(())
}

fn remap_sources(
    analysis: &TaintAnalysisPlan,
    value_flow: &ValueFlowPlan,
) -> Result<Vec<TaintSourceBinding>, TaintPlanError> {
    analysis
        .sources
        .iter()
        .map(|source| {
            let remapped = remapped_source_id(analysis, value_flow, source.source())?;
            Ok(TaintSourceBinding::new(
                remapped,
                source.classes().clone(),
                source.origin().clone(),
            ))
        })
        .collect()
}

fn remap_sinks(
    analysis: &TaintAnalysisPlan,
    value_flow: &ValueFlowPlan,
) -> Result<Vec<TaintSinkBinding>, TaintPlanError> {
    analysis
        .sinks
        .iter()
        .map(|sink| {
            let remapped = remapped_sink_id(analysis, value_flow, sink.sink())?;
            Ok(TaintSinkBinding::new(remapped, sink.accepted().clone()))
        })
        .collect()
}

fn remapped_carrier(
    source: &ValueFlowPlan,
    target: &ValueFlowPlan,
    carrier: ValueFlowCarrierId,
) -> Result<ValueFlowCarrierId, TaintPlanError> {
    let key = source
        .carrier_key(carrier)
        .ok_or(TaintPlanError::InvalidCarrierBinding)?;
    target
        .carrier_id_for_key(key)
        .ok_or(TaintPlanError::InvalidCarrierBinding)
}

fn remap_sanitizers(
    analysis: &TaintAnalysisPlan,
    value_flow: &ValueFlowPlan,
) -> Result<Vec<TaintSanitizerBinding>, TaintPlanError> {
    analysis
        .sanitizers
        .iter()
        .map(|binding| {
            let carrier = remapped_carrier(&analysis.value_flow, value_flow, binding.carrier())?;
            Ok(if binding.is_resolved() {
                TaintSanitizerBinding::resolved_with_output(
                    binding.point().clone(),
                    binding.phase(),
                    binding.event_index(),
                    carrier,
                    remapped_carrier(&analysis.value_flow, value_flow, binding.output())?,
                    binding.removed().clone(),
                )
            } else if binding.is_proven() {
                TaintSanitizerBinding::proven_incomplete_with_output(
                    binding.point().clone(),
                    binding.phase(),
                    binding.event_index(),
                    carrier,
                    remapped_carrier(&analysis.value_flow, value_flow, binding.output())?,
                    binding.removed().clone(),
                )
            } else {
                TaintSanitizerBinding::unresolved_with_output(
                    binding.point().clone(),
                    binding.phase(),
                    binding.event_index(),
                    carrier,
                    remapped_carrier(&analysis.value_flow, value_flow, binding.output())?,
                    binding.removed().clone(),
                )
            })
        })
        .collect()
}

fn remap_transforms(
    analysis: &TaintAnalysisPlan,
    value_flow: &ValueFlowPlan,
) -> Result<Vec<TaintTransformBinding>, TaintPlanError> {
    analysis
        .transforms
        .iter()
        .map(|binding| {
            Ok(TaintTransformBinding::new(
                binding.point().clone(),
                binding.phase(),
                binding.event_index(),
                remapped_carrier(&analysis.value_flow, value_flow, binding.carrier())?,
                binding.function().clone(),
            ))
        })
        .collect()
}

fn remap_local_transforms(
    analysis: &TaintAnalysisPlan,
    value_flow: &ValueFlowPlan,
) -> Result<Vec<TaintLocalTransformBinding>, TaintPlanError> {
    analysis
        .local_transforms
        .iter()
        .map(|binding| {
            Ok(TaintLocalTransformBinding::new(
                binding.point().clone(),
                remapped_carrier(&analysis.value_flow, value_flow, binding.input())?,
                remapped_carrier(&analysis.value_flow, value_flow, binding.output())?,
                binding.function().clone(),
            ))
        })
        .collect()
}

fn same_sanitizers(left: &TaintAnalysisPlan, right: &TaintAnalysisPlan) -> bool {
    left.sanitizers.len() == right.sanitizers.len()
        && left
            .sanitizers
            .iter()
            .zip(&right.sanitizers)
            .all(|(left_binding, right_binding)| {
                left_binding.point() == right_binding.point()
                    && left_binding.phase() == right_binding.phase()
                    && left_binding.event_index() == right_binding.event_index()
                    && left_binding.removed() == right_binding.removed()
                    && left_binding.is_proven() == right_binding.is_proven()
                    && left_binding.is_resolved() == right_binding.is_resolved()
                    && left.value_flow.carrier_key(left_binding.carrier())
                        == right.value_flow.carrier_key(right_binding.carrier())
                    && left.value_flow.carrier_key(left_binding.output())
                        == right.value_flow.carrier_key(right_binding.output())
            })
}

fn remap_store_writes(
    analysis: &TaintAnalysisPlan,
    value_flow: &ValueFlowPlan,
) -> Result<Vec<TaintStoreWriteBinding>, TaintPlanError> {
    analysis
        .store_writes
        .iter()
        .map(|binding| {
            let remapped = remapped_sink_id(analysis, value_flow, binding.sink())?;
            Ok(TaintStoreWriteBinding::new(
                remapped,
                binding.channel().clone(),
                binding.is_complete(),
            ))
        })
        .collect()
}

fn remap_store_reads(
    analysis: &TaintAnalysisPlan,
    value_flow: &ValueFlowPlan,
) -> Result<Vec<TaintStoreReadBinding>, TaintPlanError> {
    analysis
        .store_reads
        .iter()
        .map(|binding| {
            let remapped = remapped_source_id(analysis, value_flow, binding.source())?;
            Ok(TaintStoreReadBinding::new(
                remapped,
                binding.channel().clone(),
                binding.is_complete(),
            ))
        })
        .collect()
}

fn remapped_source_id(
    analysis: &TaintAnalysisPlan,
    value_flow: &ValueFlowPlan,
    source: ValueFlowSourceId,
) -> Result<ValueFlowSourceId, TaintPlanError> {
    let spec = analysis
        .value_flow
        .source(source)
        .ok_or(TaintPlanError::InvalidSource)?;
    value_flow
        .source_id_for_key(spec.key())
        .ok_or(TaintPlanError::InvalidSource)
}

fn remapped_sink_id(
    analysis: &TaintAnalysisPlan,
    value_flow: &ValueFlowPlan,
    sink: ValueFlowSinkId,
) -> Result<ValueFlowSinkId, TaintPlanError> {
    let spec = analysis
        .value_flow
        .sink(sink)
        .ok_or(TaintPlanError::InvalidSink)?;
    value_flow
        .sink_id_for_key(spec.key())
        .ok_or(TaintPlanError::InvalidSink)
}

fn binding_by_id<T, Id: Ord>(bindings: &[T], id: Id, id_of: impl FnMut(&T) -> Id) -> Option<&T> {
    bindings
        .binary_search_by_key(&id, id_of)
        .ok()
        .map(|index| &bindings[index])
}

fn same_stores(left: &TaintAnalysisPlan, right: &TaintAnalysisPlan) -> bool {
    left.store_writes.len() == right.store_writes.len()
        && left.store_reads.len() == right.store_reads.len()
        && left
            .store_writes
            .iter()
            .zip(&right.store_writes)
            .all(|(left_binding, right_binding)| {
                left_binding.channel() == right_binding.channel()
                    && left_binding.is_complete() == right_binding.is_complete()
                    && left
                        .value_flow
                        .sink(left_binding.sink())
                        .map(ValueFlowSinkSpec::key)
                        == right
                            .value_flow
                            .sink(right_binding.sink())
                            .map(ValueFlowSinkSpec::key)
            })
        && left
            .store_reads
            .iter()
            .zip(&right.store_reads)
            .all(|(left_binding, right_binding)| {
                left_binding.channel() == right_binding.channel()
                    && left_binding.is_complete() == right_binding.is_complete()
                    && left
                        .value_flow
                        .source(left_binding.source())
                        .map(ValueFlowSourceSpec::key)
                        == right
                            .value_flow
                            .source(right_binding.source())
                            .map(ValueFlowSourceSpec::key)
            })
}

fn sorted_inputs<T: Ord>(inputs: impl Iterator<Item = T>) -> Vec<T> {
    let mut inputs = inputs.collect::<Vec<_>>();
    inputs.sort_unstable();
    inputs
}

fn same_stable_bindings(left: &TaintAnalysisPlan, right: &TaintAnalysisPlan) -> bool {
    sorted_inputs(
        left.sanitizers
            .iter()
            .map(|binding| binding.stable_input(&left.value_flow)),
    ) == sorted_inputs(
        right
            .sanitizers
            .iter()
            .map(|binding| binding.stable_input(&right.value_flow)),
    ) && sorted_inputs(
        left.transforms
            .iter()
            .map(|binding| binding.stable_input(&left.value_flow)),
    ) == sorted_inputs(
        right
            .transforms
            .iter()
            .map(|binding| binding.stable_input(&right.value_flow)),
    ) && sorted_inputs(
        left.local_transforms
            .iter()
            .map(|binding| binding.stable_input(&left.value_flow)),
    ) == sorted_inputs(
        right
            .local_transforms
            .iter()
            .map(|binding| binding.stable_input(&right.value_flow)),
    )
}

fn same_transforms(left: &TaintAnalysisPlan, right: &TaintAnalysisPlan) -> bool {
    left.transforms.len() == right.transforms.len()
        && left
            .transforms
            .iter()
            .zip(&right.transforms)
            .all(|(left_binding, right_binding)| {
                left_binding.point() == right_binding.point()
                    && left_binding.phase() == right_binding.phase()
                    && left_binding.event_index() == right_binding.event_index()
                    && left_binding.function() == right_binding.function()
                    && left.value_flow.carrier_key(left_binding.carrier())
                        == right.value_flow.carrier_key(right_binding.carrier())
            })
}

fn same_local_transforms(left: &TaintAnalysisPlan, right: &TaintAnalysisPlan) -> bool {
    left.local_transforms.len() == right.local_transforms.len()
        && left
            .local_transforms
            .iter()
            .zip(&right.local_transforms)
            .all(|(left_binding, right_binding)| {
                left_binding.point() == right_binding.point()
                    && left_binding.function() == right_binding.function()
                    && left.value_flow.carrier_key(left_binding.input())
                        == right.value_flow.carrier_key(right_binding.input())
                    && left.value_flow.carrier_key(left_binding.output())
                        == right.value_flow.carrier_key(right_binding.output())
            })
}

fn merge_sources(
    target: &mut Vec<TaintSourceBinding>,
    incoming: &[TaintSourceBinding],
) -> Result<(), TaintPlanError> {
    for source in incoming {
        if let Some(existing) = target
            .iter_mut()
            .find(|item| item.source() == source.source())
        {
            if existing.origin() != source.origin() {
                return Err(TaintPlanError::IncompatibleBatchMember);
            }
            *existing = TaintSourceBinding::new(
                existing.source(),
                existing.classes().union(source.classes()),
                existing.origin().clone(),
            );
        } else {
            target.push(source.clone());
        }
    }
    target.sort_by_key(TaintSourceBinding::source);
    Ok(())
}

fn merge_sinks(
    target: &mut Vec<TaintSinkBinding>,
    incoming: &[TaintSinkBinding],
) -> Result<(), TaintPlanError> {
    for sink in incoming {
        if let Some(existing) = target.iter_mut().find(|item| item.sink() == sink.sink()) {
            *existing =
                TaintSinkBinding::new(existing.sink(), existing.accepted().union(sink.accepted()));
        } else {
            target.push(sink.clone());
        }
    }
    target.sort_by_key(TaintSinkBinding::sink);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use brokk_bifrost_analysis::analyzer::semantic::{LengthDelimitedDigest, SemanticLocator};

    // The pinned domain literal: the test recomputes the identity independently.
    const TAINT_PROPAGATION_SEMANTICS_DOMAIN: &[u8] = b"bifrost.taint.propagation-semantics.v2";
    use brokk_bifrost_analysis::analyzer::Language;
    use brokk_bifrost_analysis::analyzer::semantic::{SemanticRole, SourcePosition, SourceSpan};
    use brokk_bifrost_test_macros::hardwon;
    use std::hash::{Hash, Hasher};

    fn locator(path: &str, name: &str) -> SemanticLocator {
        let span =
            SourceSpan::new(SourcePosition::new(0, 0, 0), SourcePosition::new(1, 0, 1)).unwrap();
        crate::test_support::function_locator(
            "mount",
            path,
            Language::Java,
            SemanticRole::Procedure,
            name,
            span,
        )
    }

    fn snapshot(seed: u8) -> StableDigest {
        StableDigest::from_array([seed; 32])
    }

    #[test]
    #[hardwon(
        "536858984119: replaced Debug-formatted identity with stable length-delimited hashing; this test catches cache-key churn from rendering changes."
    )]
    fn propagation_semantics_is_a_digest_of_the_ingredients_not_a_rendering_of_them() {
        // The regression this pins: the identity used to be
        // `format!("...:{:?}:...", locator)`, so a `Debug` change to
        // `SemanticLocator` silently repartitioned every taint batch. Rebuilding
        // the digest here from the same domain and the same length-delimited
        // stable encodings reproduces the identity exactly, which is only true
        // while construction goes through the digest rather than through any
        // rendered text.
        let root = locator("src/A.java", "run");
        let mut expected = LengthDelimitedDigest::new(TAINT_PROPAGATION_SEMANTICS_DOMAIN);
        expected.push(snapshot(1).as_bytes());
        root.push_stable_identity(&mut expected);
        expected.push(StableDigest::from_array([7; 32]).as_bytes());
        expected.push(StableDigest::from_array([9; 32]).as_bytes());
        expected.push(StableDigest::from_array([11; 32]).as_bytes());

        assert_eq!(
            TaintPropagationSemanticsId::new(
                &snapshot(1),
                &root,
                &StableDigest::from_array([7; 32]),
                &StableDigest::from_array([9; 32]),
                &StableDigest::from_array([11; 32]),
            )
            .as_bytes(),
            expected.finish().as_bytes()
        );
    }

    #[test]
    fn proven_store_dimension_sets_are_canonical_and_alias_on_intersection() {
        let a = snapshot(10);
        let b = snapshot(11);
        let c = snapshot(12);
        let d = snapshot(13);

        // A singleton remains the established Proven representation.
        assert_eq!(
            TaintStoreDimension::proven_set([a]),
            TaintStoreDimension::Proven(a)
        );

        // Input order and duplicate identities do not affect the canonical
        // equality, ordering, or hash identity of a finite set.
        let first = TaintStoreDimension::proven_set([b, a, b]);
        let second = TaintStoreDimension::proven_set([a, b]);
        assert_eq!(first, second);
        assert_eq!(first.cmp(&second), std::cmp::Ordering::Equal);
        let mut first_hash = std::collections::hash_map::DefaultHasher::new();
        first.hash(&mut first_hash);
        let mut second_hash = std::collections::hash_map::DefaultHasher::new();
        second.hash(&mut second_hash);
        assert_eq!(first_hash.finish(), second_hash.finish());

        let channel = |key: TaintStoreDimension| {
            TaintStoreChannel::new("primary", TaintStoreDimension::Undeclared, key)
        };
        // Overlapping proven sets may refer to the same stored value.
        assert!(
            channel(first.clone()).may_alias(&channel(TaintStoreDimension::proven_set([b, c]),))
        );
        // Disjoint proven sets cannot refer to the same stored value.
        assert!(
            !channel(first.clone()).may_alias(&channel(TaintStoreDimension::proven_set([c, d]),))
        );
        // Singleton and finite-set dimensions use the same intersection rule.
        assert!(
            channel(TaintStoreDimension::Proven(a))
                .may_alias(&channel(TaintStoreDimension::proven_set([a, c]),))
        );
        assert!(!channel(TaintStoreDimension::Proven(c)).may_alias(&channel(first)));
    }
}

#[cfg(test)]
mod store_identity_contract;

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
impl TaintPolicyPlan {
    pub fn compatibility_for_test(&self) -> TaintBatchCompatibilityKey {
        self.compatibility
    }
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn build_batch_for_test(
    compatibility: TaintBatchCompatibilityKey,
    policies: &[&TaintPolicyPlan],
) -> Result<TaintBatch, TaintPlanError> {
    build_batch(compatibility, policies)
}
