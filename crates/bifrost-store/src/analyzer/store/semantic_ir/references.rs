//! Procedure-internal references of a decoded procedure (#15587 M3b).
//!
//! The relational tables this IR used to live in declared foreign keys, and
//! SQLite refused a row that named a missing sibling. The rows are positional
//! JSONB now, so nothing but this module stops a stored id that names no
//! row. Every id a decoded procedure holds is checked against the length of
//! the arena it indexes, so a corrupt value is a typed `StoreError::corrupt`
//! here and never an out-of-range index in a consumer.
//!
//! Text and locator ids are checked where they are resolved (`Decoder::text`
//! and `Decoder::locator`), and cleanup rows and the guarded gap uniqueness
//! where they are read. A reference to another procedure is checked against
//! the procedure count of an ordinary blob only: a candidate-macro alternate
//! keeps the sparse ids of the procedures of its base blob.

use crate::analyzer::semantic::{BackingStoreOffset, CallableValue, SynchronizationPayload};
use crate::analyzer::semantic::{
    CallableTarget, CallableTargetResolution, CaptureSource, ControlContinuation, DropBehavior,
    GuardArm, GuardPredicate, MemoryLocationKind, PointerAccessWidth, PointerByteOffset,
    PointerInvalidationTarget, PointerOriginKind, ProcedureSemanticsParts, ScopeEndAt,
    SemanticEffect, SemanticGapSubject, SemanticIncompleteSubject, SemanticPlace, StaticTypeOrigin,
    SwitchEdgeParts, ValueFlowKind,
};
use crate::analyzer::store::Result;

use super::StoreError;

/// Checks the ids of one procedure's rows. `table` and `row` name the row
/// being checked.
struct Refs<'a> {
    blob_id: i64,
    parts: &'a ProcedureSemanticsParts,
    /// The procedure count of an ordinary blob; `None` for a candidate-macro
    /// alternate, whose procedure ids are sparse.
    procedures: Option<usize>,
    table: &'static str,
    row: usize,
}

/// Check every procedure-internal id of `parts`.
pub(super) fn check_procedure(
    blob_id: i64,
    parts: &ProcedureSemanticsParts,
    procedures: Option<usize>,
) -> Result<()> {
    let mut refs = Refs {
        blob_id,
        parts,
        procedures,
        table: "procedure",
        row: parts.id.index(),
    };
    refs.run()
}

impl Refs<'_> {
    fn fail(&self, field: &str, kind: &str, raw: u32, len: usize) -> StoreError {
        StoreError::corrupt(format!(
            "semantic IR blob {} procedure {}: {} row {} {field} names {kind} {raw} of {len}",
            self.blob_id, self.parts.id, self.table, self.row
        ))
    }

    fn check(&self, field: &str, raw: u32, len: usize, kind: &str) -> Result<()> {
        if (raw as usize) < len {
            Ok(())
        } else {
            Err(self.fail(field, kind, raw, len))
        }
    }

    fn value(&self, field: &str, id: impl Into<u32>) -> Result<()> {
        self.check(field, id.into(), self.parts.values.len(), "value")
    }

    fn opt_value(&self, field: &str, id: Option<impl Into<u32>>) -> Result<()> {
        id.map_or(Ok(()), |id| self.value(field, id))
    }

    fn point(&self, field: &str, id: impl Into<u32>) -> Result<()> {
        self.check(field, id.into(), self.parts.points.len(), "point")
    }

    fn block(&self, field: &str, id: impl Into<u32>) -> Result<()> {
        self.check(field, id.into(), self.parts.blocks.len(), "block")
    }

    fn allocation(&self, field: &str, id: impl Into<u32>) -> Result<()> {
        self.check(field, id.into(), self.parts.allocations.len(), "allocation")
    }

    fn location(&self, field: &str, id: impl Into<u32>) -> Result<()> {
        self.check(
            field,
            id.into(),
            self.parts.memory_locations.len(),
            "memory location",
        )
    }

    fn call(&self, field: &str, id: impl Into<u32>) -> Result<()> {
        self.check(field, id.into(), self.parts.call_sites.len(), "call site")
    }

    fn capture(&self, field: &str, id: impl Into<u32>) -> Result<()> {
        self.check(field, id.into(), self.parts.captures.len(), "capture")
    }

    fn gap(&self, field: &str, id: impl Into<u32>) -> Result<()> {
        self.check(field, id.into(), self.parts.gaps.len(), "gap")
    }

    fn origin(&self, field: &str, id: impl Into<u32>) -> Result<()> {
        self.check(
            field,
            id.into(),
            self.parts.pointer_origins.len(),
            "pointer origin",
        )
    }

    fn mapping(&self, field: &str, id: impl Into<u32>) -> Result<()> {
        self.check(
            field,
            id.into(),
            self.parts.source_mappings.len(),
            "source mapping",
        )
    }

    fn evidence(&self, field: &str, id: impl Into<u32>) -> Result<()> {
        self.check(field, id.into(), self.parts.evidence_rows.len(), "evidence")
    }

    /// The `source` and `evidence` every fact row carries.
    fn provenance(&self, source: impl Into<u32>, evidence: impl Into<u32>) -> Result<()> {
        self.mapping("source", source)?;
        self.evidence("evidence", evidence)
    }

    /// A reference to a procedure, checked for an ordinary blob only.
    fn procedure(&self, field: &str, id: impl Into<u32>) -> Result<()> {
        match self.procedures {
            Some(len) => self.check(field, id.into(), len, "procedure"),
            None => Ok(()),
        }
    }

    fn place(&self, field: &str, place: &SemanticPlace) -> Result<()> {
        match place {
            SemanticPlace::LocalBinding(_) => Ok(()),
            SemanticPlace::MemoryLocation(location) => self.location(field, *location),
        }
    }

    fn continuation(&self, field: &str, continuation: &ControlContinuation) -> Result<()> {
        match continuation {
            ControlContinuation::Target(point) => self.point(field, *point),
            _ => Ok(()),
        }
    }

    fn arm(&self, field: &str, arm: &GuardArm) -> Result<()> {
        self.point(field, arm.target_point)
    }

    fn switch_edge(&self, field: &str, edge: &SwitchEdgeParts) -> Result<()> {
        self.point(field, edge.source_point)?;
        self.arm(field, &edge.arm)
    }

    fn targets(&self, field: &str, targets: &[CallableTarget]) -> Result<()> {
        for target in targets {
            if let CallableTarget::Local(procedure) = target {
                self.procedure(field, *procedure)?;
            }
        }
        Ok(())
    }

    fn resolution(&self, field: &str, resolution: &CallableTargetResolution) -> Result<()> {
        match resolution {
            CallableTargetResolution::Proven(target) => {
                self.targets(field, std::slice::from_ref(target))
            }
            CallableTargetResolution::Ambiguous(targets)
            | CallableTargetResolution::Unproven(targets)
            | CallableTargetResolution::ExceededBudget(targets) => self.targets(field, targets),
            CallableTargetResolution::Unknown | CallableTargetResolution::Unsupported => Ok(()),
        }
    }

    fn callable(&self, callable: &CallableValue) -> Result<()> {
        self.resolution("targets", &callable.targets)?;
        self.evidence("target_evidence", callable.target_evidence)?;
        self.opt_value("bound_receiver", callable.bound_receiver)?;
        if let Some(environment) = callable.environment {
            self.allocation("environment", environment)?;
        }
        use crate::analyzer::semantic::CallableReferenceKind as Kind;
        match &callable.kind {
            Kind::ModuleQualified { qualifier } | Kind::TypeQualifiedMethod { qualifier } => {
                self.value("qualifier", *qualifier)
            }
            _ => Ok(()),
        }
    }

    fn backing_store_offset(&self, offset: &BackingStoreOffset) -> Result<()> {
        match offset {
            BackingStoreOffset::Value(value) => self.value("offset_value", *value),
            BackingStoreOffset::Zero | BackingStoreOffset::Constant(_) => Ok(()),
        }
    }

    fn guard_predicate(&self, predicate: &GuardPredicate) -> Result<()> {
        match predicate {
            GuardPredicate::ConstantEquality { constant, .. }
            | GuardPredicate::OrderedIntegerComparison { constant, .. }
            | GuardPredicate::OrderedFloatComparison { constant, .. } => {
                self.value("constant", *constant)
            }
            GuardPredicate::InstanceOf { value, classes }
            | GuardPredicate::ExactClass { value, classes, .. } => {
                self.value("operand_a", *value)?;
                self.value("operand_b", *classes)
            }
            GuardPredicate::HasMember { value, member } => {
                self.value("operand_a", *value)?;
                self.value("operand_b", *member)
            }
            GuardPredicate::Truthy { value } => self.value("operand_a", *value),
            GuardPredicate::ValueEquality { left, right, .. }
            | GuardPredicate::ValueOrdering { left, right, .. } => {
                self.value("operand_a", *left)?;
                self.value("operand_b", *right)
            }
            GuardPredicate::ConstantBoolean { .. }
            | GuardPredicate::NullComparison { .. }
            | GuardPredicate::NanComparison { .. }
            | GuardPredicate::Opaque { .. } => Ok(()),
        }
    }

    fn effect(&self, effect: &SemanticEffect) -> Result<()> {
        match effect {
            SemanticEffect::Entry
            | SemanticEffect::NormalExit
            | SemanticEffect::ExceptionalExit
            | SemanticEffect::MemoryInterference => Ok(()),
            SemanticEffect::Assignment { target, value } => {
                self.value("value_a", *target)?;
                self.value("value_b", *value)
            }
            SemanticEffect::AggregateInitializer {
                aggregate, value, ..
            } => {
                self.value("value_a", *aggregate)?;
                self.value("value_b", *value)
            }
            SemanticEffect::ValueFlow {
                kind,
                source,
                target,
            } => {
                self.value("value_a", *source)?;
                self.value("value_b", *target)?;
                match kind {
                    ValueFlowKind::MemoryLoad { location } => self.location("location", *location),
                    ValueFlowKind::BackingStore { offset } => self.backing_store_offset(offset),
                    ValueFlowKind::BackingStoreAlternative { offset, allocation } => {
                        self.backing_store_offset(offset)?;
                        self.allocation("allocation", *allocation)
                    }
                    ValueFlowKind::Transfer(transfer) => match transfer.operation {
                        crate::analyzer::semantic::TransferOperation::CallSite(call) => {
                            self.call("call_site", call)
                        }
                        _ => Ok(()),
                    },
                    _ => Ok(()),
                }
            }
            SemanticEffect::ValueUse { value, .. } => self.value("value_a", *value),
            SemanticEffect::Allocation { allocation } => self.allocation("allocation", *allocation),
            SemanticEffect::MemoryLoad {
                location, result, ..
            } => {
                self.location("location", *location)?;
                self.value("value_a", *result)
            }
            SemanticEffect::MemoryStore {
                location, value, ..
            } => {
                self.location("location", *location)?;
                self.value("value_a", *value)
            }
            SemanticEffect::Synchronization {
                subject, payload, ..
            } => {
                self.value("value_a", *subject)?;
                match payload {
                    Some(SynchronizationPayload::Send { value, .. }) => self.value("value", *value),
                    Some(SynchronizationPayload::Receive { result }) => {
                        self.value("value", *result)
                    }
                    None => Ok(()),
                }
            }
            SemanticEffect::CallableCreation { result, callable }
            | SemanticEffect::CallableReference { result, callable } => {
                self.value("value_a", *result)?;
                self.callable(callable)
            }
            SemanticEffect::CaptureBind { capture } => self.capture("capture", *capture),
            SemanticEffect::Invoke { call_site }
            | SemanticEffect::CallContinuation { call_site, .. } => {
                self.call("call_site", *call_site)
            }
            SemanticEffect::ProcedureReturn { value } | SemanticEffect::Throw { value } => {
                self.opt_value("value_a", *value)
            }
            SemanticEffect::AsyncSuspend {
                awaited,
                normal_resume,
                exceptional_resume,
            } => {
                self.opt_value("value_a", *awaited)?;
                self.continuation("normal_target", normal_resume)?;
                self.continuation("exceptional_target", exceptional_resume)
            }
            SemanticEffect::AsyncResume {
                suspend, result, ..
            } => {
                self.point("suspend_point", *suspend)?;
                self.opt_value("value_a", *result)
            }
            SemanticEffect::Gap { gap } => self.gap("gap", *gap),
        }
    }

    fn run(&mut self) -> Result<()> {
        let parts = self.parts;
        self.table = "procedures";
        self.mapping("source", parts.source)?;
        self.evidence("evidence", parts.evidence)?;
        if let Some(parent) = parts.lexical_parent {
            self.procedure("lexical_parent", parent)?;
        }

        self.table = "values";
        for (row, value) in parts.values.iter().enumerate() {
            self.row = row;
            self.provenance(value.source, value.evidence)?;
            if let Some(StaticTypeOrigin::CallResult { call, .. }) = value.static_type_origin {
                self.call("static_origin_call", call)?;
            }
        }

        self.table = "allocations";
        for (row, allocation) in parts.allocations.iter().enumerate() {
            self.row = row;
            self.point("point", allocation.point)?;
            self.value("result", allocation.result)?;
            self.provenance(allocation.source, allocation.evidence)?;
        }

        self.table = "memory_locations";
        for (row, location) in parts.memory_locations.iter().enumerate() {
            self.row = row;
            match &location.kind {
                MemoryLocationKind::Field { base, .. }
                | MemoryLocationKind::Property { base, .. } => {
                    self.value("base", *base)?;
                }
                MemoryLocationKind::Index { base, index, .. } => {
                    self.value("base", *base)?;
                    self.opt_value("index_value", *index)?;
                }
                MemoryLocationKind::Dereference { address } => self.value("base", *address)?,
                MemoryLocationKind::LexicalCell { binding } => self.value("binding", *binding)?,
                MemoryLocationKind::Capture {
                    lexical_parent,
                    binding,
                } => {
                    self.procedure("lexical_parent", *lexical_parent)?;
                    self.opt_value("binding", *binding)?;
                }
                MemoryLocationKind::Static { .. } => {}
            }
            self.provenance(location.source, location.evidence)?;
        }

        self.table = "captures";
        for (row, capture) in parts.captures.iter().enumerate() {
            self.row = row;
            self.point("point", capture.point)?;
            self.value("callable", capture.callable)?;
            self.procedure("target", capture.target)?;
            self.allocation("environment", capture.environment)?;
            match capture.captured {
                CaptureSource::Value(value) => self.value("captured", value)?,
                CaptureSource::Location(location) => self.location("captured", location)?,
            }
            // `destination` is a memory location of `target`, not of this
            // procedure, and a selected read or candidate alternate does not hold
            // the target's locations, so it cannot be checked here.
            self.provenance(capture.source, capture.evidence)?;
        }

        self.table = "call_sites";
        for (row, call) in parts.call_sites.iter().enumerate() {
            self.row = row;
            self.point("point", call.point)?;
            self.value("callee", call.callee)?;
            self.opt_value("receiver", call.receiver)?;
            self.opt_value("result", call.result)?;
            self.opt_value("thrown", call.thrown)?;
            for value in call.normal_results.iter() {
                self.value("normal_results", *value)?;
            }
            if let Some(selection) = &call.member_selection
                && let Some(place) = &selection.receiver_place
            {
                self.place("receiver_place_location", place)?;
            }
            self.resolution("targets", &call.declared_targets)?;
            self.evidence("target_evidence", call.target_evidence)?;
            self.continuation("normal_target", &call.normal_continuation)?;
            self.continuation("exceptional_target", &call.exceptional_continuation)?;
            self.provenance(call.source, call.evidence)?;
            self.table = "call_arguments";
            for argument in call.arguments.iter() {
                self.value("value", argument.value)?;
            }
            self.table = "call_sites";
        }

        self.table = "evidence";
        for (row, evidence) in parts.evidence_rows.iter().enumerate() {
            self.row = row;
            for source in evidence.sources.iter() {
                self.mapping("sources", *source)?;
            }
        }

        self.table = "statement_entries";
        for (row, site) in parts.statement_entries.iter().enumerate() {
            self.row = row;
            self.provenance(site.source, site.evidence)?;
            self.point("point", site.point)?;
        }

        self.table = "program_point_sources";
        for (row, site) in parts.program_point_sources.iter().enumerate() {
            self.row = row;
            self.provenance(site.source, site.evidence)?;
            self.point("point", site.point)?;
        }

        self.table = "loop_sites";
        for (row, site) in parts.loop_sites.iter().enumerate() {
            self.row = row;
            self.provenance(site.source, site.evidence)?;
            self.point("header", site.header)?;
            self.point("body", site.body)?;
        }

        self.table = "gaps";
        for (row, gap) in parts.gaps.iter().enumerate() {
            self.row = row;
            self.point("point", gap.point)?;
            self.provenance(gap.source, gap.evidence)?;
            match gap.subject {
                SemanticGapSubject::Value(value) => self.value("subject_a", value)?,
                SemanticGapSubject::MemoryLocation(location) => {
                    self.location("subject_a", location)?;
                }
                SemanticGapSubject::Capture(capture) => self.capture("subject_a", capture)?,
                SemanticGapSubject::CallSite(call)
                | SemanticGapSubject::CallContinuation {
                    call_site: call, ..
                } => {
                    self.call("subject_a", call)?;
                }
                SemanticGapSubject::AsyncContinuation { suspend, .. } => {
                    self.point("subject_a", suspend)?;
                }
                SemanticGapSubject::Procedure
                | SemanticGapSubject::FutureConstruction
                | SemanticGapSubject::FutureActivation
                | SemanticGapSubject::Point
                | SemanticGapSubject::CleanupOwners(_) => {}
            }
        }

        self.table = "blocks";
        for (row, block) in parts.blocks.iter().enumerate() {
            self.row = row;
            for point in block.points.iter() {
                self.point("points", *point)?;
            }
            self.provenance(block.source, block.evidence)?;
        }

        self.table = "points";
        for (row, point) in parts.points.iter().enumerate() {
            self.row = row;
            self.block("block", point.block)?;
            self.provenance(point.source, point.evidence)?;
            self.table = "events";
            for event in point.events.iter() {
                self.effect(&event.effect)?;
                self.provenance(event.source, event.evidence)?;
            }
            self.table = "points";
        }

        self.table = "control_edges";
        for (row, edge) in parts.control_edges.iter().enumerate() {
            self.row = row;
            self.point("source_point", edge.source_point)?;
            self.point("target_point", edge.target_point)?;
            self.provenance(edge.source, edge.evidence)?;
        }

        self.table = "guard_facts";
        for (row, guard) in parts.guard_facts.iter().enumerate() {
            self.row = row;
            self.point("point", guard.point)?;
            self.opt_value("subject", guard.subject)?;
            self.guard_predicate(&guard.predicate)?;
            if let Some(arm) = &guard.true_arm {
                self.arm("true_target", arm)?;
            }
            if let Some(arm) = &guard.false_arm {
                self.arm("false_target", arm)?;
            }
            self.provenance(guard.source, guard.evidence)?;
        }

        self.table = "switch_facts";
        for (row, switch) in parts.switch_facts.iter().enumerate() {
            self.row = row;
            self.point("point", switch.point)?;
            self.opt_value("selector", switch.selector)?;
            if let Some(edge) = &switch.default_edge {
                self.switch_edge("default_target", edge)?;
            }
            for case in &switch.cases {
                self.value("value", case.value)?;
                self.switch_edge("edge", &case.edge)?;
            }
            self.provenance(switch.source, switch.evidence)?;
        }

        self.table = "drops";
        for (row, drop) in parts.drops.iter().enumerate() {
            self.row = row;
            self.place("place_location", &drop.place)?;
            self.point("point", drop.point)?;
            if let DropBehavior::Destructor(resolution) = &drop.behavior {
                self.resolution("targets", resolution)?;
            }
            self.provenance(drop.source, drop.evidence)?;
        }

        self.table = "move_outs";
        for (row, fact) in parts.move_outs.iter().enumerate() {
            self.row = row;
            self.place("place_location", &fact.place)?;
            self.point("point", fact.point)?;
            self.value("source_value", fact.source_value)?;
            self.value("target_value", fact.target_value)?;
            self.provenance(fact.source, fact.evidence)?;
        }

        self.table = "scope_ends";
        for (row, fact) in parts.scope_ends.iter().enumerate() {
            self.row = row;
            self.place("place_location", &fact.place)?;
            match fact.at {
                ScopeEndAt::Point(point) => self.point("point", point)?,
                ScopeEndAt::Edge {
                    source_point,
                    target_point,
                    ..
                } => {
                    self.point("source_point", source_point)?;
                    self.point("target_point", target_point)?;
                }
            }
            self.provenance(fact.source, fact.evidence)?;
        }

        self.table = "pointer_origins";
        for (row, origin) in parts.pointer_origins.iter().enumerate() {
            self.row = row;
            self.point("point", origin.point)?;
            match &origin.kind {
                PointerOriginKind::StackPlace { place } => {
                    self.place("place_location", place)?;
                }
                PointerOriginKind::Allocation { allocation } => {
                    self.allocation("allocation", *allocation)?;
                }
            }
            self.provenance(origin.source, origin.evidence)?;
        }

        self.table = "pointer_aliases";
        for (row, alias) in parts.pointer_aliases.iter().enumerate() {
            self.row = row;
            self.point("point", alias.point)?;
            self.value("pointer", alias.pointer)?;
            self.origin("origin", alias.origin)?;
            if let PointerByteOffset::Value(value) = alias.byte_offset {
                self.value("offset_value", value)?;
            }
            self.provenance(alias.source, alias.evidence)?;
        }

        self.table = "pointer_accesses";
        for (row, access) in parts.pointer_accesses.iter().enumerate() {
            self.row = row;
            self.point("point", access.point)?;
            self.value("pointer", access.pointer)?;
            if let PointerAccessWidth::ValueTimes { value, .. } = access.width {
                self.value("width_value", value)?;
            }
            self.provenance(access.source, access.evidence)?;
        }

        self.table = "pointer_invalidations";
        for (row, invalidation) in parts.pointer_invalidations.iter().enumerate() {
            self.row = row;
            self.point("point", invalidation.point)?;
            match invalidation.target {
                PointerInvalidationTarget::Pointer(value) => self.value("target_value", value)?,
                PointerInvalidationTarget::Origin(origin) => {
                    self.origin("target_origin", origin)?
                }
            }
            self.provenance(invalidation.source, invalidation.evidence)?;
        }

        self.table = "incomplete_facts";
        for (row, fact) in parts.incomplete_facts.iter().enumerate() {
            self.row = row;
            self.point("point", fact.point)?;
            match &fact.subject {
                SemanticIncompleteSubject::Procedure => {}
                SemanticIncompleteSubject::Place(place) => self.place("place_location", place)?,
                SemanticIncompleteSubject::Value(value) => self.value("subject", *value)?,
                SemanticIncompleteSubject::PointerOrigin(origin) => {
                    self.origin("subject", *origin)?;
                }
            }
            self.provenance(fact.source, fact.evidence)?;
        }

        self.table = "receiver_type_facts";
        for (row, fact) in parts.receiver_type_facts.iter().enumerate() {
            self.row = row;
            self.call("call_site", fact.call_site)?;
        }

        self.table = "guarded_pattern_projections";
        for (row, projection) in parts.guarded_pattern_projections.iter().enumerate() {
            self.row = row;
            self.point("point", projection.point)?;
            self.value("whole_value", projection.whole_value)?;
            self.value("binder", projection.binder)?;
            self.mapping("pattern_source", projection.pattern_source)?;
            self.mapping("binder_source", projection.binder_source)?;
            if let Some(gap) = projection.gap {
                self.gap("gap", gap)?;
            }
        }
        Ok(())
    }
}
