//! Python supplies collection and C3 rules; shared cursors own every walk.
#![allow(dead_code)] // Dormant until the member source rules opt into these policies.
pub(in crate::analyzer::store) mod operations;
use crate::CancellationToken;
use crate::analyzer::Language;
use crate::analyzer::resolution::*;
use crate::analyzer::store::Result;
use brokk_bifrost_core::analyzer::resolution_facts::{PythonNativeMemberRole, ResolutionNamespace};

#[derive(Debug)]
pub(super) struct OrdinaryClassCreation {
    pub allocator: OrdinaryAllocator,
    pub completion: ResolutionCompletion,
}

#[derive(Debug)]
pub(super) enum OrdinaryAllocator {
    RuntimeBuiltin,
    InheritedObject {
        owners: Vec<SemanticId>,
        object: SemanticId,
    },
}

pub(super) enum ClassCreation {
    Ordinary(OrdinaryClassCreation),
    /// Every listed class has ordinary creation inputs, but the C3 order does
    /// not prove the rest. An unknown base can bring its own metaclass or
    /// `__new__`, so this creation is a candidate, never a proof. Its
    /// completion covers the listed classes only.
    OpenBases(OrdinaryClassCreation, UnresolvedBases),
    Unproven,
}

/// The bases of a C3 order that are not known classes, as far as the order
/// itself shows: the classes in it, and the owners that are not classes.
#[derive(Debug)]
pub(super) struct UnresolvedBases {
    owners: Vec<SemanticId>,
    non_class_owners: Vec<SemanticId>,
}

impl UnresolvedBases {
    /// Whether every reason in `completion` only records that a base of a class
    /// in this order names no known class, so the order's metaclass is unknown
    /// and nothing else is open. A reason is discharged by provenance, never by
    /// variant alone. The allowed provenances are:
    /// - the `unresolved-supertype-edge` service reason of an edge whose class
    ///   is in the order (its base reference resolved to no target);
    /// - the base reference of such an edge, which carries its own
    ///   `UnsupportedSemantic` residual beside that service reason;
    /// - a non-class owner in the order (a rebound name used as a base), whose
    ///   implicit base is unavailable.
    ///
    /// Typed fixed-point cycles and every other service kind, budget stops,
    /// cancellation, open boundaries and producer gap reasons keep the reply open.
    pub(super) fn discharge(
        &self,
        provenance: HierarchyProvenanceView<'_>,
        completion: &ResolutionCompletion,
    ) -> bool {
        let ResolutionCompletion::Incomplete(reasons) = completion else {
            return true;
        };
        let unresolved_edge = |reason: &ResolutionIncompleteReason| {
            let ResolutionIncompleteReason::UnsupportedSemantic(reason) = reason else {
                return None;
            };
            let (kind, operands) = provenance.service_reason(*reason)?;
            // Operands are the edge's definition, reference and frontier.
            (kind == "unresolved-supertype-edge" && self.owners.contains(&operands[0]))
                .then(|| operands[1])
        };
        let edge_references = reasons
            .iter()
            .filter_map(unresolved_edge)
            .collect::<Vec<_>>();
        reasons.iter().all(|reason| {
            let ResolutionIncompleteReason::UnsupportedSemantic(semantic) = reason else {
                return false;
            };
            unresolved_edge(reason).is_some()
                || edge_references.contains(semantic)
                || self.non_class_owners.contains(semantic)
        })
    }
}

// Shared Python authority for ordinary class construction and class-valued
// dictionary entries. Allocator behavior is checked separately by construction.
pub(super) fn ordinary_class_creation(
    rules: &PythonRules<'_, '_, '_>,
    typed: &dyn SelectedTypedFactSource,
    target: SemanticId,
    provenance: HierarchyProvenanceView<'_>,
    order: Option<HierarchyOrderOutcomeId>,
) -> Result<std::ops::ControlFlow<ResolutionCompletion, ClassCreation>> {
    // The selected runtime supplies builtin metaclass/allocator authority.
    // Its result identity does not depend on having an acquired member MRO.
    if builtin_class(rules, target)?.is_some() {
        return Ok(std::ops::ControlFlow::Continue(ClassCreation::Ordinary(
            OrdinaryClassCreation {
                allocator: OrdinaryAllocator::RuntimeBuiltin,
                completion: ResolutionCompletion::Complete,
            },
        )));
    }
    let Some(order) = order else {
        return Ok(std::ops::ControlFlow::Continue(ClassCreation::Unproven));
    };
    let status = provenance.order_status(order);
    // Only the shared C3 order and class headers establish this authority;
    // applicability of the lookup used to request that order is independent.
    let mut construction_completion = status.completion.clone();
    let Some(object) = super::python_members::builtin(rules.ready, "object") else {
        return Ok(std::ops::ControlFlow::Continue(ClassCreation::Unproven));
    };
    // Default class creation uses the language's intrinsic type;
    // a source binding with that spelling cannot replace it.
    if super::python_members::builtin(rules.ready, "type").is_none() {
        return Ok(std::ops::ControlFlow::Continue(ClassCreation::Unproven));
    }
    let mut owners = Vec::new();
    let mut decorated_creation = false;
    let mut non_class_owners = Vec::new();
    let mut budget_stopped = false;
    if !provenance.visit_order(
        order,
        &mut || rules.cancellation.is_cancelled(),
        &mut |entry| {
            if !rules.session.scope_step() {
                budget_stopped = true;
                return Ok(());
            }
            owners.push(entry.owner);
            Ok(())
        },
    )? || budget_stopped
        || rules.cancellation.is_cancelled()
        || !rules.session.observe_cancellation()
    {
        return Ok(std::ops::ControlFlow::Break(cancelled_completion()));
    }
    owners.sort_unstable();
    owners.dedup();
    if !owners.contains(&target) {
        return Ok(std::ops::ControlFlow::Continue(ClassCreation::Unproven));
    }
    for &owner in &owners {
        if owner == object {
            continue;
        }
        if !rules.session.scope_step() || rules.cancellation.is_cancelled() {
            return Ok(std::ops::ControlFlow::Break(cancelled_completion()));
        }
        let Some(header) = typed.implicit_base_inputs(owner, rules.cancellation)? else {
            // A base that names a non-class value (a rebound name) leaves the
            // metaclass unknown, as an unresolved base does.
            if is_class(rules.ready, owner)? {
                return Ok(std::ops::ControlFlow::Continue(ClassCreation::Unproven));
            }
            non_class_owners.push(owner);
            continue;
        };
        crate::profiling::note_with(|| {
            format!(
                "resolution::python_construction_header owner={owner:?} creation={:?} complete={:?} inventory={}",
                header.creation, header.completion, header.written_inventory_complete,
            )
        });
        if header.creation != ClassCreationKind::Ordinary
            || !header.written_inventory_complete
            || header.completion != ResolutionCompletion::Complete
        {
            // Expanded bases and any
            // unproved metaclass remain explicit open construction.
            return Ok(std::ops::ControlFlow::Continue(ClassCreation::Unproven));
        }
        decorated_creation |= header.decorators != ResolutionCompletion::Complete;
        construction_completion = construction_completion.combine(&header.decorators);
    }
    // A decorated ordinary source class still supplies a candidate.
    // C3 records that its implicit inventory is open; preserve that
    // evidence and the class header's named decorator reason.
    let ordinary = non_class_owners.is_empty()
        && owners.contains(&object)
        && (status.is_closed() || decorated_creation);
    let open_bases = (!ordinary).then(|| UnresolvedBases {
        owners: owners.clone(),
        non_class_owners,
    });
    let creation = OrdinaryClassCreation {
        allocator: OrdinaryAllocator::InheritedObject { owners, object },
        completion: construction_completion,
    };
    Ok(std::ops::ControlFlow::Continue(match open_bases {
        None => ClassCreation::Ordinary(creation),
        // A stopped order says nothing about its bases.
        Some(_) if *status.completion != ResolutionCompletion::Complete => ClassCreation::Unproven,
        Some(bases) => ClassCreation::OpenBases(creation, bases),
    }))
}

pub(super) use crate::analyzer::resolution::python_hierarchy_policy::{
    PYTHON_C3, PYTHON_HIERARCHY,
};

use super::demand_closure::*;
use super::member_access::*;
use super::python_demand::{PythonHalf, PythonRules};
use super::{FactPageVisitor, ReadySelectedResolution, SelectedResolutionMountOrdinal};
use rusqlite::OptionalExtension;

/// Borrowed data shared by ROOT and typed member requests. The provider owns
/// these inputs for one query; this view performs no expression evaluation.
pub(super) struct PythonMemberContext<'a, 'store, 'input> {
    pub rules: &'a PythonRules<'a, 'store, 'input>,
    pub reads: Option<&'a dyn super::demand_closure::PollDemandReads>,
    pub reference: SemanticId,
    pub query_obligations: &'a std::cell::RefCell<
        crate::analyzer::resolution::query_obligations::NodeQueryObligations,
    >,
    pub environment: crate::analyzer::resolution::EnvironmentId,
    pub rows: &'a crate::analyzer::store::python_binding_rows::PythonBindingRows,
    pub blob: i64,
    pub member_values: &'a [ResolutionSlotValue],
    pub super_cursor: Option<&'a super::python_demand::super_context::SuperCursor>,
    pub super_class_replacements: &'a [(operations::OperationRow, ResolutionCompletion)],
    pub member_observations: &'a std::cell::RefCell<Vec<HierarchyProviderObservation>>,
    pub rendered_order: &'a std::cell::Cell<bool>,
}

impl PythonMemberContext<'_, '_, '_> {
    pub(super) fn super_ordered_range(
        &self,
        context: &MemberAccessContext<'_>,
        receiver: ResolutionSlotValue,
    ) -> Option<AccessOrderedRange> {
        self.super_cursor.as_ref().and_then(|cursor| {
            context.selection.order.map(|order| AccessOrderedRange {
                order,
                root: receiver.ty().identity(),
                start_after: cursor.start_after,
            })
        })
    }

    pub(super) fn super_receiver_completion(
        &self,
        completion: &ResolutionCompletion,
    ) -> ResolutionCompletion {
        if self
            .super_cursor
            .as_ref()
            .is_some_and(|cursor| cursor.receiver.obligation().is_some())
        {
            completion.combine(&ResolutionCompletion::incomplete([
                ResolutionIncompleteReason::UnsupportedSemantic(self.reference),
            ]))
        } else {
            completion.clone()
        }
    }

    fn visit_member_owners(
        &self,
        owners: &[SemanticId],
        visitor: &mut FactPageVisitor<'_, SelectedTypedRow<LoweredMemberOwnerProperty>>,
    ) -> Result<TypedFactReadOutcome> {
        use crate::analyzer::resolution::DemandOwnerRead;
        let read = self
            .reads
            .expect("member reads have a poll-scoped session")
            .visit_member_owners_by_owner(owners, &mut |row| {
                visitor.visit_page(std::slice::from_ref(row))
            })?;
        Ok(match read {
            DemandOwnerRead::Exhausted {
                completion,
                inventory,
            } => TypedFactReadOutcome::exhausted(completion).with_inventory_evidence(inventory),
            DemandOwnerRead::Stopped {
                completion,
                inventory,
            } => TypedFactReadOutcome::stopped(completion).with_inventory_evidence(inventory),
            DemandOwnerRead::Cancelled(completion) => TypedFactReadOutcome::cancelled(completion),
        })
    }

    /// Whether a class-body value is the only entry this read can find in the
    /// receiver's own class. The value itself may still be anything.
    fn class_entry_is_proven(
        &self,
        context: &MemberAccessContext<'_>,
        row: &PythonDeclaredMemberRow,
    ) -> Result<std::ops::ControlFlow<ResolutionCompletion, bool>> {
        let owner = row.property.owner_definition();
        let name = row.property.member_name();
        // `type` defines data descriptors such as `__name__` that win for `A.X`.
        // An inherited entry can be shadowed by a subclass write that the
        // declaring class does not see (#21564).
        if (name.starts_with("__") && name.ends_with("__"))
            || row.rebound_in_body
            || row.receiver.ty().identity() != owner
        {
            return Ok(std::ops::ControlFlow::Continue(false));
        }
        let ordinary = match ordinary_class_creation(
            self.rules,
            self.rules.typed,
            owner,
            context.provenance,
            context.selection.order,
        )? {
            std::ops::ControlFlow::Break(completion) => {
                return Ok(std::ops::ControlFlow::Break(completion));
            }
            std::ops::ControlFlow::Continue(ClassCreation::Ordinary(creation)) => {
                creation.completion == ResolutionCompletion::Complete
            }
            std::ops::ControlFlow::Continue(_) => false,
        };
        Ok(std::ops::ControlFlow::Continue(
            ordinary
                && !self.rules.mutations.class_entry_may_be_replaced(
                    &context.selection.owners,
                    name,
                    matches!(row.receiver, ResolutionSlotValue::Runtime { .. }),
                )?,
        ))
    }

    pub(super) fn apply_super_class_replacements(
        &self,
        context: &MemberAccessContext<'_>,
        owner: SemanticId,
        target: SemanticId,
        binding: &mut super::member_access::MemberBinding,
        completion: &mut ResolutionCompletion,
    ) -> Result<()> {
        for (operation, effect) in self.super_class_replacements {
            operations::observe_access(self, context, operation, owner, target, effect)?;
            *binding = super::member_access::MemberBinding::Unknown;
            *completion = completion
                .combine(effect)
                .combine(&ResolutionCompletion::incomplete([
                    operations::instance_replacement_reason(operation, context.reference),
                ]));
        }
        Ok(())
    }
}

pub(super) struct PythonMemberRoute<'a> {
    pub lookup: &'a super::ResolutionLookupSemanticRecipe,
    pub namespace: brokk_bifrost_core::analyzer::resolution_facts::ResolutionNamespace,
    pub step: usize,
    pub selection: &'a DemandMemberSelection,
    pub provenance: HierarchyProvenanceView<'a>,
}

pub(super) fn receiver_world_alternative(receiver: ResolutionSlotValue) -> AccessAlternativeId {
    AccessAlternativeId::new(
        receiver.ty().identity(),
        match receiver {
            ResolutionSlotValue::Runtime { .. } => 0,
            ResolutionSlotValue::TypeObject(_, _) => 1,
        },
    )
}

pub(super) enum PythonMemberRow {
    Model(Box<super::python_models::ModelMemberRow>),
    Declared(Box<PythonDeclaredMemberRow>),
    Operation(operations::OperationRow),
    AttributeSpace {
        owner: SemanticId,
        metaclass: Option<SemanticId>,
        operations: Vec<operations::OperationRow>,
    },
}

pub(super) struct PythonDeclaredMemberRow {
    pub(super) property: LoweredMemberOwnerProperty,
    keyword_parameter: bool,
    annotation_only_field: bool,
    shared_class_slot: bool,
    /// The class body binds this name more than once. The reported declaration
    /// is then not necessarily the binding that reaches the end of the body.
    rebound_in_body: bool,
    provider: HierarchyProviderKey,
    kind: u32,
    receiver: ResolutionSlotValue,
    parameter: Option<SemanticId>,
    role_inputs: Option<std::rc::Rc<PythonMemberRoleInputs>>,
    operations: std::rc::Rc<[operations::OperationRow]>,
    pub(super) completion: ResolutionCompletion,
}

fn is_instance_field(property: &LoweredMemberOwnerProperty) -> bool {
    property.kind() == brokk_bifrost_core::analyzer::resolution_facts::ResolutionMemberKind::Field
        && property.access()
            == brokk_bifrost_core::analyzer::resolution_facts::ResolutionMemberAccess::Instance
}

#[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
fn authored_name(
    ready: &ReadySelectedResolution<'_, '_>,
    definition: SemanticId,
) -> Result<String> {
    let (Some(ordinal), Some(key)) = (definition.ordinal(), definition.local_key()) else {
        return Ok(format!("{definition:?}"));
    };
    let mount = ready
        .inventory
        .mount_record_by_ordinal(SelectedResolutionMountOrdinal::new(ordinal))?;
    let name = ready.inventory.connection().prepare_cached("SELECT slot.name FROM resolution_semantic_sites semantic
         JOIN resolution_binding_events event ON event.blob_id=semantic.blob_id AND event.authored=semantic.source_site
         JOIN resolution_binding_slots slot ON slot.blob_id=event.blob_id AND slot.slot=event.slot
         WHERE semantic.blob_id=?1 AND semantic.semantic_key=?2 AND semantic.semantic_role='definition'
         ORDER BY event.event LIMIT 1")?.query_row(
        rusqlite::params![mount.blob_id(), key], |row| row.get::<_, String>(0),
    ).optional()?;
    Ok(name.unwrap_or_else(|| format!("{definition:?}")))
}

// Classification follows the same shared identities and versioned intrinsic
// table as predeclared symbols; source spelling alone has no authority here.
pub(super) fn builtin_class(
    rules: &PythonRules<'_, '_, '_>,
    definition: SemanticId,
) -> Result<Option<crate::analyzer::resolution::universe::UniverseEntry>> {
    use brokk_bifrost_python::intrinsics::{self, Availability, BuiltinKind};
    let Some(entry) = crate::analyzer::resolution::universe_entry_for_identity(
        &rules.ready.lexical_source(),
        definition,
        rules.cancellation,
    )?
    else {
        return Ok(None);
    };
    if entry.language != Language::Python {
        return Ok(None);
    }
    let Some(builtin) = intrinsics::builtin(entry.spelling) else {
        return Ok(None);
    };
    Ok((matches!(builtin.kind, BuiltinKind::Type)
        && builtin.versions.availability(rules.python_version) == Availability::Present)
        .then_some(entry))
}

pub(super) struct ClassAttributeCandidates {
    pub(super) first: Vec<SemanticId>,
    pub(super) declared: Option<Vec<SemanticId>>,
}

/// Source-backed value members of the possible callee classes for an open keyword.
/// Query results live only for this reference projection.
pub(super) fn class_attribute_candidates<P: DemandRootProvider + ?Sized>(
    ready: &ReadySelectedResolution<'_, '_>,
    operation: &mut FactResolutionOperation<'_>,
    provider: &mut P,
    reference: SemanticId,
    classes: &[SemanticId],
    label: &str,
    cancellation: &CancellationToken,
) -> Result<Option<ClassAttributeCandidates>> {
    let mut declared = Some(Vec::new());
    let lookup = lookup_with_orders(
        ready,
        operation,
        provider,
        reference,
        classes,
        label,
        cancellation,
        &mut declared,
    )?;
    if !lookup.complete {
        return Ok(None);
    }
    if cancellation.is_cancelled() {
        declared = None;
    } else if let Some(ids) = &mut declared {
        ids.sort_unstable();
        ids.dedup();
    }
    Ok(Some(ClassAttributeCandidates {
        first: lookup.targets,
        declared,
    }))
}

#[derive(Default)]
pub(super) struct ClassAttributeLookup {
    pub(super) targets: Vec<SemanticId>,
    pub(super) complete: bool,
}

// An open hierarchy can still supply positive evidence for reverse reflection.
pub(super) fn class_attribute_lookup<P: DemandRootProvider + ?Sized>(
    ready: &ReadySelectedResolution<'_, '_>,
    operation: &mut FactResolutionOperation<'_>,
    provider: &mut P,
    reference: SemanticId,
    classes: &[SemanticId],
    label: &str,
    cancellation: &CancellationToken,
) -> Result<ClassAttributeLookup> {
    lookup_with_orders(
        ready,
        operation,
        provider,
        reference,
        classes,
        label,
        cancellation,
        &mut None,
    )
}

#[allow(clippy::too_many_arguments)]
fn lookup_with_orders<P: DemandRootProvider + ?Sized>(
    ready: &ReadySelectedResolution<'_, '_>,
    operation: &mut FactResolutionOperation<'_>,
    provider: &mut P,
    reference: SemanticId,
    classes: &[SemanticId],
    label: &str,
    cancellation: &CancellationToken,
    declared: &mut Option<Vec<SemanticId>>,
) -> Result<ClassAttributeLookup> {
    let Some(ordinal) = reference.ordinal() else {
        return Ok(ClassAttributeLookup::default());
    };
    let mount = ready
        .inventory
        .mount_record_by_ordinal(SelectedResolutionMountOrdinal::new(ordinal))?;
    let lookup =
        ResolutionLookupSemanticRecipe::new(Language::Python, ResolutionNamespace::Value, label)
            .semantic(&ready.shared_names());
    let mut candidates = Vec::new();
    for &class in classes {
        let Some(selected) = operation.resolve_member_by_demand(
            QualifiedMemberInput {
                reference: DemandReferenceKey::caller(reference),
                route_ordinal: 0,
                precedence: 0,
                fragment: mount.fragment_id(),
                source_lookup: lookup,
                lookup,
                namespace: ResolutionNamespace::Value,
                values: vec![ResolutionSlotValue::type_object(ResolutionTypeRef::new(
                    class, 0,
                ))],
                completion: ResolutionCompletion::Complete,
                registration: QualifiedMemberRegistration {
                    language: Language::Python,
                    hierarchy_identity: PYTHON_HIERARCHY.identity().0,
                    member_access: true,
                },
            },
            provider,
        )?
        else {
            return Ok(ClassAttributeLookup::default());
        };
        let complete = super::native_units::ordered_member_binding_completion(
            ready,
            operation,
            &selected.access,
            selected.order,
            class,
            lookup,
            cancellation,
        )? == ResolutionCompletion::Complete;
        candidates.extend(
            selected
                .access
                .targets
                .iter()
                .map(|target| target.target.token),
        );
        if !complete {
            return Ok(ClassAttributeLookup {
                targets: candidates,
                complete,
            });
        }
        // Dataclass constructors can retain fields shadowed by subclass writes.
        if let Some(collected) = declared {
            let closed = match selected.order {
                Some(order) => operation.closed_order_member_declarations(order, class, label)?,
                None => None,
            };
            if let Some(ids) = closed {
                collected.extend(ids);
            } else {
                *declared = None;
            }
        }
    }
    candidates.sort_unstable();
    candidates.dedup();
    Ok(ClassAttributeLookup {
        targets: candidates,
        complete: true,
    })
}

#[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
pub(super) fn is_class(
    ready: &ReadySelectedResolution<'_, '_>,
    definition: SemanticId,
) -> Result<bool> {
    #[cfg(test)]
    if crate::analyzer::resolution::fact_resolution::demand_scheduler::is_python_constructor_order_test_root(definition) {
        return Ok(true);
    }
    if let Some(reference) = ready.context_identities.model_member_identity(definition)
        && let Some(analyzer) = ready.analyzer
        && let (Some(authority), Some(active)) =
            (analyzer.model_authority(), analyzer.active_models())
    {
        return Ok(super::python_models::declaration(
            &*authority,
            &active,
            &reference,
            &crate::CancellationToken::new(),
        )?
        .is_some_and(|owner| {
            owner.declaration.kind
                == crate::analyzer::semantic_model::SemanticModelSymbolKind::Class
        }));
    }
    let (Some(ordinal), Some(key)) = (definition.ordinal(), definition.local_key()) else {
        return Ok(false);
    };
    let mount = ready
        .inventory
        .mount_record_by_ordinal(SelectedResolutionMountOrdinal::new(ordinal))?;
    Ok(ready.inventory.connection().prepare_cached("SELECT EXISTS(SELECT 1 FROM resolution_semantic_sites semantic JOIN python_member_classes class ON class.blob_id=semantic.blob_id AND class.class=semantic.source_site WHERE semantic.blob_id=?1 AND semantic.semantic_key=?2 AND semantic.semantic_role='definition')")?.query_row(
        rusqlite::params![mount.blob_id(),key],|row| row.get(0))?)
}

// object implements the ordinary dictionary lookup itself. Only a custom
// __getattribute__ can replace a declared value; __getattr__ handles misses.
fn dynamic_attribute_hook(
    property: &LoweredMemberOwnerProperty,
    object: Option<SemanticId>,
) -> bool {
    property.member_name() == "__getattribute__" && Some(property.owner_definition()) != object
}

/// A keyword label navigates to a declaration, independently of the attribute
/// value that normal reads would load. PythonNamedArguments proves ordinary
/// dataclass construction before requesting this lookup.
#[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
fn is_keyword_label(half: &PythonMemberContext<'_, '_, '_>, name: &str) -> Result<bool> {
    let (Some(ordinal), Some(key)) = (half.reference.ordinal(), half.reference.local_key()) else {
        return Ok(false);
    };
    let mount = half
        .rules
        .ready
        .inventory
        .mount_record_by_ordinal(SelectedResolutionMountOrdinal::new(ordinal))?;
    Ok(half.rules.ready.inventory.connection().prepare_cached("SELECT EXISTS(SELECT 1 FROM resolution_named_argument_labels label
         JOIN resolution_semantic_sites reference ON reference.blob_id=label.blob_id AND reference.source_site=label.reference_site AND reference.semantic_role='reference'
         WHERE label.blob_id=?1 AND reference.semantic_key=?2 AND label.label=?3)")?.query_row(
        rusqlite::params![mount.blob_id(), key, name], |row| row.get(0),
    )?)
}

/// A class object that misses a name in its own MRO still reads the non-data
/// attributes of its implicit metaclass `type`, so the miss proves nothing.
/// Callers establish a class-object read outside `super()`.
fn type_attribute_miss(
    half: &PythonMemberContext<'_, '_, '_>,
    context: &MemberAccessContext<'_>,
) -> Result<ResolutionCompletion> {
    let open = ResolutionCompletion::incomplete([ResolutionIncompleteReason::UnsupportedSemantic(
        context.reference,
    )]);
    let spelling = if context
        .lookup
        .shared_name_id()
        .and_then(|id| half.rules.ready.shared_names().to_persisted(id))
        .is_some()
    {
        operations::lookup_spelling(half.rules, context.lookup)?
    } else if let Some(spelling) = half
        .rules
        .probe_spellings
        .borrow()
        .iter()
        .find_map(|(lookup, spelling)| (*lookup == context.lookup).then(|| spelling.clone()))
    {
        spelling
    } else {
        return Ok(open);
    };
    Ok(
        if brokk_bifrost_python::intrinsics::TYPE_NON_DATA_ATTRIBUTES.contains(&spelling.as_str())
            && !is_keyword_label(half, &spelling)?
        {
            open
        } else {
            ResolutionCompletion::Complete
        },
    )
}

#[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
pub(super) fn member_rows(
    half: &PythonMemberContext<'_, '_, '_>,
    route: &PythonMemberRoute<'_>,
    owner: SemanticId,
) -> Result<Read<Vec<PythonMemberRow>>> {
    let class_object = half
        .member_values
        .iter()
        .any(|value| matches!(value, ResolutionSlotValue::TypeObject(_, _)));
    // Reading an attribute of a class consults its metaclass first, and every
    // metaclass inherits these data descriptors from `type`. Neither a class
    // entry nor its absence is then a proven answer. A `super()` proxy searches
    // the class dictionaries only.
    let metaclass_descriptor = if class_object
        && half.super_cursor.is_none()
        && brokk_bifrost_python::intrinsics::TYPE_DATA_DESCRIPTORS
            .contains(&route.lookup.spelling())
        && !is_keyword_label(half, route.lookup.spelling())?
    {
        ResolutionCompletion::incomplete([ResolutionIncompleteReason::UnsupportedSemantic(owner)])
    } else if class_object
        && half.super_cursor.is_none()
        && half.member_values.len() > 1
        && brokk_bifrost_python::intrinsics::TYPE_NON_DATA_ATTRIBUTES
            .contains(&route.lookup.spelling())
        && !is_keyword_label(half, route.lookup.spelling())?
    {
        // `type` supplies these names only after the class's own MRO misses.
        // With several receivers, one receiver's entry can hide another's
        // miss, and `late_inventory` runs only when every receiver misses.
        ResolutionCompletion::incomplete([ResolutionIncompleteReason::UnsupportedSemantic(owner)])
    } else {
        ResolutionCompletion::Complete
    };
    if let Some(rows) = super::python_models::member_rows(half, route, owner)? {
        return Ok(match rows {
            Read::Ready { value, completion } => Read::Ready {
                value,
                completion: completion.combine(&metaclass_descriptor),
            },
            rows => rows,
        });
    }
    let keyword_label = is_keyword_label(half, route.lookup.spelling())?;
    let mut rows = Vec::new();
    let cached_hooks = half.rules.attribute_hooks.borrow().get(&owner).cloned();
    let mut hooks = cached_hooks
        .clone()
        .unwrap_or(ResolutionCompletion::Complete);
    let object = builtin(half.rules.ready, "object");
    let read = half.visit_member_owners(
        &[owner],
        &mut FactPageVisitor::new(&mut |page| {
            for row in page {
                if !half.rules.session.scope_step() || half.rules.cancellation.is_cancelled() {
                    return Ok(false);
                }
                if cached_hooks.is_none() && dynamic_attribute_hook(row.row(), object) {
                    hooks = hooks.combine(&ResolutionCompletion::incomplete([
                        ResolutionIncompleteReason::UnsupportedSemantic(owner),
                    ]));
                }
                if row.row().member_name() == route.lookup.spelling() {
                    rows.push((row.row().clone(), row.identity().clone()));
                }
            }
            Ok(true)
        }),
    )?;
    if read.is_cancelled() {
        return Ok(Read::Cancelled(read.evidence().clone()));
    }
    if cached_hooks.is_none() && read.is_exhausted() {
        half.rules
            .attribute_hooks
            .borrow_mut()
            .insert(owner, hooks.clone());
    }
    let mut dictionary_completion = read.evidence().combine(&metaclass_descriptor);
    // Interception affects both hits and misses. Fallback hooks contribute
    // only after the shared lookup has exhausted the ordinary member route.
    // A builtin super proxy searches class dictionaries after the cursor.
    // Like instance fields below, instance interception cannot shadow that lookup.
    if (half.super_cursor.is_none() || route.selection.order.is_none())
        && half
            .member_values
            .iter()
            .any(|value| matches!(value, ResolutionSlotValue::Runtime { .. }))
    {
        dictionary_completion = dictionary_completion.combine(&hooks);
        // Interception precedes dictionary lookup, including a hit before the
        // hook's owner in C3. Inspect the whole selected order before closing.
        if let Some(order) = route.selection.order {
            let mut owners = Vec::new();
            if !route.provenance.visit_order(
                order,
                &mut || !half.rules.session.scope_step() || half.rules.cancellation.is_cancelled(),
                &mut |entry| {
                    owners.push(entry.owner);
                    Ok(())
                },
            )? {
                return Ok(Read::Cancelled(dictionary_completion));
            }
            owners.sort_unstable();
            owners.dedup();
            for owners in owners.chunks(MAX_TYPED_FACT_REQUESTS_PER_BATCH) {
                let read = half.visit_member_owners(
                    owners,
                    &mut FactPageVisitor::new(&mut |page| {
                        for row in page {
                            if !half.rules.session.scope_step() {
                                return Ok(false);
                            }
                            if dynamic_attribute_hook(row.row(), object) {
                                dictionary_completion = dictionary_completion.combine(
                                    &ResolutionCompletion::incomplete([
                                        ResolutionIncompleteReason::UnsupportedSemantic(
                                            row.row().owner_definition(),
                                        ),
                                    ]),
                                );
                            }
                        }
                        Ok(true)
                    }),
                )?;
                dictionary_completion = dictionary_completion.combine(read.evidence());
                if read.is_cancelled() {
                    return Ok(Read::Cancelled(dictionary_completion));
                }
            }
        }
    }
    let mut reaching = None;
    let mut inventory_complete = read.is_exhausted();
    if let (Some(ordinal), Some(key)) = (owner.ordinal(), owner.local_key()) {
        let mount = half
            .rules
            .ready
            .inventory
            .mount_record_by_ordinal(SelectedResolutionMountOrdinal::new(ordinal))?;
        // covers=5, lookup=0: code in the class body can bind any of its names.
        let scope:Option<(Option<u32>,bool)>=half.rules.ready.inventory.connection().prepare_cached("SELECT node.source_scope,EXISTS(SELECT 1 FROM resolution_gaps gap WHERE gap.blob_id=scope.blob_id AND gap.covers=5 AND gap.subject=scope.scope_head_node_key AND gap.lookup=0) FROM resolution_member_scope_properties scope JOIN resolution_node_catalog node ON node.blob_id=scope.blob_id AND node.local_key=scope.scope_head_node_key WHERE scope.blob_id=?1 AND scope.definition_semantic_key=?2 AND scope.scope_kind='type_body'")?.query_row(rusqlite::params![mount.blob_id(),key],|row|Ok((row.get(0)?,row.get(1)?))).optional()?;
        if let Some((Some(scope), unknown_binder)) = scope {
            let owned;
            let bindings = if mount.blob_id() == half.blob {
                half.rows
            } else {
                let Some(loaded) = half.rules.load_binding_rows(&mount)? else {
                    return Ok(Read::Cancelled(dictionary_completion));
                };
                owned = loaded;
                &owned
            };
            let mut state = super::python_lexical::class_selection(
                bindings,
                scope,
                route.lookup.spelling(),
                half.rules.profile,
                super::python_lexical::PythonBindingProofs {
                    completed_scopes: vec![scope],
                    ..Default::default()
                },
            );
            super::python_lexical::lexical_tier(
                &mut state,
                bindings,
                scope,
                &mut crate::analyzer::resolution::temporal_binding::SessionBudget {
                    session: half.rules.session,
                    cancellation: half.rules.cancellation,
                },
            );
            if let Some(stop) = state.selection.stopped {
                let reason = match stop {
                    crate::analyzer::resolution::temporal_binding::Stop::Cancelled => {
                        super::cancelled_completion()
                    }
                    crate::analyzer::resolution::temporal_binding::Stop::Budget => {
                        ResolutionCompletion::incomplete([
                            ResolutionIncompleteReason::TimeBudgetExceeded(owner),
                        ])
                    }
                };
                return Ok(Read::Cancelled(dictionary_completion.combine(&reason)));
            }
            dictionary_completion = dictionary_completion.combine(&state.selection.completion);
            let conditional_binding = !state.selection.selected.is_empty()
                && (!state.selection.residual.is_empty() || !state.selection.unbound.is_empty());
            let body_open = state.selection.open || conditional_binding || unknown_binder;
            inventory_complete &= !body_open;
            if body_open {
                dictionary_completion =
                    dictionary_completion.combine(&ResolutionCompletion::incomplete([
                        ResolutionIncompleteReason::UnsupportedSemantic(owner),
                    ]));
            }
            reaching = Some(
                state
                    .selection
                    .selected
                    .iter()
                    .filter_map(|selected| {
                        bindings
                            .events
                            .iter()
                            .find(|event| event.event == selected.occurrence)
                    })
                    .map(|event| event.authored)
                    .collect::<Vec<_>>(),
            );
        }
    }
    let lookup = route.lookup.semantic(&half.rules.ready.shared_names());
    let provider = HierarchyProviderKey::source(
        owner,
        lookup,
        route.namespace,
        HierarchyProviderAuthority::Declaration(owner),
        HierarchyProviderOperand::CandidateInventory,
        half.reference,
        route.step as u32,
    );
    half.member_observations
        .borrow_mut()
        .push(HierarchyProviderObservation {
            provider: provider.clone(),
            visit: HierarchyProviderVisit::Observed,
            completion: dictionary_completion.clone(),
            inventory_complete: Some(inventory_complete),
        });
    if !half.rendered_order.replace(true)
        && let Some(order) = route.selection.order
    {
        let mut written = Vec::new();
        if !route.provenance.visit_order(
            order,
            &mut || !half.rules.session.scope_step() || half.rules.cancellation.is_cancelled(),
            &mut |entry| {
                written.push(authored_name(half.rules.ready, entry.owner)?);
                Ok(())
            },
        )? {
            return Ok(Read::Cancelled(dictionary_completion));
        }
        half.rules.observations.borrow_mut().push(format!(
            "c3 written-order={written:?} complete={} builtin-authority-gap={} exclusion=false",
            route.provenance.order_status(order).is_closed(),
            builtin(half.rules.ready, "object").is_none()
        ));
    }
    let mut receivers = Vec::new();
    if let Some(order) = route.selection.order
        && !route.provenance.visit_order(
            order,
            &mut || !half.rules.session.scope_step() || half.rules.cancellation.is_cancelled(),
            &mut |entry| {
                if entry.owner == owner {
                    let values = half
                        .member_values
                        .iter()
                        .filter(|value| value.ty().identity() == entry.root)
                        .copied()
                        .collect::<Vec<_>>();
                    receivers.extend(values);
                }
                Ok(())
            },
        )?
    {
        return Ok(Read::Cancelled(dictionary_completion));
    }
    if receivers.is_empty() {
        receivers.extend(half.member_values.iter().copied());
        assert!(
            !receivers.is_empty(),
            "member rows retain their selected root even without an order witness"
        );
    }
    receivers.sort_unstable();
    receivers.dedup();
    // Each MRO owner contributes mutations for the requested name. Retain a
    // prerequisite row even on a dictionary miss: an owned write may add that
    // name and shadow a later ancestor's declaration.
    let mut attribute_rows = Vec::new();
    let mutations = half
        .rules
        .attribute_mutations
        .borrow()
        .get(&(owner, lookup))
        .cloned();
    let operations = if let Some(mutations) = &mutations {
        dictionary_completion = dictionary_completion.combine(mutations);
        Vec::new()
    } else {
        match operations::attribute_rows(half, owner, route.lookup.spelling())? {
            Read::Ready { value, completion } => {
                dictionary_completion = dictionary_completion.combine(&completion);
                value
            }
            Read::Cancelled(completion) => {
                return Ok(Read::Cancelled(dictionary_completion.combine(&completion)));
            }
            Read::Unavailable { reason, completion } => {
                return Ok(Read::Unavailable {
                    reason,
                    completion: dictionary_completion.combine(&completion),
                });
            }
        }
    };
    let cached_metaclass = half
        .rules
        .attribute_metaclasses
        .borrow()
        .get(&(owner, lookup))
        .cloned();
    let metaclass = if class_object {
        if let Some(cached) = &cached_metaclass {
            dictionary_completion = dictionary_completion.combine(cached);
            None
        } else if let (Some(ordinal), Some(key)) = (owner.ordinal(), owner.local_key()) {
            let mount = half
                .rules
                .ready
                .inventory
                .mount_record_by_ordinal(SelectedResolutionMountOrdinal::new(ordinal))?;
            half.rules.ready.inventory.connection().prepare_cached("SELECT reference.semantic_key FROM resolution_semantic_sites definition
                 JOIN python_member_classes class ON class.blob_id=definition.blob_id AND class.class=definition.source_site
                 LEFT JOIN resolution_semantic_sites reference ON reference.blob_id=class.blob_id AND reference.source_site=class.metaclass AND reference.semantic_role='reference'
                 WHERE definition.blob_id=?1 AND definition.semantic_key=?2 AND definition.semantic_role='definition' AND class.metaclass IS NOT NULL")?.query_row(
                rusqlite::params![mount.blob_id(), key], |row| row.get::<_, Option<u32>>(0),
            ).optional()?.map(|reference| reference.map(|key| SemanticId::local(ordinal, key)))
        } else {
            None
        }
    } else {
        None
    };
    if class_object && cached_metaclass.is_none() && metaclass.is_none() {
        half.rules
            .attribute_metaclasses
            .borrow_mut()
            .insert((owner, lookup), ResolutionCompletion::Complete);
    }
    if metaclass == Some(None) {
        let completion =
            ResolutionCompletion::incomplete([ResolutionIncompleteReason::UnsupportedSemantic(
                owner,
            )]);
        half.rules
            .attribute_metaclasses
            .borrow_mut()
            .insert((owner, lookup), completion.clone());
        dictionary_completion = dictionary_completion.combine(&completion);
    }
    if operations.is_empty() && mutations.is_none() {
        half.rules
            .attribute_mutations
            .borrow_mut()
            .insert((owner, lookup), ResolutionCompletion::Complete);
    }
    if !operations.is_empty() || metaclass.flatten().is_some() {
        attribute_rows.push(PythonMemberRow::AttributeSpace {
            owner,
            metaclass: metaclass.flatten(),
            operations,
        });
    }
    if rows.is_empty() {
        return Ok(Read::Ready {
            value: attribute_rows,
            completion: dictionary_completion,
        });
    }
    let (effects, effects_completion) =
        match operations::owner_rows(half, route.lookup.spelling(), owner)? {
            Read::Ready { value, completion } => (
                std::rc::Rc::<[operations::OperationRow]>::from(value),
                completion,
            ),
            Read::Cancelled(completion) => {
                return Ok(Read::Cancelled(dictionary_completion.combine(&completion)));
            }
            Read::Unavailable { reason, completion } => {
                return Ok(Read::Unavailable {
                    reason,
                    completion: dictionary_completion.combine(&completion),
                });
            }
        };
    dictionary_completion = dictionary_completion.combine(&effects_completion);
    let rebound_in_body = rows
        .iter()
        .filter(|(property, _)| !is_instance_field(property))
        .count()
        > 1;
    let mut selected = Vec::with_capacity(rows.len());
    for (property, _) in rows {
        if !half.rules.session.scope_step() || half.rules.cancellation.is_cancelled() {
            return Ok(Read::Cancelled(read.evidence().clone()));
        }
        let instance_field = is_instance_field(&property);
        let definition = property.definition();
        let Some(ordinal) = definition.ordinal() else {
            // The intrinsic inventory may be complete while its callable/body
            // projection is outside this authored-method binding slice.
            if instance_field && half.super_cursor.is_some() {
                continue;
            }
            for receiver in &receivers {
                if instance_field && !matches!(receiver, ResolutionSlotValue::Runtime { .. }) {
                    continue;
                }
                selected.push(PythonDeclaredMemberRow {
                    property: property.clone(),
                    keyword_parameter: false,
                    annotation_only_field: false,
                    shared_class_slot: false,
                    rebound_in_body,
                    provider: provider.clone(),
                    kind: 6,
                    receiver: *receiver,
                    parameter: None,
                    role_inputs: None,
                    operations: std::rc::Rc::clone(&effects),
                    completion: dictionary_completion.combine(&ResolutionCompletion::incomplete([
                        ResolutionIncompleteReason::UnsupportedSemantic(definition),
                    ])),
                });
            }
            continue;
        };
        let ordinal = SelectedResolutionMountOrdinal::new(ordinal);
        let metadata = member_role_inputs(&half.rules.ready.inventory, definition)?;
        let (kind, parameter, site) = metadata
            .as_ref()
            .map(|input| (input.kind, input.parameter, input.site))
            .unwrap_or((6, None, 0));
        let annotation_only =
            i64::from(kind) == member_role_code(PythonNativeMemberRole::AnnotationOnly);
        // Value properties identify authored writes, not every write to the
        // same dictionary slot. An older initializer must not survive rebinding.
        if !annotation_only
            && !instance_field
            && reaching
                .as_ref()
                .is_some_and(|events| !events.contains(&Some(site)))
        {
            continue;
        }
        let field = property.kind()
            == brokk_bifrost_core::analyzer::resolution_facts::ResolutionMemberKind::Field;
        let keyword_parameter = keyword_label && field;
        let survival = if field && !instance_field && !annotation_only && !keyword_parameter {
            let selection = &half.rules.ready.inventory;
            let mount = selection.mount_record_by_ordinal(ordinal)?;
            let owned;
            let bindings = if mount.blob_id() == half.blob {
                half.rows
            } else {
                let Some(loaded) = half.rules.load_binding_rows(&mount)? else {
                    return Ok(Read::Cancelled(dictionary_completion));
                };
                owned = loaded;
                &owned
            };
            crate::analyzer::store::python_member_rows::dataclass_field_survival(
                selection,
                half.rules.summary,
                &mount,
                owner,
                bindings,
                half.rules.cancellation,
                half.rules.mutations,
                definition,
            )?
        } else {
            crate::analyzer::store::python_member_rows::DataclassFieldSurvival {
                class_may_remove: false,
                instance_may_be_absent: false,
            }
        };
        if (instance_field || annotation_only) && !keyword_parameter && half.super_cursor.is_some()
        {
            continue;
        }
        let mut row_completion = dictionary_completion.clone();
        if annotation_only && !keyword_parameter {
            let mut digest = brokk_bifrost_core::analyzer::canonical_hash::CanonicalHasher::new(
                b"bifrost-python-missing-runtime-binding:v1",
            );
            digest.field(
                "definition",
                &half.rules.ready.identity_content_digest(
                    ResolutionIdentityDigestKey::Semantic(definition),
                    half.rules.cancellation,
                )?,
            );
            let reason = half
                .rules
                .ready
                .context_identities
                .named_unaudited_semantic(
                    digest.finish(),
                    brokk_bifrost_store_api::resolution::FrozenLabel::MissingRuntimeBinding,
                    "An annotation describes an instance field but supplies no runtime binding",
                );
            row_completion = row_completion.combine(&ResolutionCompletion::incomplete([
                ResolutionIncompleteReason::UnsupportedSemantic(reason),
            ]));
        }
        let parameter = parameter.map(|key| SemanticId::local(ordinal.get(), key));
        for receiver in &receivers {
            if (instance_field || annotation_only)
                && !keyword_parameter
                && !matches!(receiver, ResolutionSlotValue::Runtime { .. })
            {
                continue;
            }
            // A class read, including `super()` in a class method, finds the
            // class entry. An instance read, including an instance-bound
            // `super()`, also needs the instance value when that entry is a
            // slot descriptor, or when the entry is gone.
            let entry_uncertain = if matches!(receiver, ResolutionSlotValue::TypeObject(..)) {
                survival.class_may_remove
            } else {
                survival.instance_may_be_absent
            };
            selected.push(PythonDeclaredMemberRow {
                property: property.clone(),
                keyword_parameter,
                annotation_only_field: annotation_only && !keyword_parameter,
                shared_class_slot: false,
                rebound_in_body,
                provider: provider.clone(),
                kind,
                receiver: *receiver,
                parameter,
                role_inputs: metadata.clone(),
                operations: std::rc::Rc::clone(&effects),
                completion: if entry_uncertain {
                    row_completion.combine(&ResolutionCompletion::incomplete([
                        ResolutionIncompleteReason::UnsupportedSemantic(definition),
                    ]))
                } else {
                    row_completion.clone()
                },
            });
        }
    }
    let mut class_dict_definitions = crate::hash::HashSet::default();
    for row in &selected {
        if !is_instance_field(&row.property) && !row.annotation_only_field {
            class_dict_definitions.insert(row.property.definition());
        }
    }
    let multiple_reaching_events = reaching.as_ref().is_some_and(|events| {
        let mut unique = crate::hash::HashSet::default();
        events.iter().any(Option::is_none)
            || events.iter().any(|event| {
                unique.insert(*event);
                unique.len() > 1
            })
    });
    if class_dict_definitions.len() > 1 || multiple_reaching_events {
        for row in &mut selected {
            if !is_instance_field(&row.property) && !row.annotation_only_field {
                row.shared_class_slot = true;
            }
        }
    }
    Ok(Read::Ready {
        value: selected
            .into_iter()
            .map(|row| PythonMemberRow::Declared(Box::new(row)))
            .chain(attribute_rows)
            .collect(),
        completion: dictionary_completion,
    })
}

impl std::fmt::Debug for PythonMemberContext<'_, '_, '_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PythonMemberAccess")
            .field("reference", &self.reference)
            .finish_non_exhaustive()
    }
}
use crate::analyzer::store::python_member_rows::{
    DecoratorEvidence, DecoratorPoll, ProvenDefinitions, decorator_role, member_role_code,
    member_role_inputs,
};
pub(super) use crate::analyzer::store::python_member_rows::{
    PythonAccessRole, PythonMemberRoleInputs,
};

/// Settled decorator answers are this access's prerequisite replies.
struct MemberDecoratorEvidence<'a, 'b, 'c, 'd> {
    context: &'a PythonMemberContext<'b, 'c, 'd>,
    replies: &'a [AccessPrerequisiteReply],
    /// The reply of each reference, built when the first decorator asks. An
    /// undecorated member never builds it.
    index: std::cell::OnceCell<crate::hash::HashMap<SemanticId, usize>>,
}

impl DecoratorEvidence for MemberDecoratorEvidence<'_, '_, '_, '_> {
    fn answer(
        &self,
        reference: SemanticId,
    ) -> Option<crate::analyzer::resolution::fact_source::SettledReferenceAnswer> {
        let index = self.index.get_or_init(|| {
            let mut index = crate::hash::HashMap::default();
            for (position, reply) in self.replies.iter().enumerate() {
                if let AccessPrerequisiteReply::Reference { key, .. } = reply
                    && key.environment == self.context.environment
                {
                    index.entry(key.reference).or_insert(position);
                }
            }
            index
        });
        match self.replies.get(*index.get(&reference)?)? {
            AccessPrerequisiteReply::Reference { answer, .. } => Some(
                crate::analyzer::resolution::fact_source::SettledReferenceAnswer {
                    completion: answer.binding().completion().clone(),
                    targets: answer.binding().targets().to_vec(),
                },
            ),
            _ => None,
        }
    }

    fn model_symbol(
        &self,
        token: SemanticId,
    ) -> Result<Option<crate::analyzer::resolution::fact_source::ConditionalModelSymbol>> {
        use crate::analyzer::semantic_model::SemanticModelSymbolKind as Kind;
        Ok(self.context.rules.model_declaration(token)?.map(|owner| {
            let declaration = &owner.declaration;
            crate::analyzer::resolution::fact_source::ConditionalModelSymbol {
                qualified_name: declaration.qualified_name.clone(),
                class: declaration.kind == Kind::Class,
                function: matches!(declaration.kind, Kind::Function | Kind::Method),
                ambiguous: declaration.composed_identity().ambiguous,
            }
        }))
    }

    fn role_inputs(
        &self,
        definition: SemanticId,
    ) -> Result<Option<std::rc::Rc<PythonMemberRoleInputs>>> {
        member_role_inputs(&self.context.rules.ready.inventory, definition)
    }

    fn selection(
        &self,
    ) -> &crate::analyzer::store::resolution_selection::SelectedResolutionMountInventory<'_> {
        &self.context.rules.ready.inventory
    }

    fn step(&self) -> bool {
        self.context.rules.session.scope_step() && !self.context.rules.cancellation.is_cancelled()
    }
}

impl PythonMemberContext<'_, '_, '_> {
    fn decorator_role(
        &self,
        definition: SemanticId,
        inputs: &std::rc::Rc<PythonMemberRoleInputs>,
        replies: &[AccessPrerequisiteReply],
    ) -> Result<DecoratorPoll> {
        decorator_role(
            &MemberDecoratorEvidence {
                context: self,
                replies,
                index: std::cell::OnceCell::new(),
            },
            definition,
            inputs,
            &mut ProvenDefinitions::default(),
        )
    }
}

/// Identities come from the shared language universe, never source spelling.
/// These four entries are common to the full Python-3 interval; M4-2c supplies
/// the versioned table and the ordinary lexical selection of their references.
pub(super) fn builtin(ready: &ReadySelectedResolution<'_, '_>, name: &str) -> Option<SemanticId> {
    use crate::analyzer::resolution::universe;
    universe::lookup(
        crate::analyzer::Language::Python,
        brokk_bifrost_core::analyzer::resolution_facts::ResolutionNamespace::TypeOrValue,
        name,
    )
    .map(|entry| {
        SemanticId::shared_name(
            ready
                .shared_names()
                .intern(universe::identity_digest(entry)),
        )
    })
}

impl PythonMemberContext<'_, '_, '_> {
    pub fn member_request(
        &self,
        reference: SemanticId,
        values: Vec<ResolutionSlotValue>,
        lookup: SemanticId,
        namespace: brokk_bifrost_core::analyzer::resolution_facts::ResolutionNamespace,
    ) -> DemandMemberSelectionRequest {
        DemandMemberSelectionRequest {
            policy: &PYTHON_HIERARCHY,
            order: Some(HierarchyOrderRequest {
                policy: &PYTHON_C3,
                start_after: self
                    .super_cursor
                    .filter(|cursor| values.contains(&cursor.receiver))
                    .map(|cursor| cursor.start_after),
            }),
            reference,
            values,
            lookup,
            namespace,
            language: Language::Python,
        }
    }

    pub fn member_target(
        &self,
        lookup: &super::ResolutionLookupSemanticRecipe,
        namespace: brokk_bifrost_core::analyzer::resolution_facts::ResolutionNamespace,
        row: &PythonMemberRow,
    ) -> Result<Read<Option<SelectedMemberRouteTarget>>> {
        if let PythonMemberRow::Model(row) = row {
            let token = self.rules.model_token(&row.symbol);
            if row.symbol.composed_identity().ambiguous {
                return Ok(Read::Unavailable {
                    reason: DemandRootUnavailableReason::IncompletePreparation,
                    completion: ResolutionCompletion::incomplete([
                        ResolutionIncompleteReason::UnsupportedSemantic(token),
                    ]),
                });
            }
            let fragment = self
                .rules
                .ready
                .inventory
                .mount_record_by_ordinal(SelectedResolutionMountOrdinal::new(
                    self.reference.ordinal().expect("selected member reference"),
                ))?
                .fragment_id();
            return Ok(Read::Ready {
                value: Some(SelectedMemberRouteTarget {
                    target: self
                        .rules
                        .model_target(token, lookup, fragment, &row.completion),
                    location: RouteLocation::Owner {
                        definition: token,
                        scope: None,
                    },
                    namespace,
                    material: BridgeMaterial::same_language(Language::Python),
                }),
                completion: row.completion.clone(),
            });
        }
        let PythonMemberRow::Declared(row) = row else {
            return Ok(Read::ready(None));
        };
        let definition = row.property.definition();
        let paths = self.rules.ready.lexical_source();
        let Some(SelectedSemanticProvenance::FragmentLocal(local)) =
            paths.semantic_provenance(definition, self.rules.cancellation)?
        else {
            return Ok(Read::ready(None));
        };
        let Some(node) = paths.lookup_definition_node(definition, self.rules.cancellation)? else {
            return Ok(Read::ready(None));
        };
        Ok(Read::ready(Some(SelectedMemberRouteTarget {
            target: SelectedMemberTarget {
                fragment: local.mount().fragment(),
                token: definition,
                definition: node,
                lookup: lookup.clone(),
                completion: row.completion.clone(),
            },
            location: RouteLocation::Owner {
                definition,
                scope: None,
            },
            namespace,
            material: BridgeMaterial::same_language(Language::Python),
        })))
    }

    fn attribute_mutations(
        &self,
        owner: SemanticId,
        lookup: SemanticId,
        operations: &[operations::OperationRow],
        answers: &[(DemandReferenceKey, &FactResolutionAnswer)],
    ) -> Result<std::ops::ControlFlow<DemandReferenceKey, ResolutionCompletion>> {
        let cached = self
            .rules
            .attribute_mutations
            .borrow()
            .get(&(owner, lookup))
            .cloned();
        self.rules
            .record_dynamic_receiver_scope(self.reference, self.query_obligations)?;
        if let Some(cached) = cached {
            return Ok(std::ops::ControlFlow::Continue(cached));
        }
        let mut completion = ResolutionCompletion::Complete;
        for operation in operations {
            match operations::prove(self.rules, operation, answers)? {
                operations::OperationProof::Reference(key) => {
                    return Ok(std::ops::ControlFlow::Break(key));
                }
                operations::OperationProof::Instance(_) => {}
                operations::OperationProof::Possible {
                    completion: evidence,
                    ..
                } => {
                    completion =
                        completion
                            .combine(&evidence)
                            .combine(&ResolutionCompletion::incomplete([
                                ResolutionIncompleteReason::UnsupportedSemantic(owner),
                            ]));
                }
            }
        }
        self.rules
            .attribute_mutations
            .borrow_mut()
            .insert((owner, lookup), completion.clone());
        Ok(std::ops::ControlFlow::Continue(completion))
    }

    fn attribute_space(
        &self,
        context: &MemberAccessContext<'_>,
        owner: SemanticId,
        metaclass: Option<SemanticId>,
        operations: &[operations::OperationRow],
        input: AccessRowInput<'_>,
    ) -> Result<AccessRowPoll> {
        let replies = match input {
            AccessRowInput::Start => &[][..],
            AccessRowInput::Replies(replies) => replies,
        };
        let answers = operations::replies(AccessRowInput::Replies(replies));
        let mut completion =
            match self.attribute_mutations(owner, context.lookup, operations, &answers)? {
                std::ops::ControlFlow::Break(key) => return Ok(AccessRowPoll::Reference(key)),
                std::ops::ControlFlow::Continue(completion) => completion,
            };
        if let Some(reference) = metaclass {
            if let Some(cached) = self
                .rules
                .attribute_metaclasses
                .borrow()
                .get(&(owner, context.lookup))
            {
                return Ok(AccessRowPoll::Observed(completion.combine(cached)));
            }
            let Some((_, answer)) = answers.iter().find(|(key, _)| key.reference == reference)
            else {
                return Ok(AccessRowPoll::Reference(DemandReferenceKey::caller(
                    reference,
                )));
            };
            let binding = answer.binding();
            completion = completion.combine(answer.completion());
            let [target] = binding.targets() else {
                return Ok(AccessRowPoll::Observed(completion.combine(
                    &ResolutionCompletion::incomplete([
                        ResolutionIncompleteReason::UnsupportedSemantic(owner),
                    ]),
                )));
            };
            let request = self.member_request(
                reference,
                vec![
                    ResolutionSlotValue::type_object(ResolutionTypeRef::new(*target, 0))
                        .constructed_instance(),
                ],
                context.lookup,
                context.namespace,
            );
            let selected = replies.iter().find_map(|reply| match reply {
                AccessPrerequisiteReply::Members {
                    reference,
                    lookup,
                    selection,
                } if *reference == request.reference && *lookup == request.lookup => {
                    Some(selection)
                }
                _ => None,
            });
            let Some(selected) = selected else {
                return Ok(AccessRowPoll::Members(request));
            };
            completion = completion.combine(&selected.completion);
            let object = builtin(self.rules.ready, "object");
            let mut fallback = ResolutionCompletion::Complete;
            let read = self.visit_member_owners(
                &selected.owners,
                &mut FactPageVisitor::new(&mut |page| {
                    for row in page {
                        if !self.rules.session.scope_step()
                            || self.rules.cancellation.is_cancelled()
                        {
                            return Ok(false);
                        }
                        if dynamic_attribute_hook(row.row(), object) {
                            completion = completion.combine(&ResolutionCompletion::incomplete([
                                ResolutionIncompleteReason::UnsupportedSemantic(owner),
                            ]));
                        }
                        if row.row().member_name() == "__getattr__" {
                            fallback = fallback.combine(&ResolutionCompletion::incomplete([
                                ResolutionIncompleteReason::UnsupportedSemantic(owner),
                            ]));
                        }
                    }
                    Ok(true)
                }),
            )?;
            completion = completion.combine(read.evidence());
            if read.is_cancelled() {
                return Ok(AccessRowPoll::Ready(Read::Cancelled(completion)));
            }
            for meta_owner in &selected.owners {
                let cached = self
                    .rules
                    .attribute_mutations
                    .borrow()
                    .get(&(*meta_owner, context.lookup))
                    .cloned();
                let mutations = if let Some(cached) = cached {
                    cached
                } else {
                    let operations = match operations::attribute_rows(
                        self,
                        *meta_owner,
                        &operations::lookup_spelling(self.rules, context.lookup)?,
                    )? {
                        Read::Ready {
                            value,
                            completion: read_completion,
                        } => {
                            completion = completion.combine(&read_completion);
                            value
                        }
                        Read::Cancelled(evidence) => {
                            return Ok(AccessRowPoll::Ready(Read::Cancelled(
                                completion.combine(&evidence),
                            )));
                        }
                        Read::Unavailable {
                            reason,
                            completion: evidence,
                        } => {
                            return Ok(AccessRowPoll::Ready(Read::Unavailable {
                                reason,
                                completion: completion.combine(&evidence),
                            }));
                        }
                    };
                    match self.attribute_mutations(
                        *meta_owner,
                        context.lookup,
                        &operations,
                        &answers,
                    )? {
                        std::ops::ControlFlow::Break(key) => {
                            return Ok(AccessRowPoll::Reference(key));
                        }
                        std::ops::ControlFlow::Continue(completion) => completion,
                    }
                };
                completion = completion.combine(&mutations);
            }
            self.rules
                .attribute_metaclass_fallbacks
                .borrow_mut()
                .insert((owner, context.lookup), fallback);
            self.rules
                .attribute_metaclasses
                .borrow_mut()
                .insert((owner, context.lookup), completion.clone());
        }
        Ok(AccessRowPoll::Observed(completion))
    }
}

impl MemberAccessRules<PythonMemberRow> for PythonMemberContext<'_, '_, '_> {
    fn late_inventory(
        &self,
        context: &MemberAccessContext<'_>,
        owners: &[SemanticId],
        name: SemanticId,
    ) -> Result<Read<Vec<PythonMemberRow>>> {
        let inventory = operations::late_inventory(self, context, owners, name)?;
        let Read::Ready {
            value,
            mut completion,
        } = inventory
        else {
            return Ok(inventory);
        };
        if self.super_cursor.is_none()
            && self
                .member_values
                .iter()
                .any(|value| matches!(value, ResolutionSlotValue::TypeObject(_, _)))
        {
            completion = completion.combine(&type_attribute_miss(self, context)?);
        }
        // A class-object miss can invoke its metaclass's fallback hook. The
        // access continuation records that evidence separately from interception.
        for owner in owners {
            if let Some(fallback) = self
                .rules
                .attribute_metaclass_fallbacks
                .borrow()
                .get(&(*owner, context.lookup))
            {
                completion = completion.combine(fallback);
            }
        }
        if !self
            .member_values
            .iter()
            .any(|value| matches!(value, ResolutionSlotValue::Runtime { .. }))
        {
            return Ok(Read::Ready { value, completion });
        }
        let read = self.visit_member_owners(
            owners,
            &mut FactPageVisitor::new(&mut |page| {
                for row in page {
                    if !self.rules.session.scope_step() || self.rules.cancellation.is_cancelled() {
                        return Ok(false);
                    }
                    if row.row().member_name() == "__getattr__" {
                        completion = completion.combine(&ResolutionCompletion::incomplete([
                            ResolutionIncompleteReason::UnsupportedSemantic(
                                row.row().owner_definition(),
                            ),
                        ]));
                    }
                }
                Ok(true)
            }),
        )?;
        completion = completion.combine(read.evidence());
        if read.is_cancelled() {
            return Ok(Read::Cancelled(completion));
        }
        Ok(Read::Ready { value, completion })
    }
    fn classify_row(
        &self,
        context: &MemberAccessContext<'_>,
        row: &PythonMemberRow,
        target: Option<&SelectedMemberRouteTarget>,
        input: AccessRowInput<'_>,
    ) -> Result<AccessRowPoll> {
        let row = match row {
            PythonMemberRow::Model(row) => {
                return super::python_models::classify(self, context, row);
            }
            PythonMemberRow::Declared(row) => row,
            PythonMemberRow::Operation(operation) => {
                return operations::classify(self, context, operation, input);
            }
            PythonMemberRow::AttributeSpace {
                owner,
                metaclass,
                operations,
            } => {
                return self.attribute_space(context, *owner, *metaclass, operations, input);
            }
        };
        let replies = match input {
            AccessRowInput::Start => &[][..],
            AccessRowInput::Replies(replies) => replies,
        };
        let mut completion = self.super_receiver_completion(&row.completion);
        // Only the member's own value can open this row: the owner's lookup and
        // the row itself have no gap, and nothing may write the member.
        let value_is_only_gap = completion == ResolutionCompletion::Complete
            && *context.input_completion == ResolutionCompletion::Complete
            && context.selection.completion == ResolutionCompletion::Complete
            && row.operations.is_empty();
        let mut role = if row.property.kind()
            == brokk_bifrost_core::analyzer::resolution_facts::ResolutionMemberKind::Method
        {
            PythonAccessRole::Function
        } else {
            PythonAccessRole::Value
        };
        let nested_class = row.property.kind()
            == brokk_bifrost_core::analyzer::resolution_facts::ResolutionMemberKind::NestedType
            && is_class(self.rules.ready, row.property.definition())?;
        let mut ordinary_nested_class = false;
        // The reasons of a nested class whose creation is unproven only because
        // unresolved bases leave its metaclass unknown.
        let mut open_order_reasons = None;
        if nested_class {
            // Reuse this access's lookup for the C3 prerequisite. Requesting
            // an allocator would add unrelated intrinsic applicability gaps.
            let request = self.member_request(
                row.property.definition(),
                vec![ResolutionSlotValue::type_object(ResolutionTypeRef::new(
                    row.property.definition(),
                    0,
                ))],
                context.lookup,
                context.namespace,
            );
            let selection = replies.iter().find_map(|reply| match reply {
                AccessPrerequisiteReply::Members {
                    reference,
                    lookup,
                    selection,
                } if *reference == request.reference && *lookup == request.lookup => {
                    Some(selection)
                }
                _ => None,
            });
            let Some(selection) = selection else {
                return Ok(AccessRowPoll::Members(request));
            };
            if let Some(order) = selection.order {
                match ordinary_class_creation(
                    self.rules,
                    self.rules.typed,
                    row.property.definition(),
                    context.provenance,
                    Some(order),
                )? {
                    std::ops::ControlFlow::Break(completion) => {
                        return Ok(AccessRowPoll::Ready(Read::Cancelled(completion)));
                    }
                    std::ops::ControlFlow::Continue(ClassCreation::Ordinary(creation)) => {
                        ordinary_nested_class =
                            creation.completion == ResolutionCompletion::Complete;
                        completion = completion.combine(&creation.completion);
                    }
                    std::ops::ControlFlow::Continue(ClassCreation::OpenBases(creation, bases)) => {
                        open_order_reasons = Some(selection.completion.clone()).filter(|reasons| {
                            creation.completion == ResolutionCompletion::Complete
                                && *reasons != ResolutionCompletion::Complete
                                && bases.discharge(context.provenance, reasons)
                        });
                    }
                    std::ops::ControlFlow::Continue(ClassCreation::Unproven) => {}
                }
            }
        }
        if !nested_class
            && !row.keyword_parameter
            && let Some(inputs) = &row.role_inputs
        {
            match self.decorator_role(row.property.definition(), inputs, replies)? {
                DecoratorPoll::Need(reference) => {
                    return Ok(AccessRowPoll::Reference(DemandReferenceKey {
                        reference,
                        environment: self.environment,
                    }));
                }
                DecoratorPoll::Ready(proof) => {
                    role = proof.role;
                    completion = completion.combine(&proof.completion);
                }
                DecoratorPoll::Cancelled => {
                    return Ok(AccessRowPoll::Ready(Read::Cancelled(
                        ResolutionCompletion::incomplete([ResolutionIncompleteReason::Cancelled]),
                    )));
                }
            }
        }
        let instance_field = !row.annotation_only_field && is_instance_field(&row.property);
        let mut binding = match (role, row.receiver, row.parameter) {
            (_, _, _) if row.keyword_parameter => MemberBinding::Unchanged,
            (PythonAccessRole::Value, _, _) if ordinary_nested_class => MemberBinding::Unchanged,
            (PythonAccessRole::Value, ResolutionSlotValue::Runtime { .. }, _) if instance_field => {
                MemberBinding::Unchanged
            }
            // A cached property calls its function with the instance, once, and
            // stores the result in the instance dictionary.
            (
                PythonAccessRole::Function | PythonAccessRole::CachedProperty,
                value @ ResolutionSlotValue::Runtime { .. },
                Some(parameter),
            ) => MemberBinding::Receiver { parameter, value },
            (PythonAccessRole::ClassMethod, value, Some(parameter)) => MemberBinding::Receiver {
                parameter,
                value: ResolutionSlotValue::type_object(value.ty()).inherit_obligation(value),
            },
            (
                PythonAccessRole::Property,
                value @ ResolutionSlotValue::Runtime { .. },
                Some(parameter),
            ) => MemberBinding::Receiver { parameter, value },
            (PythonAccessRole::Function, ResolutionSlotValue::TypeObject(_, _), _)
            | (PythonAccessRole::CachedProperty, ResolutionSlotValue::TypeObject(_, _), _)
            | (PythonAccessRole::Property, ResolutionSlotValue::TypeObject(_, _), _)
            | (PythonAccessRole::StaticMethod, _, _) => MemberBinding::Unchanged,
            _ => MemberBinding::Unknown,
        };
        let answers = replies
            .iter()
            .filter_map(|reply| match reply {
                AccessPrerequisiteReply::Reference { key, answer } => Some((*key, answer.as_ref())),
                _ => None,
            })
            .collect::<Vec<_>>();
        let mut class_object_mutated = false;
        for operation in row.operations.iter() {
            for (key, answer) in &answers {
                if Some(key.reference) == operation.receiver {
                    completion = completion.combine(answer.completion());
                }
            }
            match operations::prove(self.rules, operation, &answers)? {
                operations::OperationProof::Reference(key) => {
                    return Ok(AccessRowPoll::Reference(key));
                }
                operations::OperationProof::Instance(effect)
                    if self.super_cursor.is_none()
                        && matches!(row.receiver, ResolutionSlotValue::Runtime { .. })
                        && (operation.replaces_class
                            || (role != PythonAccessRole::Property
                                && !(instance_field
                                    && operation.form == 7
                                    && !operation.replaces_dict))) =>
                {
                    // #21925 represents direct deletion as form 2; value-less
                    // assignment, loop and context writes remain form 7.
                    // The selected MRO owner can mutate this instance's dictionary,
                    // including when the receiver is an instance of a subclass.
                    // Runtime super() instance __class__ replacements are owned at
                    // the lookup level via `super_class_replacements`; instance-dict
                    // writes do not shadow super().
                    // Keep class-dictionary proof independent of instance shadowing.
                    operations::receipt(self.rules, operation, false)?;
                    operations::observe_access(
                        self,
                        context,
                        operation,
                        row.property.owner_definition(),
                        row.property.definition(),
                        &effect,
                    )?;
                    binding = MemberBinding::Unknown;
                    completion = completion.combine(&effect);
                }
                operations::OperationProof::Instance(_) => {}
                operations::OperationProof::Possible {
                    class_object,
                    completion: effect,
                } => {
                    operations::receipt(self.rules, operation, class_object)?;
                    operations::observe_access(
                        self,
                        context,
                        operation,
                        row.property.owner_definition(),
                        row.property.definition(),
                        &effect,
                    )?;
                    completion = completion.combine(&effect);
                    if class_object {
                        class_object_mutated = true;
                        binding = MemberBinding::Unknown;
                        completion =
                            completion
                                .combine(&effect)
                                .combine(&ResolutionCompletion::incomplete([
                                    ResolutionIncompleteReason::UnsupportedSemantic(
                                        row.property.definition(),
                                    ),
                                ]));
                    }
                }
            }
        }
        if matches!(row.receiver, ResolutionSlotValue::Runtime { .. }) {
            self.apply_super_class_replacements(
                context,
                row.property.owner_definition(),
                row.property.definition(),
                &mut binding,
                &mut completion,
            )?;
        }
        let coverage = vec![row.provider.clone()];
        let unknown_binding_reason =
            ResolutionCompletion::incomplete([ResolutionIncompleteReason::UnsupportedSemantic(
                row.property.definition(),
            )]);
        if matches!(binding, MemberBinding::Unknown) {
            completion = completion.combine(&unknown_binding_reason);
        }
        // A definition-only reply may report this declaration when these reasons
        // are the whole answer. The value keeps its Unknown binding and reasons.
        let value_only_reasons = if !value_is_only_gap || !matches!(binding, MemberBinding::Unknown)
        {
            None
        } else if nested_class {
            open_order_reasons.map(|reasons| reasons.combine(&unknown_binding_reason))
        } else if matches!(role, PythonAccessRole::Value)
            && !instance_field
            && !row.annotation_only_field
            && !row.shared_class_slot
        {
            // Python finds the class-dictionary entry before it asks whether the
            // value is a descriptor, so an unknown value still names one entry.
            match self.class_entry_is_proven(context, row)? {
                std::ops::ControlFlow::Break(completion) => {
                    return Ok(AccessRowPoll::Ready(Read::Cancelled(completion)));
                }
                std::ops::ControlFlow::Continue(proven) => {
                    proven.then(|| unknown_binding_reason.clone())
                }
            }
        } else {
            None
        };
        let root = row.receiver.ty().identity();
        let member_owner = if let (Some(target), Some(order)) = (target, context.selection.order) {
            if context.provenance.order_status(order).is_merged() {
                let mut path = Vec::new();
                let owner = row.property.owner_definition();
                let visited = context.provenance.visit_order(
                    order,
                    &mut || {
                        !self.rules.session.scope_step() || self.rules.cancellation.is_cancelled()
                    },
                    &mut |entry| {
                        if entry.root == root && path.last().copied() != Some(owner) {
                            path.push(entry.owner);
                        }
                        Ok(())
                    },
                )?;
                if !visited {
                    return Ok(AccessRowPoll::Ready(Read::Cancelled(completion)));
                }
                (path.first() == Some(&root) && path.last() == Some(&owner)).then(|| {
                    let route =
                        crate::analyzer::resolution::fact_resolution::FactMemberOwner::proven_route(
                            target.target.token,
                            row.property.kind(),
                            path.into_boxed_slice(),
                        );
                    match value_only_reasons {
                        Some(reasons) => route.with_unproven_class_creation(reasons),
                        None => route,
                    }
                })
            } else {
                None
            }
        } else {
            None
        };
        let key = context
            .selection
            .order
            .map_or(AccessKey::Unknown, |order| AccessKey::Owner {
                order,
                root,
                owner: row.property.owner_definition(),
            });
        self.rules.observations.borrow_mut().push(format!(
            "member candidate={} owner={} role-candidate={} binding={binding:?} exclusion=false",
            authored_name(self.rules.ready, row.property.definition())?,
            authored_name(self.rules.ready, row.property.owner_definition())?,
            row.kind
        ));
        // CPython first reduces class-dictionary entries (properties and ordinary
        // entries) by MRO position in group 0, and instance fields in group 1.
        // Between groups, a surviving data descriptor (0) beats an instance
        // field (1), which beats a surviving non-data class entry (2).
        // Annotation-only declarations are not runtime bindings. Axis 0 places
        // every unmutated runtime binding (`Fixed(0)`) ahead of annotation-only
        // declarations (`Fixed(1)`) so unproven descriptor roles still eliminate
        // bare annotations without comparing Axis 1. Axis 1 orders runtime
        // bindings by descriptor precedence: data descriptor (0), instance
        // field (1), non-data class entry (2), or unproven (`Unknown`).
        // Mutated class objects stay `[Unknown]` on Axis 0 because a class-dict
        // deletion could remove the runtime binding itself.
        // Descriptor precedence depends on the proven class-dictionary role, not
        // receiver binding: e.g. an undecorated `def k(): pass` has `Unknown`
        // binding on an instance read because it lacks a receiver parameter, yet
        // it is still a proven non-data descriptor that loses to `self.k`.
        // The between-groups pass in `member_access.rs` compares every
        // surviving row of one group against every surviving row of another
        // group from one `eligible` snapshot; rows that tie within group 0
        // (multiple reaching bindings on one owner's class slot) must never
        // carry different comparable between-group keys, so
        // `shared_class_slot` maps every group-0 row of that owner to
        // `AccessKey::Unknown` on Axis 1.
        let between_groups: Box<[AccessKey]> = if row.annotation_only_field {
            Box::new([AccessKey::Fixed(1)])
        } else if instance_field {
            Box::new([AccessKey::Fixed(0), AccessKey::Fixed(1)])
        } else if row.keyword_parameter
            || !matches!(row.receiver, ResolutionSlotValue::Runtime { .. })
        {
            Box::new([AccessKey::Fixed(0), AccessKey::Fixed(2)])
        } else if class_object_mutated {
            Box::new([AccessKey::Unknown])
        } else if row.shared_class_slot {
            Box::new([AccessKey::Fixed(0), AccessKey::Unknown])
        } else {
            Box::new([
                AccessKey::Fixed(0),
                match role {
                    PythonAccessRole::Property => AccessKey::Fixed(0),
                    // A proven cached property has `__get__` without `__set__`, so
                    // like a function it is a non-data descriptor that loses to
                    // instance data.
                    PythonAccessRole::Function
                    | PythonAccessRole::ClassMethod
                    | PythonAccessRole::StaticMethod
                    | PythonAccessRole::CachedProperty => AccessKey::Fixed(2),
                    PythonAccessRole::Value if ordinary_nested_class => AccessKey::Fixed(2),
                    // An unproven class entry is not ranked against instance data.
                    PythonAccessRole::Value | PythonAccessRole::Unknown => AccessKey::Unknown,
                },
            ])
        };
        Ok(AccessRowPoll::Ready(Read::ready(Box::new(AccessFacts {
            member_owner,
            ordered_range: self.super_ordered_range(context, row.receiver),
            alternative: receiver_world_alternative(row.receiver),
            group: if row.annotation_only_field {
                AccessGroup::Annotation
            } else if instance_field {
                AccessGroup::InstanceDictionary
            } else {
                AccessGroup::ClassDictionary
            },
            within_group: Box::new([key]),
            between_groups,
            provider: row.provider.clone(),
            occurrence: row.provider.occurrence(),
            binding,
            completion,
            coverage: coverage.into_boxed_slice(),
            witnesses: Box::new([]),
        }))))
    }
}

impl std::fmt::Debug for PythonHalf<'_, '_, '_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.member_context().fmt(f)
    }
}
impl MemberAccessRules<PythonMemberRow> for PythonHalf<'_, '_, '_> {
    fn late_inventory(
        &self,
        context: &MemberAccessContext<'_>,
        owners: &[SemanticId],
        name: SemanticId,
    ) -> Result<Read<Vec<PythonMemberRow>>> {
        // Every source member route starts at a class owner, outside `super()`.
        let member_context = self.member_context();
        Ok(
            match member_context.late_inventory(context, owners, name)? {
                Read::Ready { value, completion } => Read::Ready {
                    value,
                    completion: completion.combine(&type_attribute_miss(&member_context, context)?),
                },
                read => read,
            },
        )
    }
    fn classify_row(
        &self,
        context: &MemberAccessContext<'_>,
        row: &PythonMemberRow,
        target: Option<&SelectedMemberRouteTarget>,
        input: AccessRowInput<'_>,
    ) -> Result<AccessRowPoll> {
        self.member_context()
            .classify_row(context, row, target, input)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // The full path (a C3 order stopped by its budget, or hitting a typed
    // fixed-point cycle, then a nested class reply) has no source construct in
    // the corpus: mutually recursive nested bases, a self base, an alias to a
    // later attribute and an alias cycle all resolve without a cycle reason.
    // The reply's discharge is gated by this predicate on the order's and the
    // selection's reasons.
    #[test]
    fn unresolved_bases_discharge_only_unresolved_base_provenance() {
        let nested = SemanticId::for_test("nested-class");
        let other_class = SemanticId::for_test("other-class");
        let base_field = SemanticId::for_test("rebound-base-field");
        let reference = SemanticId::for_test("base-reference");
        let frontier = SemanticId::for_test("frontier");
        let edge = SemanticId::for_test("edge-reason");
        let foreign_edge = SemanticId::for_test("foreign-edge-reason");
        let cycle = SemanticId::for_test("cycle-reason");
        let node_cycle = SemanticId::for_test("node-cycle-reason");
        let unsupported = ResolutionIncompleteReason::UnsupportedSemantic;
        let bases = UnresolvedBases {
            owners: vec![nested],
            non_class_owners: vec![base_field],
        };
        let services = [
            (
                edge,
                "unresolved-supertype-edge",
                vec![nested, reference, frontier],
            ),
            (
                foreign_edge,
                "unresolved-supertype-edge",
                vec![other_class, reference, frontier],
            ),
            (cycle, "typed-fixed-point-cycle", vec![nested]),
            (
                node_cycle,
                "typed-fixed-point-node-obligation-cycle",
                vec![nested],
            ),
        ];
        crate::analyzer::resolution::fact_resolution::with_service_reasons_view_for_test(
            &services,
            |provenance| {
                let discharges = |reasons: &[ResolutionIncompleteReason]| {
                    bases.discharge(
                        provenance,
                        &ResolutionCompletion::incomplete(reasons.iter().copied()),
                    )
                };
                assert!(bases.discharge(provenance, &ResolutionCompletion::Complete));
                // The positive cases: an unresolved edge with its base
                // reference residual, and a non-class owner.
                assert!(discharges(&[unsupported(edge), unsupported(reference)]));
                assert!(discharges(&[unsupported(base_field)]));
                // The reference residual alone has no unresolved edge naming it.
                assert!(!discharges(&[unsupported(reference)]));
                // An edge of a class outside the order, a class owner and a
                // cycle are other provenance.
                assert!(!discharges(&[unsupported(foreign_edge)]));
                assert!(!discharges(&[unsupported(edge), unsupported(other_class)]));
                for open in [cycle, node_cycle] {
                    assert!(
                        !discharges(&[unsupported(edge), unsupported(open)]),
                        "{open:?} must keep the reply open"
                    );
                }
                for other in [
                    ResolutionIncompleteReason::ReceiverBudgetExhausted(nested),
                    ResolutionIncompleteReason::TimeBudgetExceeded(nested),
                    ResolutionIncompleteReason::Cancelled,
                ] {
                    assert!(
                        !discharges(&[unsupported(edge), other]),
                        "{other:?} must keep the reply open"
                    );
                }
            },
        );
    }
}
