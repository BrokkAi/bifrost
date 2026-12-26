//! Shared JVM call-argument fact publication.

use brokk_bifrost_core::analyzer::resolution_facts::{
    FileResolutionFacts, ResolutionCallArgumentFact, ResolutionNameId, ResolutionSiteId,
    ResolutionTypeSlotId, ResolutionTypeSlotRole, ResolutionTypeTransferFact,
    ResolutionTypeTransferKind, ResolutionTypeTransferValueTransform,
};
use brokk_bifrost_core::analyzer::type_layers::{LayerChange, TypeLayers};

/// Publish the call-owned argument state and its expression transfer.
///
/// A language may leave `input` empty when its producer cannot yet represent
/// that argument expression. Java and Kotlin provide every expression slot;
/// Scala supplies one when its grammar hook identifies a selected call result.
pub(crate) fn publish_jvm_call_argument(
    facts: &mut FileResolutionFacts,
    call: ResolutionSiteId,
    list_ordinal: u32,
    ordinal: u32,
    input: Option<ResolutionTypeSlotId>,
    label: Option<ResolutionNameId>,
) -> ResolutionTypeSlotId {
    let value = facts.allocate_type_slot(call, ResolutionTypeSlotRole::Argument);
    if let Some(input) = input {
        facts.type_transfers.push(ResolutionTypeTransferFact::new(
            input,
            value,
            ResolutionTypeTransferKind::Argument,
            LayerChange::NONE,
            ResolutionTypeTransferValueTransform::Preserve,
        ));
    }
    facts.call_arguments.push(ResolutionCallArgumentFact {
        call,
        list_ordinal,
        ordinal,
        value,
        label,
    });
    value
}

/// Publish the common transfer from a written JVM declaration type into its
/// runtime value slot.
pub(crate) fn publish_jvm_declared_type_transfer(
    facts: &mut FileResolutionFacts,
    input: ResolutionTypeSlotId,
    output: ResolutionTypeSlotId,
    value_transform: ResolutionTypeTransferValueTransform,
) {
    assert_ne!(input, output);
    facts.type_transfers.push(ResolutionTypeTransferFact::new(
        input,
        output,
        ResolutionTypeTransferKind::DeclaredType,
        LayerChange::NONE,
        value_transform,
    ));
}

/// Project a written nominal type into one expression occurrence's runtime
/// value using the shared declared-value and contextual transfer families.
pub(crate) fn publish_jvm_expression_type(
    facts: &mut FileResolutionFacts,
    identity: ResolutionTypeSlotId,
    output: ResolutionTypeSlotId,
) {
    assert_eq!(
        facts.type_slots[output.index()].role,
        ResolutionTypeSlotRole::ExpressionValue
    );
    let site = facts.type_slots[output.index()].site;
    let declared = facts.allocate_type_slot(site, ResolutionTypeSlotRole::DeclaredValue);
    publish_jvm_declared_type_transfer(
        facts,
        identity,
        declared,
        ResolutionTypeTransferValueTransform::ToRuntime { addressable: false },
    );
    facts.type_transfers.push(ResolutionTypeTransferFact::new(
        declared,
        output,
        ResolutionTypeTransferKind::Contextual,
        LayerChange::NONE,
        ResolutionTypeTransferValueTransform::Preserve,
    ));
}

/// Refine an occurrence with an additional declared bound, preserving its
/// original binding projection as an independent static-type input.
pub(crate) fn publish_jvm_expression_refinement(
    facts: &mut FileResolutionFacts,
    bound: ResolutionTypeSlotId,
    output: ResolutionTypeSlotId,
) {
    let site = facts.type_slots[output.index()].site;
    let original = facts.allocate_type_slot(site, ResolutionTypeSlotRole::ExpressionValue);
    let mut projected = false;
    for projection in &mut facts.binding_projections {
        if projection.output == output {
            projection.output = original;
            projected = true;
        }
    }
    assert!(
        projected,
        "refined reads must retain their binding projection"
    );
    let identity = facts.allocate_type_slot(site, ResolutionTypeSlotRole::TargetTypeIdentity);
    facts.type_transfers.push(ResolutionTypeTransferFact::new(
        original,
        identity,
        ResolutionTypeTransferKind::TypeIdentity,
        LayerChange::NONE,
        ResolutionTypeTransferValueTransform::StaticTypeObject,
    ));
    let union = facts.allocate_type_slot(site, ResolutionTypeSlotRole::TargetTypeIdentity);
    for input in [identity, bound] {
        publish_jvm_type_union_transfer(facts, input, union);
    }
    publish_jvm_expression_type(facts, union, output);
}

/// Accumulate a JVM bound identity into the common multi-input producer family.
pub(crate) fn publish_jvm_type_union_transfer(
    facts: &mut FileResolutionFacts,
    input: ResolutionTypeSlotId,
    output: ResolutionTypeSlotId,
) {
    assert_ne!(input, output);
    facts.type_transfers.push(ResolutionTypeTransferFact::new(
        input,
        output,
        ResolutionTypeTransferKind::TypeUnion,
        LayerChange::NONE,
        ResolutionTypeTransferValueTransform::Preserve,
    ));
}

/// Retain ordered function type identities and their runtime projections.
/// Grammar hooks supply ordered identity slots and a non-binding application
/// site for their isolated projections. Shared application consumes the same
/// type-argument rows for Scala FunctionN and Kotlin function/nominal types.
pub(crate) fn publish_jvm_function_type_arguments(
    facts: &mut FileResolutionFacts,
    owner: ResolutionTypeSlotId,
    site: ResolutionSiteId,
    arguments: &[ResolutionTypeSlotId],
) {
    for (ordinal, &input) in arguments.iter().enumerate() {
        // Each position owns an identity frontier and its runtime projection.
        // Keeping that identity separate prevents a declaration initializer
        // from adding values to the intrinsic member's formal/result slots.
        let identity = facts.allocate_type_slot(site, ResolutionTypeSlotRole::TargetTypeIdentity);
        facts.type_transfers.push(ResolutionTypeTransferFact::new(
            input,
            identity,
            ResolutionTypeTransferKind::TypeIdentity,
            LayerChange::NONE,
            ResolutionTypeTransferValueTransform::Preserve,
        ));
        let value = facts.allocate_type_slot(site, ResolutionTypeSlotRole::DeclaredValue);
        publish_jvm_declared_type_transfer(
            facts,
            identity,
            value,
            ResolutionTypeTransferValueTransform::ToRuntime { addressable: false },
        );
        facts.type_arguments.push(
            brokk_bifrost_core::analyzer::resolution_facts::ResolutionTypeArgumentFact {
                application: owner,
                ordinal: u32::try_from(ordinal).expect("function type argument count fits u32"),
                argument: identity,
                layers: TypeLayers::NONE,
            },
        );
    }
}
