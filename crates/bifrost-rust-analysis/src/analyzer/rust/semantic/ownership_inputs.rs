//! Owned source-only inputs for the existing request-local ownership file.
//!
//! Retain the exact primary and operand trees with these tables. No selected
//! type proof or per-target completion evidence belongs in this backing.

use super::*;
use brokk_bifrost_core::allocation_size::allocation_size;
use brokk_bifrost_core::analyzer::structural::spec::EmbeddedSyntaxForest;
use brokk_bifrost_core::hash::allocated_table_slot_bytes;
use brokk_bifrost_rust::lexical_scope::RustPlainScopeProjection;
use brokk_bifrost_rust::macro_matcher::ExportedMacroDefinitionData;
use brokk_bifrost_rust::ownership::RustOwnershipFacts;
use std::borrow::Cow;
use std::sync::Arc;

#[derive(Clone, Copy)]
struct OwnedSyntaxNode {
    owner: usize,
    syntax: RustSyntaxRange,
}

impl OwnedSyntaxNode {
    fn of(node: RootedNode<'_>, owners: &HashMap<usize, usize>) -> Self {
        Self {
            owner: owners[&node.context.root_node().id()],
            syntax: RustSyntaxRange::of(node.item),
        }
    }

    fn bind<'tree>(
        self,
        primary: &'tree tree_sitter::Tree,
        forest: &'tree EmbeddedSyntaxForest,
    ) -> RootedNode<'tree> {
        let context = if self.owner == 0 {
            primary
        } else {
            &forest.trees()[self.owner - 1].tree
        };
        RootedNode {
            item: self.syntax.resolve(context.root_node()),
            context,
        }
    }
}

struct OwnedCaptureSpec {
    name: Box<str>,
    declaration_start: usize,
    reference: OwnedSyntaxNode,
    mode: CaptureMode,
}

impl OwnedCaptureSpec {
    fn retained_bytes(&self) -> usize {
        allocation_size(self.name.len())
    }
}

/// A procedure's immutable source descriptor; only a demanded or cold-replayed
/// body needs its nodes and capture references rebound to their physical tree.
pub(super) struct OwnedProcedureSpec {
    owner: usize,
    id: ProcedureId,
    body: RustSyntaxRange,
    locator: SemanticLocator,
    lexical_parent: Option<ProcedureId>,
    kind: ProcedureKind,
    properties: ProcedureProperties,
    callable: RustSyntaxRange,
    captures: Box<[OwnedCaptureSpec]>,
    capture_unresolved: bool,
    opaque_capture_creation: Option<SemanticGapDischarge>,
}

impl OwnedProcedureSpec {
    pub(super) fn of(spec: ProcedureSpec<'_>, owners: &HashMap<usize, usize>) -> Self {
        Self {
            owner: owners[&spec.owner.root_node().id()],
            id: spec.id,
            body: RustSyntaxRange::of(spec.body),
            locator: spec.locator,
            lexical_parent: spec.lexical_parent,
            kind: spec.kind,
            properties: spec.properties,
            callable: RustSyntaxRange::of(spec.callable),
            captures: spec
                .captures
                .into_vec()
                .into_iter()
                .map(|capture| OwnedCaptureSpec {
                    name: capture.name,
                    declaration_start: capture.declaration_start,
                    reference: OwnedSyntaxNode::of(capture.reference, owners),
                    mode: capture.mode.clone(),
                })
                .collect(),
            capture_unresolved: spec.capture_unresolved,
            opaque_capture_creation: spec.opaque_capture_creation,
        }
    }

    fn retained_bytes(&self) -> usize {
        let locator_bytes = self.locator.retained_heap_bytes();
        let captures_bytes = allocation_size(
            self.captures
                .len()
                .saturating_mul(std::mem::size_of::<OwnedCaptureSpec>()),
        )
        .saturating_add(
            self.captures
                .iter()
                .map(OwnedCaptureSpec::retained_bytes)
                .sum::<usize>(),
        );
        locator_bytes.saturating_add(captures_bytes)
    }

    fn bind<'tree>(
        &self,
        primary: &'tree tree_sitter::Tree,
        forest: &'tree EmbeddedSyntaxForest,
    ) -> ProcedureSpec<'tree> {
        let owner = if self.owner == 0 {
            primary
        } else {
            &forest.trees()[self.owner - 1].tree
        };
        ProcedureSpec {
            owner,
            id: self.id,
            body: self.body.resolve(owner.root_node()),
            locator: self.locator.clone(),
            lexical_parent: self.lexical_parent,
            kind: self.kind,
            properties: self.properties,
            callable: self.callable.resolve(owner.root_node()),
            captures: self
                .captures
                .iter()
                .map(|capture| RustCaptureSpec {
                    name: capture.name.clone(),
                    declaration_start: capture.declaration_start,
                    reference: capture.reference.bind(primary, forest),
                    mode: capture.mode.clone(),
                })
                .collect(),
            capture_unresolved: self.capture_unresolved,
            opaque_capture_creation: self.opaque_capture_creation,
        }
    }
}

/// Both cold preparation and a retained file use the same batch order. A
/// successful native receipt needs only a procedure id, not rehydrated nodes.
#[derive(Clone, Copy)]
pub(super) enum RustFileSpecs<'inputs, 'tree> {
    Cold(&'inputs [ProcedureSpec<'tree>]),
    Retained {
        specs: &'inputs [OwnedProcedureSpec],
        primary: &'tree tree_sitter::Tree,
        forest: &'tree EmbeddedSyntaxForest,
    },
}

impl<'tree> RustFileSpecs<'_, 'tree> {
    pub(super) fn len(self) -> usize {
        match self {
            Self::Cold(specs) => specs.len(),
            Self::Retained { specs, .. } => specs.len(),
        }
    }

    pub(super) fn id(self, index: usize) -> ProcedureId {
        match self {
            Self::Cold(specs) => specs[index].id,
            Self::Retained { specs, .. } => specs[index].id,
        }
    }

    pub(super) fn get(&self, index: usize) -> Cow<'_, ProcedureSpec<'tree>> {
        match self {
            Self::Cold(specs) => Cow::Borrowed(&specs[index]),
            Self::Retained {
                specs,
                primary,
                forest,
            } => Cow::Owned(specs[index].bind(primary, forest)),
        }
    }
}

/// Owned source-only file preparation retained all-or-nothing inside the
/// existing request-local `OwnershipFileBase`. Holds the exact primary and
/// embedded trees so every node-id keyed table stays valid without re-walking.
pub(super) struct RetainedRustFileInputs {
    prepared: Arc<PreparedSyntaxTree>,
    operand_forest: EmbeddedSyntaxForest,
    preparation_charge: brokk_bifrost_semantic::analyzer::semantic::ConstructionPeakSnapshot,
    plain_scope: RustPlainScopeProjection,
    facts: RustFileFacts,
    ownership: RustOwnershipFacts,
    exported_macro_definitions: ExportedMacroDefinitionData,
    procedure_targets: HashMap<usize, RustNestedProcedureTarget>,
    structural_node_index: Option<StructuralNodeIndex>,
    /// The structural inventory's budget stop when it did not complete. Replay
    /// requires the same nested-entries limit, so it is the stop a cold
    /// preparation would record again.
    structural_identity_stop: Option<SemanticBudgetExceeded>,
    specs: Box<[OwnedProcedureSpec]>,
    inventory_work: SemanticWork,
    nested_entries_limit: usize,
    _charge: brokk_bifrost_core::retention_budget::AllocationCharge,
}

impl RetainedRustFileInputs {
    #[allow(clippy::too_many_arguments)]
    pub(super) fn try_retain(
        prepared: Arc<PreparedSyntaxTree>,
        operand_forest: EmbeddedSyntaxForest,
        plain_scope: RustPlainScopeProjection,
        facts: RustFileFacts,
        ownership: RustOwnershipFacts,
        exported_macro_definitions: ExportedMacroDefinitionData,
        procedure_targets: HashMap<usize, RustNestedProcedureTarget>,
        mut structural_node_index: Option<StructuralNodeIndex>,
        structural_identity_stop: Option<SemanticBudgetExceeded>,
        specs: Box<[OwnedProcedureSpec]>,
        inventory_work: SemanticWork,
        nested_entries_limit: usize,
        preparation_charge: brokk_bifrost_semantic::analyzer::semantic::ConstructionPeakSnapshot,
        memory_owner: &brokk_bifrost_core::retention_budget::RetentionBudget,
    ) -> Option<Box<Self>> {
        let bytes = Self::estimate_bytes(
            &prepared,
            &operand_forest,
            &plain_scope,
            &facts,
            &ownership,
            &exported_macro_definitions,
            &procedure_targets,
            structural_node_index.as_ref(),
            &specs,
        );
        let charge =
            brokk_bifrost_core::retention_budget::AllocationCharge::acquire(memory_owner, bytes);
        if !charge.is_charged() {
            // All-or-nothing retention: drop the entire backing on refusal.
            return None;
        }
        if let Some(index) = &mut structural_node_index {
            index.release_construction_reservation();
        }
        Some(Box::new(Self {
            prepared,
            operand_forest,
            preparation_charge,
            plain_scope,
            facts,
            ownership,
            exported_macro_definitions,
            procedure_targets,
            structural_node_index,
            structural_identity_stop,
            specs,
            inventory_work,
            nested_entries_limit,
            _charge: charge,
        }))
    }

    pub(super) fn reserve_canonical_preparation(
        &self,
        budget: &SemanticBudget,
    ) -> Result<
        brokk_bifrost_semantic::analyzer::semantic::ArtifactConstructionReservation,
        brokk_bifrost_core::execution_memory_budget::MemoryBudgetExceeded,
    > {
        let charge = self.preparation_charge;
        let mut reservation = budget.construction_tracker_only_reservation();
        reservation.reserve(charge.relative_peak)?;
        reservation.release(charge.relative_peak - charge.surviving_charge);
        Ok(reservation)
    }

    #[allow(clippy::too_many_arguments)]
    fn estimate_bytes(
        prepared: &PreparedSyntaxTree,
        operand_forest: &EmbeddedSyntaxForest,
        plain_scope: &RustPlainScopeProjection,
        facts: &RustFileFacts,
        ownership: &RustOwnershipFacts,
        exported_macro_definitions: &ExportedMacroDefinitionData,
        procedure_targets: &HashMap<usize, RustNestedProcedureTarget>,
        structural_node_index: Option<&StructuralNodeIndex>,
        specs: &[OwnedProcedureSpec],
    ) -> usize {
        use crate::analyzer::tree_sitter_analyzer::prepared_syntax_retained_bytes;
        let primary_tree_bytes = prepared_syntax_retained_bytes(prepared.source().len());
        let forest_bytes = operand_forest.retained_structure_bytes().saturating_add(
            operand_forest
                .trees()
                .iter()
                .map(|tree| {
                    brokk_bifrost_rust::macro_matcher::rust_fragment_retained_bytes(
                        tree.wrapped_bytes,
                    )
                })
                .sum::<usize>(),
        );
        let targets_bytes = allocated_table_slot_bytes::<(usize, RustNestedProcedureTarget)>(
            procedure_targets.capacity(),
        )
        .saturating_add(
            procedure_targets
                .values()
                .map(|target| {
                    allocation_size(
                        target
                            .captures
                            .len()
                            .saturating_mul(std::mem::size_of::<RustCaptureBinding>()),
                    )
                    .saturating_add(
                        target
                            .captures
                            .iter()
                            .map(|capture| allocation_size(capture.name.len()))
                            .sum::<usize>(),
                    )
                })
                .sum::<usize>(),
        );
        let specs_bytes = allocation_size(
            specs
                .len()
                .saturating_mul(std::mem::size_of::<OwnedProcedureSpec>()),
        )
        .saturating_add(
            specs
                .iter()
                .map(OwnedProcedureSpec::retained_bytes)
                .sum::<usize>(),
        );
        let structural_bytes = structural_node_index.map_or(0, StructuralNodeIndex::retained_bytes);
        std::mem::size_of::<Self>()
            .saturating_add(primary_tree_bytes)
            .saturating_add(forest_bytes)
            .saturating_add(plain_scope.retained_bytes())
            .saturating_add(facts.retained_bytes())
            .saturating_add(ownership.retained_bytes())
            .saturating_add(exported_macro_definitions.retained_bytes())
            .saturating_add(targets_bytes)
            .saturating_add(structural_bytes)
            .saturating_add(specs_bytes)
    }

    pub(super) fn can_replay(
        &self,
        prepared: &PreparedSyntaxTree,
        prepass_work: SemanticWork,
        budget: &SemanticBudget,
    ) -> bool {
        self.prepared.source_sha256() == prepared.source_sha256()
            && self.nested_entries_limit == budget.limits().nested_entries
            // A probe: a later consumer with less headroom falls back to the
            // cold path, which records its own actual stop.
            && budget.admission_fits(self.inventory_work)
            && budget.admission_fits(prepass_work)
    }

    pub(super) fn with_borrowed_inputs<R>(
        &self,
        memory_owner: &brokk_bifrost_core::retention_budget::RetentionBudget,
        run: impl for<'inputs, 'tree> FnOnce(
            &'tree PreparedSyntaxTree,
            RustProcedureInputs<'inputs, 'tree>,
            RustFileSpecs<'inputs, 'tree>,
        ) -> R,
    ) -> R {
        let plain_scope = RustPlainScope::from_projection(&self.prepared, &self.plain_scope);
        let ownership = RustOwnershipIndex::from_facts(&plain_scope, &self.ownership);
        let exported_macro_definitions = ExportedMacroDefinitions::from_data(
            &self.exported_macro_definitions,
            self.prepared.tree(),
            &self.operand_forest,
        );
        let mut payload_charge =
            brokk_bifrost_semantic::analyzer::semantic::lowering::ProvenanceCharge::new(
                memory_owner,
            );
        let (operand_nodes, operand_children) =
            build_operand_views(&self.operand_forest, &mut payload_charge);
        let inputs = RustProcedureInputs {
            memory_owner,
            plain_scope: &plain_scope,
            facts: &self.facts,
            ownership: &ownership,
            exported_macro_definitions: &exported_macro_definitions,
            procedure_targets: &self.procedure_targets,
            structural_node_index: self.structural_node_index.as_ref(),
            structural_identity_stop: self.structural_identity_stop,
            operand_nodes: &operand_nodes,
            operand_children: &operand_children,
        };
        let specs = RustFileSpecs::Retained {
            specs: &self.specs,
            primary: self.prepared.tree(),
            forest: &self.operand_forest,
        };
        run(&self.prepared, inputs, specs)
    }
}

pub(super) fn physical_tree_owners(
    primary: &tree_sitter::Tree,
    forest: &EmbeddedSyntaxForest,
) -> HashMap<usize, usize> {
    std::iter::once(primary.root_node().id())
        .chain(forest.trees().iter().map(|tree| tree.tree.root_node().id()))
        .enumerate()
        .map(|(index, root)| (root, index))
        .collect()
}
