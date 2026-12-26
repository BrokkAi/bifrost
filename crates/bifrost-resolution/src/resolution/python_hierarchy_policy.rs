//! Python's hierarchy policy: collection of written bases, the C3 order, and
//! the implicit-base inputs. Shared cursors own every walk; these tables only
//! state Python's rules.

use super::*;
use brokk_bifrost_core::CancellationToken;
use brokk_bifrost_store_api::error::Result;
use std::cmp::Ordering;

pub const PYTHON_BASE_PRESERVATION_RULE: BasePreservationRule = BasePreservationRule {
    terminal: "builtins.type",
    absent_members: &["__new__", "__init__", "mro"],
    enclosing_absent_members: &["__new__", "__init__", "__call__", "__prepare__"],
};
pub const PYTHON_MRO_ONLY_RULE: BasePreservationRule = BasePreservationRule {
    absent_members: &["mro"],
    ..PYTHON_BASE_PRESERVATION_RULE
};

pub fn implicit_authority(authority: ImplicitBaseAuthority) -> HierarchyProviderAuthority {
    match authority {
        ImplicitBaseAuthority::Selected(row) => HierarchyProviderAuthority::Typed(row),
        ImplicitBaseAuthority::Intrinsic { descriptor } => {
            HierarchyProviderAuthority::Intrinsic { descriptor }
        }
    }
}

#[derive(Debug)]
pub struct PythonHierarchy;
pub static PYTHON_HIERARCHY: PythonHierarchy = PythonHierarchy;
impl HierarchyPolicy for PythonHierarchy {
    fn identity(&self) -> HierarchyPolicyId {
        HierarchyPolicyId(0x5059_0001)
    }
    fn compare_distance(&self, _: HierarchyLookupShape, _: u32, _: u32) -> Ordering {
        Ordering::Equal
    }
    fn retain_owner(&self, _: bool) -> bool {
        true
    }
    fn direct_hit_stops(&self, _: HierarchyLookupShape) -> bool {
        false
    }
    fn evidence_cutoff(&self, _: HierarchyLookupShape, _: Option<u32>) -> Option<u32> {
        None
    }
    fn edge_provider(&self) -> &'static dyn HierarchyEdgeProvider {
        &PYTHON_HIERARCHY
    }
}
impl HierarchyEdgeProvider for PythonHierarchy {
    fn base_preservation_rule(&self) -> Option<crate::resolution::BasePreservationRule> {
        Some(PYTHON_BASE_PRESERVATION_RULE)
    }

    fn base_preservation_order(&self) -> Option<&'static dyn HierarchyLinearizationPolicy> {
        Some(&PYTHON_C3)
    }

    fn base_preservation_input(
        &self,
        owner: SemanticId,
        source: &dyn SelectedTypedFactSource,
        cancellation: &CancellationToken,
    ) -> Result<Option<BasePreservationGuard>> {
        Ok(source
            .implicit_base_inputs(owner, cancellation)?
            .and_then(|input| input.base_preservation))
    }

    fn implicit_base(
        &self,
        owner: SemanticId,
        written: &[crate::resolution::receiver_dto::WrittenHierarchyBase<'_>],
        source: &dyn SelectedTypedFactSource,
        cancellation: &CancellationToken,
    ) -> Result<Option<ImplicitBaseRead>> {
        if cancellation.is_cancelled() {
            return Ok(None);
        }
        let inputs = source.implicit_base_inputs(owner, cancellation)?;
        if cancellation.is_cancelled() {
            return Ok(None);
        }
        let Some(inputs) = inputs else {
            return Ok(Some(ImplicitBaseRead {
                guard: None,
                base: None,
                observations: Box::new([]),
                completion: ResolutionCompletion::incomplete([
                    ResolutionIncompleteReason::UnsupportedSemantic(owner),
                ]),
            }));
        };
        let guard = inputs.base_preservation;
        let ordinary = (inputs.creation == ClassCreationKind::Ordinary || guard.is_some())
            && inputs.written_inventory_complete;
        let completion = guard
            .as_ref()
            .map_or(inputs.completion.combine(&inputs.decorators), |guard| {
                guard.completion.clone()
            });
        let provider = HierarchyProviderKey::source(
            owner,
            owner,
            brokk_bifrost_core::analyzer::resolution_facts::ResolutionNamespace::Type,
            implicit_authority(inputs.authority.clone()),
            HierarchyProviderOperand::SupertypeInventory,
            owner,
            0,
        );
        let observation = HierarchyProviderObservation {
            provider: provider.clone(),
            visit: HierarchyProviderVisit::Observed,
            completion: completion.clone(),
            inventory_complete: Some(ordinary),
        };
        // CPython appends Generic's alias after all written operands. Its
        // __mro_entries__ omits Generic exactly when Protocol is present; the
        // later-alias branch cannot fire for this last operand. The selected
        // source also proves that no workspace typing module supplies the
        // alias constructor before admitting this bound.
        let written_targets = written
            .iter()
            .flat_map(|base| base.targets.iter().copied())
            .collect::<Vec<_>>();
        if let Some(appended) =
            source.implicit_appended_base(owner, &written_targets, cancellation)?
        {
            let factory_open = appended.factory_unmodified == Some(false);
            let complete = appended.factory_unmodified == Some(true)
                && ordinary
                && completion == ResolutionCompletion::Complete
                && appended.completion == ResolutionCompletion::Complete
                && appended.written_objects != ImplicitWrittenBaseObjects::Unproven
                && written.len() == inputs.written_base_count as usize
                && written.iter().all(|base| base.complete);
            let definite = appended.written_objects == ImplicitWrittenBaseObjects::Proven;
            let suppressed = complete
                && definite
                && appended
                    .suppressing_target
                    .is_some_and(|target| written.iter().any(|base| base.targets == [target]));
            let ordinal = inputs.written_base_count;
            let provider = HierarchyProviderKey::source(
                owner,
                owner,
                brokk_bifrost_core::analyzer::resolution_facts::ResolutionNamespace::Type,
                implicit_authority(inputs.authority.clone()),
                HierarchyProviderOperand::SupertypeEdge {
                    reference: owner,
                    ordinal,
                },
                owner,
                ordinal,
            );
            let completion = if complete {
                ResolutionCompletion::Complete
            } else {
                completion
                    .combine(&appended.completion)
                    .combine(&ResolutionCompletion::incomplete([
                        ResolutionIncompleteReason::UnsupportedSemantic(owner),
                    ]))
            };
            return Ok(Some(ImplicitBaseRead {
                guard,
                base: ((complete && !suppressed) || factory_open).then_some(ImplicitBaseFact {
                    context_completion: ResolutionCompletion::Complete,
                    binding: None,
                    rules: None,
                    kind: crate::resolution::ClassifiedSupertypeKind::ImplicitSuperclass,
                    target: if definite && !factory_open {
                        appended.target
                    } else {
                        None
                    },
                    definite: definite && !factory_open,
                    external: !factory_open,
                    ordinal,
                    provider,
                    occurrence: owner,
                }),
                observations: Box::new([HierarchyProviderObservation {
                    inventory_complete: Some(complete),
                    completion: completion.clone(),
                    ..observation
                }]),
                completion,
            }));
        }
        let base = if ordinary && inputs.written_base_count == 0 {
            inputs
                .root_object
                .filter(|root| root.identity != owner)
                .map(|root| {
                    let provider = HierarchyProviderKey::source(
                        owner,
                        owner,
                        brokk_bifrost_core::analyzer::resolution_facts::ResolutionNamespace::Type,
                        implicit_authority(root.authority),
                        HierarchyProviderOperand::SupertypeEdge {
                            reference: root.occurrence,
                            ordinal: 0,
                        },
                        root.occurrence,
                        0,
                    );
                    ImplicitBaseFact {
                        context_completion: ResolutionCompletion::Complete,
                        binding: None,
                        rules: None,
                        kind: crate::resolution::ClassifiedSupertypeKind::ImplicitSuperclass,
                        target: Some(root.identity),
                        definite: true,
                        external: true,
                        ordinal: 0,
                        occurrence: root.occurrence,
                        provider,
                    }
                })
        } else {
            None
        };
        Ok(Some(ImplicitBaseRead {
            guard,
            base,
            observations: Box::new([observation]),
            completion,
        }))
    }
}

#[derive(Debug)]
pub struct PythonC3;
pub static PYTHON_C3: PythonC3 = PythonC3;
impl HierarchyLinearizationPolicy for PythonC3 {
    fn identity(&self) -> HierarchyOrderPolicyId {
        HierarchyOrderPolicyId(0x5059_0001)
    }
    fn next(
        &self,
        frontier: &HierarchyOrderFrontier<'_>,
        budget: &mut HierarchyOrderBudget<'_>,
    ) -> Result<HierarchyOrderDecision> {
        let first = frontier
            .heads
            .first()
            .expect("shared driver supplies a merge frontier");
        // The shared frontier retains base-operand order, with the direct-base
        // sequence last. A legal head is absent from every remaining tail.
        for candidate in frontier.heads {
            let mut blocked = false;
            for sequence in frontier.heads {
                if !budget.step() {
                    return Ok(HierarchyOrderDecision::Incomplete {
                        completion: ResolutionCompletion::Complete,
                        provenance: candidate.provenance,
                    });
                }
                match frontier.tail_contains(sequence.sequence, candidate.owner, budget) {
                    HierarchyTailMembership::Present => {
                        blocked = true;
                        break;
                    }
                    // The shared cursor marks an unsearched suffix incomplete.
                    // Retain the C3 order of written classes for observations;
                    // no access exclusion uses an incomplete order.
                    HierarchyTailMembership::Unknown => {}
                    HierarchyTailMembership::Absent => {}
                }
            }
            if blocked {
                continue;
            }
            return Ok(HierarchyOrderDecision::Emit {
                owner: candidate.owner,
                advance: frontier
                    .heads
                    .iter()
                    .filter(|head| head.owner == candidate.owner)
                    .map(|head| head.sequence)
                    .collect(),
                provenance: candidate.provenance,
            });
        }
        Ok(HierarchyOrderDecision::Incomplete {
            completion: ResolutionCompletion::Complete,
            provenance: first.provenance,
        })
    }
}
