//! Request-local interface families from selected Go facts, never pair rows.
use super::go_world::GoBuildWorldSelection;
use super::*;
use crate::analyzer::resolution::{GoInterfaceSatisfaction, GoMethodSatisfaction};
use crate::analyzer::store::resolution_operation::ConcreteFactOperationBlueprintConstruction;
use crate::analyzer::store::selected_read::queries::go::{
    GoFamilyDeclaration, GoFamilyIdentity, GoFamilyProductionMounts, GoWorldAnchorPoint,
    MethodIdentityKey, MethodKey, ProductionMountsKey,
};
use crate::analyzer::store::selected_read::queries::go_world_reverse::{
    GoReverseWorldAnchors, GoReverseWorldInterfaces,
};
use brokk_bifrost_core::analyzer::usages::receiver_analysis::ReceiverAnalysisBudget;
use brokk_bifrost_resolution::operation::go::{GoReverseProofBudgetSnapshot, GoWorldKey};
use brokk_bifrost_resolution::resolution::fact_resolution::go_methods::GoMethodSatisfactionBoundedOutcome;
use brokk_bifrost_resolution::resolution::go_external_authority::{
    GoBuildWorld, GoDeclaringPackage,
};
use rusqlite::params;
use std::sync::Arc;

const DEFAULT_MAX_PROOF_ENUMERATION_STEPS: usize = 65_536;
const DEFAULT_MAX_OWNER_PROOF_ATTEMPTS: usize = 16_384;
const DEFAULT_MAX_RETAINED_PROOF_WEIGHT: usize = 262_144;

pub(super) struct GoReverseProofBudget {
    enumeration_steps: usize,
    max_enumeration_steps: usize,
    enumeration_exhausted: bool,
    owner_proof_attempts: usize,
    max_owner_proof_attempts: usize,
    owner_attempts_exhausted: bool,
    retained_weight: usize,
    /// Weight of live proofs that are not admitted yet.
    held_weight: usize,
    max_retained_weight: usize,
    weight_exhausted: bool,
}
impl GoReverseProofBudget {
    pub(super) fn new() -> Self {
        let default = (
            DEFAULT_MAX_PROOF_ENUMERATION_STEPS,
            DEFAULT_MAX_OWNER_PROOF_ATTEMPTS,
            DEFAULT_MAX_RETAINED_PROOF_WEIGHT,
        );
        #[cfg(any(test, feature = "test-support"))]
        let limits = PROOF_LIMITS.with(|v| v.get()).unwrap_or(default);
        #[cfg(not(any(test, feature = "test-support")))]
        let limits = default;
        Self {
            enumeration_steps: 0,
            max_enumeration_steps: limits.0,
            enumeration_exhausted: false,
            owner_proof_attempts: 0,
            max_owner_proof_attempts: limits.1,
            owner_attempts_exhausted: false,
            retained_weight: 0,
            held_weight: 0,
            max_retained_weight: limits.2,
            weight_exhausted: false,
        }
    }
    pub(super) fn snapshot(&self) -> GoReverseProofBudgetSnapshot {
        assert_eq!(self.held_weight, 0, "a phase ends without live proofs");
        GoReverseProofBudgetSnapshot {
            enumeration_steps: self.enumeration_steps,
            max_enumeration_steps: self.max_enumeration_steps,
            enumeration_exhausted: self.enumeration_exhausted,
            owner_proof_attempts: self.owner_proof_attempts,
            max_owner_proof_attempts: self.max_owner_proof_attempts,
            owner_attempts_exhausted: self.owner_attempts_exhausted,
            retained_weight: self.retained_weight,
            max_retained_weight: self.max_retained_weight,
            weight_exhausted: self.weight_exhausted,
        }
    }
    pub(super) fn from_snapshot(s: GoReverseProofBudgetSnapshot) -> Self {
        Self {
            enumeration_steps: s.enumeration_steps,
            max_enumeration_steps: s.max_enumeration_steps,
            enumeration_exhausted: s.enumeration_exhausted,
            owner_proof_attempts: s.owner_proof_attempts,
            max_owner_proof_attempts: s.max_owner_proof_attempts,
            owner_attempts_exhausted: s.owner_attempts_exhausted,
            retained_weight: s.retained_weight,
            held_weight: 0,
            max_retained_weight: s.max_retained_weight,
            weight_exhausted: s.weight_exhausted,
        }
    }
    pub(super) fn remaining_retained_weight(&self) -> usize {
        self.max_retained_weight
            .saturating_sub(self.retained_weight)
            .saturating_sub(self.held_weight)
    }
    /// Count proofs that stay live while others are admitted. The solver
    /// already bounded them by the remaining weight.
    fn hold_weight(&mut self, weight: usize) {
        self.held_weight = self.held_weight.saturating_add(weight);
    }
    fn release_weight(&mut self, weight: usize) {
        self.held_weight = self
            .held_weight
            .checked_sub(weight)
            .expect("only held weight is released");
    }
    pub(super) fn record_provisional_high_water(&mut self, staged_weight: usize) {
        #[cfg(any(test, feature = "test-support"))]
        REVERSE_BUDGET.with(|v| {
            if let Some((_, o)) = v.borrow_mut().as_mut() {
                o.high_water_proof_weight = o.high_water_proof_weight.max(
                    self.retained_weight
                        .saturating_add(self.held_weight)
                        .saturating_add(staged_weight),
                );
            }
        });
        #[cfg(not(any(test, feature = "test-support")))]
        let _ = staged_weight;
    }
    fn remaining_enumeration(&self) -> usize {
        self.max_enumeration_steps
            .saturating_sub(self.enumeration_steps)
    }
    pub(super) fn try_charge_enumeration(&mut self, count: usize) -> bool {
        if self.enumeration_exhausted {
            return false;
        }
        let Some(next) = self
            .enumeration_steps
            .checked_add(count)
            .filter(|n| *n <= self.max_enumeration_steps)
        else {
            self.enumeration_exhausted = true;
            return false;
        };
        self.enumeration_steps = next;
        #[cfg(any(test, feature = "test-support"))]
        REVERSE_BUDGET.with(|v| {
            if let Some((_, o)) = v.borrow_mut().as_mut() {
                o.proof_enumeration_steps = o.proof_enumeration_steps.saturating_add(count);
            }
        });
        true
    }
    pub(super) fn try_charge_owner_attempt(&mut self) -> bool {
        if self.owner_attempts_exhausted {
            return false;
        }
        let Some(next) = self
            .owner_proof_attempts
            .checked_add(1)
            .filter(|n| *n <= self.max_owner_proof_attempts)
        else {
            self.owner_attempts_exhausted = true;
            return false;
        };
        self.owner_proof_attempts = next;
        #[cfg(any(test, feature = "test-support"))]
        REVERSE_BUDGET.with(|v| {
            if let Some((_, o)) = v.borrow_mut().as_mut() {
                o.owner_proof_attempts = o.owner_proof_attempts.saturating_add(1);
            }
        });
        true
    }
    pub(super) fn try_charge_retained_weight(&mut self, weight: usize) -> bool {
        if self.weight_exhausted {
            return false;
        }
        let Some(next) = self
            .retained_weight
            .checked_add(weight)
            .filter(|n| *n <= self.max_retained_weight.saturating_sub(self.held_weight))
        else {
            self.weight_exhausted = true;
            return false;
        };
        self.retained_weight = next;
        #[cfg(any(test, feature = "test-support"))]
        REVERSE_BUDGET.with(|v| {
            if let Some((_, o)) = v.borrow_mut().as_mut() {
                o.high_water_proof_weight = o
                    .high_water_proof_weight
                    .max(next.saturating_add(self.held_weight));
            }
        });
        true
    }
    pub(super) fn enumeration_exhausted(&self) -> bool {
        self.enumeration_exhausted
    }
    pub(super) fn owner_attempts_exhausted(&self) -> bool {
        self.owner_attempts_exhausted
    }
    pub(super) fn weight_exhausted(&self) -> bool {
        self.weight_exhausted
    }
    fn exhaust_enumeration(&mut self) {
        self.enumeration_exhausted = true;
    }
    pub(super) fn exhaust_weight(&mut self) {
        self.weight_exhausted = true;
    }
    pub(super) fn is_exhausted(&self) -> bool {
        self.enumeration_exhausted() || self.owner_attempts_exhausted() || self.weight_exhausted()
    }
}
pub(super) fn go_family_interface_weight(
    name: &str,
    methods: &[SemanticId],
    witnesses: &[brokk_bifrost_resolution::resolution::answer_dto::GoMethodSelectionWitness],
) -> Option<usize> {
    1usize
        .checked_add(name.len())?
        .checked_add(methods.len())?
        .checked_add(witnesses.len())
}
pub(super) struct GoFamilyInterfaceAdmission {
    pub world: GoWorldKey,
    pub owner: SemanticId,
    pub name: String,
    pub package_id: i64,
    pub declares_target: bool,
    pub outcome: GoMethodSatisfaction,
}
pub(super) fn go_admit_family_interface(
    operation: &SelectedResolutionOperation<'_, '_>,
    budget: &mut GoReverseProofBudget,
    metadata: GoFamilyInterfaceAdmission,
    methods: &mut Option<Vec<SemanticId>>,
    witnesses: &mut Option<
        Vec<brokk_bifrost_resolution::resolution::answer_dto::GoMethodSelectionWitness>,
    >,
    is_last: bool,
    cancellation: &CancellationToken,
) -> Result<Option<GoFamilyInterface>> {
    #[cfg(any(test, feature = "test-support"))]
    go_reverse_proof_cancel_boundary(operation, GoReverseProofCancelTarget::RetainedWeight);
    if cancellation.is_cancelled() || operation.ready.inventory.selected_read_cancelled() {
        return Err(StoreError::cancelled("Go method family was cancelled"));
    }
    let Some(weight) = go_family_interface_weight(
        &metadata.name,
        methods.as_ref().expect("methods"),
        witnesses.as_ref().expect("witnesses"),
    ) else {
        budget.exhaust_weight();
        return Ok(None);
    };
    if !budget.try_charge_retained_weight(weight) {
        return Ok(None);
    }
    let methods = if is_last {
        methods.take().unwrap()
    } else {
        methods.as_ref().unwrap().clone()
    };
    let selection_witnesses = if is_last {
        witnesses.take().unwrap()
    } else {
        witnesses.as_ref().unwrap().clone()
    };
    Ok(Some(GoFamilyInterface {
        world: metadata.world,
        owner: metadata.owner,
        name: metadata.name,
        package_id: metadata.package_id,
        declares_target: metadata.declares_target,
        outcome: metadata.outcome,
        methods,
        selection_witnesses,
    }))
}

#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum GoReverseProofCancelTarget {
    Enumeration,
    OwnerAttempt,
    RetainedWeight,
}
#[cfg(any(test, feature = "test-support"))]
pub(super) fn go_reverse_proof_cancel_boundary(
    operation: &SelectedResolutionOperation<'_, '_>,
    target: GoReverseProofCancelTarget,
) {
    PROOF_CANCEL.with(|value| {
        if let Some((kind, left)) = value.get()
            && kind == target
        {
            if left <= 1 {
                value.set(None);
                operation
                    .ready
                    .inventory
                    .selected_read_cancellation()
                    .cancel();
            } else {
                value.set(Some((kind, left - 1)));
            }
        }
    });
}

const DEFAULT_MAX_RETAINED_WORLD_WEIGHT: usize = 262_144;
const DEFAULT_MAX_ATTEMPTED_WORLD_EXPANSIONS: usize = 4_096;
const DEFAULT_MAX_IMPLEMENTATION_PROOF_PAIRS: usize = 4_096;
pub(super) const DEFAULT_MAX_VISIBLE_FRONTIER_WORK: usize = 65_536;

#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Copy, Debug, Default)]
pub struct GoReverseBudgetObservation {
    pub high_water_weight: usize,
    pub attempted_worlds: usize,
    pub frontier_work: usize,
    pub impl_proof_pairs: usize,
    pub proof_enumeration_steps: usize,
    pub owner_proof_attempts: usize,
    pub high_water_proof_weight: usize,
    pub promotion_walks: usize,
    pub promotion_proofs: usize,
}

#[cfg(any(test, feature = "test-support"))]
type GoReverseBudgetState = Option<((usize, usize, usize), GoReverseBudgetObservation)>;

#[cfg(any(test, feature = "test-support"))]
thread_local! {
    static PROOF_LIMITS: std::cell::Cell<Option<(usize,usize,usize)>> = const { std::cell::Cell::new(None) };
    static PROOF_CANCEL: std::cell::Cell<Option<(GoReverseProofCancelTarget,usize)>> = const { std::cell::Cell::new(None) };
    static REVERSE_BUDGET: std::cell::RefCell<GoReverseBudgetState> = const { std::cell::RefCell::new(None) };
    static IMPL_PROOF_PAIR_LIMIT: std::cell::Cell<Option<usize>> = const { std::cell::Cell::new(None) };
    static FRONTIER_CANCEL_AFTER: std::cell::Cell<Option<usize>> = const { std::cell::Cell::new(None) };
}

#[cfg(any(test, feature = "test-support"))]
pub struct GoReverseBudgetProbe(
    GoReverseBudgetState,
    Option<usize>,
    Option<usize>,
    Option<(usize, usize, usize)>,
    Option<(GoReverseProofCancelTarget, usize)>,
);

#[cfg(any(test, feature = "test-support"))]
impl GoReverseBudgetProbe {
    pub fn new(weight: usize, attempts: usize, frontier: usize) -> Self {
        let previous = REVERSE_BUDGET.with(|state| {
            state.replace(Some((
                (weight, attempts, frontier),
                GoReverseBudgetObservation::default(),
            )))
        });
        let previous_cancel = FRONTIER_CANCEL_AFTER.with(|value| value.replace(None));
        let previous_pairs = IMPL_PROOF_PAIR_LIMIT.with(|value| value.replace(None));
        let limits = PROOF_LIMITS.with(|v| v.replace(None));
        let proof_cancel = PROOF_CANCEL.with(|v| v.replace(None));
        Self(
            previous,
            previous_cancel,
            previous_pairs,
            limits,
            proof_cancel,
        )
    }
    pub fn observation(&self) -> GoReverseBudgetObservation {
        REVERSE_BUDGET.with(|state| state.borrow().as_ref().map(|v| v.1).unwrap_or_default())
    }
    pub fn set_proof_limits(
        &self,
        enumeration: usize,
        owner_attempts: usize,
        retained_weight: usize,
    ) {
        PROOF_LIMITS.with(|v| v.set(Some((enumeration, owner_attempts, retained_weight))));
    }
    pub fn cancel_proof_after(&self, target: GoReverseProofCancelTarget, step: usize) {
        PROOF_CANCEL.with(|v| v.set(Some((target, step))));
    }
    pub fn set_impl_proof_pairs(&self, limit: usize) {
        IMPL_PROOF_PAIR_LIMIT.with(|value| value.set(Some(limit)));
    }
    pub fn cancel_frontier_after(&self, reads: usize) {
        FRONTIER_CANCEL_AFTER.with(|value| value.set(Some(reads)));
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Drop for GoReverseBudgetProbe {
    fn drop(&mut self) {
        FRONTIER_CANCEL_AFTER.with(|value| value.set(self.1));
        PROOF_LIMITS.with(|v| v.set(self.3));
        PROOF_CANCEL.with(|v| v.set(self.4));
        IMPL_PROOF_PAIR_LIMIT.with(|value| value.set(self.2));
        REVERSE_BUDGET.with(|state| {
            state.replace(self.0.take());
        });
    }
}

#[cfg(any(test, feature = "test-support"))]
pub(super) fn go_reverse_frontier_cancel_boundary(operation: &SelectedResolutionOperation<'_, '_>) {
    FRONTIER_CANCEL_AFTER.with(|value| {
        if let Some(left) = value.get() {
            if left <= 1 {
                value.set(None);
                operation
                    .ready
                    .inventory
                    .selected_read_cancellation()
                    .cancel();
            } else {
                value.set(Some(left - 1));
            }
        }
    });
}

pub(super) fn go_reverse_budget_limits() -> (usize, usize, usize) {
    #[cfg(any(test, feature = "test-support"))]
    if let Some(limits) = REVERSE_BUDGET.with(|state| state.borrow().as_ref().map(|v| v.0)) {
        return limits;
    }
    (
        DEFAULT_MAX_RETAINED_WORLD_WEIGHT,
        DEFAULT_MAX_ATTEMPTED_WORLD_EXPANSIONS,
        DEFAULT_MAX_VISIBLE_FRONTIER_WORK,
    )
}

pub(super) fn go_reverse_impl_proof_pair_limit() -> usize {
    #[cfg(any(test, feature = "test-support"))]
    if let Some(limit) = IMPL_PROOF_PAIR_LIMIT.with(|value| value.get()) {
        return limit;
    }
    DEFAULT_MAX_IMPLEMENTATION_PROOF_PAIRS
}

pub(super) fn go_reverse_record_impl_proof_pair() {
    #[cfg(any(test, feature = "test-support"))]
    REVERSE_BUDGET.with(|state| {
        if let Some((_, observation)) = state.borrow_mut().as_mut() {
            observation.impl_proof_pairs = observation.impl_proof_pairs.saturating_add(1);
        }
    });
}

fn go_reverse_record_promotion_walk() {
    #[cfg(any(test, feature = "test-support"))]
    REVERSE_BUDGET.with(|state| {
        if let Some((_, observation)) = state.borrow_mut().as_mut() {
            observation.promotion_walks = observation.promotion_walks.saturating_add(1);
        }
    });
}

fn go_reverse_record_promotion_proof() {
    #[cfg(any(test, feature = "test-support"))]
    REVERSE_BUDGET.with(|state| {
        if let Some((_, observation)) = state.borrow_mut().as_mut() {
            observation.promotion_proofs = observation.promotion_proofs.saturating_add(1);
        }
    });
}

pub(super) fn go_reverse_record_frontier(rows: usize) {
    #[cfg(any(test, feature = "test-support"))]
    REVERSE_BUDGET.with(|state| {
        if let Some((_, observation)) = state.borrow_mut().as_mut() {
            observation.frontier_work = observation.frontier_work.saturating_add(rows);
        }
    });
    #[cfg(not(any(test, feature = "test-support")))]
    let _ = rows;
}

#[derive(Clone)]
pub(super) enum GoBoundedWorldOutcome {
    Selected(Arc<GoBuildWorldSelection>),
    Unavailable,
    BudgetExhausted,
}

pub(super) struct GoBoundedReverseWorlds {
    pub(super) production: Arc<GoBuildWorldSelection>,
    entries: std::collections::BTreeMap<GoWorldKey, GoBoundedWorldOutcome>,
    by_anchor: std::collections::BTreeMap<String, Option<GoWorldKey>>,
    retained_weight: usize,
    attempted_expansions: usize,
    exhausted: bool,
    max_retained_weight: usize,
    max_attempted_expansions: usize,
}

impl GoBoundedReverseWorlds {
    pub(super) fn new(production: Arc<GoBuildWorldSelection>) -> Self {
        let (max_retained_weight, max_attempted_expansions, _) = go_reverse_budget_limits();
        Self {
            production,
            entries: Default::default(),
            by_anchor: Default::default(),
            retained_weight: 1,
            attempted_expansions: 0,
            exhausted: false,
            max_retained_weight,
            max_attempted_expansions,
        }
    }

    pub(super) fn world_for_anchor(&self, anchor: &str) -> Option<&Arc<GoBuildWorldSelection>> {
        let key = self.by_anchor.get(anchor).copied().flatten()?;
        match self.entries.get(&key)? {
            GoBoundedWorldOutcome::Selected(world) => Some(world),
            GoBoundedWorldOutcome::Unavailable | GoBoundedWorldOutcome::BudgetExhausted => None,
        }
    }

    pub(super) fn test_worlds(
        &self,
    ) -> impl Iterator<Item = (&String, Option<&Arc<GoBuildWorldSelection>>)> {
        self.by_anchor
            .keys()
            .map(|anchor| (anchor, self.world_for_anchor(anchor)))
    }

    pub(super) fn has_test_anchors(&self) -> bool {
        !self.by_anchor.is_empty()
    }

    fn charge_attempt(&mut self) -> bool {
        if self.exhausted || self.attempted_expansions >= self.max_attempted_expansions {
            self.exhausted = true;
            return false;
        }
        self.attempted_expansions += 1;
        #[cfg(any(test, feature = "test-support"))]
        REVERSE_BUDGET.with(|state| {
            if let Some((_, observation)) = state.borrow_mut().as_mut() {
                observation.attempted_worlds += 1;
            }
        });
        true
    }

    pub(super) fn select_world(
        &mut self,
        operation: &SelectedResolutionOperation<'_, '_>,
        key: GoWorldKey,
        cancellation: &CancellationToken,
    ) -> std::result::Result<GoBoundedWorldOutcome, super::go_world::GoReadError> {
        use super::go_world::GoReadError;
        if cancellation.is_cancelled() || operation.ready.inventory.selected_read_cancelled() {
            return Err(GoReadError::Cancelled);
        }
        if matches!(key.world, GoBuildWorld::Production) {
            return Ok(GoBoundedWorldOutcome::Selected(Arc::clone(
                &self.production,
            )));
        }
        if let Some(outcome) = self.entries.get(&key) {
            return Ok(outcome.clone());
        }
        if !self.charge_attempt() {
            self.entries
                .insert(key, GoBoundedWorldOutcome::BudgetExhausted);
            return Ok(GoBoundedWorldOutcome::BudgetExhausted);
        }
        let selection = operation.select_go_world(key.context_id, key.world, cancellation)?;
        if cancellation.is_cancelled() || operation.ready.inventory.selected_read_cancelled() {
            if let Some(world) = &selection {
                operation
                    .ready
                    .go_definition_contexts
                    .borrow_mut()
                    .worlds
                    .retain(|(_, cached)| !Arc::ptr_eq(cached, world));
            }
            return Err(GoReadError::Cancelled);
        }
        let outcome = match selection {
            None => GoBoundedWorldOutcome::Unavailable,
            Some(world) => {
                let weight = self.retained_weight.saturating_add(world.retained_weight());
                if weight > self.max_retained_weight {
                    self.exhausted = true;
                    // select_go_world also keeps an eight-entry memo. An
                    // oversized selection must not survive in that memo after
                    // this owner refuses to retain it.
                    operation
                        .ready
                        .go_definition_contexts
                        .borrow_mut()
                        .worlds
                        .retain(|(_, cached)| !Arc::ptr_eq(cached, &world));
                    GoBoundedWorldOutcome::BudgetExhausted
                } else {
                    self.retained_weight = weight;
                    #[cfg(any(test, feature = "test-support"))]
                    REVERSE_BUDGET.with(|state| {
                        if let Some((_, observation)) = state.borrow_mut().as_mut() {
                            observation.high_water_weight =
                                observation.high_water_weight.max(weight);
                        }
                    });
                    GoBoundedWorldOutcome::Selected(world)
                }
            }
        };
        self.entries.insert(key, outcome.clone());
        Ok(outcome)
    }

    pub(super) fn admit_test_anchor(
        &mut self,
        operation: &SelectedResolutionOperation<'_, '_>,
        context_id: i64,
        anchor: &str,
        cancellation: &CancellationToken,
    ) -> std::result::Result<GoBoundedWorldOutcome, super::go_world::GoReadError> {
        use super::go_world::GoReadError;
        if cancellation.is_cancelled() || operation.ready.inventory.selected_read_cancelled() {
            return Err(GoReadError::Cancelled);
        }
        if self.exhausted || self.attempted_expansions >= self.max_attempted_expansions {
            self.exhausted = true;
            return Ok(GoBoundedWorldOutcome::BudgetExhausted);
        }
        if let Some(key) = self.by_anchor.get(anchor).copied() {
            return match key {
                Some(key) => self.select_world(operation, key, cancellation),
                None => Ok(GoBoundedWorldOutcome::Unavailable),
            };
        }
        let rows = operation
            .ready
            .go_selection::<GoWorldAnchorPoint>(&(context_id, anchor.to_owned()), cancellation)?;
        if cancellation.is_cancelled() || operation.ready.inventory.selected_read_cancelled() {
            return Err(GoReadError::Cancelled);
        }
        let [(id, kind)] = rows.as_slice() else {
            let _ = self.charge_attempt();
            self.by_anchor.insert(anchor.to_owned(), None);
            return Ok(GoBoundedWorldOutcome::Unavailable);
        };
        if kind != "workspace" {
            let _ = self.charge_attempt();
            self.by_anchor.insert(anchor.to_owned(), None);
            return Ok(GoBoundedWorldOutcome::Unavailable);
        }
        let key = GoWorldKey {
            context_id,
            world: GoBuildWorld::Test {
                tested_ordinary_package_id: *id,
            },
        };
        let outcome = self.select_world(operation, key, cancellation)?;
        self.by_anchor.insert(anchor.to_owned(), Some(key));
        Ok(outcome)
    }
}

pub use brokk_bifrost_resolution::operation::go::GoFamilyInterface;

#[cfg(any(test, feature = "test-support"))]
pub use crate::analyzer::store::selected_read::queries::go_world_reverse::{
    go_reverse_world_interfaces_reads_for_test, reset_go_reverse_world_interfaces_reads_for_test,
};
pub use brokk_bifrost_resolution::operation::go::GoMethodFamily;
pub(super) type GoWorldInterfaceCensusRows =
    std::collections::BTreeMap<i64, Vec<(SemanticId, i64, String, bool)>>;
pub(super) type GoWorldInterfaceCensusCache =
    std::collections::HashMap<(i64, String), (GoWorldInterfaceCensusRows, bool)>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum GoTargetCallableKind {
    NonMethod,
    Method,
    Unknown,
}

pub(super) struct GoReverseWorldPlan {
    pub(super) worlds: GoBoundedReverseWorlds,
    pub(super) anchors_complete: bool,
    pub(super) include_tests: bool,
}

/// A planned family and whether its answer depends on which types embed the
/// target's receiver.
pub(super) struct GoPlannedMethodFamily {
    pub(super) family: GoMethodFamily,
    pub(super) used_embedding_closure: bool,
}

impl From<GoMethodFamily> for GoPlannedMethodFamily {
    fn from(family: GoMethodFamily) -> Self {
        Self {
            family,
            used_embedding_closure: false,
        }
    }
}

/// The evidence left after proving one method against interface owners.
pub(super) struct GoMethodOwnerProof {
    pub(super) family_incomplete: bool,
    pub(super) used_embedding_closure: bool,
}

impl GoMethodOwnerProof {
    fn direct(family_incomplete: bool) -> Self {
        Self {
            family_incomplete,
            used_embedding_closure: false,
        }
    }
}

/// One method and the build world its proofs run in.
struct GoMethodProofSubject<'a> {
    context_id: i64,
    semantic: SemanticId,
    lookup: SemanticId,
    world: &'a GoBuildWorldSelection,
}

/// Owners the declared receiver does not satisfy, with the best outcome of
/// any receiver so far.
#[derive(Default)]
struct GoResidualOwners {
    rows: std::collections::BTreeMap<SemanticId, GoInterfaceSatisfaction>,
    /// Owners whose method set closed in a file context of the direct proof.
    closable: std::collections::BTreeSet<SemanticId>,
}

impl GoResidualOwners {
    fn row_weight(row: &GoInterfaceSatisfaction) -> usize {
        1usize
            .saturating_add(row.methods.len())
            .saturating_add(row.selection_witnesses.len())
    }

    fn insert_direct(&mut self, row: GoInterfaceSatisfaction, budget: &mut GoReverseProofBudget) {
        if !row.interface_open {
            self.closable.insert(row.owner);
        }
        budget.hold_weight(Self::row_weight(&row));
        let previous = self.rows.insert(row.owner, row);
        assert!(previous.is_none(), "one interface mount proves an owner");
    }

    /// Combine the outcome of a different receiver type. Go dispatches to the
    /// method when any receiver satisfies the interface, so one receiver's
    /// failure never contradicts another's success.
    fn combine_receiver(
        &mut self,
        row: GoInterfaceSatisfaction,
        budget: &mut GoReverseProofBudget,
    ) {
        let current = self
            .rows
            .get_mut(&row.owner)
            .expect("a promoting type is checked against residual owners");
        let stronger = match (&current.outcome, &row.outcome) {
            (GoMethodSatisfaction::Satisfies, _) => false,
            (_, GoMethodSatisfaction::Satisfies) => true,
            (GoMethodSatisfaction::DoesNotSatisfy, GoMethodSatisfaction::Inconclusive(_)) => true,
            _ => false,
        };
        if stronger {
            budget.release_weight(Self::row_weight(current));
            budget.hold_weight(Self::row_weight(&row));
            *current = row;
        }
    }
}

enum GoPromotingTypeProof {
    Rows {
        rows: std::collections::BTreeMap<SemanticId, GoInterfaceSatisfaction>,
        incomplete: bool,
    },
    WeightExhausted,
}

fn go_family_read_error(error: super::go_world::GoReadError) -> StoreError {
    match error {
        super::go_world::GoReadError::Cancelled => {
            StoreError::cancelled("Go method family was cancelled")
        }
        super::go_world::GoReadError::Store(error) => error,
    }
}

fn merge_family_contexts(
    outcomes: Vec<GoInterfaceSatisfaction>,
    unavailable_owners: std::collections::BTreeSet<SemanticId>,
) -> (
    std::collections::BTreeMap<SemanticId, GoInterfaceSatisfaction>,
    bool,
) {
    let mut family_incomplete = false;
    // Prefer a closed proof over an inconclusive attempt in another file
    // context. Conflicting closed outcomes leave the family open.
    let mut merged = std::collections::BTreeMap::new();
    for row in outcomes {
        match merged.entry(row.owner) {
            std::collections::btree_map::Entry::Vacant(entry) => {
                entry.insert(row);
            }
            std::collections::btree_map::Entry::Occupied(mut entry) => {
                let previous = &entry.get().outcome;
                match (previous, &row.outcome) {
                    (
                        GoMethodSatisfaction::Inconclusive(_),
                        GoMethodSatisfaction::Satisfies | GoMethodSatisfaction::DoesNotSatisfy,
                    ) => {
                        entry.insert(row);
                    }
                    (GoMethodSatisfaction::Satisfies, GoMethodSatisfaction::DoesNotSatisfy)
                    | (GoMethodSatisfaction::DoesNotSatisfy, GoMethodSatisfaction::Satisfies) => {
                        family_incomplete = true;
                        entry.get_mut().outcome = GoMethodSatisfaction::Inconclusive(
                            "conflicting interface satisfaction outcomes across file contexts",
                        );
                    }
                    (GoMethodSatisfaction::Satisfies, GoMethodSatisfaction::Satisfies) => {
                        let existing = entry.get_mut();
                        existing.methods.extend(row.methods);
                        existing.selection_witnesses.extend(row.selection_witnesses);
                    }
                    _ => {}
                }
            }
        }
    }
    for row in merged.values_mut() {
        let mut methods = HashSet::default();
        let old_methods = row.methods.len();
        row.methods.retain(|method| methods.insert(*method));
        let mut witnesses = HashSet::default();
        let old_witnesses = row.selection_witnesses.len();
        row.selection_witnesses.retain(|w| witnesses.insert(*w));
        if row.methods.len() < old_methods {
            row.methods.shrink_to_fit();
        }
        if row.selection_witnesses.len() < old_witnesses {
            row.selection_witnesses.shrink_to_fit();
        }
    }
    family_incomplete |= unavailable_owners.into_iter().any(|owner| {
        !merged.get(&owner).is_some_and(|row| {
            matches!(
                row.outcome,
                GoMethodSatisfaction::Satisfies | GoMethodSatisfaction::DoesNotSatisfy
            )
        })
    });
    (merged, family_incomplete)
}

impl SelectedResolutionOperation<'_, '_> {
    pub(super) fn go_target_callable_kind(
        &self,
        target: &CodeUnit,
        semantic: SemanticId,
        cancellation: &CancellationToken,
    ) -> Result<GoTargetCallableKind> {
        if !target.is_function() {
            return Ok(GoTargetCallableKind::NonMethod);
        }
        let (Some(mount), Some(key)) = (semantic.ordinal(), semantic.local_key()) else {
            return Ok(GoTargetCallableKind::Unknown);
        };
        let rows = self
            .ready
            .go_selection::<GoFamilyDeclaration>(&MethodKey { mount, key }, cancellation)
            .map_err(go_family_read_error)?;
        Ok(match rows.as_slice() {
            [(_, false)] => GoTargetCallableKind::NonMethod,
            [(_, true)] => GoTargetCallableKind::Method,
            _ => GoTargetCallableKind::Unknown,
        })
    }

    pub(super) fn go_reverse_world_plan(
        &self,
        context_id: i64,
        include_tests: bool,
        cancellation: &CancellationToken,
    ) -> Result<GoReverseWorldPlan> {
        let production = self
            .select_go_world(context_id, GoBuildWorld::Production, cancellation)
            .map_err(go_family_read_error)?
            .ok_or_else(|| StoreError::new("Go production world unavailable"))?;
        let mut world_owner = GoBoundedReverseWorlds::new(Arc::clone(&production));
        let mut anchors_complete = true;
        if include_tests {
            let anchors = self
                .ready
                .go_selection::<GoReverseWorldAnchors>(&context_id, cancellation)
                .map_err(go_family_read_error)?;
            if anchors.len() > 65_536 {
                anchors_complete = false;
            } else {
                let anchors: std::collections::BTreeSet<_> = anchors.into_iter().collect();
                for path in anchors {
                    let selected = match world_owner
                        .admit_test_anchor(self, context_id, &path, cancellation)
                        .map_err(go_family_read_error)?
                    {
                        GoBoundedWorldOutcome::Selected(world) => Some(world),
                        GoBoundedWorldOutcome::Unavailable => None,
                        GoBoundedWorldOutcome::BudgetExhausted => {
                            anchors_complete = false;
                            break;
                        }
                    };
                    if let Some(world) = &selected {
                        let members_complete = self
                            .go_world_workspace_members_complete(world, cancellation)
                            .map_err(go_family_read_error)?;
                        anchors_complete &= world.complete && members_complete;
                    } else {
                        anchors_complete = false;
                    }
                }
            }
        }
        Ok(GoReverseWorldPlan {
            worlds: world_owner,
            anchors_complete,
            include_tests,
        })
    }

    pub(crate) fn go_method_identity(
        &self,
        context_id: i64,
        method: SemanticId,
        cancellation: &CancellationToken,
    ) -> Result<Option<(String, i64)>> {
        let Some(mount) = method.ordinal() else {
            return Ok(None);
        };
        let Some(key) = method.local_key() else {
            return Ok(None);
        };
        let identities = self
            .ready
            .go_selection::<GoFamilyIdentity>(
                &MethodIdentityKey {
                    method: MethodKey { mount, key },
                    context: context_id,
                },
                cancellation,
            )
            .map_err(go_family_read_error)?;
        Ok(match identities.as_slice() {
            [(name, package, true)] => Some((name.clone(), *package)),
            _ => None,
        })
    }

    pub(crate) fn go_method_declaration_name(
        &self,
        semantic: SemanticId,
        cancellation: &CancellationToken,
    ) -> Result<Option<String>> {
        let (Some(mount), Some(key)) = (semantic.ordinal(), semantic.local_key()) else {
            return Ok(None);
        };
        let rows = self
            .ready
            .go_selection::<GoFamilyDeclaration>(&MethodKey { mount, key }, cancellation)
            .map_err(go_family_read_error)?;
        Ok(match rows.as_slice() {
            [(name, true)] => Some(name.clone()),
            _ => None,
        })
    }

    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn go_method_family_for_test(
        &self,
        context_id: i64,
        target: &CodeUnit,
        semantic: SemanticId,
        include_tests: bool,
        cancellation: &CancellationToken,
    ) -> Result<GoMethodFamily> {
        self.go_method_family(context_id, target, semantic, include_tests, cancellation)
    }

    pub(crate) fn go_method_family(
        &self,
        context_id: i64,
        target: &CodeUnit,
        semantic: SemanticId,
        include_tests: bool,
        cancellation: &CancellationToken,
    ) -> Result<GoMethodFamily> {
        self.go_method_family_with_census(
            context_id,
            target,
            semantic,
            include_tests,
            &mut GoWorldInterfaceCensusCache::default(),
            cancellation,
        )
    }

    pub(super) fn go_method_family_with_census(
        &self,
        context_id: i64,
        target: &CodeUnit,
        semantic: SemanticId,
        include_tests: bool,
        census: &mut GoWorldInterfaceCensusCache,
        cancellation: &CancellationToken,
    ) -> Result<GoMethodFamily> {
        let effective = self.go_effective_cancellation(cancellation);
        let cancellation = &effective;
        if cancellation.is_cancelled() {
            return Err(StoreError::cancelled("Go method family was cancelled"));
        }
        match self.go_target_callable_kind(target, semantic, cancellation)? {
            GoTargetCallableKind::NonMethod => return Ok(GoMethodFamily::default()),
            GoTargetCallableKind::Unknown => {
                return Ok(GoMethodFamily {
                    family_incomplete: true,
                    include_tests,
                    interfaces: Vec::new(),
                });
            }
            GoTargetCallableKind::Method => {}
        }
        let plan = self.go_reverse_world_plan(context_id, include_tests, cancellation)?;
        Ok(self
            .go_method_family_with_plan(
                context_id,
                target,
                semantic,
                &plan,
                census,
                &mut GoReverseProofBudget::new(),
                cancellation,
            )?
            .family)
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "world planning shares census, budget, and cancellation"
    )]
    pub(super) fn go_method_family_with_plan(
        &self,
        context_id: i64,
        target: &CodeUnit,
        semantic: SemanticId,
        plan: &GoReverseWorldPlan,
        census: &mut GoWorldInterfaceCensusCache,
        budget: &mut GoReverseProofBudget,
        cancellation: &CancellationToken,
    ) -> Result<GoPlannedMethodFamily> {
        let include_tests = plan.include_tests;
        let mut worlds = vec![plan.worlds.production.clone()];
        let mut tests = plan
            .worlds
            .test_worlds()
            .filter_map(|(_, world)| world)
            .cloned()
            .collect::<Vec<_>>();
        tests.sort_unstable_by_key(|world| world.world);
        worlds.extend(tests);
        let incomplete = !plan.anchors_complete;
        let mut family = GoMethodFamily {
            family_incomplete: incomplete,
            include_tests,
            interfaces: Vec::new(),
        };
        let mut used_embedding_closure = false;
        for world in worlds {
            if cancellation.is_cancelled() || self.ready.inventory.selected_read_cancelled() {
                return Err(StoreError::cancelled("Go method family was cancelled"));
            }
            if budget.is_exhausted() {
                family.family_incomplete = true;
                break;
            }
            let proof = self.go_method_family_world(
                context_id,
                target,
                semantic,
                include_tests,
                world,
                census,
                budget,
                cancellation,
            )?;
            used_embedding_closure |= proof.used_embedding_closure;
            family.family_incomplete |= proof.family.family_incomplete;
            family.interfaces.extend(proof.family.interfaces);
        }
        Ok(GoPlannedMethodFamily {
            family,
            used_embedding_closure,
        })
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "world proofs share owner obligations and a request budget"
    )]
    pub(super) fn go_prove_method_against_owners_in_world(
        &self,
        context_id: i64,
        target: &CodeUnit,
        semantic: SemanticId,
        world: &Arc<GoBuildWorldSelection>,
        owners: &[SemanticId],
        budget: &mut GoReverseProofBudget,
        cancellation: &CancellationToken,
        mut accept: impl FnMut(GoInterfaceSatisfaction, &mut GoReverseProofBudget) -> Result<bool>,
    ) -> Result<GoMethodOwnerProof> {
        self.check_go_family_cancellation(cancellation)?;
        if owners.is_empty() {
            return Ok(GoMethodOwnerProof::direct(false));
        }
        if budget.owner_attempts_exhausted() || budget.weight_exhausted() {
            return Ok(GoMethodOwnerProof::direct(true));
        }
        let _world_guard = self.enter_go_world(Arc::clone(world));
        let mut family_incomplete = false;
        let Some(mount) = semantic.ordinal() else {
            return Ok(GoMethodOwnerProof::direct(true));
        };
        let placement = match self.ready.go_world_mount(world, mount, cancellation) {
            Ok((GoDeclaringPackage::Selected(_), Some(placement))) => placement,
            Ok((GoDeclaringPackage::Excluded, _)) => return Ok(GoMethodOwnerProof::direct(false)),
            Ok(_) => return Ok(GoMethodOwnerProof::direct(true)),
            Err(error) => return Err(go_family_read_error(error)),
        };
        let mut interface_files = std::collections::BTreeMap::<u32, Vec<SemanticId>>::new();
        for owner in owners {
            let mount = owner.ordinal().expect("selected interface has a mount");
            interface_files.entry(mount).or_default().push(*owner);
        }
        let subject = GoMethodProofSubject {
            context_id,
            semantic,
            lookup: crate::analyzer::resolution::ResolutionLookupSemanticRecipe::new(
                Language::Go,
                ResolutionNamespace::Callable,
                target.identifier(),
            )
            .semantic(&self.ready.shared_names()),
            world,
        };
        // Either the interface's own imports or the receiver's imports can
        // provide the endpoint closure. Each positive still requires a
        // complete satisfaction proof in this exact world.
        let receiver_path = crate::path_utils::rel_path_string(target.source());
        let mut residual = GoResidualOwners::default();
        let mut declares_contract = false;
        'mounts: for (mount, mut owners) in interface_files {
            owners.sort_unstable();
            owners.dedup();
            let owners = self.go_admit_owner_attempts(owners, budget, cancellation)?;
            if owners.is_empty() {
                break 'mounts;
            }
            let mut outcomes = Vec::new();
            let mut unavailable_owners = std::collections::BTreeSet::new();
            let Some((path, source_role)) = self.go_family_file(world, mount, cancellation)? else {
                family_incomplete = true;
                continue;
            };
            let contexts = [
                (path.as_str(), source_role.as_str()),
                (receiver_path.as_str(), placement.source_role.as_str()),
            ];
            let mut staged_weight = 0usize;
            for (index, (path, source_role)) in contexts.into_iter().enumerate() {
                self.check_go_family_cancellation(cancellation)?;
                if index == 1 && contexts[0] == contexts[1] {
                    continue;
                }
                let remaining_scratch = budget
                    .remaining_retained_weight()
                    .saturating_sub(staged_weight);
                match self.with_go_family_forward(
                    context_id,
                    path,
                    source_role,
                    cancellation,
                    |operation| {
                        operation.go_method_satisfaction_bounded(
                            semantic,
                            subject.lookup,
                            &owners,
                            remaining_scratch,
                            |method| self.go_family_method_identity(&subject, method, cancellation),
                        )
                    },
                )? {
                    Some(GoMethodSatisfactionBoundedOutcome::Ready {
                        rows,
                        payload_weight,
                    }) => {
                        staged_weight = staged_weight.saturating_add(payload_weight);
                        budget.record_provisional_high_water(staged_weight);
                        outcomes.extend(rows);
                    }
                    Some(GoMethodSatisfactionBoundedOutcome::BudgetExhausted) => {
                        self.go_exhaust_family_weight(budget, cancellation)?;
                        break 'mounts;
                    }
                    None => unavailable_owners.extend(owners.iter().copied()),
                }
            }
            let (merged, merge_incomplete) = merge_family_contexts(outcomes, unavailable_owners);
            family_incomplete |= merge_incomplete;
            let (satisfied, unsatisfied): (Vec<_>, Vec<_>) = merged
                .into_values()
                .partition(|row| row.outcome == GoMethodSatisfaction::Satisfies);
            for row in unsatisfied {
                // A type that embeds the receiver promotes the method with its
                // declared signature, but can supply other methods.
                if row.outcome != GoMethodSatisfaction::DoesNotSatisfy || !row.target_rejected {
                    residual.insert_direct(row, budget);
                }
            }
            for row in satisfied {
                self.check_go_family_cancellation(cancellation)?;
                declares_contract |= row.methods.contains(&semantic);
                if !accept(row, budget)? {
                    family_incomplete = true;
                    break 'mounts;
                }
            }
            if budget.owner_attempts_exhausted() || budget.weight_exhausted() {
                break 'mounts;
            }
        }
        // No type promotes an interface's own method into an implementation.
        let used_embedding_closure = !residual.rows.is_empty() && !declares_contract;
        if used_embedding_closure && !budget.is_exhausted() {
            family_incomplete |= self.go_prove_promoted_method(
                &subject,
                (&receiver_path, &placement.source_role),
                &mut residual,
                budget,
                cancellation,
            )?;
        }
        let mut admitted = true;
        for row in residual.rows.into_values() {
            self.check_go_family_cancellation(cancellation)?;
            budget.release_weight(GoResidualOwners::row_weight(&row));
            if admitted && row.outcome != GoMethodSatisfaction::DoesNotSatisfy {
                admitted = accept(row, budget)?;
            }
        }
        family_incomplete |= !admitted;
        Ok(GoMethodOwnerProof {
            family_incomplete: family_incomplete || budget.is_exhausted(),
            used_embedding_closure,
        })
    }

    /// Prove the residual owners against the types that promote the method,
    /// in one walk of the world. The answer is true when an owner without a
    /// satisfying receiver could still have one that the walk did not decide.
    fn go_prove_promoted_method(
        &self,
        subject: &GoMethodProofSubject<'_>,
        (receiver_path, receiver_role): (&str, &str),
        residual: &mut GoResidualOwners,
        budget: &mut GoReverseProofBudget,
        cancellation: &CancellationToken,
    ) -> Result<bool> {
        use crate::analyzer::resolution::{GoMemberDeclarationKind, ResolutionTypeRef};
        use std::ops::ControlFlow;
        let Some(declared) = self.with_go_family_forward(
            subject.context_id,
            receiver_path,
            receiver_role,
            cancellation,
            |operation| operation.go_method_receiver_candidates(subject.semantic),
        )?
        else {
            return Ok(true);
        };
        let [first, ..] = declared.receivers.as_slice() else {
            return Ok(true);
        };
        let receiver = first.identity();
        if !declared.complete
            || declared
                .receivers
                .iter()
                .any(|other| other.identity() != receiver)
        {
            return Ok(true);
        }
        go_reverse_record_promotion_walk();
        // The remaining enumeration allowance is the only limit of this walk,
        // so no other session axis can stop it first.
        let session = ResolutionSession::bounded_with_total_work(
            ReceiverAnalysisBudget {
                max_summary_expansions: usize::MAX,
                max_resolution_rounds: usize::MAX,
                max_hierarchy_order_work: usize::MAX,
                ..ReceiverAnalysisBudget::default()
            },
            budget.remaining_enumeration(),
            Some(cancellation),
        );
        let mut unproved = residual
            .rows
            .keys()
            .copied()
            .collect::<std::collections::BTreeSet<_>>();
        let mut undecided = false;
        let walk_open = self.go_visit_promoting_types(
            subject.context_id,
            receiver,
            cancellation,
            &session,
            |candidate, kind| {
                #[cfg(any(test, feature = "test-support"))]
                go_reverse_proof_cancel_boundary(self, GoReverseProofCancelTarget::Enumeration);
                self.check_go_family_cancellation(cancellation)?;
                match kind {
                    // An interface value selects its contract, not the method.
                    Some(GoMemberDeclarationKind::Interface { .. }) => {
                        return Ok(ControlFlow::Continue(()));
                    }
                    Some(_) => {}
                    None => {
                        undecided = true;
                        return Ok(ControlFlow::Continue(()));
                    }
                }
                let receivers = super::go_hierarchy::go_candidate_receiver_forms(kind, &[0, 1])
                    .into_iter()
                    .map(|form| ResolutionTypeRef::new(candidate, form))
                    .collect::<Vec<_>>();
                let owners = self.go_admit_owner_attempts(
                    unproved.iter().copied().collect(),
                    budget,
                    cancellation,
                )?;
                if owners.is_empty() {
                    return Ok(ControlFlow::Break(()));
                }
                match self.go_prove_promoting_type(
                    subject,
                    &receivers,
                    owners,
                    residual,
                    budget,
                    cancellation,
                )? {
                    GoPromotingTypeProof::Rows { rows, incomplete } => {
                        undecided |= incomplete;
                        for row in rows.into_values() {
                            if row.outcome == GoMethodSatisfaction::Satisfies {
                                unproved.remove(&row.owner);
                            }
                            residual.combine_receiver(row, budget);
                        }
                    }
                    GoPromotingTypeProof::WeightExhausted => {
                        self.go_exhaust_family_weight(budget, cancellation)?;
                    }
                }
                Ok(if unproved.is_empty() || budget.is_exhausted() {
                    ControlFlow::Break(())
                } else {
                    ControlFlow::Continue(())
                })
            },
        )?;
        let stopped = matches!(
            session.current_stop(),
            Some(brokk_bifrost_core::analyzer::usages::resolution_session::BoundedResolution::Exceeded { .. })
        );
        let steps = session.finish(()).work().charged_total();
        if !budget.try_charge_enumeration(steps) || stopped {
            budget.exhaust_enumeration();
        }
        // An unread candidate cannot change an owner that already has a
        // satisfying receiver.
        Ok(!unproved.is_empty() && (walk_open || undecided))
    }

    /// Prove one promoting type against its remaining owners. Its own file
    /// decides; an interface that does not close there is retried in the
    /// interface's file when the direct proof closed it.
    fn go_prove_promoting_type(
        &self,
        subject: &GoMethodProofSubject<'_>,
        receivers: &[crate::analyzer::resolution::ResolutionTypeRef],
        owners: Vec<SemanticId>,
        residual: &GoResidualOwners,
        budget: &mut GoReverseProofBudget,
        cancellation: &CancellationToken,
    ) -> Result<GoPromotingTypeProof> {
        let candidate_mount = receivers
            .first()
            .and_then(|receiver| receiver.identity().ordinal())
            .expect("a promoting type has a selected mount");
        let mut contexts = std::collections::VecDeque::from([(candidate_mount, owners)]);
        let mut outcomes = Vec::new();
        let mut unavailable_owners = std::collections::BTreeSet::new();
        let mut staged_weight = 0usize;
        while let Some((mount, owners)) = contexts.pop_front() {
            self.check_go_family_cancellation(cancellation)?;
            go_reverse_record_promotion_proof();
            let remaining_scratch = budget
                .remaining_retained_weight()
                .saturating_sub(staged_weight);
            let proof = match self.go_family_file(subject.world, mount, cancellation)? {
                Some((path, source_role)) => self.with_go_family_forward(
                    subject.context_id,
                    &path,
                    &source_role,
                    cancellation,
                    |operation| {
                        operation.go_method_satisfaction_for_receivers_bounded(
                            subject.semantic,
                            subject.lookup,
                            receivers,
                            &owners,
                            remaining_scratch,
                            |method| self.go_family_method_identity(subject, method, cancellation),
                        )
                    },
                )?,
                None => None,
            };
            let undecided = match proof {
                Some(GoMethodSatisfactionBoundedOutcome::Ready {
                    rows,
                    payload_weight,
                }) => {
                    staged_weight = staged_weight.saturating_add(payload_weight);
                    budget.record_provisional_high_water(staged_weight);
                    let undecided = rows
                        .iter()
                        .filter(|row| {
                            row.interface_open
                                && matches!(row.outcome, GoMethodSatisfaction::Inconclusive(_))
                        })
                        .map(|row| row.owner)
                        .collect::<Vec<_>>();
                    outcomes.extend(rows);
                    undecided
                }
                Some(GoMethodSatisfactionBoundedOutcome::BudgetExhausted) => {
                    return Ok(GoPromotingTypeProof::WeightExhausted);
                }
                None => {
                    unavailable_owners.extend(owners.iter().copied());
                    owners
                }
            };
            if mount != candidate_mount {
                continue;
            }
            let mut retries = std::collections::BTreeMap::<u32, Vec<SemanticId>>::new();
            for owner in undecided {
                let mount = owner.ordinal().expect("selected interface has a mount");
                if mount != candidate_mount && residual.closable.contains(&owner) {
                    retries.entry(mount).or_default().push(owner);
                }
            }
            contexts.extend(retries);
        }
        let (rows, incomplete) = merge_family_contexts(outcomes, unavailable_owners);
        Ok(GoPromotingTypeProof::Rows { rows, incomplete })
    }

    fn check_go_family_cancellation(&self, cancellation: &CancellationToken) -> Result<()> {
        if cancellation.is_cancelled() || self.ready.inventory.selected_read_cancelled() {
            return Err(StoreError::cancelled("Go method family was cancelled"));
        }
        Ok(())
    }

    /// The owners whose proof attempt the request budget admits, in order.
    fn go_admit_owner_attempts(
        &self,
        owners: Vec<SemanticId>,
        budget: &mut GoReverseProofBudget,
        cancellation: &CancellationToken,
    ) -> Result<Vec<SemanticId>> {
        let mut admitted = Vec::with_capacity(owners.len());
        for owner in owners {
            #[cfg(any(test, feature = "test-support"))]
            go_reverse_proof_cancel_boundary(self, GoReverseProofCancelTarget::OwnerAttempt);
            self.check_go_family_cancellation(cancellation)?;
            if !budget.try_charge_owner_attempt() {
                break;
            }
            admitted.push(owner);
        }
        Ok(admitted)
    }

    fn go_exhaust_family_weight(
        &self,
        budget: &mut GoReverseProofBudget,
        cancellation: &CancellationToken,
    ) -> Result<()> {
        #[cfg(any(test, feature = "test-support"))]
        go_reverse_proof_cancel_boundary(self, GoReverseProofCancelTarget::RetainedWeight);
        self.check_go_family_cancellation(cancellation)?;
        budget.exhaust_weight();
        Ok(())
    }

    /// The path and source role of one file selected by `world`.
    fn go_family_file(
        &self,
        world: &GoBuildWorldSelection,
        mount: u32,
        cancellation: &CancellationToken,
    ) -> Result<Option<(String, String)>> {
        let placement = match self
            .ready
            .go_world_mount(world, mount, cancellation)
            .map_err(go_family_read_error)?
        {
            (GoDeclaringPackage::Selected(_), Some(placement)) => placement,
            _ => return Ok(None),
        };
        let record = self
            .ready
            .inventory
            .mount_record_by_ordinal(SelectedResolutionMountOrdinal::new(mount))?;
        Ok(Some((
            record.persisted_relative_path().to_owned(),
            placement.source_role,
        )))
    }

    fn go_family_method_identity(
        &self,
        subject: &GoMethodProofSubject<'_>,
        method: SemanticId,
        cancellation: &CancellationToken,
    ) -> Result<Option<(String, i64)>> {
        if matches!(subject.world.world, GoBuildWorld::Production) {
            return self.go_method_identity(subject.context_id, method, cancellation);
        }
        let Some(mount) = method.ordinal() else {
            return Ok(None);
        };
        match self
            .ready
            .go_world_mount(subject.world, mount, cancellation)
            .map_err(go_family_read_error)?
        {
            (GoDeclaringPackage::Selected(package), Some(_)) => Ok(self
                .go_method_declaration_name(method, cancellation)?
                .map(|name| (name, package))),
            _ => Ok(None),
        }
    }

    /// Run one forward operation in a selected file's own context, or `None`
    /// when that context cannot be prepared.
    fn with_go_family_forward<T>(
        &self,
        context_id: i64,
        path: &str,
        source_role: &str,
        cancellation: &CancellationToken,
        run: impl FnOnce(&mut crate::analyzer::resolution::FactResolutionOperation<'_>) -> Result<T>,
    ) -> Result<Option<T>> {
        let prepared = match self.go_file_import_context_with_role(
            context_id,
            path,
            source_role,
            cancellation,
        )? {
            GoPreparedImportContextOutcome::Ready(context) => *context,
            GoPreparedImportContextOutcome::Cancelled => {
                return Err(StoreError::cancelled("Go method family was cancelled"));
            }
            GoPreparedImportContextOutcome::Unavailable => return Ok(None),
        };
        self.check_go_family_cancellation(cancellation)?;
        let context = match self.prepare_context(
            prepared.context,
            cancellation,
            &SelectedResolutionContextMetrics,
        )? {
            SelectedResolutionContextValidationOutcome::Ready(context) => context,
            SelectedResolutionContextValidationOutcome::Cancelled => {
                return Err(StoreError::cancelled("Go method family was cancelled"));
            }
        };
        self.check_go_family_cancellation(cancellation)?;
        let blueprint = match self.ready.collect_blueprint(context, cancellation)? {
            ConcreteFactOperationBlueprintConstruction::Ready(blueprint) => blueprint,
            ConcreteFactOperationBlueprintConstruction::Cancelled { .. } => {
                return Err(StoreError::cancelled("Go method family was cancelled"));
            }
        };
        self.check_go_family_cancellation(cancellation)?;
        if matches!(
            self.ready.register_context(&blueprint, cancellation)?,
            ContextRegistrationOutcome::Cancelled
        ) {
            return Err(StoreError::cancelled("Go method family was cancelled"));
        }
        self.check_go_family_cancellation(cancellation)?;
        let lexical = self.ready.lexical_source();
        let typed = self.ready.typed_source();
        let result = self.with_go_forward_operation_effective(
            GoForwardOperationContext {
                blueprint: &blueprint,
                demand: prepared.demand,
                caller_path: path,
                lexical: &SeamProfiled::observing(&lexical),
                typed: &SeamProfiled::observing(&typed),
                cancellation,
                session: &ResolutionSession::unbounded(),
            },
            run,
        )?;
        self.check_go_family_cancellation(cancellation)?;
        match result {
            std::ops::ControlFlow::Continue(value) => Ok(Some(value)),
            std::ops::ControlFlow::Break(super::go_demand::GoForwardStop::Cancelled(_)) => {
                Err(StoreError::cancelled("Go method family was cancelled"))
            }
            std::ops::ControlFlow::Break(super::go_demand::GoForwardStop::Unavailable) => Ok(None),
        }
    }

    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: unmigrated production answer read"
    )]
    #[expect(
        clippy::too_many_arguments,
        reason = "world proofs share the request-local census and cancellation"
    )]
    fn go_method_family_world(
        &self,
        context_id: i64,
        target: &CodeUnit,
        semantic: SemanticId,
        include_tests: bool,
        world: Arc<GoBuildWorldSelection>,
        census: &mut GoWorldInterfaceCensusCache,
        budget: &mut GoReverseProofBudget,
        cancellation: &CancellationToken,
    ) -> Result<GoPlannedMethodFamily> {
        let Some(mount) = semantic.ordinal() else {
            return Ok(GoMethodFamily {
                family_incomplete: true,
                include_tests,
                interfaces: Vec::new(),
            }
            .into());
        };
        let placement = match self.ready.go_world_mount(&world, mount, cancellation) {
            Ok((GoDeclaringPackage::Selected(_), Some(placement))) => placement,
            Ok((GoDeclaringPackage::Excluded, _)) => {
                return Ok(GoMethodFamily {
                    include_tests,
                    ..Default::default()
                }
                .into());
            }
            Ok(_) => {
                return Ok(GoMethodFamily {
                    family_incomplete: true,
                    include_tests,
                    interfaces: Vec::new(),
                }
                .into());
            }
            Err(super::go_world::GoReadError::Cancelled) => {
                return Err(StoreError::cancelled("Go method family was cancelled"));
            }
            Err(super::go_world::GoReadError::Store(error)) => return Err(error),
        };
        let identity = if matches!(world.world, GoBuildWorld::Production) {
            self.go_method_identity(context_id, semantic, cancellation)?
        } else {
            self.go_method_declaration_name(semantic, cancellation)?
                .map(|name| (name, placement.package_id))
        };
        let mut family_incomplete = identity.is_none();
        if family_incomplete {
            return Ok(GoMethodFamily {
                family_incomplete,
                include_tests,
                interfaces: Vec::new(),
            }
            .into());
        }
        let _world_guard = self.enter_go_world(Arc::clone(&world));
        let connection = self.ready.inventory.connection();
        // Follow only transparent one-child wrappers: union terms cannot
        // promote methods. Each embedding is probed by its indexed owner.
        // Keep mounts ahead of package and declaration probes.
        let mut interfaces = if matches!(world.world, GoBuildWorld::Production) {
            let mut statement = connection.prepare_cached(&GO_INTERVAL_GO_METHOD_FAMILY_1_SQL)?;
            let rows = statement.query_map(params![context_id, target.identifier()], |row| {
                Ok((
                    SemanticId::local(row.get(0)?, row.get::<_, u32>(1)?),
                    row.get::<_, i64>(2)?,
                    format!(
                        "{}.{}.{}",
                        row.get::<_, String>(3)?,
                        row.get::<_, String>(4)?,
                        target.identifier()
                    ),
                    row.get::<_, bool>(5)?,
                ))
            })?;
            let mut selected = Vec::new();
            for row in rows {
                #[cfg(any(test, feature = "test-support"))]
                go_reverse_proof_cancel_boundary(self, GoReverseProofCancelTarget::Enumeration);
                if cancellation.is_cancelled() || self.ready.inventory.selected_read_cancelled() {
                    return Err(StoreError::cancelled("Go method family was cancelled"));
                }
                if !budget.try_charge_enumeration(1) {
                    return Ok(GoMethodFamily {
                        family_incomplete: true,
                        include_tests,
                        interfaces: Vec::new(),
                    }
                    .into());
                }
                selected.push(row?);
            }
            selected
        } else {
            if cancellation.is_cancelled() || self.ready.inventory.selected_read_cancelled() {
                return Err(StoreError::cancelled("Go method family was cancelled"));
            }
            let key = (context_id, target.identifier().to_owned());
            if !census.contains_key(&key) {
                let rows = self
                    .ready
                    .go_selection::<GoReverseWorldInterfaces>(&key, cancellation)
                    .map_err(go_family_read_error)?;
                let capped = rows.len() > 65_536;
                let mut mapped = GoWorldInterfaceCensusRows::new();
                if !capped {
                    for (mount, key, package, path, name, declares) in rows {
                        if cancellation.is_cancelled()
                            || self.ready.inventory.selected_read_cancelled()
                        {
                            return Err(StoreError::cancelled("Go method family was cancelled"));
                        }
                        mapped.entry(package).or_default().push((
                            SemanticId::local(mount, key),
                            package,
                            format!("{path}.{name}.{}", target.identifier()),
                            declares,
                        ));
                    }
                }
                for bucket in mapped.values_mut() {
                    if cancellation.is_cancelled() || self.ready.inventory.selected_read_cancelled()
                    {
                        return Err(StoreError::cancelled("Go method family was cancelled"));
                    }
                    bucket.sort_unstable_by_key(|row| (row.0, row.1));
                    bucket.dedup_by_key(|row| (row.0, row.1));
                }
                if cancellation.is_cancelled() || self.ready.inventory.selected_read_cancelled() {
                    return Err(StoreError::cancelled("Go method family was cancelled"));
                }
                census.insert(key.clone(), (mapped, capped));
            }
            let (rows, capped) = census.get(&key).expect("census was inserted");
            family_incomplete |= *capped;
            let mut selected = Vec::new();
            if cancellation.is_cancelled() || self.ready.inventory.selected_read_cancelled() {
                return Err(StoreError::cancelled("Go method family was cancelled"));
            }
            let scan_world = world.package_members.len() <= rows.len();
            let packages: Box<dyn Iterator<Item = &i64> + '_> = if rows.is_empty() {
                Box::new(std::iter::empty())
            } else if scan_world {
                Box::new(world.package_members.keys())
            } else {
                Box::new(rows.keys())
            };
            'packages: for package in packages {
                #[cfg(any(test, feature = "test-support"))]
                go_reverse_proof_cancel_boundary(self, GoReverseProofCancelTarget::Enumeration);
                if cancellation.is_cancelled() || self.ready.inventory.selected_read_cancelled() {
                    return Err(StoreError::cancelled("Go method family was cancelled"));
                }
                if !budget.try_charge_enumeration(1) {
                    family_incomplete = true;
                    break;
                }
                if !scan_world && !world.package_members.contains_key(package) {
                    continue;
                }
                if let Some(interfaces) = rows.get(package) {
                    for interface in interfaces {
                        #[cfg(any(test, feature = "test-support"))]
                        go_reverse_proof_cancel_boundary(
                            self,
                            GoReverseProofCancelTarget::Enumeration,
                        );
                        if cancellation.is_cancelled()
                            || self.ready.inventory.selected_read_cancelled()
                        {
                            return Err(StoreError::cancelled("Go method family was cancelled"));
                        }
                        if !budget.try_charge_enumeration(1) {
                            family_incomplete = true;
                            break 'packages;
                        }
                        let mount = interface.0.ordinal().expect("interface mount");
                        if world
                            .placement(mount)
                            .is_some_and(|placement| placement.package_id == *package)
                        {
                            if world.package_complete(*package) {
                                selected.push(interface.clone());
                            } else {
                                family_incomplete = true;
                            }
                        }
                    }
                }
            }
            selected
        };
        if interfaces.is_empty() {
            return Ok(GoMethodFamily {
                family_incomplete,
                include_tests,
                interfaces: Vec::new(),
            }
            .into());
        }
        if matches!(world.world, GoBuildWorld::Production) {
            let mut mounts: Vec<u32> = interfaces
                .iter()
                .filter_map(|interface| interface.0.ordinal())
                .collect();
            mounts.sort_unstable();
            mounts.dedup();
            let production_mounts = self
                .ready
                .go_selection::<GoFamilyProductionMounts>(
                    &ProductionMountsKey {
                        context: context_id,
                        mounts,
                    },
                    cancellation,
                )
                .map_err(go_family_read_error)?
                .into_iter()
                .collect::<std::collections::HashSet<_>>();
            interfaces.retain(|interface| {
                interface
                    .0
                    .ordinal()
                    .is_some_and(|ordinal| production_mounts.contains(&ordinal))
            });
        }
        interfaces.sort_unstable_by_key(|row| (row.0, row.1));
        interfaces.dedup_by_key(|row| (row.0, row.1));
        if interfaces.is_empty() {
            return Ok(GoMethodFamily {
                family_incomplete,
                include_tests,
                interfaces: Vec::new(),
            }
            .into());
        }
        let mut metadata = HashMap::<SemanticId, Vec<(i64, String, bool)>>::default();
        for (owner, package, name, declares) in interfaces {
            metadata
                .entry(owner)
                .or_default()
                .push((package, name, declares));
        }
        let mut owners: Vec<_> = metadata.keys().copied().collect();
        owners.sort_unstable();
        let mut checked = Vec::new();
        let proof = self.go_prove_method_against_owners_in_world(
            context_id,
            target,
            semantic,
            &world,
            &owners,
            budget,
            cancellation,
            |row, budget| {
                let Some(entries) = metadata.remove(&row.owner) else {
                    return Ok(true);
                };
                let GoInterfaceSatisfaction {
                    owner,
                    methods,
                    outcome,
                    selection_witnesses,
                    ..
                } = row;
                let mut methods = Some(methods);
                let mut witnesses = Some(selection_witnesses);
                let count = entries.len();
                for (index, (package_id, name, declares_target)) in entries.into_iter().enumerate()
                {
                    let metadata = GoFamilyInterfaceAdmission {
                        world: GoWorldKey {
                            context_id,
                            world: world.world,
                        },
                        owner,
                        name,
                        package_id,
                        declares_target,
                        outcome: outcome.clone(),
                    };
                    let Some(projected) = go_admit_family_interface(
                        self,
                        budget,
                        metadata,
                        &mut methods,
                        &mut witnesses,
                        index + 1 == count,
                        cancellation,
                    )?
                    else {
                        return Ok(false);
                    };
                    checked.push(projected);
                }
                Ok(true)
            },
        )?;
        family_incomplete |= proof.family_incomplete;
        let interfaces = checked;
        Ok(GoPlannedMethodFamily {
            family: GoMethodFamily {
                interfaces,
                family_incomplete,
                include_tests,
            },
            used_embedding_closure: proof.used_embedding_closure,
        })
    }
}

pub(crate) static GO_INTERVAL_GO_METHOD_FAMILY_1_SQL: std::sync::LazyLock<String> =
    std::sync::LazyLock::new(|| {
        format!(
            r#"SELECT DISTINCT mount.mount_ordinal,definition.semantic_key,package.package_id,
                    package.tool_import_path,declaration.name,
                    EXISTS (SELECT 1 FROM main.source_go_callables AS method INDEXED BY source_go_callables_by_owner
                     WHERE method.blob_id=declaration.blob_id AND method.owner_type_id=declaration.type_id AND method.name=?2)
             FROM temp.selected_resolution_mounts AS mount
             CROSS JOIN ({}) AS file ON file.file_version_id=coalesce(mount.file_version_id,
               (SELECT placement.file_version_id FROM temp.selected_go_transient_placements AS placement
                WHERE placement.mount_ordinal=mount.mount_ordinal)) AND file.source_role<>'ignored'
             CROSS JOIN main.go_package_instances AS package ON package.package_id=file.package_id
              AND package.context_id=?1 AND package.for_test='' AND package.provider_kind='workspace'
             CROSS JOIN main.source_go_type_declarations AS declaration ON declaration.blob_id=mount.blob_id
             CROSS JOIN main.source_go_types AS ty ON ty.blob_id=declaration.blob_id
              AND ty.type_id=declaration.type_id AND ty.kind=13
             CROSS JOIN main.source_native_declaration_bridges AS bridge ON bridge.blob_id=declaration.blob_id
              AND bridge.declaration_id=declaration.declaration_id
             CROSS JOIN main.resolution_semantic_sites AS definition ON definition.blob_id=bridge.blob_id
              AND definition.source_site=bridge.source_site AND definition.semantic_role='definition'
             WHERE mount.semantic_language='go'
               AND (EXISTS (SELECT 1 FROM main.source_go_callables AS method INDEXED BY source_go_callables_by_owner
                    WHERE method.blob_id=declaration.blob_id AND method.owner_type_id=declaration.type_id AND method.name=?2)
                 OR EXISTS (
                    WITH RECURSIVE route(type_id) AS (
                      SELECT embedding.type_id FROM main.source_go_embeddings AS embedding INDEXED BY source_go_embeddings_by_owner
                       WHERE embedding.blob_id=declaration.blob_id AND embedding.owner_type_id=declaration.type_id
                      UNION
                      SELECT child.child_id FROM route
                       CROSS JOIN main.source_go_types AS wrapper ON wrapper.blob_id=declaration.blob_id AND wrapper.type_id=route.type_id AND wrapper.kind IN (8,9,10)
                       CROSS JOIN main.source_go_type_children AS child ON child.blob_id=wrapper.blob_id AND child.type_id=wrapper.type_id AND child.ordinal=0
                       WHERE NOT EXISTS (SELECT 1 FROM main.source_go_type_children AS sibling WHERE sibling.blob_id=wrapper.blob_id AND sibling.type_id=wrapper.type_id AND sibling.ordinal=1)
                    )
                    SELECT 1 FROM route CROSS JOIN main.source_go_types AS embedded
                      ON embedded.blob_id=declaration.blob_id AND embedded.type_id=route.type_id
                     WHERE embedded.kind IN (0,7,13)))"#,
            super::go_context::GO_SELECTED_SOURCE_FILE_BY_VERSION.as_str()
        )
    });

#[cfg(test)]
mod multiworld_merge_tests {
    use super::*;
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21396: unavailable and contradictory file contexts must not conceal proof status"
    )]
    fn unavailable_closed_and_conflicting_outcomes_are_distinct() {
        let owner = SemanticId::local(1, 1);
        let row = |outcome| GoInterfaceSatisfaction {
            owner,
            methods: vec![],
            outcome,
            candidate_receivers: vec![],
            selection_witnesses: vec![],
            target_rejected: false,
            interface_open: false,
        };
        let unavailable = std::collections::BTreeSet::from([owner]);
        let (closed, incomplete) = merge_family_contexts(
            vec![row(GoMethodSatisfaction::Satisfies)],
            unavailable.clone(),
        );
        assert!(!incomplete && matches!(closed[&owner].outcome, GoMethodSatisfaction::Satisfies));
        let (conflict, incomplete) = merge_family_contexts(
            vec![
                row(GoMethodSatisfaction::Satisfies),
                row(GoMethodSatisfaction::DoesNotSatisfy),
            ],
            unavailable,
        );
        assert!(
            incomplete
                && matches!(
                    conflict[&owner].outcome,
                    GoMethodSatisfaction::Inconclusive(
                        "conflicting interface satisfaction outcomes across file contexts"
                    )
                )
        );
    }
}
