//! In-memory Rust crate derivation over direct source and pinned-summary reads.
//!
//! The loader records the actual main inputs, the solver closes binding and
//! route worklists, and native products publish the resulting summaries.

pub(crate) mod arena;
pub(crate) mod authority;
pub(crate) mod binding_invariants;
pub(crate) mod digest_and_spool;
pub(crate) mod foreign;
pub(in crate::analyzer::store) mod gap_aggregation;
pub(crate) mod impls;
pub(crate) mod input;
mod interval_index;
pub(crate) mod loader;
pub(crate) mod local_authority;
pub(crate) mod macro_inputs;
pub(in crate::analyzer::store) mod native_products;
pub(crate) mod public_surface;
pub(crate) mod routes_and_imports;
pub(crate) mod stage1;
pub(crate) mod stage23;
pub(crate) mod state;
pub(crate) mod witness;

#[cfg(test)]
mod downstream_input_tests;

/// Start recording fail-closed invariant violations instead of panicking.
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn begin_invariant_counting_for_test() {
    binding_invariants::begin_invariant_counting();
}

/// Stop recording and report every invariant's violation count.
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn take_invariant_counts_for_test() -> Vec<(&'static str, u64)> {
    let counts = binding_invariants::take_invariant_counts();
    binding_invariants::BindingInvariant::ALL
        .iter()
        .zip(counts)
        .map(|(invariant, count)| (invariant.name(), count))
        .collect()
}

/// Number of attempts that needed an unfilled local declaration recipe.
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn missing_used_recipes_for_test() -> usize {
    local_authority::missing_used_recipes()
}

#[cfg(any(test, feature = "test-support"))]
static NATIVE_ATTEMPTS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// Number of production native worker attempts started by this process.
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn native_attempts_for_test() -> usize {
    NATIVE_ATTEMPTS.load(std::sync::atomic::Ordering::Relaxed)
}

#[cfg(any(test, feature = "test-support"))]
pub(in crate::analyzer::store) fn note_native_attempt_for_test() {
    NATIVE_ATTEMPTS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
}

#[cfg(any(test, feature = "test-support"))]
static NATIVE_BINDING_WORK: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Take the number of worklist target and lookup candidates actually visited.
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn take_native_binding_work_for_test() -> u64 {
    NATIVE_BINDING_WORK.swap(0, std::sync::atomic::Ordering::Relaxed)
}

#[cfg(any(test, feature = "test-support"))]
pub(in crate::analyzer::store) fn note_native_binding_work_for_test(count: usize) {
    NATIVE_BINDING_WORK.fetch_add(
        u64::try_from(count).unwrap_or(u64::MAX),
        std::sync::atomic::Ordering::Relaxed,
    );
}

/// Record the duration of the most recent in-memory solve for qualification.
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn record_solver_micros_for_test(micros: u64) {
    SOLVER_MICROS.store(micros, std::sync::atomic::Ordering::Relaxed);
}

/// Take the duration recorded by the most recent in-memory solve.
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn take_solver_micros_for_test() -> u64 {
    SOLVER_MICROS.swap(0, std::sync::atomic::Ordering::Relaxed)
}

#[cfg(any(test, feature = "test-support"))]
static SOLVER_MICROS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

fn check_cancellation(
    cancellation: &crate::CancellationToken,
    context: &'static str,
) -> crate::analyzer::store::Result<()> {
    if cancellation.is_cancelled() {
        Err(crate::analyzer::store::StoreError::cancelled(context))
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod cancellation_tests {
    use super::{
        arena::SolverArena, authority, impls, public_surface, routes_and_imports,
        state::SolverState,
    };
    use crate::analyzer::store::Result;
    use brokk_bifrost_core::retention_budget::RetentionBudget;
    use std::collections::{BTreeSet, HashSet};

    struct NoReads;
    impl public_surface::SurfaceRead for NoReads {
        fn selected(&mut self, _: impls::GroupKey, _: u32) -> Result<Option<Vec<u32>>> {
            unreachable!()
        }
        fn alias(&mut self, _: impls::GroupKey) -> Result<Option<bool>> {
            unreachable!()
        }
        fn globs(&mut self, _: u32, _: u32) -> Result<Option<Vec<(u32, u32)>>> {
            unreachable!()
        }
    }

    #[test]
    fn empty_downstream_worklists_observe_cancellation() {
        let cancellation = crate::CancellationToken::default();
        cancellation.cancel();
        let retention = RetentionBudget::for_test_capacity(1024 * 1024);
        let mut arena = SolverArena::new(&retention);
        let state = SolverState::default();
        let empty = BTreeSet::new();
        let empty_blocked = HashSet::new();
        let empty_containers = HashSet::new();
        let empty_admitted = HashSet::new();
        let mut route_budget = super::arena::ArenaBudget::new(&retention);
        assert!(
            authority::retain_unblocked_explicit_names(
                &state,
                &empty,
                &empty_blocked,
                &retention,
                &cancellation
            )
            .err()
            .unwrap()
            .is_cancelled()
        );
        assert!(
            routes_and_imports::close_named(
                &mut arena,
                &[],
                &empty_containers,
                &mut route_budget,
                &cancellation
            )
            .err()
            .unwrap()
            .is_cancelled()
        );
        assert!(
            routes_and_imports::project_routes(&arena, &state, &mut route_budget, &cancellation)
                .err()
                .unwrap()
                .is_cancelled()
        );
        let input = impls::ImplChaseInput {
            own: 0,
            admitted: &empty_admitted,
            bindings: &[],
            exports: &[],
            named: &[],
            globs: &[],
            members: &[],
            empty: 0,
        };
        assert!(
            impls::chase(
                &input,
                &cancellation,
                super::arena::ArenaBudget::new(&retention),
                |_, _| unreachable!()
            )
            .err()
            .unwrap()
            .is_cancelled()
        );
        let kinds = public_surface::SurfaceKinds {
            type_namespace: 0,
            self_name: 0,
            declaration: 0,
            reexport: 0,
            glob_reexport: 0,
        };
        assert!(
            public_surface::close_requests([], &[], kinds, &mut NoReads, &cancellation)
                .err()
                .unwrap()
                .is_cancelled()
        );
    }
}
