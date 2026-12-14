//! Worker-pool sizing for concurrent policy evaluation.
//!
//! Memory per worker is bounded at its sources, not by the worker count
//! (#7116): reads are recorded only on the ledgers of the request that made
//! them, and concurrent queries share one live copy of each file's structural
//! facts. The default width is still capped, for a measured reason: past eight
//! workers a cold scan got no faster and used more CPU, because the longest
//! single policy sets the floor (#7110). Measured on 2026-10-27 on a 32-vCPU
//! host: apache/cassandra took 3,637 s wall and 6,480 s CPU at width 8, and
//! 3,692 s wall and 7,335 s CPU at width 32; pallets/flask took 388 s and
//! 1,487 s at width 8, and 392 s and 1,550 s at width 32. Raise the cap when
//! longest-first dispatch (#7110) or parallelism inside a policy (#3710)
//! lowers that floor. `BIFROST_POLICY_PARALLELISM` overrides the width, and a
//! width of one selects the strictly serial evaluation path.

use std::sync::atomic::{AtomicUsize, Ordering};

use brokk_bifrost_analysis::analyzer::AnalyzerConfig;
use brokk_bifrost_core::POLICY_HOST_STACK_BYTES;

/// Environment variable that overrides the concurrent-policy worker count.
///
/// A positive integer wins. `0` or a non-integer is ignored and the default
/// applies, matching how `BIFROST_PARALLELISM` is read for the analyzer pools.
pub const POLICY_PARALLELISM_ENV: &str = "BIFROST_POLICY_PARALLELISM";

/// Widest default concurrent-policy worker pool; see the module documentation
/// for the measurement behind it.
pub const MAX_DEFAULT_POLICY_PARALLELISM: usize = 8;

#[cfg(test)]
thread_local! {
    static TEST_PARALLELISM: AtomicUsize = const { AtomicUsize::new(0) };
}
#[cfg(test)]
pub(crate) struct TestParallelismGuard;
#[cfg(test)]
impl Drop for TestParallelismGuard {
    fn drop(&mut self) {
        TEST_PARALLELISM.with(|width| width.store(0, Ordering::SeqCst));
    }
}
#[cfg(test)]
pub(crate) fn test_parallelism(width: usize) -> TestParallelismGuard {
    assert_eq!(
        TEST_PARALLELISM.with(|slot| slot.swap(width, Ordering::SeqCst)),
        0
    );
    TestParallelismGuard
}
/// Worker-pool width for concurrent policy evaluation.
///
/// [`POLICY_PARALLELISM_ENV`] wins when it holds a positive integer. Otherwise
/// the width is the analyzer pool width (`BIFROST_PARALLELISM`, otherwise the
/// number of available logical CPUs), at most
/// [`MAX_DEFAULT_POLICY_PARALLELISM`]. Either way it is at least one, so a
/// caller can treat it as a divisor.
pub fn policy_evaluation_parallelism() -> usize {
    #[cfg(test)]
    if let width @ 1.. = TEST_PARALLELISM.with(|width| width.load(Ordering::SeqCst)) {
        return width;
    }
    if let Ok(raw) = std::env::var(POLICY_PARALLELISM_ENV)
        && let Ok(value) = raw.trim().parse::<usize>()
        && value > 0
    {
        return value;
    }
    AnalyzerConfig::default()
        .parallelism()
        .min(MAX_DEFAULT_POLICY_PARALLELISM)
}

/// Run `work` over `items` on at most `parallelism` workers, returning one
/// result per item in input order.
///
/// The worker count bounds how many policies are in flight at once. `work` must
/// be callable from several threads at once, so every captured value is either
/// owned by the closure or a shared reference to something `Sync`. A panic in
/// any worker resumes in the caller rather than being swallowed. Once a worker
/// panics, the others claim no further items and end after the item they are
/// running, so the caller sees the failure without waiting for the queue to
/// drain (#15242).
pub(crate) fn map_bounded<T, R>(
    parallelism: usize,
    items: &[T],
    work: impl Fn(T) -> R + Sync,
) -> Vec<R>
where
    T: Copy + Sync,
    R: Send,
{
    let workers = parallelism.max(1).min(items.len());
    if workers <= 1 {
        return items.iter().copied().map(&work).collect();
    }
    let next = AtomicUsize::new(0);
    // Workers record reads for the caller's request, exactly as the serial
    // path does on the caller's own thread.
    let context = brokk_bifrost_analysis::analyzer::CarriedContext::current();
    let mut collected = std::thread::scope(|scope| {
        let mut handles = Vec::with_capacity(workers);
        for _ in 0..workers {
            let next = &next;
            let work = &work;
            let context = &context;
            handles.push(
                std::thread::Builder::new()
                    .stack_size(POLICY_HOST_STACK_BYTES)
                    .spawn_scoped(scope, move || {
                        context.run(|| {
                            let mut local = Vec::new();
                            loop {
                                let index = next.fetch_add(1, Ordering::Relaxed);
                                if index >= items.len() {
                                    break;
                                }
                                let _exhaust_queue_on_panic = ExhaustQueueOnPanic {
                                    next,
                                    len: items.len(),
                                };
                                local.push((index, work(items[index])));
                            }
                            local
                        })
                    })
                    .unwrap_or_else(|error| {
                        panic!("failed to spawn policy evaluation worker: {error}")
                    }),
            );
        }
        handles
            .into_iter()
            .flat_map(|handle| {
                handle
                    .join()
                    .unwrap_or_else(|payload| std::panic::resume_unwind(payload))
            })
            .collect::<Vec<_>>()
    });
    collected.sort_by_key(|(index, _)| *index);
    collected.into_iter().map(|(_, result)| result).collect()
}

#[cfg(test)]
mod host_stack_tests {
    use super::map_bounded;

    #[inline(never)]
    fn consume_stack(depth: usize) -> usize {
        let frame = [0_u8; 64 * 1024];
        let result = if depth == 0 {
            0
        } else {
            consume_stack(depth - 1)
        };
        std::hint::black_box(&frame);
        result + usize::from(frame[depth % frame.len()])
    }

    #[brokk_bifrost_test_macros::hardwon(
        "#20580: policy coordinator and RQL scheduler workers ran evaluation on default 2 MiB stacks below the #4573 host stack contract"
    )]
    #[test]
    fn policy_workers_have_the_host_evaluation_stack() {
        let policies = [0, 1];
        let values = map_bounded(2, &policies, |_| consume_stack(40));
        assert_eq!(values, [0; 2]);
    }
}

/// Dropped while `work` unwinds, this guard moves the claim counter to the end
/// of the queue so no sibling claims another item. It does nothing on a
/// normal return.
struct ExhaustQueueOnPanic<'a> {
    next: &'a AtomicUsize,
    len: usize,
}

impl Drop for ExhaustQueueOnPanic<'_> {
    fn drop(&mut self) {
        if std::thread::panicking() {
            self.next.store(self.len, Ordering::Relaxed);
        }
    }
}

#[cfg(test)]
mod tests {
    mod contract_tests;
    use super::*;

    #[test]
    fn the_override_parses_like_the_analyzer_parallelism_variable() {
        // One test mutates the process environment for the whole module so the
        // cases cannot race each other under a threaded test runner.
        let prior = std::env::var(POLICY_PARALLELISM_ENV).ok();
        // SAFETY: single-threaded test mutation of the process environment.
        unsafe { std::env::set_var(POLICY_PARALLELISM_ENV, "3") };
        assert_eq!(policy_evaluation_parallelism(), 3);

        // SAFETY: single-threaded test mutation of the process environment.
        unsafe { std::env::set_var(POLICY_PARALLELISM_ENV, "0") };
        assert!(policy_evaluation_parallelism() >= 1);

        // SAFETY: single-threaded test mutation of the process environment.
        unsafe { std::env::set_var(POLICY_PARALLELISM_ENV, "not-a-number") };
        assert!(policy_evaluation_parallelism() >= 1);

        match prior {
            Some(value) => unsafe { std::env::set_var(POLICY_PARALLELISM_ENV, value) },
            None => unsafe { std::env::remove_var(POLICY_PARALLELISM_ENV) },
        }
    }
}
