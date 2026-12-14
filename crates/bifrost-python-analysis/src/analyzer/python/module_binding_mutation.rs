use brokk_bifrost_core::analyzer::usages::resolution_session::ResolutionSession;
use brokk_bifrost_python::source_facts::PythonModuleMutationFacts;
#[cfg(test)]
use std::cell::Cell;
#[cfg(test)]
use std::sync::atomic::{AtomicUsize, Ordering};

#[cfg(test)]
thread_local! {
    pub(crate) static MUTATION_FACTS_TEST_LIMIT: Cell<Option<usize>> = const { Cell::new(None) };
}

brokk_bifrost_core::domain_memo_set! {
    /// Complete syntax facts live for one active query, or one provider when no
    /// outer query exists. Owners and selected reads are deliberately not cached.
    pub(crate) struct PythonModuleMutationRequestMemo {
        // Certifying: the caller holds the prepared tree whose exact bytes the
        // facts were collected from. Owners and selected reads are not cached.
        pub(crate) facts: brokk_bifrost_core::domain_memo::CertifyingRegion<
            [u8; 32],
            Option<PythonModuleMutationFacts>,
            brokk_bifrost_core::domain_memo::DigestAuthority,
        >,
        ; test_only { pub(crate) collections: AtomicUsize }
    }
}

type ModuleMutationFacts = brokk_bifrost_core::retention_budget::BudgetedValue<
    brokk_bifrost_core::domain_memo::Certified<
        Option<PythonModuleMutationFacts>,
        brokk_bifrost_core::domain_memo::DigestAuthority,
    >,
>;

impl PythonModuleMutationRequestMemo {
    pub(crate) fn facts(
        &self,
        prepared: &brokk_bifrost_core::analyzer::prepared_syntax::PreparedSyntaxTree,
        session: &ResolutionSession,
    ) -> Option<ModuleMutationFacts> {
        let limit = brokk_bifrost_python::source_facts::python_module_mutation_facts_step_limit(
            prepared.tree().root_node(),
        );
        #[cfg(test)]
        let limit = MUTATION_FACTS_TEST_LIMIT
            .with(|value| value.get())
            .unwrap_or(limit);
        self.facts_with_limit(prepared, session, limit)
    }

    pub(crate) fn facts_with_limit(
        &self,
        prepared: &brokk_bifrost_core::analyzer::prepared_syntax::PreparedSyntaxTree,
        session: &ResolutionSession,
        limit: usize,
    ) -> Option<ModuleMutationFacts> {
        use brokk_bifrost_core::domain_memo::CertificationProof;
        use brokk_bifrost_core::retention_budget::BudgetedValue;
        if !session.scope_step() {
            return None;
        }
        let proof = CertificationProof::from_witness(prepared);
        let key = prepared.source_sha256();
        let result = if let Some(cached) = self.facts.get(&key, &proof) {
            BudgetedValue::Retained(cached)
        } else {
            #[cfg(test)]
            self.collections.fetch_add(1, Ordering::Relaxed);
            let profiling = brokk_bifrost_core::profiling::counters_enabled();
            let cpu = profiling.then(brokk_bifrost_core::profiling::thread_cpu_time);
            let mut steps = 0usize;
            let mut exceeded = false;
            let collected = PythonModuleMutationFacts::collect_bounded(
                prepared.tree().root_node(),
                prepared.source(),
                || {
                    if !session.observe_cancellation() {
                        return false;
                    }
                    if steps == limit {
                        exceeded = true;
                        return false;
                    }
                    steps += 1;
                    true
                },
            );
            if let Some(cpu) = cpu {
                let elapsed = brokk_bifrost_core::profiling::thread_cpu_time().saturating_sub(cpu);
                brokk_bifrost_core::profile_count!("python.mutation_facts.collections", 1);
                brokk_bifrost_core::profile_count!(
                    "python.mutation_facts.cpu_ns",
                    elapsed.as_nanos().min(u64::MAX as u128) as u64
                );
            }
            if !session.observe_cancellation() {
                return None;
            }
            if collected.is_none() && !exceeded {
                return None;
            }
            // Like successful facts, concurrent misses and retention-refused
            // fills can recollect; concurrency and the owner budget bound them.
            self.facts.insert(key, collected, &proof)
        };
        if !session.observe_cancellation() {
            return None;
        }
        if result.is_none() {
            session.mark_unavailable("python_module_mutation_facts_file_budget");
            None
        } else {
            Some(result)
        }
    }
}

/// Proves the current module's binding of `name` is unmutated at `reference`.
/// This does not prove that the member itself, such as `builtins.len`, is unmodified.
pub(crate) fn module_binding_unmutated_in_prepared_bounded(
    memo: &PythonModuleMutationRequestMemo,
    prepared: &brokk_bifrost_core::analyzer::prepared_syntax::PreparedSyntaxTree,
    name: &str,
    reference: tree_sitter::Node<'_>,
    session: &ResolutionSession,
) -> Option<bool> {
    let facts = memo.facts(prepared, session)?;
    let answer = facts.as_ref()?.binding_unmutated_at_bounded(
        prepared.tree().root_node(),
        name,
        reference,
        || session.scope_step(),
    )?;
    session.scope_step().then_some(answer)
}
