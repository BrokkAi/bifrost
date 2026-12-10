//! The `CppAnalyzer` half of C++ type-hierarchy resolution.
//!
//! Every decision -- the include-closure class-table walk, the namespace search
//! order, base-specifier normalization and the alias canonicalization loop --
//! moved to [`brokk_bifrost_cpp::hierarchy`]. What stays is the
//! `TypeHierarchyProvider` impl, its budgeted per-file caches, the
//! memoized descendant index and the `test-support` build counter.

use crate::analyzer::cpp::*;

use brokk_bifrost_core::analyzer::capabilities::{DescendantIndexScope, HierarchyAnswer};

use brokk_bifrost_core::analyzer::capabilities::build_direct_descendant_index;

use brokk_bifrost_core::cancellation::CancellationToken;
use brokk_bifrost_cpp::hierarchy::{build_cpp_visible_type_units, cpp_resolve_direct_ancestors};

/// The predicate an uncancellable caller passes down. Dependency reads can
/// still be incomplete even though this predicate never stops the walk.
const ALWAYS: &dyn Fn() -> bool = &|| true;

fn budgeted_unit_read(
    analyzer: &CppAnalyzer,
    units: Vec<CodeUnit>,
    reads: Vec<ReadKey>,
    channels: ReadChannels,
    incompleteness: Box<[brokk_bifrost_analysis::analyzer::i_analyzer::QueryReadIncomplete]>,
) -> BudgetedFileRead<Vec<CodeUnit>> {
    use brokk_bifrost_core::allocation_size::allocation_size;
    let bytes = allocation_size(
        std::mem::size_of::<brokk_bifrost_core::retention_budget::Accounted<Vec<CodeUnit>>>()
            + 2 * std::mem::size_of::<usize>(),
    )
    .saturating_add(allocation_size(
        units
            .capacity()
            .saturating_mul(std::mem::size_of::<CodeUnit>()),
    ))
    .saturating_add(units.iter().fold(0usize, |bytes, unit| {
        bytes.saturating_add(unit.allocated_bytes())
    }));
    BudgetedFileRead {
        value: Arc::new(
            brokk_bifrost_core::retention_budget::Accounted::charged_with_bytes(
                analyzer.retention_budget(),
                units,
                bytes,
            ),
        ),
        reads: reads.into(),
        channels,
        incompleteness,
    }
}

fn cached_unit_read<K>(
    analyzer: &CppAnalyzer,
    cache: &brokk_bifrost_analysis::analyzer::common::BudgetedKeyedCache<
        K,
        BudgetedFileRead<Vec<CodeUnit>>,
    >,
    key: &K,
    read: impl FnOnce() -> Vec<CodeUnit>,
) -> Arc<brokk_bifrost_core::retention_budget::Accounted<Vec<CodeUnit>>>
where
    K: Clone + Eq + std::hash::Hash + Send + Sync + 'static,
{
    use brokk_bifrost_core::retention_budget::SelfCharged;
    if let Some(hit) = cache.get(key) {
        return hit.replay(analyzer);
    }
    let filled =
        brokk_bifrost_analysis::analyzer::common::replayable_query_cache_fill(analyzer, || {
            let scope = AnalyzerQueryScope::capturing_read_incompleteness(analyzer);
            let (value, reads) = capture_query_reads(analyzer, read);
            budgeted_unit_read(
                analyzer,
                value,
                reads.keys(),
                reads.channels(),
                scope.captured_read_incompleteness().into_boxed_slice(),
            )
        });
    match filled {
        Ok(entry) => {
            if entry.value.allocation_charge().is_charged() {
                cache.insert(key.clone(), entry).replay(analyzer)
            } else {
                entry.replay(analyzer)
            }
        }
        Err(entry) => {
            if let Some(reason) = entry
                .incompleteness
                .iter()
                .find(|reason| reason.is_execution_dependent())
            {
                analyzer.record_query_incomplete(reason.clone());
                Arc::new(
                    brokk_bifrost_core::retention_budget::Accounted::charged_with_bytes(
                        analyzer.retention_budget(),
                        Vec::new(),
                        128,
                    ),
                )
            } else {
                entry.replay(analyzer)
            }
        }
    }
}

impl CppAnalyzer {
    #[cfg(feature = "test-support")]
    #[doc(hidden)]
    pub fn with_descendant_memo_for_test<T>(
        &self,
        read: impl FnOnce(&brokk_bifrost_analysis::analyzer::common::ReplayableDescendantMemo) -> T,
    ) -> T {
        self.direct_descendant_index.read(
            &memo_attribution(self),
            |memo| read(memo),
            |_| AuthorityInputs::SourceOf(&[Language::Cpp]),
        )
    }

    pub(crate) fn visible_type_units(
        &self,
        file: &ProjectFile,
    ) -> Arc<brokk_bifrost_core::retention_budget::Accounted<Vec<CodeUnit>>> {
        cached_unit_read(self, &self.visible_type_units_by_file, file, || {
            #[cfg(any(test, feature = "test-support"))]
            self.record_visible_type_units_build_for_test();
            let scope = AnalyzerQueryScope::new(self);
            build_cpp_visible_type_units(self, scope.token(), file, ALWAYS).unwrap_or_else(|| {
                assert!(
                    scope.read_completion().is_err(),
                    "an unstopped visible-type walk must report an incomplete dependency"
                );
                Vec::new()
            })
        })
    }

    /// [`Self::visible_type_units`] under a caller's deadline.
    ///
    /// A stopped walk is not memoized. A truncated class table is
    /// indistinguishable from a file that genuinely sees fewer types, so every
    /// base specifier resolved against it afterwards would silently lose its
    /// ancestor -- the failure the complete-or-nothing rule exists to prevent.
    ///
    /// This path deliberately does not single-flight. moka's `try_get_with` hands the leader's failure to every
    /// waiter, so one request whose budget had expired would report a stopped
    /// walk to an unrelated request that still had time. A race costs one
    /// duplicate include-closure walk; the misreport would cost a correct
    /// answer. `None` means this walk stopped, either at `keep_going` or at an
    /// incomplete dependency read retained by the request's completion ledger.
    pub(crate) fn visible_type_units_while(
        &self,
        file: &ProjectFile,
        keep_going: &dyn Fn() -> bool,
    ) -> Option<Arc<brokk_bifrost_core::retention_budget::Accounted<Vec<CodeUnit>>>> {
        if let Some(cached) = self.visible_type_units_by_file.get(file) {
            cached.replay(self);
            return cached
                .incompleteness
                .is_empty()
                .then(|| Arc::clone(&cached.value));
        }
        let fill =
            brokk_bifrost_analysis::analyzer::common::replayable_query_cache_fill(self, || {
                #[cfg(any(test, feature = "test-support"))]
                self.record_visible_type_units_build_for_test();
                let scope = AnalyzerQueryScope::capturing_read_incompleteness(self);
                let (built, reads) = capture_query_reads(self, || {
                    build_cpp_visible_type_units(self, scope.token(), file, keep_going)
                });
                let built = built
                    .or_else(|| (!scope.captured_read_incompleteness().is_empty()).then(Vec::new));
                built.map(|built| {
                    budgeted_unit_read(
                        self,
                        built,
                        reads.keys(),
                        reads.channels(),
                        scope.captured_read_incompleteness().into_boxed_slice(),
                    )
                })
            });
        let entry = match fill {
            Ok(Some(entry)) => entry,
            _ => return None,
        };
        let complete = entry.incompleteness.is_empty();
        let value = entry.replay(self);
        use brokk_bifrost_core::retention_budget::SelfCharged;
        if entry.value.allocation_charge().is_charged() {
            self.visible_type_units_by_file.insert(file.clone(), entry);
        }
        complete.then_some(value)
    }

    /// [`TypeHierarchyProvider::get_direct_ancestors`] under a deadline, sharing
    /// the same memo: a resolution that completes is worth keeping whether or
    /// not the caller that paid for it was on a clock.
    fn direct_ancestors_while(
        &self,
        code_unit: &CodeUnit,
        keep_going: &dyn Fn() -> bool,
    ) -> Option<Vec<CodeUnit>> {
        if let Some(cached) = self.direct_ancestors.get(code_unit) {
            cached.replay(self);
            return cached
                .incompleteness
                .is_empty()
                .then(|| (**cached.value).clone());
        }
        let fill =
            brokk_bifrost_analysis::analyzer::common::replayable_query_cache_fill(self, || {
                let scope = AnalyzerQueryScope::capturing_read_incompleteness(self);
                let (resolved, reads) = capture_query_reads(self, || {
                    cpp_resolve_direct_ancestors(self, scope.token(), code_unit, keep_going)
                });
                let resolved = resolved
                    .or_else(|| (!scope.captured_read_incompleteness().is_empty()).then(Vec::new));
                resolved.map(|resolved| {
                    budgeted_unit_read(
                        self,
                        resolved,
                        reads.keys(),
                        reads.channels(),
                        scope.captured_read_incompleteness().into_boxed_slice(),
                    )
                })
            });
        let entry = match fill {
            Ok(Some(entry)) => entry,
            _ => return None,
        };
        let complete = entry.incompleteness.is_empty();
        let value = (**entry.replay(self)).clone();
        use brokk_bifrost_core::retention_budget::SelfCharged;
        if entry.value.allocation_charge().is_charged() {
            self.direct_ancestors.insert(code_unit.clone(), entry);
        }
        complete.then_some(value)
    }
}

impl TypeHierarchyProvider for CppAnalyzer {
    fn get_direct_ancestors(&self, code_unit: &CodeUnit) -> HierarchyAnswer {
        HierarchyAnswer::complete(
            cached_unit_read(self, &self.direct_ancestors, code_unit, || {
                let scope = AnalyzerQueryScope::new(self);
                cpp_resolve_direct_ancestors(self, scope.token(), code_unit, ALWAYS).unwrap_or_else(
                    || {
                        assert!(
                            scope.read_completion().is_err(),
                            "an unstopped ancestor walk must report an incomplete dependency"
                        );
                        // The cache fill propagates the recorded reason and
                        // retains its incompleteness with this compatibility value.
                        Vec::new()
                    },
                )
            })
            .as_ref()
            .to_vec(),
        )
    }

    fn get_direct_ancestors_within(
        &self,
        code_unit: &CodeUnit,
        scope: &DescendantIndexScope<'_>,
    ) -> Result<HierarchyAnswer, brokk_bifrost_core::analyzer::capabilities::Cancelled> {
        let ancestors = self.direct_ancestors_while(code_unit, &scope.keep_going());
        if scope.cancellation().is_cancelled() {
            return Err(brokk_bifrost_core::analyzer::capabilities::Cancelled);
        }
        Ok(match ancestors {
            Some(edges) => HierarchyAnswer::complete(edges),
            None => HierarchyAnswer {
                open: vec![brokk_bifrost_core::analyzer::capabilities::HierarchyOpenReason::MemberFamily(
                    brokk_bifrost_core::analyzer::structural::resolution::MemberFamilyReason::HierarchyTruncated,
                )],
                ..HierarchyAnswer::complete(Vec::new())
            },
        })
    }

    fn get_direct_descendants(&self, code_unit: &CodeUnit) -> HierarchyAnswer {
        let uncancelled = CancellationToken::default();
        self.get_direct_descendants_within(
            code_unit,
            &DescendantIndexScope::whole_workspace(&uncancelled),
        )
        .expect("an uncancelled descendant query cannot be cancelled")
    }

    fn get_direct_descendants_within(
        &self,
        code_unit: &CodeUnit,
        scope: &DescendantIndexScope<'_>,
    ) -> Result<HierarchyAnswer, brokk_bifrost_core::analyzer::capabilities::Cancelled> {
        self.direct_descendant_index.read(
            &memo_attribution(self),
            |memo| {
                brokk_bifrost_analysis::analyzer::common::complete_descendant_query(
                    self,
                    scope,
                    code_unit,
                    memo,
                    || build_direct_descendant_index(self, self, scope),
                    |_| {},
                )
            },
            |_| AuthorityInputs::SourceOf(&[Language::Cpp]),
        )
    }
}
