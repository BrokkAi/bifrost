//! Ruby's `TypeHierarchyProvider` impl: the memo shell around
//! [`brokk_bifrost_ruby::hierarchy`].

use crate::analyzer::ruby::*;
use brokk_bifrost_core::analyzer::capabilities::HierarchyAnswer;

use brokk_bifrost_core::analyzer::capabilities::DescendantIndexScope;

use brokk_bifrost_core::analyzer::capabilities::build_direct_descendant_index;

use brokk_bifrost_core::cancellation::CancellationToken;
use brokk_bifrost_ruby::hierarchy::{
    build_ruby_constants_by_identifier, ruby_direct_ancestors, ruby_supports_type_hierarchy,
};
use std::sync::Arc;

impl RubyAnalyzer {
    pub(crate) fn constants_by_identifier(
        &self,
    ) -> std::sync::Arc<
        brokk_bifrost_core::retention_budget::Accounted<HashMap<String, Vec<CodeUnit>>>,
    > {
        let active = self.active_scan_inputs();
        self.constants_by_identifier.read(
            &memo_attribution(self),
            |memo| {
                brokk_bifrost_analysis::analyzer::common::complete_budgeted_arc_cell_in_active_scan(
                    self,
                    memo,
                    active
                        .as_ref()
                        .map(|bundle| &bundle.constants_by_identifier),
                    || build_ruby_constants_by_identifier(self),
                )
            },
            |_| AuthorityInputs::SourceOf(&[Language::Ruby]),
        )
    }
}

impl TypeHierarchyProvider for RubyAnalyzer {
    fn supports_type_hierarchy(&self, code_unit: &CodeUnit) -> bool {
        ruby_supports_type_hierarchy(code_unit)
    }

    fn get_direct_ancestors(&self, code_unit: &CodeUnit) -> HierarchyAnswer {
        let ancestors = self
            .direct_ancestors
            .read(&memo_attribution(self), |cache, capture| {
                Ok::<_, std::convert::Infallible>(
                    brokk_bifrost_analysis::analyzer::common::BudgetedReplayingCache::get_entry(
                        cache, code_unit,
                    )
                    .unwrap_or_else(|| {
                        let cache_fill =
                            brokk_bifrost_analysis::analyzer::common::QueryCacheFill::new(self);
                        let entry = capture.build_weighted(|| {
                            let ancestors = ruby_direct_ancestors(self, code_unit);
                            let bytes = ancestors.estimated_retained_bytes();
                            (Arc::new(ancestors), bytes)
                        });
                        if cache_fill.is_complete() {
                            self.direct_ancestors
                                .retain_entry(cache, code_unit.clone(), entry)
                        } else {
                            Arc::new(entry)
                        }
                    }),
                )
            })
            .expect("ancestor memo build is infallible");
        ancestors.answer()
    }

    fn get_direct_descendants(&self, code_unit: &CodeUnit) -> HierarchyAnswer {
        let uncancelled = CancellationToken::default();
        self.get_direct_descendants_within(
            code_unit,
            &DescendantIndexScope::whole_workspace(&uncancelled),
        )
        .expect("a whole-workspace descendant query cannot be cancelled")
    }
    fn get_direct_descendants_within(
        &self,
        code_unit: &CodeUnit,
        scope: &DescendantIndexScope<'_>,
    ) -> Result<HierarchyAnswer, brokk_bifrost_core::analyzer::capabilities::Cancelled> {
        self.observe_authority_inputs();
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
            |_| self.authority_inputs(),
        )
    }
}
