//! Mounted canonical Java declaration input for foreign-file readers.

use brokk_bifrost_core::analyzer::CodeUnit;
use brokk_bifrost_core::analyzer::java_facts::JavaSourceFacts;
use brokk_bifrost_core::analyzer::source_facts::{SourceDeclarationId, SourceFactRows};
use brokk_bifrost_core::hash::HashMap;

#[derive(Debug, Clone)]
pub struct JavaFileSourceFacts {
    pub source: SourceFactRows,
    pub facts: JavaSourceFacts,
    pub declaration_units: HashMap<SourceDeclarationId, Vec<CodeUnit>>,
    #[doc(hidden)]
    pub retention_charge: brokk_bifrost_core::retention_budget::LazyRetentionCharge,
}

impl brokk_bifrost_core::retention_budget::SelfCharged for JavaFileSourceFacts {
    fn allocation_charge(&self) -> &brokk_bifrost_core::retention_budget::AllocationCharge {
        self.retention_charge.allocation_charge()
    }
}

impl JavaFileSourceFacts {
    pub fn estimated_retained_bytes(&self) -> usize {
        brokk_bifrost_core::allocation_size::allocation_size(
            std::mem::size_of::<Self>() + 2 * std::mem::size_of::<usize>(),
        )
        .saturating_add(
            brokk_bifrost_core::analyzer::source_facts::source_projection_retained_bytes(
                &self.source,
                self.facts.estimated_retained_bytes(),
                &self.declaration_units,
            ),
        )
    }

    pub fn charge_to_budget(
        &self,
        budget: &brokk_bifrost_core::retention_budget::RetentionBudget,
    ) -> bool {
        self.retention_charge.ensure_charged(budget.owner_id(), || {
            brokk_bifrost_core::retention_budget::AllocationCharge::acquire(
                budget,
                self.estimated_retained_bytes(),
            )
        })
    }
}
