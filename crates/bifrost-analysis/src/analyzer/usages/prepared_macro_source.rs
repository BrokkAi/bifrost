//! Source data handed to shared call consumers by LanguageSupport.
use crate::analyzer::i_analyzer::QueryReadReceipt;
use brokk_bifrost_core::analyzer::prepared_syntax::PreparedSyntaxTree;
use brokk_bifrost_core::analyzer::structural::spec::{EmbeddedSyntaxForest, EmbeddedSyntaxStop};
use brokk_bifrost_core::domain_memo::ReplayEntry;
use brokk_bifrost_core::retention_budget::{
    AllocationCharge, RetainedBytes, SelfCharged, SharedAllocation,
};
use brokk_bifrost_rust::macro_matcher::MacroDefinitionInventory;
use std::sync::Arc;
use std::sync::atomic::AtomicU64;

/// The only operational failure of source preparation. Embedded fixed limits
/// remain auxiliary forest data, not a failed primary source preparation.
#[derive(Debug, Clone, Copy)]
pub struct SourceCancelled;

impl From<SourceCancelled> for EmbeddedSyntaxStop {
    fn from(_: SourceCancelled) -> Self {
        Self::Cancelled
    }
}

/// Consumers keep this budgeted backing alive while borrowing its trees or
/// cloning its inventory Arcs, even if the request region evicts the entry.
pub struct PreparedMacroSource {
    pub prepared: Arc<PreparedSyntaxTree>,
    // Frozen before memo publication. A later syntax admission must not change
    // the weight of an existing entry. Standalone sources pay the full estimate.
    pub(super) prepared_charged_in_memo: bool,
    pub(super) weighs_prepared: bool,
    pub source: Arc<str>,
    pub embedded: Result<Arc<EmbeddedSyntaxForest>, EmbeddedSyntaxStop>,
    pub(super) inventories: std::collections::HashMap<usize, Arc<MacroDefinitionInventory>>,
    pub(super) receipt: Option<QueryReadReceipt>,
}
impl PreparedMacroSource {
    pub(super) fn into_memo_entry(mut self, owner_id: u64) -> Self {
        debug_assert!(!self.weighs_prepared, "into_memo_entry called twice");
        let shared = self.prepared.is_charged_for(owner_id)
            && !self.prepared.allocation_charge().resident_refused();
        self.prepared_charged_in_memo = shared;
        self.weighs_prepared = shared && SharedAllocation::claim_weight_for(self.prepared.as_ref());
        self
    }
}
impl Drop for PreparedMacroSource {
    fn drop(&mut self) {
        if self.weighs_prepared {
            SharedAllocation::release_weight_for(self.prepared.as_ref());
        }
    }
}
impl ReplayEntry for PreparedMacroSource {}
impl RetainedBytes for PreparedMacroSource {
    fn eviction_bytes(&self) -> usize {
        let allocation = if self.weighs_prepared {
            SharedAllocation::eviction_weight_bytes_for(self.prepared.as_ref())
        } else {
            0
        };
        self.retained_bytes().saturating_add(allocation)
    }

    fn reclaimable_bytes_as_resident(
        &self,
        entry_charge: u64,
        backing: u64,
        already_selected_shared: usize,
        owner_accounted: &Arc<AtomicU64>,
    ) -> Option<(u64, bool)> {
        if !self.prepared_charged_in_memo {
            return None;
        }
        // Ask only for the shared syntax payload. An external Arc pins that tree,
        // but eviction still frees the forest, inventories, receipt and entry overhead.
        let own_bytes = entry_charge.saturating_add(backing);
        SharedAllocation::reclaimable_bytes_for_arc(
            &self.prepared,
            0,
            0,
            already_selected_shared,
            owner_accounted,
        )
        .map(|(syntax_bytes, multi)| (own_bytes.saturating_add(syntax_bytes), multi))
    }

    fn residency_charge(&self) -> Option<&AllocationCharge> {
        self.prepared_charged_in_memo
            .then(|| self.prepared.allocation_charge())
    }

    fn retained_bytes(&self) -> usize {
        use crate::analyzer::tree_sitter_analyzer::ByteBounded;
        let embedded = self.embedded.as_ref().map_or(0, |forest| {
            forest.retained_structure_bytes()
                + forest
                    .trees()
                    .iter()
                    .map(|fragment| {
                        crate::analyzer::tree_sitter_analyzer::prepared_syntax_retained_bytes(
                            fragment
                                .range
                                .end_byte
                                .saturating_sub(fragment.range.start_byte),
                        )
                    })
                    .sum::<usize>()
        });
        std::mem::size_of::<Self>()
            + if self.prepared_charged_in_memo {
                0
            } else {
                self.prepared.estimated_bytes()
            }
            + std::mem::size_of::<tree_sitter::Tree>()
            + 2 * std::mem::size_of::<usize>()
            + match self.prepared.backing() {
                brokk_bifrost_core::analyzer::prepared_syntax::PreparedSyntaxSource::Exact(_) => 0,
                brokk_bifrost_core::analyzer::prepared_syntax::PreparedSyntaxSource::Indexed(_) => {
                    self.source.len() + 2 * std::mem::size_of::<usize>()
                }
            }
            + embedded
            + self
                .receipt
                .as_ref()
                .map_or(0, QueryReadReceipt::retained_bytes)
            + self.inventories.capacity()
                * (std::mem::size_of::<(usize, Arc<MacroDefinitionInventory>)>() + 1)
            + self
                .inventories
                .values()
                .map(|inventory| {
                    inventory.retained_structure_bytes() + 2 * std::mem::size_of::<usize>()
                })
                .sum::<usize>()
    }
}
impl PreparedMacroSource {
    pub fn macro_inventory(&self, tree: &tree_sitter::Tree) -> &Arc<MacroDefinitionInventory> {
        self.inventories
            .get(&tree.root_node().id())
            .expect("tree belongs to the prepared Rust source")
    }
}
