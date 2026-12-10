//! Exact joins from a prepared syntax tree to the normalized structural facts
//! extracted from that same tree.
//!
//! A value mapping that carries its source occurrence's structural identity is
//! what lets a query anchored on an ordinary structural row reach the
//! executable value at that occurrence. The map is built once per prepared
//! source, and each mapping then performs only a tree-node-id lookup.

use crate::analyzer::parser_language_for_dialect;
use crate::analyzer::semantic::{
    ArtifactConstructionReservation, ContentIdentity, SemanticBudget, SemanticProviderError,
    StableDigest, StructuralNodeIdentity,
};
use crate::analyzer::structural::extract::{
    LimitedFileFacts, extract_file_facts_from_forest_limited,
};
use crate::analyzer::tree_sitter_analyzer::PreparedSyntaxTree;
use crate::hash::HashMap;
use brokk_bifrost_core::analyzer::structural::spec::StructuralSpec;
use brokk_bifrost_core::cancellation::CancellationToken;
use tree_sitter::Node;
#[derive(Debug)]
#[doc(hidden)]
pub struct StructuralNodeIndex {
    content: ContentIdentity,
    node_ids: HashMap<usize, u32>,
    construction: Option<ArtifactConstructionReservation>,
}

#[doc(hidden)]
pub enum StructuralNodeIndexOutcome {
    Complete {
        index: StructuralNodeIndex,
        work_items: usize,
    },
    Exceeded {
        minimum_work_items: usize,
    },
    Cancelled,
}

impl StructuralNodeIndex {
    #[doc(hidden)]
    pub fn for_source(
        spec: &dyn StructuralSpec,
        prepared: &PreparedSyntaxTree,
        max_work_items: usize,
        budget: &SemanticBudget,
        cancellation: &CancellationToken,
    ) -> Result<StructuralNodeIndexOutcome, SemanticProviderError> {
        let mut forest_reservation = budget.construction_reservation();
        let forest =
            match brokk_bifrost_core::analyzer::structural::spec::EmbeddedSyntaxForest::parse_with_admission(
                spec,
                prepared.tree().root_node(),
                prepared.source(),
                max_work_items,
                Some(cancellation),
                &mut forest_reservation,
            ) {
                Ok(forest) => forest,
                Err(
                    brokk_bifrost_core::analyzer::structural::spec::EmbeddedSyntaxStop::Memory(
                        error,
                    ),
                ) => {
                    return Err(SemanticProviderError::Memory(error));
                }
                Err(
                    brokk_bifrost_core::analyzer::structural::spec::EmbeddedSyntaxStop::Cancelled,
                ) => return Ok(StructuralNodeIndexOutcome::Cancelled),
                Err(
                    brokk_bifrost_core::analyzer::structural::spec::EmbeddedSyntaxStop::Exceeded,
                ) => {
                    return Ok(StructuralNodeIndexOutcome::Exceeded {
                        minimum_work_items: max_work_items.saturating_add(1),
                    });
                }
            };
        Self::for_source_with_forest(
            spec,
            prepared,
            &forest,
            max_work_items,
            budget,
            cancellation,
            None,
        )
    }

    #[doc(hidden)]
    pub fn for_source_with_forest<'tree>(
        spec: &dyn StructuralSpec,
        prepared: &'tree PreparedSyntaxTree,
        forest: &'tree brokk_bifrost_core::analyzer::structural::spec::EmbeddedSyntaxForest,
        max_work_items: usize,
        budget: &SemanticBudget,
        cancellation: &CancellationToken,
        hooks: Option<
            &dyn brokk_bifrost_core::analyzer::structural::spec::StructuralFileHooks<'tree>,
        >,
    ) -> Result<StructuralNodeIndexOutcome, SemanticProviderError> {
        let grammar = parser_language_for_dialect(prepared.dialect()).ok_or_else(|| {
            SemanticProviderError::internal("semantic lowering has no structural parser language")
        })?;
        let mut construction = budget.construction_reservation();
        let mut scratch = budget.construction_reservation();
        let extracted = extract_file_facts_from_forest_limited(
            spec,
            &grammar,
            prepared.tree(),
            forest,
            prepared.source(),
            prepared.preprocessor().map(|p| p.as_ref()),
            max_work_items,
            Some(cancellation),
            hooks,
            &mut |bytes| construction.reserve(bytes),
            &mut scratch,
        );
        let (work_items, node_ids) = match extracted {
            LimitedFileFacts::CompleteWithNodeIndex {
                work_items,
                node_ids,
            } => (work_items, node_ids),
            LimitedFileFacts::Exceeded { minimum_fact_nodes } => {
                return Ok(StructuralNodeIndexOutcome::Exceeded {
                    minimum_work_items: minimum_fact_nodes,
                });
            }
            LimitedFileFacts::Cancelled => return Ok(StructuralNodeIndexOutcome::Cancelled),
            LimitedFileFacts::Memory(error) => return Err(SemanticProviderError::Memory(error)),
            LimitedFileFacts::IndexOverflow => {
                let failure = SemanticProviderError::IndexOverflow("structural fact".into());
                // dual-write: failure
                brokk_bifrost_core::analyzer::carried_context::mark_execution_dependent();
                return Err(failure);
            }
            LimitedFileFacts::MissingPreprocessor => {
                return Err(SemanticProviderError::internal(
                    "admitted structural extraction requires a prepared source preprocessor",
                ));
            }
            LimitedFileFacts::Unavailable => {
                return Err(SemanticProviderError::internal(
                    "structural identity extraction is unavailable",
                ));
            }
            LimitedFileFacts::Complete(_) => {
                return Err(SemanticProviderError::internal(
                    "prepared-tree structural extraction omitted its node index",
                ));
            }
        };
        let content = ContentIdentity::from_source_digest(
            StableDigest::from_array(prepared.source_sha256()),
            prepared.dialect().language(),
            prepared.parse_variant(),
        );
        Ok(StructuralNodeIndexOutcome::Complete {
            index: Self {
                content,
                node_ids,
                construction: Some(construction),
            },
            work_items,
        })
    }

    #[doc(hidden)]
    pub fn identity(&self, node: Node<'_>) -> Option<StructuralNodeIdentity> {
        self.node_ids
            .get(&node.id())
            .copied()
            .map(|node_id| StructuralNodeIdentity::new(self.content, node_id))
    }

    #[doc(hidden)]
    pub fn retained_bytes(&self) -> usize {
        std::mem::size_of::<Self>().saturating_add(
            brokk_bifrost_core::hash::allocated_table_slot_bytes::<(usize, u32)>(
                self.node_ids.capacity(),
            ),
        )
    }

    /// Called only after another owner has admitted the retained index.
    #[doc(hidden)]
    pub fn release_construction_reservation(&mut self) {
        self.construction = None;
    }
}
