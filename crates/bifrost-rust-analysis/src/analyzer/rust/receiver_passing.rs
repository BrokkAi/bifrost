//! Declared receiver forms of external members for [`ReceiverPassing`]: the
//! Rust half of the language-neutral answer in `brokk_bifrost_analysis`. The
//! caller has already established that the dispatch answer is complete.

use brokk_bifrost_analysis::analyzer::IAnalyzer;
use brokk_bifrost_analysis::analyzer::semantic::{
    DerefStep, ReceiverAdjustments, ReceiverPassing, ReceiverPassingMode, UnknownReceiverPassing,
    UnknownReceiverPassing::{SkippedOwnerInventoryIncomplete, UndeclaredReceiverMode},
    UnmaterializedExternalTarget,
};
use brokk_bifrost_analysis::analyzer::semantic_model::{
    Locator, ReceiverAdjustment, SemanticModelOverlay,
};
use brokk_bifrost_analysis::analyzer::store::active_models::ResolvedActiveSemanticModels;

use super::modeled_members::{TraitImplCensus, owner_inventory_complete_for_name};
use brokk_bifrost_core::cancellation::CancellationToken;

use crate::analyzer::semantic_model::RustSelfForm;

const UNDECLARED: ReceiverPassing = ReceiverPassing::Unknown(UndeclaredReceiverMode);

/// The `self_form` of the exact pack record the resolver selected for
/// `target`. The selected provider row translates to one `(pack, record)`
/// identity; a name or key match never selects a record. An unselected,
/// ambiguous, open or `Other` declaration is undeclared.
pub(super) fn declared_external_receiver_passing(
    analyzer: &dyn IAnalyzer,
    target: &UnmaterializedExternalTarget,
    receiver_only_record: Option<&brokk_bifrost_analysis::analyzer::semantic::ReceiverOnlyRecord>,
    cancellation: &CancellationToken,
) -> ReceiverPassing {
    use brokk_bifrost_analysis::analyzer::store::active_models::selected_external_descriptor;

    if cancellation.is_cancelled() {
        return UNDECLARED;
    }
    let Some(snapshot) = analyzer.active_semantic_model_snapshot() else {
        return UNDECLARED;
    };
    let active = snapshot.active_models();
    let mode = match receiver_only_record {
        Some(record) => record.mode,
        None => {
            let Some(descriptor) = target.selected_external_descriptor.as_ref() else {
                return UNDECLARED;
            };
            let Ok(Some((pack_digest, record_id))) =
                selected_external_descriptor(active, descriptor, "rust")
            else {
                return UNDECLARED;
            };
            let records = active.all_member_records_with_id(&record_id);
            if let Some(open) = records.open_for_language("rust") {
                let _cause =
                    SemanticModelOverlay::record_open_proof(open, brokk_bifrost_core::analyzer::query_read_incomplete::ProviderProofStop::ModelReceiverPassing);
                return UNDECLARED;
            }
            let mut selected = records
                .rows
                .filter(|record| record.shard.manifest.semantic_sha256 == pack_digest);
            let (Some(record), None) = (selected.next(), selected.next()) else {
                return UNDECLARED;
            };
            if record.record.name != target.member() {
                return UNDECLARED;
            }
            match record.record.self_form {
                Some(RustSelfForm::Shared) => ReceiverPassingMode::Shared,
                Some(RustSelfForm::Mutable) => ReceiverPassingMode::Mutable,
                Some(RustSelfForm::Value) => ReceiverPassingMode::Owned,
                Some(RustSelfForm::Other { .. }) | None => return UNDECLARED,
            }
        }
    };
    // Each admitted adjustment is a complete standard-library `Deref`
    // summary, and the dispatch answer carries no step it did not admit. Every
    // step skips its source owner, which must close its member inventory.
    let mut deref_steps = Vec::with_capacity(target.receiver_adjustments.len());
    for adjustment in target.receiver_adjustments.iter() {
        if let Err(reason) = skipped_owner_is_closed(active, adjustment) {
            return ReceiverPassing::Unknown(reason);
        }
        deref_steps.push(DerefStep {
            std_certified: true,
        });
    }
    // Even without a Deref step, an in-scope by-value trait can precede an
    // inherent borrowed receiver. Trait scope is not yet closed (#16121).
    if let Err(reason) =
        super::modeled_members::require_closed_trait_census(TraitImplCensus::NotAvailable)
    {
        return ReceiverPassing::Unknown(reason);
    }
    ReceiverPassing::Passing {
        mode,
        adjustments: ReceiverAdjustments {
            owner_is_receiver_type: deref_steps.is_empty(),
            deref_steps: deref_steps.into_boxed_slice(),
        },
    }
}

/// The owner a `Deref` step skips is the owner of the selected `Deref`
/// member. The member is found by its id and artifact locator in the active
/// models; every record that matches must name an owner whose inventory is
/// closed, and at least one must match.
fn skipped_owner_is_closed(
    active: &ResolvedActiveSemanticModels,
    adjustment: &ReceiverAdjustment,
) -> Result<(), UnknownReceiverPassing> {
    let (path, symbol) = adjustment.declaration_path_and_symbol();
    let records = active.all_member_records_with_id(adjustment.member_id());
    if let Some(open) = records.open_for_language("rust") {
        let _cause = SemanticModelOverlay::record_open_proof(open, brokk_bifrost_core::analyzer::query_read_incomplete::ProviderProofStop::ModelReceiverDerefOwner);
        return Err(SkippedOwnerInventoryIncomplete);
    }
    let mut matched = false;
    for record in records.rows.filter(|record| {
        matches!(&record.record.locator, Locator::Artifact { path: p, symbol: s }
            if p == path && s == symbol)
    }) {
        matched = true;
        owner_inventory_complete_for_name(
            active,
            &record.record.owner,
            TraitImplCensus::NotAvailable,
        )?;
    }
    if matched {
        Ok(())
    } else {
        Err(SkippedOwnerInventoryIncomplete)
    }
}
