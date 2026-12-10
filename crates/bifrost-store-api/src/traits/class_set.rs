use crate::class_set_field_slots::{ClassSetFieldSlotIndexKey, ClassSetFieldSlotIndexRow};
use crate::class_set_procedure_surfaces::ClassSetProcedureSurfaceRow;
use crate::class_set_root_results::{
    ClassSetRootResultLookup, FindingFreeClassSetRootKey, FindingFreeClassSetRootResult,
};
use crate::class_set_summaries::{ClassSetSummaryDependentRow, ClassSetSummaryRow};
use crate::{
    class_set_procedure_surfaces::{
        ClassSetProcedureSurfaceCandidateRow, ClassSetProcedureSurfaceKey,
    },
    class_set_summaries::{
        ClassSetSummaryDigest, ClassSetSummaryFamilyKey, ClassSetSummaryFamilyLookupRow,
    },
    error::Result,
};
use brokk_bifrost_core::CancellationToken;
use brokk_bifrost_semantic_api::analyzer::semantic::provider::StorageLanguageKey;
use brokk_bifrost_semantic_api::analyzer::semantic::read_ledger::ReadKey;

/// Storage-neutral class-set summary lookups.
#[doc(hidden)]
pub trait ClassSetStoreApi: Send + Sync {
    fn class_set_summary_for_digest(
        &self,
        lookup_digest: ClassSetSummaryDigest,
    ) -> Result<Option<ClassSetSummaryRow>>;
    fn publish_class_set_summary(
        &self,
        summary: ClassSetSummaryRow,
        cancellation: &CancellationToken,
    ) -> Result<bool>;
    fn replace_class_set_summary(
        &self,
        expected_current_content_digest: ClassSetSummaryDigest,
        summary: ClassSetSummaryRow,
        cancellation: &CancellationToken,
    ) -> Result<bool>;
    fn class_set_summary_dependents_of_lineage_entry(
        &self,
        procedure_lineage: ClassSetSummaryDigest,
        entry_selector_digest: ClassSetSummaryDigest,
    ) -> Result<Vec<ClassSetSummaryDependentRow>>;
    fn class_set_summary_dependents_of_lookup(
        &self,
        lookup_digest: ClassSetSummaryDigest,
    ) -> Result<Vec<ClassSetSummaryDependentRow>>;
    fn class_set_summary_dependents_of_read(
        &self,
        read: &ReadKey,
    ) -> Result<Vec<ClassSetSummaryDigest>>;
    fn class_set_field_slot_index(
        &self,
        key: &ClassSetFieldSlotIndexKey,
        cancellation: &CancellationToken,
    ) -> Result<Option<ClassSetFieldSlotIndexRow>>;
    fn publish_class_set_field_slot_index(
        &self,
        row: ClassSetFieldSlotIndexRow,
        cancellation: &CancellationToken,
    ) -> Result<bool>;
    fn class_set_procedure_surface_for_digest(
        &self,
        digest: ClassSetSummaryDigest,
    ) -> Result<Option<ClassSetProcedureSurfaceRow>>;
    fn publish_class_set_procedure_surface(
        &self,
        surface: ClassSetProcedureSurfaceRow,
        cancellation: &CancellationToken,
    ) -> Result<bool>;
    fn finding_free_class_set_root_result(
        &self,
        key: &FindingFreeClassSetRootKey,
        max_rows: usize,
        max_retained_bytes: usize,
        cancellation: &CancellationToken,
    ) -> Result<ClassSetRootResultLookup>;
    fn publish_finding_free_class_set_root_result(
        &self,
        result: FindingFreeClassSetRootResult,
        cancellation: &CancellationToken,
    ) -> Result<bool>;

    fn class_set_procedure_surface_candidates(
        &self,
        key: &ClassSetProcedureSurfaceKey,
        max_rows: usize,
    ) -> Result<Option<Vec<ClassSetProcedureSurfaceCandidateRow>>>;
    fn class_set_summary_family_lookups(
        &self,
        key: &ClassSetSummaryFamilyKey,
        max_rows: usize,
    ) -> Result<Option<Vec<ClassSetSummaryFamilyLookupRow>>>;
    fn contains_class_set_summary_procedure(
        &self,
        identity: ClassSetSummaryDigest,
        storage_language_key: &StorageLanguageKey,
    ) -> Result<bool>;
}
