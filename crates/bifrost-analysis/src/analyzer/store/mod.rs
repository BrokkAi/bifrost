#![allow(hidden_glob_reexports)]
pub type AnalyzerStore = dyn brokk_bifrost_resolution_api::store_api::AnalyzerStoreApi;
pub use brokk_bifrost_core::cache_blob_cost::*;
pub use brokk_bifrost_core::gitblob::{BlobKey, ParseVariant};
pub use brokk_bifrost_resolution_api::backend::{AnalyzerStoreGcApi, store_backend};
pub use brokk_bifrost_resolution_api::language_support::*;
pub use brokk_bifrost_resolution_api::prepared_publication::{
    PreparedAnalysisPublication, PreparedParsedBlob, PreparedParsedBlobPreparation,
};
pub use brokk_bifrost_resolution_api::store_api::*;
pub use brokk_bifrost_resolution_api::store_csharp_api::*;
pub use brokk_bifrost_resolution_api::store_declaration_api::*;
pub use brokk_bifrost_resolution_api::store_jvm_python_api::*;
pub use brokk_bifrost_resolution_api::store_relational_api::*;
pub use brokk_bifrost_resolution_api::store_residual_api::*;
pub use brokk_bifrost_resolution_api::store_rust_go_api::*;
pub use brokk_bifrost_resolution_api::workspace_inputs::*;
pub use brokk_bifrost_resolution_api::{
    declaration_placements, language_support, model_provenance,
};
pub use brokk_bifrost_store_api::blob_declaration::*;
pub use brokk_bifrost_store_api::error::*;
pub use brokk_bifrost_store_api::prepared::*;
pub use brokk_bifrost_store_api::revision_pins::RevisionPin;
pub use brokk_bifrost_store_api::snapshot::*;
pub use brokk_bifrost_store_api::traits::*;
pub use brokk_bifrost_store_api::{
    IndexEntryDigest, ObjectType, Oid, PersistedLookupKey, blob_declaration, bounded_listing,
    candidate_fq_memo, declaration, declaration_candidates, diagnostic_kinds, error,
    file_set_identity, file_state, language_adapter, lexical_definition, liveness, policy_units,
    prepared, python_runtime, query, read_ledger, reader_binding, reference_vocabulary,
    registry_vocabulary, revision_pins, ruby_signatures, rust_copy_absence, selection, snapshot,
    source_storage, structural_vocabulary, trace_vocabulary, traits, unit_summary,
    writer_attribution, xml_name,
};
pub type PersistBlobOutcome = PersistPreparedOutcome<PreparedParsedBlob>;
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn concrete_store_for_test(
    store: &AnalyzerStore,
) -> &brokk_bifrost_store::analyzer::store::AnalyzerStore {
    store
        .as_store_any()
        .and_then(|any| any.downcast_ref())
        .expect("test helper requires concrete brokk-bifrost-store AnalyzerStore")
}
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub use brokk_bifrost_store::analyzer::store::take_selected_rust_fills_for_test;
pub mod resolution_operation {
    #[cfg(any(test, feature = "test-support"))]
    pub use brokk_bifrost_store::analyzer::store::resolution_operation::*;

    #[cfg(any(test, feature = "test-support"))]
    pub use brokk_bifrost_store::analyzer::store::resolution_operation::{
        SelectedResolutionOperation, SelectedResolutionOperationOpenOutcome, go_hierarchy,
        nominal_reverse, nominal_reverse_rows,
    };

    pub use brokk_bifrost_resolution_api::backend::RetainedRustOperationFrame;
    pub use brokk_bifrost_resolution_api::inventory::RustLocalGlobNameAbsenceEvidence;
    pub use brokk_bifrost_store_api::resolution::memo::OperationLocalMemoStamp;
    pub fn retained_rust_operation_frame_active() -> bool {
        brokk_bifrost_resolution_api::backend::store_backend()
            .retained_rust_operation_frame_active()
    }
    pub fn rust_selected_operation_active() -> bool {
        brokk_bifrost_resolution_api::backend::store_backend().rust_selected_operation_active()
    }
    pub mod rust_crate_context {
        #[cfg(any(test, feature = "test-support"))]
        pub use brokk_bifrost_store::analyzer::store::resolution_operation::rust_crate_context::*;

        pub use brokk_bifrost_resolution_api::operation::rust::*;
    }
    pub mod rust_crate_access {
        #[cfg(any(test, feature = "test-support"))]
        pub use brokk_bifrost_store::analyzer::store::resolution_operation::rust_crate_access::*;

        pub use brokk_bifrost_resolution_api::inventory::RustBlobActivity;
    }
    pub mod reverse_nomination {
        pub use brokk_bifrost_resolution_api::operation::rust::*;
    }
    pub mod rust_reverse_rows {
        #[cfg(any(test, feature = "test-support"))]
        pub use brokk_bifrost_store::analyzer::store::resolution_operation::rust_reverse_rows::*;

        pub use brokk_bifrost_resolution_api::operation::rust::*;
        #[cfg(any(test, feature = "test-support"))]
        pub use brokk_bifrost_store::analyzer::store::resolution_operation::rust_reverse_rows::{
            candidate_set_enumerations_for_test, reset_candidate_set_enumerations_for_test,
        };
    }
    pub mod jvm_context {
        #[cfg(any(test, feature = "test-support"))]
        pub use brokk_bifrost_store::analyzer::store::resolution_operation::jvm_context::*;

        pub use brokk_bifrost_resolution_api::operation::{jvm::*, stage::*};
        #[cfg(any(test, feature = "test-support"))]
        pub use brokk_bifrost_store::analyzer::store::resolution_operation::jvm_context::JvmContextReadProfile;
    }
    pub mod jvm_direct_supertypes {
        #[cfg(any(test, feature = "test-support"))]
        pub use brokk_bifrost_store::analyzer::store::resolution_operation::jvm_direct_supertypes::*;

        pub use brokk_bifrost_resolution_api::operation::jvm::*;
        pub use brokk_bifrost_resolution_api::resolution::jvm_implicit_root::jvm_intrinsic_parent;
    }
    pub mod jvm_demand {
        #[cfg(any(test, feature = "test-support"))]
        pub use brokk_bifrost_store::analyzer::store::resolution_operation::jvm_demand::*;

        pub use brokk_bifrost_resolution_api::operation::stage::*;
    }

    pub mod go_named {
        #[cfg(any(test, feature = "test-support"))]
        pub use brokk_bifrost_store::analyzer::store::resolution_operation::go_named::*;

        pub use brokk_bifrost_resolution_api::operation::go::*;
        pub use brokk_bifrost_resolution_api::resolution::go_external_authority::*;
    }
    pub mod go_receiver_anchor {
        #[cfg(any(test, feature = "test-support"))]
        pub use brokk_bifrost_store::analyzer::store::resolution_operation::go_receiver_anchor::*;

        pub use brokk_bifrost_resolution_api::operation::go::*;
        pub use brokk_bifrost_resolution_api::resolution::go_static_members::*;
    }
    pub mod go_reverse_rows {
        #[cfg(any(test, feature = "test-support"))]
        pub use brokk_bifrost_store::analyzer::store::resolution_operation::go_reverse_rows::*;

        pub use brokk_bifrost_resolution_api::operation::go::*;
        #[cfg(any(test, feature = "test-support"))]
        pub use brokk_bifrost_store::analyzer::store::resolution_operation::go_reverse_rows::mark_go_package_complete_for_test;
    }
    pub mod python_reverse {
        #[cfg(any(test, feature = "test-support"))]
        pub use brokk_bifrost_store::analyzer::store::resolution_operation::python_reverse::*;

        pub use brokk_bifrost_resolution_api::operation::python::*;
    }
    pub mod rust_reverse {
        #[cfg(any(test, feature = "test-support"))]
        pub use brokk_bifrost_store::analyzer::store::resolution_operation::rust_reverse::*;

        pub use brokk_bifrost_resolution_api::operation::rust::*;
    }
    pub mod rust_crate_rows {
        #[cfg(any(test, feature = "test-support"))]
        pub use brokk_bifrost_store::analyzer::store::resolution_operation::rust_crate_rows::*;

        pub use brokk_bifrost_resolution_api::operation::rust::*;
    }

    pub use brokk_bifrost_resolution_api::operation::crosswalk::*;
    pub use brokk_bifrost_resolution_api::operation::go::*;
    #[cfg(not(any(test, feature = "test-support")))]
    pub use brokk_bifrost_resolution_api::operation::point_read::*;
    pub fn selected_path_key(path: &std::path::Path) -> String {
        brokk_bifrost_core::path_utils::normalize_pattern(&path.to_string_lossy())
    }
    pub mod direct_supertypes {

        pub use brokk_bifrost_resolution_api::operation::jvm::{
            DirectSupertype, DirectSupertypeAnswer,
        };
    }
    pub mod graph_stage {
        pub use brokk_bifrost_resolution_api::graph_stage::*;
        #[cfg(any(test, feature = "test-support"))]
        pub use brokk_bifrost_store::analyzer::store::resolution_operation::graph_stage::*;
    }
    pub mod native_units {
        #[cfg(any(test, feature = "test-support"))]
        pub use brokk_bifrost_store::analyzer::store::resolution_operation::native_units::*;

        #[cfg(not(any(test, feature = "test-support")))]
        pub use brokk_bifrost_resolution_api::operation::crosswalk::*;
        pub use brokk_bifrost_resolution_api::operation::{go::*, native::*, rust::*};
        #[cfg(any(test, feature = "test-support"))]
        pub use brokk_bifrost_store::analyzer::store::resolution_operation::native_units::hierarchy_crosswalk_builds_for_test;
    }
    pub use brokk_bifrost_resolution_api::operation::native::*;
    pub use brokk_bifrost_resolution_api::store_api::FullSelectedOperation;

    #[cfg(any(test, feature = "test-support"))]
    pub use crate::analyzer::store_support::resolution_operation_tests_go_support;
    #[cfg(any(test, feature = "test-support"))]
    pub mod tests {
        pub use crate::analyzer::store_support::java_query_tests;
        pub use crate::analyzer::store_support::rust_root_test_support;
        pub use brokk_bifrost_store::analyzer::store::resolution_operation::tests::*;
    }
    pub mod reverse {
        #[cfg(any(test, feature = "test-support"))]
        pub use brokk_bifrost_store::analyzer::store::resolution_operation::reverse::*;

        #[cfg(any(test, feature = "test-support"))]
        pub use brokk_bifrost_store::analyzer::store::resolution_operation::reverse::ReverseReferenceExecutionContext;

        #[cfg(any(test, feature = "test-support"))]
        pub use crate::analyzer::store_support::reverse::*;
        pub use brokk_bifrost_resolution_api::operation::go::*;
        pub use brokk_bifrost_resolution_api::operation::native::selected_reverse_proof;
    }
    pub use crate::analyzer::store_bridge::go_graph::{
        GoGraphStageExt, GoReferenceBatchProjection,
    };
    // The Rust graph stage follows the same language-owned source boundary.
    pub use crate::analyzer::store_bridge::rust_graph;
    pub use brokk_bifrost_resolution_api::language_support::*;
    pub use brokk_bifrost_resolution_api::operation::open::*;
    pub use brokk_bifrost_resolution_api::operation::python::*;
    pub use brokk_bifrost_resolution_api::operation::rust::*;
    pub use brokk_bifrost_resolution_api::operation::services::*;
    pub use brokk_bifrost_resolution_api::operation::*;
    pub use brokk_bifrost_store_api::selection::*;
}
pub mod epoch {
    #[cfg(any(test, feature = "test-support"))]
    pub use brokk_bifrost_store::analyzer::store::epoch::*;

    pub use crate::analyzer::store_bridge::epoch::epoch_for;
}

#[doc(hidden)]
pub use crate::analyzer::store_bridge::AnalyzerStoreEngineExt;

pub mod python_unit_summaries {
    #[cfg(any(test, feature = "test-support"))]
    pub use brokk_bifrost_store::analyzer::store::python_unit_summaries::*;

    #[cfg(any(test, feature = "test-support"))]
    pub use brokk_bifrost_store::analyzer::store::python_unit_summaries::PythonEnvironmentPublication;

    #[cfg(any(test, feature = "test-support"))]
    pub use crate::analyzer::store_bridge::PythonEnvironmentPublicationEngineExt;
    pub use brokk_bifrost_resolution_api::operation::python::PythonSelectedEnvironment;
    pub use brokk_bifrost_resolution_api::store_jvm_python_api::{
        PythonEnvironmentSnapshotInputs, PythonSummaryProfile,
    };
    pub use brokk_bifrost_store_api::python_unit_summaries::*;
}

#[cfg(any(test, feature = "test-support"))]
pub mod test_support {
    pub use crate::analyzer::store_support::test_support::*;
    pub use brokk_bifrost_store::analyzer::store::test_support::*;
}
#[cfg(any(test, feature = "test-support"))]
pub use crate::analyzer::store_support::js_ts_resolution_producer_support;
#[cfg(any(test, feature = "test-support"))]
pub mod resolution_producer_tests {
    pub use brokk_bifrost_store::analyzer::store::resolution_producer_tests::*;
    pub mod producer_test_support {
        pub use brokk_bifrost_store::analyzer::store::resolution_producer_tests::producer_test_support::*;
        pub use crate::analyzer::store_support::producer_test_support::*;
    }
}

pub use brokk_bifrost_resolution_api::store_dependency_evidence_api::{
    AnalyzerStoreDependencyEvidenceApi, ScopedDependencyEvidenceGuard,
};

pub use brokk_bifrost_core::analyzer::query_batch::LimitedQueryRows;

pub use brokk_bifrost_store_api::candidate_fq_memo::*;
pub use brokk_bifrost_store_api::declaration_candidates::*;
pub mod resolution_selection {
    #[cfg(any(test, feature = "test-support"))]
    pub use brokk_bifrost_store::analyzer::store::resolution_selection::*;

    #[cfg(any(test, feature = "test-support"))]
    pub use crate::analyzer::store_support::selection_test_support;
    pub use brokk_bifrost_resolution_api::inventory::*;
    pub use brokk_bifrost_resolution_api::operation::open::SelectedMountInventoryOpenOutcome;
    pub use brokk_bifrost_resolution_api::operation::selection::*;
    #[cfg(any(test, feature = "test-support"))]
    pub use brokk_bifrost_store::analyzer::store::resolution_selection::SelectedResolutionMountInventoryOutcome;
    pub use brokk_bifrost_store_api::selection::*;
}
pub mod worker_transport {
    #[cfg(any(test, feature = "test-support"))]
    pub use brokk_bifrost_store::analyzer::store::worker_transport::*;

    #[cfg(not(any(test, feature = "test-support")))]
    pub use brokk_bifrost_resolution_api::resolution::worker_answer::*;
}
pub mod model_catalog {
    pub use crate::analyzer::semantic_model::catalog::store_reader::*;
    pub use brokk_bifrost_resolution_api::model_catalog::*;
}

pub use brokk_bifrost_resolution_api::store_active_models::*;
pub use brokk_bifrost_store_api::{
    bounded_listing::*, csharp_compilation::*, declaration::*, import_graph::*,
    language_adapter::*, workspace_inputs::*,
};
pub fn analyzer_db_path(root: &std::path::Path) -> std::path::PathBuf {
    store_backend().analyzer_db_path(root)
}
pub fn require_complete_file_state(
    state: &brokk_bifrost_store_api::file_state::FileState,
) -> Result<()> {
    if !state.parse_complete {
        return Err(StoreError::new(
            "timed-out file analysis cannot be published as a complete parsed blob",
        ));
    }
    Ok(())
}
pub mod dependency_file_evidence {
    #[cfg(any(test, feature = "test-support"))]
    pub use brokk_bifrost_store::analyzer::store::dependency_file_evidence::*;

    pub use brokk_bifrost_resolution_api::store_dependency_evidence_api::*;
    pub use brokk_bifrost_resolution_api::store_residual_api::EvidenceReadRecorder;
}

#[cfg(any(test, feature = "test-support"))]
pub use crate::analyzer::store_bridge::prepare_parsed_blob_at_generations;

pub use brokk_bifrost_store_api::unit_summary::code_unit_kind_to_i64;
pub mod resolution {
    #[cfg(any(test, feature = "test-support"))]
    pub use brokk_bifrost_store::analyzer::store::resolution::*;

    pub use brokk_bifrost_resolution_api::backend::resolution_producer_epoch;
    pub use brokk_bifrost_store_api::resolution::*;
    pub fn csharp_trial_bundle_epoch() -> &'static str {
        brokk_bifrost_resolution_api::backend::store_backend()
            .identities()
            .csharp_trial_bundle_epoch()
    }
}
pub mod jvm_external_publication {
    #[cfg(any(test, feature = "test-support"))]
    pub use brokk_bifrost_store::analyzer::store::jvm_external_publication::*;

    pub use brokk_bifrost_resolution_api::model_catalog::jvm_external_provider_id;
    #[cfg(any(test, feature = "test-support"))]
    pub use brokk_bifrost_store::analyzer::store::jvm_external_publication::jvm_external_provider_id_for_identity;
    #[cfg(not(any(test, feature = "test-support")))]
    pub use brokk_bifrost_store_api::jvm_external_publication::*;
}

pub mod source_facts {
    #[cfg(any(test, feature = "test-support"))]
    pub use brokk_bifrost_store::analyzer::store::source_facts::*;

    pub mod scala {
        #[cfg(any(test, feature = "test-support"))]
        pub use brokk_bifrost_store::analyzer::store::source_facts::scala::*;
    }
    pub use brokk_bifrost_store_api::source_storage as storage_contracts;
    pub mod cpp {
        #[cfg(any(test, feature = "test-support"))]
        pub use brokk_bifrost_store::analyzer::store::source_facts::cpp::*;
    }
    pub mod js_ts {
        #[cfg(any(test, feature = "test-support"))]
        pub use brokk_bifrost_store::analyzer::store::source_facts::js_ts::*;
    }
    pub mod php {
        #[cfg(any(test, feature = "test-support"))]
        pub use brokk_bifrost_store::analyzer::store::source_facts::php::*;
    }
    pub mod ruby {
        #[cfg(any(test, feature = "test-support"))]
        pub use brokk_bifrost_store::analyzer::store::source_facts::ruby::*;

        pub use brokk_bifrost_store_api::source_storage::*;
    }
    pub mod go {
        #[cfg(any(test, feature = "test-support"))]
        pub use brokk_bifrost_store::analyzer::store::source_facts::go::*;
    }
    pub mod python {
        #[cfg(any(test, feature = "test-support"))]
        pub use brokk_bifrost_store::analyzer::store::source_facts::python::*;
    }
    pub mod java {
        #[cfg(any(test, feature = "test-support"))]
        pub use brokk_bifrost_store::analyzer::store::source_facts::java::*;
    }
    pub mod rust {
        #[cfg(any(test, feature = "test-support"))]
        pub use brokk_bifrost_store::analyzer::store::source_facts::rust::*;
    }
}
pub mod csharp_compilation {
    #[cfg(any(test, feature = "test-support"))]
    pub use brokk_bifrost_store::analyzer::store::csharp_compilation::*;

    #[cfg(not(any(test, feature = "test-support")))]
    pub use brokk_bifrost_resolution_api::csharp_compilation::*;
    pub use brokk_bifrost_resolution_api::store_csharp_api::*;
    pub use brokk_bifrost_store_api::csharp_compilation::*;
}
pub mod workspace_inputs {
    #[cfg(any(test, feature = "test-support"))]
    pub use brokk_bifrost_store::analyzer::store::workspace_inputs::*;

    pub use brokk_bifrost_core::analyzer::pinned_reads::NativeConfigurationOverlayAuthority;
    pub use brokk_bifrost_resolution_api::workspace_inputs::*;
    pub use brokk_bifrost_store_api::workspace_inputs::*;
}
pub mod go_package_context {
    #[cfg(any(test, feature = "test-support"))]
    pub use brokk_bifrost_store::analyzer::store::go_package_context::*;

    pub use brokk_bifrost_resolution_api::operation::go::*;
    pub use brokk_bifrost_resolution_api::store_rust_go_types::{
        GoDomainMembershipRows, base_profile_digest, profile_digest, source_inventory_profile,
    };
    #[cfg(not(any(test, feature = "test-support")))]
    pub use brokk_bifrost_store_api::go_package_context::*;
}

pub mod python_binding_rows {
    #[cfg(any(test, feature = "test-support"))]
    pub use brokk_bifrost_store::analyzer::store::python_binding_rows::*;

    pub use brokk_bifrost_resolution_api::operation::python::namespace_definition_provider;
    #[cfg(any(test, feature = "test-support"))]
    pub use brokk_bifrost_store::analyzer::store::python_binding_rows::full_reads_on_this_thread_for_test;
}
pub mod rust_unit_summaries {
    #[cfg(any(test, feature = "test-support"))]
    pub use brokk_bifrost_store::analyzer::store::rust_unit_summaries::*;

    pub use brokk_bifrost_resolution_api::inventory::{
        RustFileUnitAvailabilityEntry, RustSelectedUnitsPublication, RustUnavailableUnitCause,
        RustUnitAvailability,
    };
    #[cfg(not(any(test, feature = "test-support")))]
    pub use brokk_bifrost_store_api::rust_unit_summaries::*;
}
pub mod resolution_lexical {
    #[cfg(any(test, feature = "test-support"))]
    pub use brokk_bifrost_store::analyzer::store::resolution_lexical::*;

    pub use brokk_bifrost_resolution_api::operation::jvm::*;
}

pub mod jvm_external_inventory {
    #[cfg(any(test, feature = "test-support"))]
    pub use brokk_bifrost_store::analyzer::store::jvm_external_inventory::*;

    #[cfg(not(any(test, feature = "test-support")))]
    pub use brokk_bifrost_resolution_api::jvm_external_inventory::*;
    #[cfg(not(any(test, feature = "test-support")))]
    pub use brokk_bifrost_store_api::jvm_external_inventory::*;
}

pub fn rust_source_listing_derivation_identity() -> [u8; 32] {
    store_backend()
        .identities()
        .rust_source_listing_derivation_identity()
}

pub mod rust_crates {
    #[cfg(any(test, feature = "test-support"))]
    pub use brokk_bifrost_store::analyzer::store::rust_crates::*;

    pub mod declaration_placements {
        pub use brokk_bifrost_resolution_api::declaration_placements::*;
        #[cfg(any(test, feature = "test-support"))]
        pub use brokk_bifrost_store::analyzer::store::rust_crates::declaration_placements::*;
    }
    pub use brokk_bifrost_resolution_api::store_rust_go_types::stable_path;
    pub use brokk_bifrost_store_api::rust_crates::*;
}
pub mod rust_drop_inventory {
    #[cfg(any(test, feature = "test-support"))]
    pub use brokk_bifrost_store::analyzer::store::rust_drop_inventory::*;

    pub use brokk_bifrost_resolution_api::store_rust_go_types::{
        check_selected_verdict_read, rust_summary_current_digest,
    };
    #[cfg(not(any(test, feature = "test-support")))]
    pub use brokk_bifrost_store_api::rust_drop_inventory::*;
}

pub mod jvm_inventory {
    #[cfg(any(test, feature = "test-support"))]
    pub use brokk_bifrost_store::analyzer::store::jvm_inventory::*;

    pub use crate::analyzer::semantic_model::catalog::store_reader::catalog_projection_records;
    #[cfg(not(any(test, feature = "test-support")))]
    pub use brokk_bifrost_store_api::jvm_inventory::*;
}

pub use brokk_bifrost_resolution_api::{maven, maven_xml};
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub use brokk_bifrost_store::analyzer::store::AnalyzerStore as ConcreteAnalyzerStore;
#[cfg(any(test, feature = "test-support"))]
pub use brokk_bifrost_store::analyzer::store::planner_statistics;

#[cfg(any(test, feature = "test-support"))]
pub use brokk_bifrost_store::analyzer::store::{
    concrete_inventory, go_unit_summaries, read_source_unit_map, relational_query, writer,
};
pub mod semantic_ir {
    #[cfg(any(test, feature = "test-support"))]
    pub use brokk_bifrost_store::analyzer::store::semantic_ir::*;

    #[cfg(any(test, feature = "test-support"))]
    pub use brokk_bifrost_store::analyzer::store::semantic_ir::{
        PreparedSemanticIr, insert_semantic_ir_tx, semantic_ir_producer_epoch,
    };
    #[cfg(not(any(test, feature = "test-support")))]
    pub use brokk_bifrost_store_api::semantic_ir::*;
}
pub mod gc {
    #[cfg(any(test, feature = "test-support"))]
    pub use brokk_bifrost_store::analyzer::store::gc::*;

    #[cfg(any(test, feature = "test-support"))]
    pub use brokk_bifrost_store::analyzer::store::gc::set_min_interval_secs_for_test;
    pub use brokk_bifrost_store_api::gc::*;
}

pub use brokk_bifrost_store_api::bounded_listing::{
    BoundedListingRegistration, bounded_listing_resolver, register_bounded_listing_resolver,
};

pub mod cache_budget {
    #[cfg(any(test, feature = "test-support"))]
    pub use brokk_bifrost_store::analyzer::store::cache_budget::*;
    #[cfg(not(any(test, feature = "test-support")))]
    pub use brokk_bifrost_store_api::cache_budget::*;
}

pub mod import_graph {
    #[cfg(any(test, feature = "test-support"))]
    pub use brokk_bifrost_store::analyzer::store::import_graph::*;
    #[cfg(not(any(test, feature = "test-support")))]
    pub use brokk_bifrost_store_api::import_graph::*;
}

pub mod unit_summaries {
    #[cfg(any(test, feature = "test-support"))]
    pub use brokk_bifrost_store::analyzer::store::unit_summaries::*;
    #[cfg(not(any(test, feature = "test-support")))]
    pub use brokk_bifrost_store_api::unit_summaries::*;
}

pub mod rust_inventory {
    #[cfg(any(test, feature = "test-support"))]
    pub use brokk_bifrost_store::analyzer::store::rust_inventory::*;
    #[cfg(not(any(test, feature = "test-support")))]
    pub use brokk_bifrost_store_api::rust_inventory::*;
}

pub mod rust_macro_invocations {
    #[cfg(any(test, feature = "test-support"))]
    pub use brokk_bifrost_store::analyzer::store::rust_macro_invocations::*;
    #[cfg(not(any(test, feature = "test-support")))]
    pub use brokk_bifrost_store_api::rust_macro_invocations::*;
}

pub mod class_set_summaries {
    #[cfg(any(test, feature = "test-support"))]
    pub use brokk_bifrost_store::analyzer::store::class_set_summaries::*;
    #[cfg(not(any(test, feature = "test-support")))]
    pub use brokk_bifrost_store_api::class_set_summaries::*;
}

pub mod class_set_field_slots {
    #[cfg(any(test, feature = "test-support"))]
    pub use brokk_bifrost_store::analyzer::store::class_set_field_slots::*;
    #[cfg(not(any(test, feature = "test-support")))]
    pub use brokk_bifrost_store_api::class_set_field_slots::*;
}

pub mod class_set_procedure_surfaces {
    #[cfg(any(test, feature = "test-support"))]
    pub use brokk_bifrost_store::analyzer::store::class_set_procedure_surfaces::*;
    #[cfg(not(any(test, feature = "test-support")))]
    pub use brokk_bifrost_store_api::class_set_procedure_surfaces::*;
}

pub mod class_set_root_results {
    #[cfg(any(test, feature = "test-support"))]
    pub use brokk_bifrost_store::analyzer::store::class_set_root_results::*;
    #[cfg(not(any(test, feature = "test-support")))]
    pub use brokk_bifrost_store_api::class_set_root_results::*;
}

pub mod semantic_composition {
    pub use brokk_bifrost_resolution_api::semantic_composition::*;
}

pub mod active_models {
    pub use brokk_bifrost_resolution_api::active_models::*;
}

pub mod resolution_publication {
    pub use brokk_bifrost_resolution_api::operation::publication::*;
    #[cfg(any(test, feature = "test-support"))]
    pub use brokk_bifrost_store::analyzer::store::resolution_publication::*;
}

pub mod selected_read {
    pub use brokk_bifrost_resolution_api::operation::selected_read::*;
    #[cfg(any(test, feature = "test-support"))]
    pub use brokk_bifrost_store::analyzer::store::selected_read::*;
}

#[cfg(any(test, feature = "test-support"))]
pub use brokk_bifrost_store::analyzer::store::{
    CANDIDATE_ROWS_PER_CANCELLATION_POLL, MAX_LIMITED_QUERY_AGGREGATE_BYTES,
    MAX_LIMITED_QUERY_ROW_BYTES, REVERSE_IMPORT_CANDIDATE_BLOBS_SQL,
    SEARCH_CANDIDATE_KEY_BATCH_SIZE, SIGNATURE_LABEL_ELISION, StoredCascadeCost, bool_to_i64,
    candidate_rows_for_identifier_languages_limited, chunk_params, chunk_placeholders,
    clear_selected_resolution_temp_for_test, declaration_name, derived_publication_test_support,
    ensure_revisioned_workspace_views, fill_selected_rust_units, import_infos_bulk_sql,
    import_path_children_sql, jvm_package_context, limited_identifier_candidate_sql,
    persisted_blob_mutation_cost_fallback_sql, persisted_blob_mutation_cost_fallback_statement,
    prepare_parse_time_semantic_ir, read_blob_meta, read_import_infos, read_import_infos_bulk,
    read_rust_usage_facts, read_rust_usage_facts_bulk, read_rust_usage_facts_bulk_with_session,
    read_unit_rows, read_unit_rows_while, require_current_generation, resolution_authority,
    resolution_prepare, resolution_stage, resolution_typed, rust_impl_children,
    rust_import_module_segments_sql, rust_import_targets_sql, sealed_families, segment_kind_sql,
    selected_definition, signature_metadata_for_unit_sql, stale_generation_blob_costs_sql,
    stored_blob_cascade_costs_sql, stored_unit_keys, sync_reverse_reference_lookup_keys,
    test_blob_file, test_blob_oid, unit_schedule, usage_fact_rows_by_lang_sql, usize_to_i64,
};

pub use brokk_bifrost_store_api::structural_vocabulary::StructuralFactRowsRead;

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub use brokk_bifrost_store::analyzer::store as concrete_store_test_support;

#[cfg(any(test, feature = "test-support"))]
pub use brokk_bifrost_store::analyzer::store::{
    PreparedParsedBlobRows, ReaderGuard, clear_selected_rust_units_for_test,
    collect_ephemeral_candidates_for_test, drop_selected_rust_unit_for_test,
    inject_invalid_prepared_range_for_test, insert_selected_rust_summary_id_for_test,
    measured_prepared_payload_bytes_for_test, mutate_prepared_blob_for_test,
    replace_selected_rust_summary_id_for_test, replace_workspace_file_definition_inventory,
    resolution_manifest, resolution_producer_tests_go_support, rust_claim_work,
    rust_fact_oid_query_parameters, rust_selected_units_fill_sql,
    rust_selected_units_insert_marker, set_prepared_variant_for_test,
};

#[cfg(any(test, feature = "test-support"))]
pub use brokk_bifrost_store::analyzer::store::surface_relations;

/// Go namespace definition classification.
pub mod go_binding_rows {
    pub use brokk_bifrost_resolution_api::operation::go::go_namespace_definition_provider;
}
