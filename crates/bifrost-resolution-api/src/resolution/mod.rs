//! Solver-free resolution contracts.

pub mod answer_dto;
pub mod api;
pub mod api_helpers;
pub mod batch_contracts;
pub mod batch_metrics;
pub mod candidate_admission;
pub mod canonical_identity;
pub mod classified_supertype;
pub mod common_lowering_dto;
pub mod completion_ledger;
pub mod completion_reasons;
pub mod declaration_access;
pub mod demand_overlay;
pub mod demand_reads;
pub mod diagnostics;
pub mod fact_source;
pub mod file_paths;
pub mod go_external_authority;
pub mod go_static_members;
pub mod hierarchy_dto;
pub mod jvm_access_policy;
pub mod jvm_implicit_root;
pub mod language_hooks;
pub mod lexical_identity;
pub mod local_identity;
pub mod lookup_routes;
pub mod lowering_dto;
pub mod model;
pub mod mounted;
pub mod named_reasons;
pub mod package_dto;
pub mod precedence;
pub mod query_dto;
pub mod query_obligations;
pub mod receiver_dto;
pub mod receiver_proof_services;
pub mod remount;
pub mod seam_profile;
pub mod seed_key_profile;
pub mod selected_context;
pub mod selected_type_reads;
pub mod snapshot_api;
pub mod temporal_binding;
pub mod typed_fact_lowering;
pub mod typed_facts;
pub mod typed_lowering_dto;
pub mod universe;
pub mod vocabulary_codes;
pub mod worker_answer;

pub use api::*;

pub mod demand_identity;
pub use brokk_bifrost_store_api::resolution::resolution_diagnostics;
pub use demand_identity::RelationKey as DemandRelationKey;
pub use hierarchy_dto::RootUnavailableReason as DemandRootUnavailableReason;
pub use package_dto::{LoweredGoPackageImport, LoweredPackageMember, LoweredPackageReference};

#[cfg(any(test, feature = "test-support"))]
pub mod test_support;
#[cfg(any(test, feature = "test-support"))]
pub use local_identity::test_shared_names;
