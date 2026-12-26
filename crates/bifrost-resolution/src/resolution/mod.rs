//! Compositional name and member resolution over immutable file-local facts.
//!
//! This module owns the operation-local algebra and stitcher. Persistence and
//! language lowering are deliberately separate: both the preload test source
//! and the eventual SQL source present the same normalized fragment contract.

#[doc(hidden)]
pub mod batch;
pub use brokk_bifrost_resolution_api::resolution::canonical_identity;
#[doc(hidden)]
pub use brokk_bifrost_resolution_api::resolution::classified_supertype;
pub use classified_supertype::{
    ClassifiedSupertypeKind, NominalParentTargetKind, NominalSupertypeKind,
    SupertypeClassification, SupertypeKindEvidence, SupertypeKindOpenReason,
    classify_supertype_kind,
};
#[doc(hidden)]
pub mod common_fact_lowering;
#[doc(hidden)]
pub use brokk_bifrost_resolution_api::resolution::completion_reasons;

#[cfg(test)]
fn test_sparse_completion(
    reasons: impl IntoIterator<Item = model::ResolutionIncompleteReason>,
) -> model::ResolutionCompletion {
    let mut reasons = reasons.into_iter();
    let first = reasons.next().expect("sparse test evidence is nonempty");
    let base = completion_reasons::CompletionReasons::from(vec![first]);
    let mut union =
        completion_reasons::CompletionReasonUnion::from_shared_with_poll(&base, &mut || false)
            .unwrap();
    for reason in reasons {
        union
            .include_reason_with_poll(reason, &mut || false)
            .unwrap();
    }
    model::ResolutionCompletion::Incomplete(union.finish_with_poll(&mut || false).unwrap())
}
#[doc(hidden)]
pub use brokk_bifrost_resolution_api::resolution::declaration_access;
pub use brokk_bifrost_resolution_api::resolution::jvm_access_policy;
pub mod python_hierarchy_policy;

#[doc(hidden)]
pub use brokk_bifrost_resolution_api::resolution::demand_overlay;
#[doc(hidden)]
pub use brokk_bifrost_resolution_api::resolution::demand_reads;
#[doc(hidden)]
pub mod engine;
#[doc(hidden)]
pub mod fact_lowering;

#[doc(hidden)]
pub mod fact_resolution;
#[doc(hidden)]
pub mod fact_source {
    #[cfg(test)]
    #[allow(unused_imports)]
    use super::batch_contracts::BatchResolutionFragmentSource;
    #[cfg(test)]
    #[allow(unused_imports)]
    use super::common_lowering_dto::LoweredDeferredMemberOwner;
    #[cfg(test)]
    #[allow(unused_imports)]
    use super::completion_ledger::CancellationEvidenceLedger;
    #[cfg(test)]
    #[allow(unused_imports)]
    use super::lowering_dto::{LoweredCoverageGap, LoweredResolutionFragment, LoweringGapOrigin};
    #[cfg(test)]
    #[allow(unused_imports)]
    use super::model::{
        BindingFragmentId, BindingNodeId, ResolutionCompletion, ResolutionIncompleteReason,
        SemanticId,
    };
    #[cfg(test)]
    #[allow(unused_imports)]
    use super::seam_profile::{self, SeamMethod};
    #[cfg(test)]
    #[allow(unused_imports)]
    use super::typed_lowering_dto::{
        LoweredBinaryOperation, LoweredBindingProjection, LoweredCallApplicabilityObligation,
        LoweredCallableSignatureProperty, LoweredConstructionRequirementProperty,
        LoweredDeclarationTypeProperty, LoweredDeclarationVisibilityProperty,
        LoweredDeclaredTypeArgument, LoweredDefinitionPropertyGap, LoweredGenericFormal,
        LoweredGenericFormalDefault, LoweredGenericTypeAliasParameter, LoweredIntrinsicSeed,
        LoweredMemberOwnerProperty, LoweredMemberScopeProperty, LoweredQualifiedSeededRoute,
        LoweredSupertypeProperty, LoweredTypeArgument, LoweredTypeComponent, LoweredTypeProduction,
        LoweredTypeTransfer, LoweredTypedFrontier, LoweredUnderlyingType,
    };
    #[cfg(test)]
    #[allow(unused_imports)]
    use brokk_bifrost_core::CancellationToken;
    #[cfg(test)]
    #[allow(unused_imports)]
    use brokk_bifrost_core::analyzer::Language;
    #[cfg(test)]
    #[allow(unused_imports)]
    use brokk_bifrost_core::analyzer::resolution_facts::{
        DeclarationTypeRole, IntrinsicTypeKind, ResolutionConstructionRequirementKind,
        ResolutionMemberAccess, ResolutionMemberKind, ResolutionMemberQualifierCompatibility,
        ResolutionNamespace, ResolutionSiteId, ResolutionSupertypeKind,
        ResolutionTypeComponentKind,
    };
    #[cfg(test)]
    #[allow(unused_imports)]
    use brokk_bifrost_core::analyzer::rust_facts::RustCfgCondition;
    #[cfg(test)]
    #[allow(unused_imports)]
    use brokk_bifrost_core::analyzer::rust_facts::RustVisibility;
    #[cfg(test)]
    #[allow(unused_imports)]
    use brokk_bifrost_core::analyzer::source_facts::{SourceDeclarationId, SourceOccurrenceId};
    #[cfg(test)]
    #[allow(unused_imports)]
    use brokk_bifrost_core::analyzer::usages::resolution_session::ResolutionSession;
    #[cfg(test)]
    #[allow(unused_imports)]
    use brokk_bifrost_core::hash::HashSet;
    pub use brokk_bifrost_resolution_api::resolution::fact_source::*;
    #[cfg(test)]
    #[allow(unused_imports)]
    use brokk_bifrost_store_api::error::{Result as StoreResult, StoreError};
    #[cfg(test)]
    #[allow(unused_imports)]
    use std::collections::{BTreeMap, BTreeSet};
    #[cfg(test)]
    #[allow(unused_imports)]
    use std::hash::Hash;
    include!("relocated_api_tests/fact_source.rs");
}
#[doc(hidden)]
pub use brokk_bifrost_resolution_api::resolution::go_external_authority;
#[doc(hidden)]
pub use brokk_bifrost_resolution_api::resolution::go_static_members;
#[doc(hidden)]
pub use brokk_bifrost_resolution_api::resolution::jvm_implicit_root;
#[doc(hidden)]
pub mod language_hooks {
    #[cfg(any(test, feature = "test-support"))]
    pub use super::solver_language_hooks::neutral_fixture;
    pub use brokk_bifrost_resolution_api::resolution::language_hooks::*;
}
#[doc(hidden)]
pub use brokk_bifrost_resolution_api::resolution::local_identity;

#[doc(hidden)]
pub mod local_writes;
#[doc(hidden)]
pub mod member_access;
#[doc(hidden)]
pub mod model {
    #[cfg(test)]
    #[allow(unused_imports)]
    use brokk_bifrost_core::analyzer::Language;
    pub use brokk_bifrost_resolution_api::resolution::model::*;
    include!("relocated_api_tests/model.rs");
}
#[doc(hidden)]
pub use brokk_bifrost_resolution_api::resolution::mounted;
#[doc(hidden)]
pub use brokk_bifrost_resolution_api::resolution::named_reasons;
#[doc(hidden)]
pub use brokk_bifrost_resolution_api::resolution::precedence;
pub mod query_obligations {
    pub use brokk_bifrost_resolution_api::resolution::query_obligations::*;
    #[cfg(any(test, feature = "test-support"))]
    pub mod replay_observations {
        pub use brokk_bifrost_resolution_api::resolution::query_obligations::replay_observations::*;
        pub fn answer_for_cache_test(
            obligations: super::QueryObligations,
        ) -> super::super::FactResolutionAnswer {
            let mut answer = super::super::fact_resolution::incomplete_fact_resolution_answer(
                None,
                super::super::ResolutionCompletion::Complete,
                &brokk_bifrost_core::CancellationToken::new(),
            );
            answer.query_obligations = obligations;
            answer
        }
    }
}
#[doc(hidden)]
pub use brokk_bifrost_resolution_api::resolution::receiver_proof_services;
#[doc(hidden)]
pub mod remount {
    #[cfg(test)]
    #[allow(unused_imports)]
    use super::batch_contracts::FactReferenceSiteMetadata;
    #[cfg(test)]
    #[allow(unused_imports)]
    use super::common_lowering_dto::{
        LoweredAdditionalDefinitionNamespace, LoweredCommonFacts, LoweredDeclaredRootRoute,
        LoweredDeclaredTypeRelation, LoweredDeferredMemberOwner, LoweredDefinitionUnitCrosswalk,
        LoweredImplHeaderPath, LoweredInherentImplementation, LoweredPackageRoute,
        LoweredReferenceLookupIdentity, LoweredRelationMember, LoweredRootImportProvenance,
        LoweredSharedLanguageFacts, LoweredTraitImplementation,
    };
    #[cfg(test)]
    #[allow(unused_imports)]
    use super::local_identity::ResolutionIdentityTranslation;
    #[cfg(test)]
    #[allow(unused_imports)]
    use super::lowering_dto::LoweredResolutionFactsWithIdentityCatalog;
    #[cfg(test)]
    #[allow(unused_imports)]
    use super::lowering_dto::{
        LoweredCoverageGap, LoweredResolutionFragment, LoweredSemanticSite,
        LoweringCoverageFrontier,
    };
    #[cfg(test)]
    #[allow(unused_imports)]
    use super::model::{
        BindingFragmentId, BindingNodeId, BindingNodeKind, EndpointSignature, LexicalChoiceRecord,
        PartialPath, PartialPathId, PartialScopedSymbol, PrecedenceStep, ResolutionCompletion,
        ResolutionIncompleteReason, ResolutionSlotValue, ResolutionTypeRef, ScopeStackPattern,
        SemanticId, StackPattern, StackVariableId, SymbolStackPattern, TypeTransferRule,
        TypedFrontierState, WitnessStep,
    };
    #[cfg(test)]
    #[allow(unused_imports)]
    use super::typed_lowering_dto::{
        LoweredBindingProjection, LoweredCallApplicabilityObligation, LoweredCallArgumentProperty,
        LoweredCallableParameterProperty, LoweredCallableResultTypeProperty,
        LoweredCallableSignatureProperty, LoweredConstructionRequirementProperty,
        LoweredDeclarationTypeProperty, LoweredDeclarationVisibilityProperty,
        LoweredDeclaredTypeArgument, LoweredDefinitionPropertyGap, LoweredGenericFormal,
        LoweredGenericFormalDefault, LoweredGenericTypeAliasParameter, LoweredIntrinsicSeed,
        LoweredMemberOwnerProperty, LoweredMemberScopeProperty, LoweredQualifiedSeededRoute,
        LoweredSourceSupertypeProperty, LoweredTypeArgument, LoweredTypeComponent,
        LoweredTypeTransfer, LoweredTypedFragment, LoweredTypedFrontier, LoweredUnderlyingType,
    };
    #[cfg(test)]
    #[allow(unused_imports)]
    use brokk_bifrost_core::CancellationToken;
    pub use brokk_bifrost_resolution_api::resolution::remount::*;
    #[cfg(test)]
    #[allow(unused_imports)]
    use std::collections::BTreeSet;
    include!("relocated_api_tests/remount.rs");
}
#[doc(hidden)]
pub mod tier_evaluator;
pub use query_obligations::{QueryObligation, QueryObligations};
mod saturation;
pub use brokk_bifrost_resolution_api::resolution::seam_profile;
pub use brokk_bifrost_resolution_api::resolution::seed_key_profile;
#[doc(hidden)]
pub mod selected_context {
    #[cfg(test)]
    #[allow(unused_imports)]
    use super::batch_contracts::BatchCandidateCompletionOutcome;
    #[cfg(test)]
    #[allow(unused_imports)]
    use super::batch_contracts::BatchCandidateMatch;
    #[cfg(test)]
    #[allow(unused_imports)]
    use super::batch_contracts::BatchCandidateRequest;
    #[cfg(test)]
    #[allow(unused_imports)]
    use super::batch_contracts::BatchResolutionFragmentSource;
    #[cfg(test)]
    #[allow(unused_imports)]
    use super::batch_contracts::CandidatePathIdentity;
    #[cfg(test)]
    #[allow(unused_imports)]
    use super::batch_contracts::ReverseCandidateGapIdentity;
    #[cfg(test)]
    #[allow(unused_imports)]
    use super::canonical_identity::CanonicalIdentityDescriptor;
    #[cfg(test)]
    #[allow(unused_imports)]
    use super::canonical_identity::CanonicalIdentityPart;
    #[cfg(test)]
    #[allow(unused_imports)]
    use super::fact_source::FactPageVisitor;
    #[cfg(test)]
    #[allow(unused_imports)]
    use super::fact_source::FactReadOutcome;
    #[cfg(test)]
    #[allow(unused_imports)]
    use super::fact_source::SelectedDeclarationAccessSource;
    #[cfg(test)]
    #[allow(unused_imports)]
    use super::fact_source::language_identity_domain;
    #[cfg(test)]
    #[allow(unused_imports)]
    use super::lexical_identity::root_export_token;
    #[cfg(test)]
    #[allow(unused_imports)]
    use super::lexical_identity::root_import_anchor_semantic;
    #[cfg(test)]
    #[allow(unused_imports)]
    use super::lexical_identity::root_import_anchor_semantic_identity;
    #[cfg(test)]
    #[allow(unused_imports)]
    use super::lexical_identity::root_import_token;
    #[cfg(test)]
    #[allow(unused_imports)]
    use super::lexical_identity::root_reference_token;
    #[cfg(test)]
    #[allow(unused_imports)]
    use super::lexical_identity::scope_head_node;
    #[cfg(test)]
    #[allow(unused_imports)]
    use super::local_identity::ResolutionLookupSemanticRecipe;
    #[cfg(test)]
    #[allow(unused_imports)]
    use super::local_identity::ResolutionSemanticIdentity;
    #[cfg(test)]
    #[allow(unused_imports)]
    use super::local_identity::SelectedResolutionMountOrdinal;
    #[cfg(test)]
    #[allow(unused_imports)]
    use super::local_identity::SharedNameInterner;
    #[cfg(test)]
    #[allow(unused_imports)]
    use super::model::BindingFragmentId;
    #[cfg(test)]
    #[allow(unused_imports)]
    use super::model::BindingNodeId;
    #[cfg(test)]
    #[allow(unused_imports)]
    use super::model::EndpointSignature;
    #[cfg(test)]
    #[allow(unused_imports)]
    use super::model::PartialPath;
    #[cfg(test)]
    #[allow(unused_imports)]
    use super::model::PartialPathId;
    #[cfg(test)]
    #[allow(unused_imports)]
    use super::model::PartialScopedSymbol;
    #[cfg(test)]
    #[allow(unused_imports)]
    use super::model::PrecedenceStep;
    #[cfg(test)]
    #[allow(unused_imports)]
    use super::model::ResolutionCompletion;
    #[cfg(test)]
    #[allow(unused_imports)]
    use super::model::ResolutionIncompleteReason;
    #[cfg(test)]
    #[allow(unused_imports)]
    use super::model::SemanticId;
    #[cfg(test)]
    #[allow(unused_imports)]
    use super::model::SharedNameId;
    #[cfg(test)]
    #[allow(unused_imports)]
    use super::model::StackPattern;
    #[cfg(test)]
    #[allow(unused_imports)]
    use super::model::StackVariableId;
    #[cfg(test)]
    #[allow(unused_imports)]
    use super::model::WitnessStep;
    #[cfg(test)]
    #[allow(unused_imports)]
    use brokk_bifrost_core::CancellationToken;
    #[cfg(test)]
    #[allow(unused_imports)]
    use brokk_bifrost_core::analyzer::Language;
    #[cfg(test)]
    #[allow(unused_imports)]
    use brokk_bifrost_core::analyzer::canonical_hash::CanonicalHasher;
    #[cfg(test)]
    #[allow(unused_imports)]
    use brokk_bifrost_core::analyzer::resolution_facts::ResolutionNamespace;
    #[cfg(test)]
    #[allow(unused_imports)]
    use brokk_bifrost_core::analyzer::resolution_facts::ResolutionRootImportAnchor;
    #[cfg(test)]
    #[allow(unused_imports)]
    use brokk_bifrost_core::analyzer::resolution_facts::ResolutionScopeId;
    #[cfg(test)]
    #[allow(unused_imports)]
    use brokk_bifrost_core::analyzer::resolution_facts::ResolutionSiteId;
    #[cfg(test)]
    #[allow(unused_imports)]
    use brokk_bifrost_core::analyzer::structural::resolution::PrecedenceTier;
    #[cfg(test)]
    #[allow(unused_imports)]
    use brokk_bifrost_core::analyzer::usages::resolution_session::ResolutionSession;
    #[cfg(test)]
    #[allow(unused_imports)]
    use brokk_bifrost_core::hash::{HashMap, HashSet};
    #[cfg(all(feature = "test-support", not(test)))]
    use brokk_bifrost_core::{
        CancellationToken, analyzer::usages::resolution_session::ResolutionSession,
    };
    pub use brokk_bifrost_resolution_api::resolution::selected_context::*;
    #[cfg(test)]
    #[allow(unused_imports)]
    use brokk_bifrost_store_api::cache_budget::{RetainedBytes, RetainedHeap};
    #[cfg(test)]
    #[allow(unused_imports)]
    use brokk_bifrost_store_api::error::Result as StoreResult;
    #[cfg(test)]
    #[allow(unused_imports)]
    use brokk_bifrost_store_api::error::StoreError;
    #[cfg(all(feature = "test-support", not(test)))]
    use brokk_bifrost_store_api::error::{Result as StoreResult, StoreError};
    #[cfg(test)]
    #[allow(unused_imports)]
    use std::collections::BTreeSet;
    #[cfg(test)]
    #[allow(unused_imports)]
    use std::sync::Arc;
    pub mod go_import {
        pub use brokk_bifrost_resolution_api::resolution::selected_context::go_import::*;
        include!("relocated_api_tests/selected_context_go_import.rs");
    }
    pub mod package {
        pub use brokk_bifrost_resolution_api::resolution::selected_context::package::*;
        include!("relocated_api_tests/selected_context_package.rs");
    }
    include!("relocated_api_tests/selected_context.rs");
    include!("relocated_api_tests/selected_context_fixtures.rs");
}
#[doc(hidden)]
pub use brokk_bifrost_resolution_api::resolution::selected_type_reads;
pub use brokk_bifrost_resolution_api::resolution::temporal_binding;
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub use brokk_bifrost_resolution_api::resolution::test_support;
#[doc(hidden)]
pub mod typed_fact_lowering {
    pub use brokk_bifrost_resolution_api::resolution::typed_fact_lowering::*;
    #[cfg(any(test, feature = "test-support"))]
    pub mod unclassified_persistence_fixture {
        pub fn unclassified_completion_lowering()
        -> super::super::LoweredResolutionFactsWithIdentityCatalog {
            let lowered = super::super::lower_resolution_facts_for_selection(
                super::super::BindingFragmentId::for_test(b"unclassified-write"),
                super::super::test_shared_names(),
                brokk_bifrost_core::analyzer::Language::Rust,
                &super::super::test_support::unsupported_expression_gap_facts(),
            );
            brokk_bifrost_resolution_api::resolution::typed_facts::unclassified_persistence_fixture::unclassified_completion_lowering(lowered)
        }
    }
}
#[doc(hidden)]
pub use brokk_bifrost_resolution_api::resolution::universe;
#[doc(hidden)]
pub use brokk_bifrost_resolution_api::resolution::vocabulary_codes;
#[doc(hidden)]
pub use brokk_bifrost_resolution_api::resolution::worker_answer;
pub use universe::UniverseEntry;

pub use universe::has_table as universe_has_table;
pub use universe::is_entry_digest as universe_is_entry_digest;
#[doc(hidden)]
pub use universe::lookup as universe_lookup;
#[doc(hidden)]
pub use universe::projects_intrinsic_definitions;

use brokk_bifrost_core::hash::HashMap;
use brokk_bifrost_core::hash::HashSet;

#[doc(hidden)]
pub use engine::cancelled_completion;

pub use fact_resolution::{
    QualifiedMemberId, QualifiedMemberInput, QualifiedMemberProvider, TypedConstructionInput,
    TypedConstructionResult, completion_without_unsupported_semantic,
};

pub use fact_source::language_identity_domain;
pub use fact_source::{QualifiedMemberRegistration, ResolutionIdentityDomain};

#[cfg(test)]
fn runtime_type_for_test(value: &str) -> ResolutionSlotValue {
    ResolutionSlotValue::runtime(
        ResolutionTypeRef::new(SemanticId::for_test(value), 0),
        false,
    )
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn positioned_identifier_for_test(
    site: u32,
    name: u32,
    role: brokk_bifrost_core::analyzer::resolution_facts::ResolutionIdentifierRole,
    namespace: brokk_bifrost_core::analyzer::resolution_facts::ResolutionNamespace,
) -> brokk_bifrost_core::analyzer::resolution_facts::PositionedIdentifierFact {
    test_support::identifier(site, name, role, namespace, None)
}

#[cfg(test)]
fn partial_path_id_for_test(value: &str) -> PartialPathId {
    PartialPathId::for_test(value)
}
pub use fact_lowering::jvm_terminal_type_gap_origin_is_safe;
pub use fact_lowering::jvm_type_prefix_gap_origin_is_safe;

pub use batch::BatchCandidateCompletionOutcome;
pub use batch::BatchCandidateMatch;
pub use batch::BatchCandidateOutcome;
pub use batch::BatchCandidateRequest;
pub use batch::BatchDefinitionNode;
pub use batch::BatchEndpointClassification;
pub use batch::BatchReferenceSeed;
pub use batch::BatchResolutionEngine;
pub use batch::BatchedReferenceAnswer;
pub use batch::CandidatePathIdentity;
pub use batch::ClassificationMemberOwnerReader;
pub use batch::FactReferenceSiteMetadata;
pub use batch::JvmSelectedRootPresence;
pub use batch::MAX_REFERENCE_SEEDS_PER_BATCH;
pub use batch::ReferenceBatchAnswer;
pub use batch::ReferenceLocalPathEvidence;
pub use batch::ReferenceSeed;
pub use batch::ReferenceSeedBatch;
pub use batch::ReferenceSeedReadOutcome;
pub use batch::ReferenceSeedReadTerminal;
pub use batch::ResolutionBatchMetrics;
pub use batch::ResolutionBatchSummary;
pub use batch::ReverseCandidateGapExclusionPlan;
pub use batch::ReverseCandidateGapIdentity;
pub use batch::ReverseReferenceSeedRequest;
pub use batch::SeedReadAuthority;
pub use batch::SeededPartialPath;
pub use batch::SeededPathKey;
pub use batch::SeededReferenceRequest;
pub use batch::{BatchResolutionFragmentSource, SelectedUniverseEntry};

pub use batch::ForwardCandidateArtifactCache;
pub use batch::MAX_REVERSE_TARGETS_PER_BATCH;
pub use batch::MAX_SOURCE_ROWS_PER_BATCH;
pub use batch::ReverseCandidateGapCoverage;
pub use batch::ReverseCandidateGapCoverageBuilder;
pub use batch::ReverseCandidateGapCoverageView;
pub use batch::ReverseCandidateGapLocation;
pub use batch::ReverseCandidateGapRow;
pub use batch::SelectedContextPathFragmentSource;

pub use canonical_identity::ResolutionIdentityDigestKey;

pub use canonical_identity::CanonicalIdentityDescriptor;
pub use canonical_identity::CanonicalIdentityHasher;
pub use canonical_identity::CanonicalIdentityNumbers;
pub use canonical_identity::CanonicalIdentityPart;
pub use canonical_identity::mounted_identity_digest;
pub use canonical_identity::selected_identity_content_digest;

pub use common_fact_lowering::LoweredDeferredMemberOwner;

pub use common_fact_lowering::LoweredReferenceLookupIdentity;
pub use common_fact_lowering::LoweredRootImportProvenance;

pub use completion_reasons::CompletionReasons;

pub use demand_overlay::DemandSelectedOverlayBlueprint;

pub use engine::PreloadedFragment;
pub use engine::PreloadedFragmentSource;
pub use engine::ReferenceSearchAnswer;
pub use engine::ResolutionQuery;

#[cfg(any(test, feature = "test-support"))]
pub use fact_lowering::fixture_names::FixtureRootImportAnchors;
#[cfg(any(test, feature = "test-support"))]
pub use fact_lowering::fixture_names::record as record_fixture_identity_catalog;
#[cfg(any(test, feature = "test-support"))]
pub use fact_lowering::fixture_names::record_selected as record_fixture_selected_identity_catalog;

pub use fact_lowering::gap_reason_semantic_identity;

pub use fact_lowering::package::LoweredGoPackageImport;
pub use fact_lowering::package::LoweredPackageMember;
pub use fact_lowering::package::LoweredPackageReference;
pub use fact_lowering::package::package_domain_semantic;

pub use fact_lowering::LoweredCandidateDirection;
pub use fact_lowering::LoweredCoverageGap;
pub use fact_lowering::LoweredResolutionFragment;
pub use fact_lowering::LoweredSemanticRole;
pub use fact_lowering::LoweredSemanticSite;
pub use fact_lowering::LoweringCoverageFrontier;
pub use fact_lowering::LoweringGapOrigin;

#[doc(hidden)]
pub use fact_lowering::alias_lookup_surface_node_identities;
pub use fact_lowering::definition_node;
pub use fact_lowering::definition_node_identity;
pub use fact_lowering::definition_semantic;
pub use fact_lowering::gap_reason_semantic;
pub use fact_lowering::hierarchy_terminal_node_identity;
pub use fact_lowering::lookup_semantic;
pub use fact_lowering::mounted_site_node;
pub use fact_lowering::mounted_site_semantic;
pub use fact_lowering::placement_gap_path_id;
pub use fact_lowering::reference_node_identity;
pub use fact_lowering::reference_semantic;
pub use fact_lowering::root_export_path_id;
pub use fact_lowering::scope_head_node;
pub use fact_lowering::scope_head_node_identity;
pub use fact_lowering::structured_import_gap_path_id;

#[cfg(any(test, feature = "test-support"))]
pub use fact_lowering::catalog_node;
#[cfg(any(test, feature = "test-support"))]
pub use fact_lowering::catalog_semantic;
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub use fact_lowering::lower_for_test;
#[cfg(any(test, feature = "test-support"))]
pub use fact_lowering::lower_lexical_for_test;

pub use fact_lowering::root_export_token;
pub use fact_lowering::root_import_anchor_for_identity;
pub use fact_lowering::root_import_anchor_semantic_identity;
pub use fact_lowering::root_import_token;

#[cfg(any(test, feature = "test-support"))]
pub use fact_resolution::PreloadedFactResolutionService;

#[doc(hidden)]
pub use fact_resolution::call_applicability::ArgumentFormalBinding;
#[doc(hidden)]
pub use fact_resolution::call_applicability::CallApplicabilityAdapter;
#[doc(hidden)]
pub use fact_resolution::call_applicability::CandidateAssessment;
#[doc(hidden)]
pub use fact_resolution::call_applicability::ConversionEvidence;
#[doc(hidden)]
pub use fact_resolution::call_applicability::ConversionKind;
#[doc(hidden)]
pub use fact_resolution::call_applicability::ImplicitReceiverLookup;
#[doc(hidden)]
pub use fact_resolution::call_applicability::ImplicitReceiverScopeKind;
#[doc(hidden)]
pub use fact_resolution::call_applicability::IntrinsicCallType;
#[doc(hidden)]
pub use fact_resolution::call_applicability::MappingAssessment;
#[doc(hidden)]
pub use fact_resolution::call_applicability::PartialOrder;
#[doc(hidden)]
pub use fact_resolution::call_applicability::TypeInCallPosition;
#[doc(hidden)]
pub use fact_resolution::call_applicability::map_call_shape;
#[doc(hidden)]
pub use fact_resolution::call_applicability::map_scala_call_shape;
#[doc(hidden)]
pub use fact_resolution::call_applicability::unresolved_argument_conversion_completion;

#[doc(hidden)]
pub use fact_resolution::AnswerMap;
pub use fact_resolution::CALLER_ENVIRONMENT;
pub use fact_resolution::CallCandidateApplicability;
#[doc(hidden)]
pub use fact_resolution::CallTypeSubstitution;
pub use fact_resolution::DemandAcyclicOutcome;
pub use fact_resolution::DemandMemberSelection;
pub use fact_resolution::DemandMemberSelectionOutcome;
pub use fact_resolution::DemandMemberSelectionRequest;
pub use fact_resolution::DemandReferenceKey;
pub use fact_resolution::DemandRelationKey;
pub use fact_resolution::DemandRootDiscovery;
pub use fact_resolution::DemandRootPlan;
pub use fact_resolution::DemandRootProvider;
pub use fact_resolution::DemandRootUnavailableReason;
pub use fact_resolution::EnvironmentId;
pub use fact_resolution::FactDemandResolution;
#[doc(hidden)]
pub use fact_resolution::FactEvaluation;
#[doc(hidden)]
pub use fact_resolution::InternedFactRow;
pub use fact_resolution::SelectedDemandState;
#[doc(hidden)]
pub use fact_resolution::StateMap;
pub use fact_resolution::{ClosedQueryScope, DemandClosureDischarges};
#[doc(hidden)]
pub use fact_resolution::{DemandFactReads, DemandOwnerRead};

pub use fact_resolution::FactBatchedReferenceAnswer;
pub use fact_resolution::FactCallableCandidateApplicability;
pub use fact_resolution::FactCallableReceiverChannels;
pub use fact_resolution::FactCallableReceiverDisposition;
pub use fact_resolution::FactCallableReceiverTargetDisposition;
pub use fact_resolution::FactReadSession;
pub use fact_resolution::FactReferenceBatchAnswer;
pub use fact_resolution::FactReferenceReceiverGap;
pub use fact_resolution::FactResolutionAnswer;
pub use fact_resolution::FactResolutionBatchSummary;
pub use fact_resolution::FactReverseReferenceBinding;
pub use fact_resolution::FactReverseResolutionMetrics;
pub use fact_resolution::FactTargetReferenceAnswer;
pub use fact_resolution::FactTargetReferenceBatchAnswer;
pub use fact_resolution::SelectedFactResolutionEngine;
pub use fact_resolution::SelectedFactResolutionSnapshot;
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub use fact_resolution::admit_base_receiver_for_test;
pub use fact_resolution::receiver_proof::BaseReceiverContextObservation;
pub use fact_resolution::{BaseReceiverRejection, DeferredBaseReceiverRequest};

#[doc(hidden)]
pub use fact_resolution::FactIntrinsicTypeDescriptor;
#[doc(hidden)]
pub use fact_resolution::FactMemberRouteKind;
#[doc(hidden)]
pub use fact_resolution::FactProjectedTypeNode;
#[doc(hidden)]
pub use fact_resolution::FactProjectedTypeNodeForm;
#[doc(hidden)]
pub use fact_resolution::FactProjectedTypeShape;
pub use fact_resolution::FactResolutionOperation;
pub use fact_resolution::ForwardOperationArtifactContext;
pub use fact_resolution::PolledCompletionAccumulator;
pub use fact_resolution::SelectedFactOperationBlueprint;
#[doc(hidden)]
pub use fact_resolution::SelectedFactOperationBlueprintConstruction;
pub use fact_resolution::SelectedReceiverSlotOverride;
#[doc(hidden)]
pub use fact_resolution::{
    CanonicalChannelDirection, CanonicalTypeIdentity, CanonicalTypeNode,
    canonical_projected_type_identity, canonical_type_identity,
};

pub use fact_resolution::linearize;
#[cfg(any(test, feature = "test-support"))]
pub use fact_resolution::reset_reverse_fact_evaluation_count_for_test;
#[cfg(any(test, feature = "test-support"))]
pub use fact_resolution::reverse_fact_evaluation_count_for_test;
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub use fact_resolution::with_full_typed_pass_for_test;
pub use fact_resolution::{
    CloseContinuationId, CloseProgress, CloseResume, CompleteSelection, HierarchyCursorScope,
    HierarchyDemandRequest, HierarchyLinearizationPolicy, HierarchyOrderBudget,
    HierarchyOrderCoverage, HierarchyOrderDecision, HierarchyOrderFrontier, HierarchyOrderHead,
    HierarchyOrderOutcome, HierarchyOrderOutcomeId, HierarchyOrderPolicyId, HierarchyOrderRequest,
    HierarchyOrderStatus, HierarchyOrderedOwner, HierarchyProvenanceView,
    HierarchyProviderAuthority, HierarchyProviderKey, HierarchyProviderObservation,
    HierarchyProviderOperand, HierarchyProviderVisit, HierarchySelectionProvenance,
    HierarchySequenceId, HierarchySequenceRole, HierarchyTailMembership, ProviderObservationStore,
    RootClosure,
};
#[doc(hidden)]
pub use fact_resolution::{LinearizationFailure, SupertypeSource};
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub use fact_resolution::{
    assert_full_typed_round_parity_by_for_test, assert_full_typed_round_parity_for_test,
};
#[doc(hidden)]
pub use hierarchy_dto::{
    HierarchyEdgeProjection, HierarchyNodeProjection, HierarchyProjection, HierarchyStop,
    RootUnavailableReason,
};

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub use fact_resolution::reset_selected_fact_operation_construction_count_for_test;
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub use fact_resolution::selected_fact_operation_construction_count_for_test;

pub use fact_source::CompanionTypeRelation;
pub use fact_source::DeclarationAccessDecision;
pub use fact_source::DeclarationAccessRequest;
pub use fact_source::DeclarationAccessRow;
pub use fact_source::JvmAliasProperty;
pub use fact_source::JvmDeclarationAccessRules;
#[doc(hidden)]
pub use fact_source::JvmImplicitRootProvider;
pub use fact_source::ReasonOwnerRow;
pub use fact_source::RustDeclarationContextSource;
pub use fact_source::RustReferenceContextSource;
pub use fact_source::SelectedDeclarationAccessSource;
pub use fact_source::SubclassAccessContext;
pub use fact_source::language_callables_occupy_value_namespace;
pub use fact_source::language_has_jvm_semantics;
#[doc(hidden)]
pub use fact_source::language_implicit_root_member_names;
#[doc(hidden)]
pub use fact_source::language_implicit_root_providers;
pub use fact_source::language_implicit_root_providers_in_namespace;
pub use fact_source::language_import_owner_steps_bind_singletons;
pub use fact_source::language_jvm_declaration_access_rules;
pub use fact_source::language_jvm_import_binary_owner;
pub use fact_source::language_jvm_package_requires_directory_agreement;
pub use fact_source::language_type_qualifiers_search_companion_members;
pub use fact_source::visit_mapped_typed_pages;
pub use fact_source::{
    ClassCreationKind, ConditionalTypeSeed, ConditionalTypeSeedContext, ConditionalTypeSeedRead,
    ImplicitAppendedBase, ImplicitBaseAuthority, ImplicitBaseInputs, ImplicitRootObject,
    ImplicitWrittenBaseObjects, SelectedDeclarationMethodAttributes, SelectedImplicitRootInput,
    SelectedSourceImplicitRoot,
};

#[doc(hidden)]
pub use fact_resolution::{NormalizedDirectParent, NormalizedDirectParents};

pub use fact_source::DeferredMemberOwnerLookupName;
pub use fact_source::DeferredMemberOwnerProof;
pub use fact_source::ExternalMemberCoordinate;
pub use fact_source::ExternalMemberIdentity;
pub use fact_source::ExternalOwnerIdentity;
pub use fact_source::FactPageVisitor;
pub use fact_source::FactReadOutcome;
pub use fact_source::FactReadTerminal;
pub use fact_source::FactRequest;
pub use fact_source::FactResolutionSource;
pub use fact_source::GoInterfaceMethod;
pub use fact_source::GoMemberDeclaration;
pub use fact_source::GoMemberDeclarationKind;
pub use fact_source::GoStructField;
pub use fact_source::JavaAccessEndpoint;
pub use fact_source::JavaInheritanceDeclaration;
pub use fact_source::JavaInheritanceDeclarationKind;
pub use fact_source::JvmAccessEndpoint;
pub use fact_source::LoweredIntrinsicTypeDescriptor;
pub use fact_source::LoweredRustDeclarationAuthority;
pub use fact_source::LoweredRustReferenceContext;
pub use fact_source::MAX_FACT_REQUESTS_PER_BATCH;
pub use fact_source::MAX_FACT_ROWS_PER_PAGE;
pub use fact_source::MAX_TYPED_FACT_REQUESTS_PER_BATCH;
pub use fact_source::MAX_TYPED_FACT_ROWS_PER_PAGE;
pub use fact_source::NamedArgumentLabel;
pub use fact_source::NamedArgumentLabelRead;
pub use fact_source::QualifiedRouteSlotLookup;
pub use fact_source::RustBuiltinDeriveMember;
pub use fact_source::RustImplementedTraits;
pub use fact_source::SelectedFactRow;
pub use fact_source::SelectedGapReasonProvenance;
pub use fact_source::SelectedInvocationRole;
pub use fact_source::SelectedQualifiedRoute;
pub use fact_source::SelectedTypeFrontierCompletion;
pub use fact_source::SelectedTypedFactSource;
pub use fact_source::SelectedTypedRow;
pub use fact_source::SelectedTypedRowIdentity;
pub use fact_source::SelectedTypedRowKey;
pub use fact_source::TypedFactPageVisitor;
pub use fact_source::TypedFactReadTerminal;
pub use fact_source::TypedFactRequest;
pub use fact_source::{FactModelMember, FactModelMemberSelection};
pub use fact_source::{SelectedJavaGapOccurrence, SelectedJavaTypeFrontierContribution};
pub use fact_source::{TypedFactInventoryEvidence, TypedFactReadOutcome};

pub use local_identity::SUPPLEMENTAL_LOCAL_KEY_BASE;

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub use local_identity::test_shared_names;

pub use local_identity::MountRebaser;
pub use local_identity::MountRebaserRegistration;
pub use local_identity::ResolutionIdentityCatalog;
pub use local_identity::ResolutionIdentityCatalogBuilder;
pub use local_identity::ResolutionLocalKey;
#[doc(hidden)]
pub use local_identity::ResolutionLookupSemanticRecipe;
pub use local_identity::ResolutionNodeIdentity;
pub use local_identity::ResolutionPathIdentity;
pub use local_identity::ResolutionSemanticIdentity;
pub use local_identity::ResolutionSemanticIdentitySpace;
pub use local_identity::ResolutionStackVariableIdentity;
pub use local_identity::SelectedLocalIdentityProvenance;
pub use local_identity::SelectedNodeMount;
pub use local_identity::SelectedNodeProvenance;
pub use local_identity::SelectedResolutionFragmentDigest;
pub use local_identity::SelectedResolutionMount;
#[doc(hidden)]
pub use local_identity::SelectedResolutionMountOrdinal;
#[doc(hidden)]
pub use local_identity::SelectedSemanticLocator;
pub use local_identity::SelectedSemanticMount;
#[doc(hidden)]
pub use local_identity::SelectedSemanticProvenance;
pub use local_identity::SelectedStageIdentityProvenance;
pub use local_identity::selected_resolution_fragment_id;

pub use local_identity::PerRequestSharedNames;
pub use local_identity::SharedNameInterner;

pub use local_identity::ResolutionIdentityTranslation;
pub use local_identity::ResolutionRegisteredIdentities;

pub use model::BindingCandidateAdmission;
pub use model::BindingFragmentId;
pub use model::BindingNodeId;
pub use model::BindingNodeKind;
pub use model::CompletionReason;
pub use model::DerivationKey;
pub use model::EndpointSignature;
pub use model::GoDefinitionNamespaces;
pub use model::PartialPath;
pub use model::PartialPathId;
pub use model::PartialScopedSymbol;
pub use model::PrecedenceStep;
pub use model::ResolutionAnswer;
pub use model::ResolutionCompletion;
pub use model::ResolutionIncompleteReason;
pub use model::ResolutionSlotValue;
pub use model::ResolutionTypeRef;
pub use model::ResolutionValueObligation;
pub use model::ResolutionWitness;
pub use model::ScopeStackPattern;
pub use model::SemanticId;
pub use model::SharedNameId;
pub use model::StackPattern;
pub use model::StackVariable;
pub use model::StackVariableId;
pub use model::SymbolStackPattern;
pub use model::TypeTransferRule;
pub use model::TypeTransferValueTransform;
pub use model::TypedFrontierState;
pub use model::WitnessStep;

pub use model::BindingOrigin;
pub use model::GoBindingClassification;
pub use model::LexicalChoiceRecord;
pub use model::UnindexedExternalFrontier;
pub use model::binding_origin_rank;
pub use model::classify_binding_namespace;
pub use model::classify_go_binding;

pub use model::ResolutionCompletionAccumulator;
pub use model::combine_completion_with_poll;

#[cfg(any(test, feature = "test-support"))]
pub use mounted::OperationBlind;

pub use mounted::Mounted;
pub use mounted::SpliceMount;
pub use mounted::into_interior;
pub use mounted::out_of_interior;

pub use remount::retarget_lexical;

#[doc(hidden)]
pub use seam_profile::SeamProfiled;

pub use selected_context::CatalogRootImportAnchors;
pub use selected_context::ReasonDeterminism;
pub use selected_context::SelectedContextIdentities;
pub use selected_context::SelectedContextOverlay;
pub use selected_context::SelectedContextOverlayCompilation;
pub use selected_context::SelectedContextPathPublication;
pub use selected_context::SelectedContextPathPublicationOutcome;
pub use selected_context::SelectedContextPathSource;
pub use selected_context::SelectedContextPathToken;
#[doc(hidden)]
pub use selected_context::SelectedExplicitImportBoundary;
pub use selected_context::SelectedJvmBridgeEvidence;
pub use selected_context::SelectedJvmBridgeProvenance;
pub use selected_context::SelectedJvmBridgeVisibility;
pub use selected_context::SelectedResolutionContextInputs;
#[doc(hidden)]
pub use selected_context::SelectedResolutionContextSet;
#[doc(hidden)]
pub use selected_context::SelectedResolutionContextValidationOutcome;
pub use selected_context::SelectedResolutionMountContext;
pub use selected_context::SelectedRootBridgeDescriptor;
pub use selected_context::SelectedRootBridgeProjection;
pub use selected_context::SelectedRootImportAnchors;
pub use selected_context::SelectedRootPathHalf;
pub use selected_context::classify_selected_root_path_half;
pub use selected_context::compile_selected_context_overlay;
pub use selected_context::compile_selected_context_overlay_in_session;
pub use selected_context::compile_selected_root_bridge;
pub use selected_context::selected_root_source_anchor;
pub use selected_context::visit_selected_root_export_half_pages;
pub use selected_context::visit_selected_root_import_half_pages;
pub use selected_context::visit_selected_root_import_half_pages_with_targets;

pub use selected_context::SelectedGoImportBindingDescriptor;
pub use selected_context::SelectedPackageBridgeDescriptor;

pub use typed_fact_lowering::ExternalMemberCoverage;
pub use typed_fact_lowering::LoweredBinaryOperation;
pub use typed_fact_lowering::LoweredBindingProjection;
pub use typed_fact_lowering::LoweredCallApplicabilityObligation;
pub use typed_fact_lowering::LoweredCallArgumentProperty;
pub use typed_fact_lowering::LoweredCallableParameterApplicability;
pub use typed_fact_lowering::LoweredCallableParameterProperty;
pub use typed_fact_lowering::LoweredCallableResultBinding;
pub use typed_fact_lowering::LoweredCallableResultTypeProperty;
pub use typed_fact_lowering::LoweredCallableReturn;
pub use typed_fact_lowering::LoweredCallableSignatureProperty;
pub use typed_fact_lowering::LoweredConstructionRequirementProperty;
pub use typed_fact_lowering::LoweredDeclarationTypeProperty;
pub use typed_fact_lowering::LoweredDeclarationValue;
pub use typed_fact_lowering::LoweredDeclarationVisibilityProperty;
pub use typed_fact_lowering::LoweredDeclaredTypeArgument;
pub use typed_fact_lowering::LoweredDefinitionPropertyGap;
pub use typed_fact_lowering::LoweredGenericFormal;
pub use typed_fact_lowering::LoweredGenericFormalDefault;
pub use typed_fact_lowering::LoweredGenericTypeAliasParameter;
pub use typed_fact_lowering::LoweredIntrinsicSeed;
pub use typed_fact_lowering::LoweredMemberOwnerProperty;
pub use typed_fact_lowering::LoweredMemberScopeProperty;
pub use typed_fact_lowering::LoweredQualifiedSeededRoute;
pub use typed_fact_lowering::LoweredSourceSupertypeProperty;
pub use typed_fact_lowering::LoweredSupertypeTarget;
pub use typed_fact_lowering::LoweredTypeArgument;
pub use typed_fact_lowering::LoweredTypeComponent;
pub use typed_fact_lowering::LoweredTypeProduction;
pub use typed_fact_lowering::LoweredTypeTransfer;
pub use typed_fact_lowering::LoweredTypedFragment;
pub use typed_fact_lowering::LoweredTypedFrontier;
pub use typed_fact_lowering::LoweredUnderlyingType;
pub use typed_fact_lowering::{LoweredSupertypeArguments, LoweredSupertypeProperty};

pub use typed_fact_lowering::call_semantic_identity;
pub use typed_fact_lowering::validate_type_identity_transfer;

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn rich_java_resolution_facts_for_test()
-> brokk_bifrost_core::analyzer::resolution_facts::FileResolutionFacts {
    const SOURCE: &str = r#"
package com.acme;
import dep.A;
import dep.*;
import static dep.Owner.FIELD;
import static dep.Owner.*;

public class Outer extends HierarchyBase {
    public class Nested {}
    public static int FIELD;
    public int qualifiedField;

    public static int method(int parameter) {
        return parameter;
    }

    public int use(A value) {
        int sourceOrderLocal = FIELD;
        this.qualifiedField = sourceOrderLocal;
        return method(value.hashCode());
    }
}
"#;
    let root = std::env::current_dir().expect("test working directory");
    let file = brokk_bifrost_core::analyzer::ProjectFile::new(root, "RichResolution.java");
    let mut parser = tree_sitter::Parser::new();
    parser
        .set_language(&tree_sitter_java::LANGUAGE.into())
        .expect("Java grammar must match the shared tree-sitter runtime");
    let tree = parser
        .parse(SOURCE, None)
        .expect("rich Java resolution fixture must parse");
    brokk_bifrost_jvm::java::declarations::parse_java_file(&file, SOURCE, &tree).resolution_facts
}

pub use lowering_dto::{
    LoweredResolutionFactsWithIdentityCatalog, assert_lookup_recipes_reach_emitted_artifact,
    assert_precedence_namespaces_reach_emitted_artifact,
};

/// Lower one blob's facts for preparation.
///
/// What this returns is walked by `resolution_prepare` and then dropped: its
/// rows carry each shared name's interning digest and the single writer turns
/// that into `resolution_identities.id`. So the runtime ids of its shared
/// names never leave it and are numbered per preparation, in the range that
/// says "no store row names this".
#[doc(hidden)]
pub fn lower_resolution_facts_with_identity_catalog(
    fragment: BindingFragmentId,
    language: brokk_bifrost_core::analyzer::Language,
    facts: &brokk_bifrost_core::analyzer::resolution_facts::FileResolutionFacts,
) -> LoweredResolutionFactsWithIdentityCatalog {
    lower_resolution_facts_for_selection(
        fragment,
        &local_identity::PerRequestSharedNames::new(),
        language,
        facts,
    )
}

/// Lower one blob's facts for the engine.
///
/// The catalog this returns is what a request meets, so its shared names carry
/// the ids the store interned them at and compare with the ids the rows hold.
#[doc(hidden)]
pub fn lower_resolution_facts_for_selection(
    fragment: BindingFragmentId,
    names: &dyn local_identity::SharedNameInterner,
    language: brokk_bifrost_core::analyzer::Language,
    facts: &brokk_bifrost_core::analyzer::resolution_facts::FileResolutionFacts,
) -> LoweredResolutionFactsWithIdentityCatalog {
    common_fact_lowering::validate_binding_facts(facts);
    let mut identities = ResolutionIdentityCatalogBuilder::new(fragment, names);
    // Only a local write needs the lexical graph to find its target. Without
    // one, attachment normalizes first and the file lowers once; with one,
    // the new join slots and failed attachment gaps must be published by both
    // lexical coverage and typed lowering, under the same identity catalog.
    let (lexical, normalized) = if facts.local_writes.is_empty() {
        let normalized = local_writes::attach_binding_values(facts, language);
        let lexical = fact_lowering::lower_file_resolution_facts_with_identities(
            &mut identities,
            language,
            normalized.as_ref(),
        );
        (lexical, normalized)
    } else {
        let lexical = fact_lowering::lower_file_resolution_facts_with_identities(
            &mut identities,
            language,
            facts,
        );
        let normalized = local_writes::attach_local_writes(facts, &lexical, &mut identities);
        let lexical = fact_lowering::lower_file_resolution_facts_with_identities(
            &mut identities,
            language,
            normalized.as_ref(),
        );
        (lexical, normalized)
    };
    let facts = normalized.as_ref();
    let typed = typed_fact_lowering::lower_typed_resolution_facts_with_identities(
        &mut identities,
        language,
        facts,
    );
    let (common, rust_gap_scan_work) =
        common_fact_lowering::lower_common_resolution_facts(&mut identities, language, facts);
    finish_lowered_resolution_facts(lexical, typed, common, identities, rust_gap_scan_work)
}

#[cfg(test)]
pub fn lower_resolution_paths_with_identity_catalog_for_test(
    mut identities: ResolutionIdentityCatalogBuilder,
    language: brokk_bifrost_core::analyzer::Language,
    nodes: Vec<(BindingNodeId, BindingNodeKind)>,
    paths: Vec<(PartialPathId, PartialPath)>,
) -> LoweredResolutionFactsWithIdentityCatalog {
    let fragment = identities.fragment();
    let lexical = LoweredResolutionFragment::new_for_test(fragment, language, nodes, paths);
    let facts = brokk_bifrost_core::analyzer::resolution_facts::FileResolutionFacts::default();
    let typed = typed_fact_lowering::lower_typed_resolution_facts_with_identities(
        &mut identities,
        language,
        &facts,
    );
    let (common, rust_gap_scan_work) =
        common_fact_lowering::lower_common_resolution_facts(&mut identities, language, &facts);
    finish_lowered_resolution_facts(lexical, typed, common, identities, rust_gap_scan_work)
}

fn finish_lowered_resolution_facts(
    lexical: fact_lowering::LoweredResolutionFragment,
    typed: typed_fact_lowering::LoweredTypedFragment,
    common: common_fact_lowering::LoweredCommonFacts,
    identities: local_identity::ResolutionIdentityCatalogBuilder,
    rust_gap_scan_work: crate::span_index::SpanScanWork,
) -> LoweredResolutionFactsWithIdentityCatalog {
    let identities = identities.finish();
    assert_lookup_recipes_reach_emitted_artifact(&lexical, &typed, &common, &identities);
    assert_precedence_namespaces_reach_emitted_artifact(&lexical, &identities);
    LoweredResolutionFactsWithIdentityCatalog {
        lexical,
        typed,
        common,
        identities: Box::new(identities),
        rust_gap_scan_work,
    }
    .rekey_dense()
}

/// Recompute one synthetic site-local typed frontier for private persistence
/// contract tests. Production callers consume the normalized lowered row
/// instead of reconstructing its identity.
#[cfg(any(test, feature = "test-support"))]
pub fn site_type_frontier_semantic_for_test(
    fragment: BindingFragmentId,
    site: brokk_bifrost_core::analyzer::resolution_facts::ResolutionSiteId,
) -> SemanticId {
    fact_lowering::fixture_names::site_type_frontier_semantic(fragment, site)
}

#[cfg(test)]
pub use fact_resolution::SelectedContextTestOracle;

pub use fact_resolution::GoInterfaceSatisfaction;
pub use fact_resolution::GoMethodSatisfaction;

#[doc(hidden)]
pub use brokk_bifrost_resolution_api::resolution::file_paths;
#[doc(hidden)]
pub use brokk_bifrost_store_api::{
    diagnostic_kinds, lexical_definition, reference_vocabulary, registry_vocabulary,
    trace_vocabulary,
};

pub use brokk_bifrost_resolution_api::resolution::diagnostics;
pub use diagnostics::ResolutionDiagnostics;
pub use engine::resolution_diagnostics;

#[cfg(test)]
pub use fact_resolution::EXPLICIT_HIERARCHY_EDGES;
#[cfg(test)]
pub use fact_resolution::with_test_member_order;

pub use fact_resolution::{
    DEFAULT_HIERARCHY_POLICY, HierarchyEdgeProvider, HierarchyLookupShape, HierarchyPolicy,
    HierarchyPolicyId, HierarchyRequestIdentity, ImplicitBaseFact, ImplicitBaseRead,
};

pub use selected_context::ExternalOwnerLanguage;

#[doc(hidden)]
pub use batch::{CandidatePathOrigin, HydratedCandidatePath};

pub use fact_source::{BasePreservationGuard, BasePreservationMembers, BasePreservationRule};

#[doc(hidden)]
pub use brokk_bifrost_resolution_api::resolution::batch_contracts;
#[doc(hidden)]
pub use brokk_bifrost_resolution_api::resolution::lookup_routes;
#[doc(hidden)]
pub use brokk_bifrost_resolution_api::resolution::lowering_dto;
#[doc(hidden)]
pub mod solver_language_hooks;

#[doc(hidden)]
pub use brokk_bifrost_resolution_api::resolution::typed_lowering_dto;

#[doc(hidden)]
pub use brokk_bifrost_resolution_api::resolution::batch_metrics;

#[doc(hidden)]
pub use brokk_bifrost_resolution_api::resolution::answer_dto;
#[doc(hidden)]
pub use brokk_bifrost_resolution_api::resolution::snapshot_api;

#[doc(hidden)]
pub use brokk_bifrost_resolution_api::resolution::common_lowering_dto;

#[doc(hidden)]
pub use brokk_bifrost_resolution_api::resolution::lexical_identity;
#[doc(hidden)]
pub use brokk_bifrost_resolution_api::resolution::package_dto;
#[doc(hidden)]
pub use brokk_bifrost_resolution_api::resolution::query_dto;

#[doc(hidden)]
pub use brokk_bifrost_resolution_api::resolution::candidate_admission;
#[doc(hidden)]
pub use brokk_bifrost_resolution_api::resolution::receiver_dto;

#[doc(hidden)]
pub mod typed_facts {
    #[cfg(test)]
    #[allow(unused_imports)]
    use super::common_lowering_dto::LoweredDeferredMemberOwner;
    #[cfg(test)]
    #[allow(unused_imports)]
    use super::common_lowering_dto::member_lookup_namespace;
    #[cfg(test)]
    #[allow(unused_imports)]
    use super::fact_source::language_identity_domain;
    #[cfg(test)]
    #[allow(unused_imports)]
    use super::fact_source::{JvmDeclarationAccessRules, language_jvm_declaration_access_rules};
    #[cfg(test)]
    #[allow(unused_imports)]
    use super::lexical_identity::{
        call_target_lookup_routes, definition_semantic, definition_semantic_identity,
        gap_reason_semantic, lookup_semantic, mounted_site_semantic, reference_node_identity,
        reference_semantic, reference_semantic_identity, scope_head_node, scope_head_node_identity,
        site_type_frontier_semantic, type_slot_semantic, type_slot_semantic_identity,
    };
    #[cfg(test)]
    #[allow(unused_imports)]
    use super::local_identity::{ResolutionIdentityCatalogBuilder, ResolutionSemanticIdentity};
    #[cfg(test)]
    #[allow(unused_imports)]
    use super::lookup_routes::lookup_routes;
    #[cfg(test)]
    #[allow(unused_imports)]
    use super::lowering_dto::LoweringGapOrigin;
    #[cfg(test)]
    #[allow(unused_imports)]
    use super::model::{
        BindingFragmentId, BindingNodeId, ResolutionCompletion, ResolutionIncompleteReason,
        ResolutionSlotValue, ResolutionTypeRef, SemanticId, TypeTransferRule,
        TypeTransferValueTransform, TypedFrontierState, clone_completion_with_poll,
    };
    #[cfg(test)]
    #[allow(unused_imports)]
    use super::{
        binder_namespace_is_declared, binding_projection_kind_rank, declaration_type_role_rank,
        never_cancelled, qualifier_compatibility_rank, required_resolution_name,
        required_resolution_scope,
    };
    #[cfg(test)]
    #[allow(unused_imports)]
    use super::{required_positioned_identifier, resolution_member_kind_rank as member_kind_rank};
    #[cfg(test)]
    #[allow(unused_imports)]
    use brokk_bifrost_core::analyzer::Language;
    #[cfg(test)]
    #[allow(unused_imports)]
    use brokk_bifrost_core::analyzer::canonical_hash::CanonicalHasher;
    #[cfg(test)]
    #[allow(unused_imports)]
    use brokk_bifrost_core::analyzer::resolution_facts::{
        BindingProjectionFact, BindingProjectionKind, DeclarationTypeRole, DeclarationTypeSlotFact,
        FileResolutionFacts, IntrinsicTypeKind, IntrinsicTypeSeedFact, MemberTypesCoverage,
        PositionedIdentifierFact, ResolutionBinderKind, ResolutionCallArgumentFact,
        ResolutionCallFact, ResolutionCallTypeArgumentFact, ResolutionCallableParameterFact,
        ResolutionCallableReceiverForm, ResolutionCallableResultTypeFact,
        ResolutionCallableResultTypeParameterFact, ResolutionCallableSignatureFact,
        ResolutionConstructionRequirementFact, ResolutionConstructionRequirementKind,
        ResolutionDeclarationValueKind, ResolutionDeclaredTypeRelationKind,
        ResolutionEngineRuleKind, ResolutionGapKind, ResolutionIdentifierRole,
        ResolutionMemberAccess, ResolutionMemberKind, ResolutionMemberOwnerFact,
        ResolutionMemberQualifierCompatibility, ResolutionNameId, ResolutionNamespace,
        ResolutionScopeFact, ResolutionScopeId, ResolutionScopeInheritance, ResolutionScopeKind,
        ResolutionSiteFact, ResolutionSiteId, ResolutionSiteKind, ResolutionSupertypeFact,
        ResolutionSupertypeKind, ResolutionTypeArgumentFact, ResolutionTypeComponentFact,
        ResolutionTypeComponentKind, ResolutionTypeConstructorKind, ResolutionTypeSlotFact,
        ResolutionTypeSlotId, ResolutionTypeSlotRole, ResolutionTypeTransferFact,
        ResolutionTypeTransferKind, ResolutionTypeTransferValueTransform, find_scope_in_chain,
    };
    #[cfg(test)]
    #[allow(unused_imports)]
    use brokk_bifrost_core::analyzer::structural::resolution::DeclaredVisibility;
    #[cfg(test)]
    #[allow(unused_imports)]
    use brokk_bifrost_core::hash::{HashMap, HashSet};
    pub use brokk_bifrost_resolution_api::resolution::typed_facts::*;
    include!("relocated_api_tests/typed_facts.rs");
}

#[doc(hidden)]
pub use brokk_bifrost_resolution_api::resolution::completion_ledger;

pub use api_helpers::*;
#[doc(hidden)]
pub use brokk_bifrost_resolution_api::resolution::api;
#[doc(hidden)]
pub use brokk_bifrost_resolution_api::resolution::api_helpers;

#[doc(hidden)]
pub use brokk_bifrost_resolution_api::resolution::hierarchy_dto;
