use brokk_bifrost_analysis::analyzer::semantic::StableDigest;
use brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelInput;
use brokk_bifrost_analysis::analyzer::workspace_authority::{
    AuthorityInputs, WorkspaceAuthorityMemo, memo_attribution,
};
use brokk_bifrost_analysis::analyzer::{FactSubject, WorkspaceFactFamily};
use brokk_bifrost_analysis::{
    delegate_inner_methods, delegate_inner_procedure_fact_methods,
    forward_relational_definition_batch, impl_forward_query_provider,
};
#[doc(hidden)]
pub mod adapter;
mod artifact;
pub(crate) mod build_evidence;
mod cache;
mod clones;
#[doc(hidden)]
pub mod dependency_discovery;
pub(crate) mod diagnostics;
mod external_field_memory;
mod failure_handlers;
mod imports;
pub(crate) mod model_receiver;
pub(super) mod native_call_relations;
#[doc(hidden)]
pub mod native_graph;
#[cfg(any(test, feature = "test-support"))]
mod native_hierarchy;
#[cfg(any(test, feature = "test-support"))]
pub use native_hierarchy::{
    GoFamilyPositiveStopProbe, assemble_go_member_family_for_test,
    stop_next_go_forward_scan_for_test, take_go_forward_scan_probe_for_test,
};
pub(super) mod native_outgoing;
#[doc(hidden)]
pub mod native_points;
#[cfg(test)]
mod resfs_model_fixture;
/// Read the request's model selection without recording a model read.
pub(super) fn selected_go_model_snapshot(
    analyzer: &dyn brokk_bifrost_analysis::analyzer::i_analyzer::IAnalyzer,
) -> Option<Arc<brokk_bifrost_analysis::analyzer::semantic_model::ActiveSemanticModelSnapshot>> {
    analyzer
        .active_query_semantic_model_snapshot()
        .expect("Go model selection requires an entry scope")
}

pub(super) fn selected_go_model_overlay(
    analyzer: &dyn brokk_bifrost_analysis::analyzer::i_analyzer::IAnalyzer,
) -> Option<Arc<brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelOverlay>> {
    analyzer.semantic_model_overlay_read().published()
}
/// Go's declared receiver rule and the independently established operand
/// shape select one preparation. Missing addressability never creates a borrow.
pub(crate) fn go_method_receiver_preparation(
    pointer_receiver: bool,
    pointer_operand: bool,
    addressable: bool,
) -> Option<brokk_bifrost_analysis::analyzer::semantic::MemberReceiverPreparation> {
    use brokk_bifrost_analysis::analyzer::semantic::MemberReceiverPreparation as Preparation;
    match (pointer_receiver, pointer_operand) {
        (true, true) => Some(Preparation::Reference),
        (true, false) => addressable.then_some(Preparation::AddressOfPlace),
        (false, true) => Some(Preparation::CopyPointee),
        (false, false) => Some(Preparation::CopyValue),
    }
}

fn go_member_value(
    receiver: brokk_bifrost_resolution::resolution::ResolutionSlotValue,
    value: brokk_bifrost_resolution::resolution::ResolutionSlotValue,
) -> brokk_bifrost_resolution::resolution::ResolutionSlotValue {
    use brokk_bifrost_resolution::resolution::ResolutionSlotValue;
    match receiver {
        ResolutionSlotValue::Runtime { .. } => ResolutionSlotValue::runtime(
            value.ty(),
            receiver.addressable() == Some(true) || receiver.ty().indirection() == 1,
        )
        .inherit_obligation(value)
        .inherit_obligation(receiver),
        ResolutionSlotValue::TypeObject(_, _) => value,
    }
}

impl brokk_bifrost_analysis::analyzer::store::StoreLanguageSupport for GoSupport {
    fn projects_member_values_through_receiver(&self) -> bool {
        true
    }

    fn namespace_definition_provider(
        &self,
    ) -> Option<
        brokk_bifrost_analysis::analyzer::store::language_support::NamespaceDefinitionProvider,
    > {
        Some(
            brokk_bifrost_analysis::analyzer::store::go_binding_rows::go_namespace_definition_provider,
        )
    }

    fn member_value(
        &self,
        receiver: Option<brokk_bifrost_resolution::resolution::ResolutionSlotValue>,
        value: brokk_bifrost_resolution::resolution::ResolutionSlotValue,
    ) -> Option<brokk_bifrost_resolution::resolution::ResolutionSlotValue> {
        Some(go_member_value(receiver?, value))
    }

    fn precedence_rules(
        &self,
    ) -> &'static dyn brokk_bifrost_resolution::resolution::precedence::PrecedenceRules {
        use brokk_bifrost_resolution::resolution::precedence;
        &precedence::GoPrecedenceRules
    }

    fn supports_direct_type_shapes(&self) -> bool {
        true
    }

    fn selected_definition_module_anchor(
        &self,
        selection: &dyn brokk_bifrost_analysis::analyzer::inventory::SelectedMountInventory,
        mount: brokk_bifrost_resolution::resolution::SelectedResolutionMountOrdinal,
        _project: &dyn brokk_bifrost_analysis::analyzer::Project,
        _file: &brokk_bifrost_analysis::analyzer::ProjectFile,
    ) -> brokk_bifrost_analysis::analyzer::store::Result<
        Option<brokk_bifrost_core::analyzer::fq_name::FqName>,
    > {
        selection.go_definition_module_anchor(mount)
    }

    fn nested_result_declaration_targets(
        &self,
        definitions: &[brokk_bifrost_resolution::resolution::SemanticId],
        members: &[(
            brokk_bifrost_resolution::resolution::SemanticId,
            &brokk_bifrost_resolution::resolution::fact_source::GoMemberDeclaration,
        )],
    ) -> Vec<brokk_bifrost_resolution::resolution::SemanticId> {
        use brokk_bifrost_resolution::resolution::fact_source::GoMemberDeclarationKind;
        let mut targets = definitions.to_vec();
        targets.extend(members.iter().filter_map(|(target, member)| {
            matches!(member.kind, GoMemberDeclarationKind::Method { .. }).then_some(*target)
        }));
        targets
    }

    fn nested_result_uses_source_signatures(&self) -> bool {
        false
    }

    fn callable_results_instantiate_nested_generic_projections(&self) -> bool {
        true
    }

    fn model_callable_owner_language(
        &self,
    ) -> Option<brokk_bifrost_resolution::resolution::ExternalOwnerLanguage> {
        Some(brokk_bifrost_resolution::resolution::ExternalOwnerLanguage::Go)
    }

    fn go_member_definition_namespaces(
        &self,
        kind: brokk_bifrost_core::analyzer::resolution_facts::ResolutionMemberKind,
    ) -> Option<brokk_bifrost_resolution::resolution::GoDefinitionNamespaces> {
        use brokk_bifrost_core::analyzer::resolution_facts::ResolutionMemberKind;
        let bits = match kind {
            ResolutionMemberKind::Field => 2,
            ResolutionMemberKind::Method => 2 | 4,
            _ => return None,
        };
        Some(brokk_bifrost_resolution::resolution::GoDefinitionNamespaces::member(bits))
    }

    fn is_configuration_input_path(&self, path: &std::path::Path) -> bool {
        matches!(
            path.file_name().and_then(|name| name.to_str()),
            Some("go.mod" | "go.sum" | "go.work" | "go.work.sum")
        ) || path.ends_with(std::path::Path::new("vendor/modules.txt"))
    }
    /// An unread go.work anywhere may put a module in workspace mode (#23169).
    fn tracks_dependency_evidence_unavailable_path(&self, path: &std::path::Path) -> bool {
        path.file_name().is_some_and(|name| name == "go.work")
    }
    fn configuration_listing_selector(
        &self,
    ) -> Option<brokk_bifrost_resolution::workspace_inputs::ConfigurationListingSelector> {
        Some(|project, listing| {
            use brokk_bifrost_core::analyzer::project::{
                Project, ProjectBuildAuthority, SharedWorkspaceFileListing,
                WorkspaceFileOmissionReason as Reason,
            };
            use brokk_bifrost_core::path_utils::exact_rel_path_key;
            use brokk_bifrost_resolution::workspace_inputs::{
                NON_EXACT_LISTING_OMISSION_REASON, listing_omission_reason_text,
            };
            fn workfile_rows(
                project: &dyn Project,
                listing: &SharedWorkspaceFileListing,
                rows: &mut Vec<(String, String)>,
            ) {
                rows.extend(
                    dependency_discovery::go_listing_omissions(
                        project,
                        listing,
                        |_| true,
                        |path| path.file_name().is_some_and(|name| name == "go.work"),
                    )
                    .into_iter()
                    .map(|row| {
                        let Some(path) = exact_rel_path_key(&row.path)
                            .or_else(|| row.path.as_os_str().is_empty().then(String::new))
                        else {
                            return (
                                row.path
                                    .ancestors()
                                    .skip(1)
                                    .find_map(exact_rel_path_key)
                                    .unwrap_or_default(),
                                NON_EXACT_LISTING_OMISSION_REASON.to_owned(),
                            );
                        };
                        (path, listing_omission_reason_text(row.reason).to_owned())
                    }),
                );
            }
            let mut rows = Vec::new();
            workfile_rows(project, listing, &mut rows);
            // A recorded selection leaves every path outside it unsupplied, and
            // the shared matcher skips that row. A full build authority admits
            // every go.work it lists as configuration, and the selection copies
            // the authority's hiding omissions, so those already reach the
            // evidence. Without one, a go.work outside the selection is never
            // read, so any unselected path may hide one.
            if listing
                .omissions()
                .iter()
                .any(|omission| omission.reason == Reason::NotSelected)
                && !matches!(
                    project.build_authority(),
                    ProjectBuildAuthority::Full { .. }
                )
            {
                rows.push((
                    String::new(),
                    listing_omission_reason_text(Reason::NotSelected).to_owned(),
                ));
            }
            rows.sort_unstable();
            rows.dedup();
            rows
        })
    }
    fn selected_dependency_file_evidence(
        &self,
        root: &std::path::Path,
        selected: &[(
            ProjectFile,
            brokk_bifrost_analysis::analyzer::ProjectSourceSnapshot,
            Option<bool>,
        )],
        limits: &brokk_bifrost_analysis::analyzer::semantic_model::DependencyFileEvidenceLimits,
    ) -> brokk_bifrost_analysis::analyzer::semantic_model::DependencyFileEvidence {
        self.selected_dependency_file_evidence_with_unavailable(
            root,
            selected,
            Default::default(),
            limits,
        )
    }
    fn selected_dependency_file_evidence_with_unavailable(
        &self,
        _root: &std::path::Path,
        selected: &[(
            ProjectFile,
            brokk_bifrost_analysis::analyzer::ProjectSourceSnapshot,
            Option<bool>,
        )],
        unavailable: brokk_bifrost_analysis::analyzer::store::SelectedUnavailableDependencyInputs<
            '_,
        >,
        limits: &brokk_bifrost_analysis::analyzer::semantic_model::DependencyFileEvidenceLimits,
    ) -> brokk_bifrost_analysis::analyzer::semantic_model::DependencyFileEvidence {
        let selected = selected
            .iter()
            .map(|(file, source, _)| (file.clone(), source.clone()))
            .collect::<Vec<_>>();
        let snapshots = selected
            .iter()
            .map(|(file, source)| build_evidence::GoBuildSnapshot {
                path: file.rel_path(),
                source: source.source(),
                oid: source.oid(),
            })
            .collect::<Vec<_>>();
        build_evidence::collect_go_build_evidence(&snapshots, unavailable, limits, None)
    }
    fn root_source_horizon_follows_provenance(&self) -> bool {
        true
    }
    fn type_in_call_position(
        &self,
    ) -> brokk_bifrost_resolution::resolution::language_hooks::TypeInCallPosition {
        brokk_bifrost_resolution::resolution::language_hooks::TypeInCallPosition::Conversion
    }

    fn type_component_projection(
        &self,
        transfer: brokk_bifrost_core::analyzer::resolution_facts::ResolutionTypeTransferKind,
        constructor: Option<
            brokk_bifrost_core::analyzer::resolution_facts::ResolutionTypeConstructorKind,
        >,
        intrinsic: Option<brokk_bifrost_resolution::resolution::universe::UniverseEntry>,
        operand: brokk_bifrost_resolution::resolution::ResolutionSlotValue,
    ) -> Option<brokk_bifrost_analysis::analyzer::languages::TypeComponentProjection> {
        use brokk_bifrost_analysis::analyzer::languages::{
            TypeComponentProjection, TypeComponentSelection as Selection,
        };
        use brokk_bifrost_core::analyzer::resolution_facts::{
            ResolutionTypeComponentKind as Component, ResolutionTypeConstructorKind as Constructor,
            ResolutionTypeTransferKind as Transfer,
        };
        use brokk_bifrost_resolution::resolution::universe::GoRangeType;

        let pointer = operand.ty().indirection();
        if pointer != 0 && !(pointer == 1 && constructor == Some(Constructor::Array)) {
            return None;
        }
        let mut addressable = None;
        let selection = match transfer {
            Transfer::ComponentIndex => {
                addressable = Some(match constructor {
                    Some(Constructor::Slice) => true,
                    Some(Constructor::Array) => pointer == 1 || operand.addressable() == Some(true),
                    _ => false,
                });
                match constructor {
                    Some(Constructor::Array | Constructor::Slice) => {
                        Selection::Component(Component::Element)
                    }
                    Some(Constructor::Map) => Selection::Component(Component::Value),
                    None if intrinsic
                        .is_some_and(|entry| entry.range_type == Some(GoRangeType::String)) =>
                    {
                        Selection::Intrinsic("byte")
                    }
                    _ => return None,
                }
            }
            Transfer::ComponentCommaOkValue if constructor == Some(Constructor::Map) => {
                addressable = Some(false);
                Selection::Component(Component::Value)
            }
            Transfer::ComponentCommaOkValue => return None,
            Transfer::ComponentIndexOk if constructor == Some(Constructor::Map) => {
                Selection::Intrinsic("bool")
            }
            Transfer::ComponentIndexOk => return None,
            Transfer::ComponentSlice => match constructor {
                Some(Constructor::Slice) => Selection::Operand,
                Some(Constructor::Array) if pointer == 1 || operand.addressable() == Some(true) => {
                    Selection::Constructed
                }
                None if intrinsic.is_some_and(|entry| entry.spelling == "untyped string") => {
                    Selection::Intrinsic("string")
                }
                None if intrinsic
                    .is_some_and(|entry| entry.range_type == Some(GoRangeType::String)) =>
                {
                    Selection::Operand
                }
                _ => return None,
            },
            Transfer::ComponentKey => match constructor {
                Some(Constructor::Array | Constructor::Slice | Constructor::Sequence) => {
                    Selection::Intrinsic("int")
                }
                Some(Constructor::Map) => Selection::Component(Component::Key),
                Some(
                    Constructor::Channel
                    | Constructor::ChannelBoth
                    | Constructor::ChannelSend
                    | Constructor::ChannelReceive,
                ) => Selection::Component(Component::Element),
                None => match intrinsic.and_then(|entry| entry.range_type) {
                    Some(GoRangeType::String) => Selection::Intrinsic("int"),
                    Some(GoRangeType::Integer) => Selection::Operand,
                    _ => return None,
                },
            },
            Transfer::ComponentValue => match constructor {
                Some(
                    Constructor::Array
                    | Constructor::Slice
                    | Constructor::Sequence
                    | Constructor::Channel
                    | Constructor::ChannelBoth
                    | Constructor::ChannelSend
                    | Constructor::ChannelReceive,
                ) => Selection::Component(Component::Element),
                Some(Constructor::Map) => Selection::Component(Component::Value),
                None if intrinsic
                    .is_some_and(|entry| entry.range_type == Some(GoRangeType::String)) =>
                {
                    Selection::Intrinsic("rune")
                }
                _ => return None,
            },
            Transfer::ComponentElement => Selection::Component(Component::Element),
            _ => unreachable!("only component transfers reach component selection"),
        };
        Some(TypeComponentProjection {
            selection,
            addressable,
        })
    }
}

#[cfg(test)]
mod native_qualifier_tests;
pub(super) mod native_rename;
pub(super) mod native_usages;
pub(crate) mod package_function_value;
#[doc(hidden)]
pub mod package_identity;
#[doc(hidden)]
pub mod selected_reverse;
mod semantic;
mod source_identity;
#[doc(hidden)]
pub mod source_storage;
pub(crate) mod type_identity_proof;
mod value_type_barriers;

use crate::analyzer::go::semantic::GoCallableMaterialization;

use brokk_bifrost_core::CancellationToken;
use brokk_bifrost_core::analyzer::model::Range;
use brokk_bifrost_core::analyzer::project::ConfigurationListingError;

use crate::analyzer::go::source_storage::CanonicalGoSourceFacts;

use brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryScope;

use brokk_bifrost_core::analyzer::query_token::QueryScope;
use brokk_bifrost_core::analyzer::query_token::QueryToken;

use brokk_bifrost_analysis::analyzer::clone_detection::detect_language_structural_clone_smells;

use brokk_bifrost_core::analyzer::common::language_for_file as file_language;
mod call_applicability;

use brokk_bifrost_analysis::analyzer::languages::DeadCodeSupport;

use brokk_bifrost_analysis::analyzer::languages::LanguageSupport;

use brokk_bifrost_analysis::analyzer::languages::ModeledExternalPackageIdentity;

use brokk_bifrost_analysis::analyzer::languages::PredeclaredBuiltinQueryStep;

use brokk_bifrost_analysis::analyzer::languages::StablePackageFunctionValueProof;

use brokk_bifrost_analysis::analyzer::languages::StructuralReceiverResolver;

use brokk_bifrost_core::analyzer::query_batch::LimitedQueryRows;
#[cfg(test)]
use brokk_bifrost_core::analyzer::type_relations::TypeRelationKind;

use brokk_bifrost_analysis::analyzer::usages::workspace_graph::UsageEcosystem;

use brokk_bifrost_core::analyzer::config::AnalyzerConfig;

use brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::AnalyzerStoreContext;

use brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::BuildProgress;

use brokk_bifrost_core::analyzer::model::CloneSmell;

use brokk_bifrost_core::analyzer::model::CloneSmellWeights;

use brokk_bifrost_core::analyzer::model::CodeUnit;

use brokk_bifrost_analysis::analyzer::analyzer_definition_lookup::ForwardQueryProvider;

use brokk_bifrost_analysis::analyzer::i_analyzer::IAnalyzer;

use brokk_bifrost_core::analyzer::capabilities::ImportAnalysisProvider;

use brokk_bifrost_core::analyzer::model::Language;

use brokk_bifrost_core::analyzer::project::Project;

use brokk_bifrost_core::analyzer::model::ProjectFile;

use brokk_bifrost_core::analyzer::model::SignatureMetadata;

use brokk_bifrost_core::analyzer::model::TestAssertionSmell;

use brokk_bifrost_core::analyzer::model::TestAssertionWeights;

use brokk_bifrost_core::analyzer::capabilities::TestDetectionProvider;

use brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::TreeSitterAnalyzer;

use brokk_bifrost_core::analyzer::capabilities::TypeAliasProvider;

use brokk_bifrost_core::analyzer::capabilities::TypeHierarchyProvider;

use brokk_bifrost_analysis::analyzer::multi_analyzer::resolve_analyzer;
use std::collections::BTreeSet;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::Ordering;

pub(crate) use crate::analyzer::go::adapter::GoAdapter;

pub use crate::analyzer::go::artifact::GoDependencyPackAdapter;

pub use crate::analyzer::go::artifact::GoModulePackProducer;

pub use artifact::GoPinnedPackage;
pub use brokk_bifrost_go::structural::{GoCallResultUseIndex, go_call_result_use};

pub use crate::analyzer::go::external_field_memory::GoAggregateOperand;

pub use crate::analyzer::go::external_field_memory::GoAggregateSourceBinding;

pub use crate::analyzer::go::external_field_memory::GoExternalField;

pub use crate::analyzer::go::external_field_memory::GoExternalFieldGap;

pub use crate::analyzer::go::external_field_memory::GoExternalFieldMemory;

pub use crate::analyzer::go::external_field_memory::GoExternalFieldQuery;

pub use crate::analyzer::go::external_field_memory::GoFieldReplayRoute;

pub use crate::analyzer::go::external_field_memory::bind_go_aggregate_operand_source;

pub use crate::analyzer::go::external_field_memory::bind_go_external_field_source;

pub use crate::analyzer::go::external_field_memory::go_aggregate_object_is_singleton;

pub use crate::analyzer::go::external_field_memory::observe_go_aggregate_object;

pub use crate::analyzer::go::external_field_memory::resolve_go_external_field;

pub use crate::analyzer::go::failure_handlers::{
    go_failure_handler_body_shapes, go_failure_handler_file_body_shapes,
};

pub(crate) use brokk_bifrost_analysis::analyzer::i_analyzer::execution_dependent;

pub use crate::analyzer::go::source_identity::GoAnonymousCallableIdentityBindingError;

pub use crate::analyzer::go::source_identity::GoArtifactCallableTarget;

pub use crate::analyzer::go::source_identity::GoBoundAnonymousCallableIdentity;

pub use crate::analyzer::go::source_identity::GoCatalogAnonymousCallableBindingError;

pub use crate::analyzer::go::source_identity::GoDeclaredTypeShape;

pub use crate::analyzer::go::source_identity::GoDeclaredTypeUnknown;

pub use crate::analyzer::go::source_identity::GoFunctionParameterShape;

pub use crate::analyzer::go::source_identity::GoFunctionTypeShape;

pub use crate::analyzer::go::source_identity::GoOuterTypeShape;

pub use crate::analyzer::go::source_identity::GoReceiverOwnerUnknown;

pub use crate::analyzer::go::source_identity::GoReceiverTypeOwner;

pub use crate::analyzer::go::source_identity::GoSourceAnchor;

pub use crate::analyzer::go::source_identity::GoSourceByteRange;

pub use crate::analyzer::go::source_identity::GoSourceDeclarationIdentity;

pub use crate::analyzer::go::source_identity::GoSourceDeclarationKind;

pub use crate::analyzer::go::source_identity::GoSourceIdentityAnalysis;

pub use crate::analyzer::go::source_identity::GoSourceIdentityGap;

pub use crate::analyzer::go::source_identity::GoSourceIdentityGapKind;

pub use crate::analyzer::go::source_identity::GoSourceName;

pub use crate::analyzer::go::source_identity::GoSourceTypeNode;

pub use crate::analyzer::go::source_identity::GoStructFieldIdentity;

pub use crate::analyzer::go::source_identity::analyze_go_package_source_identities;

pub use crate::analyzer::go::source_identity::bind_catalog_go_anonymous_callable_target;

pub use crate::analyzer::go::source_identity::bind_go_anonymous_callable_identity;
// The Go declaration walk lives in the go crate; the rest of analysis (artifact,
// semantic) still reaches its helpers through `super::declarations::`.
pub(crate) use brokk_bifrost_go::declarations;
use brokk_bifrost_go::graph::resolver::GoEdgeIndex;
use brokk_bifrost_go::graph::resolver::{
    GoGraphBuildError, GoGraphSource, GoPackageClauseProvider, GoWorkspaceIndexes,
    build_go_workspace_indexes,
};
use brokk_bifrost_go::hierarchy::GoHierarchyIndex;
pub(crate) use brokk_bifrost_go::packages;
pub(crate) use brokk_bifrost_go::packages::GO_MODULE_SCOPE_SEGMENT;
use brokk_bifrost_go::packages::invalidate_nearest_go_module_cache_for_root;
use brokk_bifrost_go::test_detection::detect_go_test_assertion_smells;

use crate::analyzer::go::cache::GoMemoCaches;

use crate::analyzer::go::clones::build_go_clone_candidate_data;

pub use crate::analyzer::go::dependency_discovery::resolve_go_semantic_pack_dependencies;

pub use brokk_bifrost_go::build_constraints::{GoBuildExpr, GoTargetScope};

pub use crate::analyzer::go::semantic::GoCallableCaptureBindingError;

pub use crate::analyzer::go::semantic::GoCaptureSlot;

pub use crate::analyzer::go::semantic::GoCaptureSlotPlan;

pub use crate::analyzer::go::semantic::GoMaterializedAnonymousCallable;

pub use crate::analyzer::go::semantic::materialize_go_anonymous_callable;

pub use crate::analyzer::go::semantic::reference_assertion_payload_type_is_exact;

pub use crate::analyzer::go::semantic::workspace_reference_assertion_accepts_payload;

pub use crate::analyzer::go::type_identity_proof::go_native_error_bound_function_value_obligations;
pub use crate::analyzer::go::type_identity_proof::go_native_error_function_value_obligations;

pub use crate::analyzer::go::type_identity_proof::go_native_error_result_obligation;

pub use crate::analyzer::go::type_identity_proof::go_native_obligation_exclusion;

// Selection belongs to one analyzer view. Copying a view transports its state
// without consulting an authority; subsequent reads still use the outer memo.
#[doc(hidden)]
#[derive(Debug)]
pub struct GoSelectionValue<T> {
    value: std::sync::RwLock<T>,
}

impl<T> GoSelectionValue<T> {
    fn new(value: T) -> Self {
        Self {
            value: std::sync::RwLock::new(value),
        }
    }
}

impl<T> brokk_bifrost_core::analyzer::memo_attribution::OverwriteMemo for GoSelectionValue<T> {
    type Value = T;

    fn overwrite(&self, value: T) {
        *self.value.write().expect("Go selection lock poisoned") = value;
    }
}

impl<T: Clone> Clone for GoSelectionValue<T> {
    fn clone(&self) -> Self {
        Self::new(
            self.value
                .read()
                .expect("Go selection lock poisoned")
                .clone(),
        )
    }
}

pub struct GoAnalyzer {
    // A new/configuration-changed Go generation needs a full pass. MultiAnalyzer
    // retains this delegate on unrelated edits, so consume this scheduling bit
    // after domain reconciliation. It certifies no inputs: even when clear,
    // discovery and the persisted-input admission predicates still run.
    requires_full_summary_reconciliation: Arc<std::sync::atomic::AtomicBool>,
    summary_receipts: Arc<std::sync::Mutex<Vec<GoReconciledContext>>>,
    inner: TreeSitterAnalyzer<GoAdapter>,
    pub(crate) memo_caches: GoMemoCaches,
    #[doc(hidden)]
    pub active_base_profile: WorkspaceAuthorityMemo<GoSelectionValue<Option<[u8; 32]>>>,
    #[doc(hidden)]
    pub build_selection_error: WorkspaceAuthorityMemo<GoSelectionValue<String>>,
    /// The toolchain-reported configuration of the base profile it hashes to.
    /// Read only through `selected_build`, which admits it when its digest is
    /// the active profile; the profile read is the authority input.
    toolchain_build: GoSelectionValue<
        Option<(
            [u8; 32],
            brokk_bifrost_go::package_discovery::GoBuildConfiguration,
            provider_reads::GoHostRoots,
        )>,
    >,
    reconciled_context_receipts: Arc<
        std::sync::Mutex<
            std::collections::HashMap<
                i64,
                Vec<brokk_bifrost_analysis::analyzer::semantic_model::ExternalDiscoveryRead>,
            >,
        >,
    >,
}

type GoSummaryDomains =
    std::collections::BTreeMap<[u8; 32], (i64, std::collections::BTreeSet<[u8; 32]>)>;

#[derive(Clone)]
struct GoReconciledContext {
    snapshot: brokk_bifrost_analysis::analyzer::store::WorkspaceSnapshotId,
    incarnation: brokk_bifrost_analysis::analyzer::store::WorkspaceProjectionIncarnation,
    candidate: Option<String>,
    base_profile: [u8; 32],
    epoch: &'static str,
    stamp: Option<(u64, i64)>,
    domains: GoSummaryDomains,
    #[cfg(test)]
    reconciliation_counts: Vec<(usize, usize, usize)>,
}

struct GoReadinessVerification<'a> {
    snapshot: &'a brokk_bifrost_analysis::analyzer::store::WorkspaceSnapshotId,
    base: &'a [u8; 32],
    epoch: &'a str,
    incarnation: brokk_bifrost_analysis::analyzer::store::WorkspaceProjectionIncarnation,
    attempted: &'a [brokk_bifrost_resolution::store_rust_go_api::GoDomainAttemptedFailures<'a>],
    candidate: Option<&'a str>,
    update: GoReadinessUpdate<'a>,
}

enum GoReadinessUpdate<'a> {
    ReadOnly {
        previous: Option<&'a GoReconciledContext>,
    },
    Reconciled {
        completed: &'a GoSummaryDomains,
        #[cfg(test)]
        reconciliation_counts: &'a [(usize, usize, usize)],
    },
}

const MAX_RECONCILED_CONTEXT_RECEIPTS: usize = 512;

#[cfg(test)]
thread_local! {
    static GO_SUMMARY_READINESS_SLOW_PATHS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

impl Clone for GoAnalyzer {
    fn clone(&self) -> Self {
        Self {
            inner: self.inner.clone(),
            summary_receipts: Arc::clone(&self.summary_receipts),
            memo_caches: self.memo_caches.clone(),
            active_base_profile: self.active_base_profile.clone(),
            build_selection_error: self.build_selection_error.clone(),
            toolchain_build: self.toolchain_build.clone(),
            reconciled_context_receipts: Arc::clone(&self.reconciled_context_receipts),
            requires_full_summary_reconciliation: Arc::clone(
                &self.requires_full_summary_reconciliation,
            ),
        }
    }
}

/// Where one axis of the selected Go build configuration came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GoBuildSettingSource {
    /// Bifrost's Go dependency-discovery configuration set it.
    Configuration,
    /// `go env` reported it for the active discovery profile, including any
    /// `GOOS`/`GOARCH` environment or `go env -w` setting.
    Toolchain,
    /// No toolchain selection is active, so the analysis host's own platform.
    Host,
}

impl GoBuildSettingSource {
    pub const fn label(self) -> &'static str {
        match self {
            Self::Configuration => "configuration",
            Self::Toolchain => "toolchain",
            Self::Host => "host",
        }
    }
}

/// One Go file under the selected build configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GoFileBuildConfiguration {
    pub selected: GoSelectedBuild,
    /// The filename suffix and directive, conjoined; `Ok(None)` when the file
    /// is unconstrained, `Err` with the directive Go rejects.
    pub constraint: Result<Option<GoBuildExpr>, String>,
    /// Whether `selected` compiles the file; `None` when a release tag or an
    /// invalid directive leaves it undecided.
    pub included: Option<bool>,
    pub goos_scope: GoTargetScope,
    pub goarch_scope: GoTargetScope,
}

/// The build configuration Go analysis runs under, with each target axis's
/// provenance.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GoSelectedBuild {
    pub build: brokk_bifrost_go::package_discovery::GoBuildConfiguration,
    pub goos_source: GoBuildSettingSource,
    pub goarch_source: GoBuildSettingSource,
}

pub(crate) fn go_import_binding_pairs(
    root: tree_sitter::Node<'_>,
    source: &str,
    mut package_name: impl FnMut(&str) -> Option<String>,
) -> Vec<(String, String)> {
    declarations::collect_go_import_infos(root, source)
        .into_iter()
        .filter_map(|info| {
            let path = info.path.as_ref()?.render_segments("/");
            if path.is_empty() {
                return None;
            }
            let local = info
                .alias
                .or_else(|| package_name(&path))
                .or(info.identifier)?;
            (!matches!(local.as_str(), "_" | ".")).then_some((local, path))
        })
        .collect()
}

#[cfg(test)]
#[track_caller]
fn activate_go_tool_context_for_test(
    fixture: &crate::inline_project::BuiltInlineTestProject,
    analyzer: &GoAnalyzer,
) -> i64 {
    use brokk_bifrost_core::cancellation::CancellationToken;

    use brokk_bifrost_analysis::analyzer::store::go_package_context::GoInputObservationOutcome;

    use brokk_bifrost_analysis::analyzer::store::go_package_context::profile_digest;

    let snapshot = analyzer.selected_snapshot_for_test().unwrap();
    let store = analyzer.inner.analyzer_store();
    let cancellation = CancellationToken::new();
    let GoInputObservationOutcome::Ready(before) =
        brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(store.as_ref())
            .observe_go_context_inputs(&snapshot, analyzer.project(), &cancellation)
            .unwrap()
    else {
        panic!("fixture Go inputs must be selected");
    };
    let mut discovery = crate::analyzer::go::dependency_discovery::discover_go_packages(
        &analyzer.inner.analyzer_config().go,
        analyzer.project(),
        &brokk_bifrost_analysis::analyzer::semantic_model::DependencyPackLimits::default(),
        Some(&cancellation),
    )
    .canonical
    .expect("Go tool discovery must publish the fixture context");
    // The root convenience discovery omits domain metadata; publication
    // needs the exact main modules just as production reconciliation does.
    discovery.domain = brokk_bifrost_go::package_discovery::go_discovery_domains(
        fixture.root(),
        &[(
            std::path::PathBuf::from("go.mod"),
            std::fs::read_to_string(fixture.root().join("go.mod")).unwrap(),
        )],
    )
    .unwrap()
    .pop()
    .expect("one fixture domain");
    let profile = profile_digest(&discovery);
    let context_id = crate::test_support::publish_go_discovery_tail_for_test(
        analyzer,
        brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(store.as_ref()),
        analyzer.project(),
        fixture.root(),
        &snapshot,
        &before,
        profile,
        discovery,
        &cancellation,
        "fixture Go inputs must remain selected",
        "Go tool publication must succeed",
    );
    reconcile_go_summaries_for_test(analyzer, context_id);
    context_id
}

#[cfg(test)]
fn reconcile_go_summaries_for_test(analyzer: &GoAnalyzer, context_id: i64) {
    let snapshot = analyzer
        .selected_snapshot_for_test()
        .expect("selected Go snapshot");
    let profile = analyzer
        .context_profile_for_test()
        .expect("selected Go native context profile");
    let cancellation = brokk_bifrost_core::cancellation::CancellationToken::new();
    let report = crate::test_support::reconcile_go_summaries_for_test(
        brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
            analyzer.inner.analyzer_store().as_ref(),
        ),
        &snapshot,
        profile,
        context_id,
        &cancellation,
    )
    .expect("reconcile summaries for the selected Go native context");
    assert!(
        report.failed.is_empty(),
        "selected Go native summary derivation must succeed: {:?}",
        report.failed
    );
}

#[cfg(test)]
#[expect(
    clippy::disallowed_methods,
    reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
)]
fn build_constrained_sibling_fixture_for_test(
    caller_source: &str,
) -> Option<(crate::inline_project::BuiltInlineTestProject, GoAnalyzer)> {
    if !std::process::Command::new("go")
        .arg("version")
        .output()
        .is_ok_and(|output| output.status.success())
    {
        eprintln!("build-constrained sibling regression requires Go discovery");
        return None;
    }
    let fixture = crate::inline_project::InlineTestProject::with_language(Language::Go)
        .file("go.mod", "module example.test/workerprofile\n\ngo 1.22\n")
        .file("service.go", caller_source)
        .file("service_linux.go", "package workerprofile\n\ntype Service struct{}\nfunc (s *Service) Run() { active() }\nfunc active() {}\n")
        .file("service_windows.go", "package workerprofile\n\ntype Service struct{}\nfunc (s *Service) Run() { ignored() }\nfunc ignored() {}\n")
        .build();
    let mut config = AnalyzerConfig::default();
    config.go.dependency_discovery.goos = Some("linux".into());
    config.go.dependency_discovery.goarch = Some("amd64".into());
    let analyzer = GoAnalyzer::new_with_config(fixture.project_dyn(), config);
    persist_live_go_sources_for_test(&analyzer);
    let context_id = activate_go_tool_context_for_test(&fixture, &analyzer);
    let roles = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(analyzer
        .inner
        .analyzer_store().as_ref())
        .read_conn()
        .unwrap()
        .prepare("SELECT DISTINCT files.source_role FROM go_package_files files JOIN go_package_instances packages USING(package_id) WHERE packages.context_id=?1 AND files.rel_path=?2")
        .unwrap()
        .query_map(rusqlite::params![context_id, "service_windows.go"], |row| row.get::<_, String>(0))
        .unwrap()
        .collect::<rusqlite::Result<Vec<_>>>()
        .unwrap();
    assert_eq!(
        roles,
        ["ignored"],
        "Go discovery excluded the sibling: {roles:?}"
    );
    for path in ["service_linux.go", "service_windows.go"] {
        assert!(
            analyzer
                .declarations(&fixture.file(path))
                .iter()
                .any(|unit| unit.identifier() == "Run"),
            "both sibling declarations must exist in the source inventory: {path}"
        );
    }
    Some((fixture, analyzer))
}

/// Reproduce a complete package publication containing an unselected saved sibling.
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn mark_go_package_complete_for_test(analyzer: &GoAnalyzer, import_path: &'static str) {
    let snapshot = analyzer
        .selected_snapshot_for_test()
        .expect("selected Go snapshot");
    let profile = analyzer
        .context_profile_for_test()
        .expect("selected Go profile");
    let store = analyzer.inner.analyzer_store();
    let context = store
        .selected_go_context(&snapshot, &profile)
        .expect("read selected Go context")
        .expect("selected Go context");
    brokk_bifrost_analysis::analyzer::store::resolution_operation::go_reverse_rows::mark_go_package_complete_for_test(
        brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(store.as_ref()), context.context_id, import_path,
    ).expect("mark selected package complete");
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
#[track_caller]
pub fn persist_live_go_sources_for_test(analyzer: &GoAnalyzer) {
    persist_analyzed_go_files_for_test(analyzer, "persist selected Go source facts for");
    // Re-persistence withdraws summaries that depended on the replaced blobs.
    // Reconcile under the same selected snapshot and profile as production.
    let snapshots = analyzer.inner.selected_workspace_snapshots();
    let snapshot = snapshots.get("go").expect("selected Go snapshot");
    let base = analyzer
        .native_context_base_profile()
        .expect("selected Go base profile");
    let store = analyzer.inner.analyzer_store();
    let mut contexts = std::collections::BTreeMap::new();
    for file in analyzer.get_analyzed_files() {
        let path = brokk_bifrost_core::path_utils::rel_path_string(&file);
        for (context, profile) in store
            .go_contexts_for_file(snapshot, &base, &path)
            .expect("selected Go contexts")
        {
            contexts.insert(context.context_id, profile);
        }
    }
    for (context_id, profile) in contexts {
        let report =
            brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(store.as_ref())
                .reconcile_unit_summaries(
                    snapshot,
                    brokk_bifrost_analysis::analyzer::store::go_unit_summaries::GoUnitSummaries {
                        context_id,
                        profile,
                    },
                    &brokk_bifrost_core::cancellation::CancellationToken::new(),
                )
                .expect("reconcile summaries after persisting selected Go sources");
        assert!(
            report.failed.is_empty(),
            "selected Go summary reconciliation failed: {:?}",
            report.failed
        );
    }
    let token = brokk_bifrost_core::CancellationToken::new();
    let outcome = analyzer
        .ensure_resolution_for_tool(&token, &token)
        .expect("prepare selected Go resolution");
    assert!(
        matches!(
            outcome,
            brokk_bifrost_analysis::analyzer::ResolutionEnsureOutcome::Ready(_)
        ),
        "{outcome:?}"
    );
}

#[cfg(any(test, feature = "test-support"))]
pub(crate) fn prepare_go_for_test(analyzer: &GoAnalyzer) {
    let token = brokk_bifrost_core::CancellationToken::new();
    let outcome = analyzer
        .ensure_resolution_for_tool(&token, &token)
        .expect("prepare Go resolution");
    assert!(
        matches!(
            outcome,
            brokk_bifrost_analysis::analyzer::ResolutionEnsureOutcome::Ready(_)
        ),
        "{outcome:?}"
    );
}

#[cfg(any(test, feature = "test-support"))]
#[track_caller]
pub(crate) fn persist_analyzed_go_files_for_test(analyzer: &GoAnalyzer, message: &str) {
    for file in analyzer.get_analyzed_files() {
        assert!(
            analyzer
                .inner
                .write_live_file_to_store_for_test(&file)
                .is_some(),
            "{message} {file}"
        );
    }
}

impl_forward_query_provider!(GoAnalyzer);

impl brokk_bifrost_go::source_facts::GoSourceFactProvider for GoAnalyzer {
    fn go_source_facts(
        &self,
        _token: QueryToken<'_>,
        file: &ProjectFile,
    ) -> Option<
        Arc<
            brokk_bifrost_core::retention_budget::Accounted<
                brokk_bifrost_go::source_facts::GoFileSourceFacts,
            >,
        >,
    > {
        self.inner
            .canonical_go_source_facts(file, &self.memo_caches.source_facts)
    }
}

/// A bounded absence evaluation observed cancellation and proves nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct BoundedAbsenceCancelled;

enum AbsenceContext {
    Missing,
    Transient,
    Ready(Arc<cache::ListingAbsenceContext>),
}

enum AbsenceGate {
    Deny,
    Allow,
    Bounded(Arc<cache::ListingAbsenceContext>),
}

impl GoAnalyzer {
    fn verify_and_record_summary_readiness(
        &self,
        store: &Arc<brokk_bifrost_analysis::analyzer::store::AnalyzerStore>,
        request: &GoReadinessVerification<'_>,
        cancellation: &brokk_bifrost_core::CancellationToken,
    ) -> brokk_bifrost_analysis::analyzer::store::Result<bool> {
        const MAX_WITNESS_READ_FAILURES: usize = 16;
        let mut witness_read_failures = 0usize;
        loop {
            if cancellation.is_cancelled() {
                return Ok(false);
            }
            let Some(witness_before) = store.publication_commit_witness() else {
                witness_read_failures += 1;
                if witness_read_failures >= MAX_WITNESS_READ_FAILURES {
                    return Ok(false);
                }
                std::thread::yield_now();
                continue;
            };
            let Some(selected) = store.go_selected_contexts_summaries_ready(
                request.snapshot,
                request.base,
                request.epoch,
                request.incarnation,
                request.attempted,
            )?
            else {
                return Ok(false);
            };
            #[cfg(test)]
            unit_summary_incremental_tests::run_after_readiness_check();
            let epoch = brokk_bifrost_analysis::analyzer::resolution_backfill::ResolutionBackfillProvider::resolution_epoch(self);
            if request.epoch != epoch
                || (brokk_bifrost_core::analyzer::carried_context::has_candidate_publication()
                    && store
                        .current_candidate_fence_id(&request.snapshot.workspace_id)
                        .as_deref()
                        != request.candidate)
                || matches!(&request.update, GoReadinessUpdate::Reconciled { completed, .. } if selected.len() != completed.len() || selected.iter().any(|(profile, context)| completed.get(profile).is_none_or(|(id, _)| id != context)))
            {
                return Ok(false);
            }
            let mut receipts = self.summary_receipts.lock().unwrap();
            if request.epoch != brokk_bifrost_analysis::analyzer::resolution_backfill::ResolutionBackfillProvider::resolution_epoch(self) { return Ok(false) }
            let Some(witness_after) = store.publication_commit_witness() else {
                drop(receipts);
                witness_read_failures += 1;
                if witness_read_failures >= MAX_WITNESS_READ_FAILURES {
                    return Ok(false);
                }
                std::thread::yield_now();
                continue;
            };
            witness_read_failures = 0;
            if witness_after != witness_before {
                drop(receipts);
                std::thread::sleep(std::time::Duration::from_millis(1));
                continue;
            }
            let domains = match &request.update {
                GoReadinessUpdate::ReadOnly { previous } => {
                    if selected.is_empty() || witness_before.quiescent_stamp.is_none() {
                        return Ok(true);
                    }
                    selected
                        .into_iter()
                        .map(|(profile, context)| {
                            let failed = previous
                                .and_then(|r| r.domains.get(&profile))
                                .filter(|(id, _)| *id == context)
                                .map(|(_, keys)| keys.clone())
                                .unwrap_or_default();
                            (profile, (context, failed))
                        })
                        .collect()
                }
                GoReadinessUpdate::Reconciled { completed, .. } => (*completed).clone(),
            };
            receipts.retain(|r| {
                r.snapshot != *request.snapshot
                    || r.base_profile != *request.base
                    || r.incarnation != request.incarnation
                    || r.candidate.as_deref() != request.candidate
            });
            if receipts.len() >= 32 {
                receipts.clear();
            }
            receipts.push(GoReconciledContext {
                snapshot: request.snapshot.clone(),
                incarnation: request.incarnation,
                candidate: request.candidate.map(str::to_owned),
                base_profile: *request.base,
                epoch,
                stamp: witness_before.quiescent_stamp,
                domains,
                #[cfg(test)]
                reconciliation_counts: match &request.update {
                    GoReadinessUpdate::ReadOnly { .. } => Default::default(),
                    GoReadinessUpdate::Reconciled {
                        reconciliation_counts,
                        ..
                    } => reconciliation_counts.to_vec(),
                },
            });
            if matches!(request.update, GoReadinessUpdate::Reconciled { .. })
                && witness_before.quiescent_stamp.is_some()
            {
                self.requires_full_summary_reconciliation
                    .store(false, std::sync::atomic::Ordering::Release);
            }
            return Ok(true);
        }
    }

    fn summary_context_ready(
        &self,
        store: &Arc<brokk_bifrost_analysis::analyzer::store::AnalyzerStore>,
        epoch: &str,
        cancellation: &brokk_bifrost_core::CancellationToken,
    ) -> brokk_bifrost_analysis::analyzer::store::Result<bool> {
        if cancellation.is_cancelled() {
            return Ok(false);
        }
        let snapshots = self.inner.selected_workspace_snapshots();
        let Some(snapshot) = snapshots.get("go") else {
            return Ok(false);
        };
        let stamp = store.publication_stamp();
        let candidate =
            if brokk_bifrost_core::analyzer::carried_context::has_candidate_publication() {
                store.current_candidate_fence_id(&snapshot.workspace_id)
            } else {
                None
            };
        if brokk_bifrost_core::analyzer::carried_context::has_candidate_publication()
            && candidate.is_none()
        {
            return Ok(false);
        }
        let expected_epoch = brokk_bifrost_analysis::analyzer::resolution_backfill::ResolutionBackfillProvider::resolution_epoch(self);
        if epoch != expected_epoch {
            return Ok(false);
        }
        // Missing context is an explicit native-context refusal, not missing
        // per-file resolution. Leave no receipt so a later publication is checked.
        let Some(base) = self.native_context_base_profile() else {
            return Ok(true);
        };
        if stamp.is_some()
            && self.summary_receipts.lock().unwrap().iter().any(|r| {
                r.snapshot == *snapshot
                    && r.base_profile == base
                    && r.candidate == candidate
                    && r.epoch == epoch
                    && r.stamp == stamp
            })
        {
            return Ok(true);
        }
        #[cfg(test)]
        GO_SUMMARY_READINESS_SLOW_PATHS.with(|count| count.set(count.get() + 1));
        let incarnation = store.capture_workspace_projection_incarnation(snapshot)?;
        let previous = self
            .summary_receipts
            .lock()
            .unwrap()
            .iter()
            .find(|r| {
                r.snapshot == *snapshot
                    && r.incarnation == incarnation
                    && r.base_profile == base
                    && r.candidate == candidate
                    && r.epoch == epoch
            })
            .cloned();
        let failures: Vec<_> = previous
            .as_ref()
            .into_iter()
            .flat_map(|r| r.domains.iter())
            .map(|(profile, (context, keys))| {
                (*profile, *context, keys.iter().copied().collect::<Vec<_>>())
            })
            .collect();
        let attempted: Vec<_> = failures
            .iter()
            .map(|(profile, context_id, failed_units)| {
                brokk_bifrost_resolution::store_rust_go_api::GoDomainAttemptedFailures {
                    profile: *profile,
                    context_id: *context_id,
                    failed_units,
                }
            })
            .collect();
        self.verify_and_record_summary_readiness(
            store,
            &GoReadinessVerification {
                snapshot,
                base: &base,
                epoch,
                incarnation,
                attempted: &attempted,
                candidate: candidate.as_deref(),
                update: GoReadinessUpdate::ReadOnly {
                    previous: previous.as_ref(),
                },
            },
            cancellation,
        )
    }

    fn note_summary_context_publication(
        &self,
        base_profile: [u8; 32],
        profile: [u8; 32],
        context_id: i64,
    ) {
        let receipts = self.summary_receipts.lock().unwrap();
        if receipts.iter().any(|receipt| {
            receipt.base_profile == base_profile
                && receipt
                    .domains
                    .get(&profile)
                    .is_none_or(|(old, _)| *old != context_id)
        }) {
            self.requires_full_summary_reconciliation
                .store(true, std::sync::atomic::Ordering::Release);
        }
    }

    pub(crate) fn prepared_result_shape_syntax(
        &self,
        token: brokk_bifrost_core::analyzer::query_token::QueryToken<'_>,
        file: &ProjectFile,
    ) -> Option<std::sync::Arc<brokk_bifrost_core::analyzer::prepared_syntax::PreparedSyntaxTree>>
    {
        self.inner.prepared_syntax(token, file)
    }

    fn profile_read(&self) -> std::sync::RwLockReadGuard<'_, Option<[u8; 32]>> {
        self.active_base_profile.read(
            &memo_attribution(self),
            |lock| lock.value.read().expect("Go base profile lock poisoned"),
            |value| {
                workspace_facts::selection_input(
                    "profile",
                    workspace_facts::profile_answer(**value),
                )
            },
        )
    }

    /// A pure overwrite: the selected profile is decided by the caller, so the
    /// write records no read.
    fn set_profile(&self, profile: Option<[u8; 32]>) {
        self.active_base_profile.overwrite(profile);
    }

    fn selection_error_read(&self) -> std::sync::RwLockReadGuard<'_, String> {
        self.build_selection_error.read(
            &memo_attribution(self),
            |lock| lock.value.read().expect("Go build selection lock poisoned"),
            |value| match workspace_facts::selection_error_answer(value) {
                Some(answer) => workspace_facts::selection_input("error", answer),
                None => AuthorityInputs::Unnamed,
            },
        )
    }

    /// A pure overwrite: the error is decided by the caller, so the write
    /// records no read.
    fn set_selection_error(&self, error: String) {
        self.build_selection_error.overwrite(error);
    }

    #[doc(hidden)]
    pub fn build_selection_error(&self) -> Option<String> {
        if self.inner.analyzer_config().go.dependency_discovery.mode
            == brokk_bifrost_core::analyzer::config::GoDependencyDiscoveryMode::Disabled
        {
            return Some("Go dependency discovery is disabled".into());
        }
        let error = self.selection_error_read();
        (!error.is_empty()).then(|| error.clone())
    }

    #[doc(hidden)]
    pub fn record_build_selection(
        &self,
        outcome: &dependency_discovery::GoDiscoveryOutcome,
    ) -> brokk_bifrost_analysis::analyzer::store::Result<()> {
        // Cancellation is not a new build selection. Preserve the last selection
        // and its source inventory for later requests.
        if outcome.semantic_packs.cancelled {
            return Ok(());
        }
        let error = if self.inner.analyzer_config().go.dependency_discovery.mode
            == brokk_bifrost_core::analyzer::config::GoDependencyDiscoveryMode::Disabled
        {
            "Go dependency discovery is disabled".to_owned()
        } else if let Some(failure) = outcome
            .canonical
            .as_ref()
            .and_then(|canonical| canonical.failure.as_ref())
        {
            failure.clone()
        } else if outcome.canonical.is_none() {
            outcome
                .failure_message()
                .map(str::to_owned)
                .unwrap_or_else(|| "Go discovery did not produce a selected build context".into())
        } else {
            String::new()
        };
        self.set_selection_error(error);
        if outcome.canonical.is_none() {
            // A failed discovery must not keep a previous tool profile active.
            self.set_profile(None);
            // With no profile, refresh_source_inventory always takes its
            // source-inventory branch. The dispatch is known from the value just
            // written, so it is not read again: a read here would certify this
            // capture's own intermediate output, which the source-inventory
            // activation below replaces, and the receipt could never verify.
            if let Some(snapshot) = self.inner.selected_workspace_snapshots().get("go").cloned() {
                let published = self.refresh_source_inventory_at(
                    &snapshot,
                    &brokk_bifrost_core::cancellation::CancellationToken::new(),
                )?;
                // A lost publication leaves no source-inventory profile active,
                // which a fresh discovery on the current head would activate.
                // This discovery's result then does not describe the head, so
                // it must not carry; a later request retries it.
                if !matches!(
                    published,
                    brokk_bifrost_analysis::analyzer::store::go_package_context::GoContextPublicationOutcome::Published(_)
                ) {
                    brokk_bifrost_analysis::analyzer::dependency_support::refuse_external_discovery_reads();
                }
            }
        }
        Ok(())
    }

    pub(crate) fn fallback_graph_exclusion(
        &self,
        file: &ProjectFile,
        _modules: &[brokk_bifrost_go::packages::GoModuleRoot],
    ) -> Option<brokk_bifrost_analysis::analyzer::store::resolution_operation::graph_stage::GraphFileSkipReason>
{
        use brokk_bifrost_analysis::analyzer::store::resolution_operation::graph_stage::GraphFileSkipReason;
        // The fallback runs only when no toolchain selection is active.
        let build = brokk_bifrost_go::package_discovery::host_build_configuration(
            &self.inner.analyzer_config().go.dependency_discovery,
        );
        if !brokk_bifrost_go::packages::source_filename_matches_target(
            file,
            &build.goos,
            &build.goarch,
        ) {
            return Some(GraphFileSkipReason::ExcludedBuildSelection);
        }
        if let Some(root) = self.workspace_path_index().unnamed_module_root(file) {
            return Some(GraphFileSkipReason::OutsideSelectedModules {
                module_path: brokk_bifrost_core::path_utils::workspace_relative_slash_path(root),
            });
        }
        None
    }

    #[doc(hidden)]
    pub fn selected_build_configuration(
        &self,
    ) -> brokk_bifrost_go::package_discovery::GoBuildConfiguration {
        self.selected_build().build
    }

    /// One Go file's build constraint, whether the selected configuration
    /// compiles it, and the targets it can be compiled for at all (#9048).
    /// `None` when the file's syntax is unavailable.
    pub fn file_build_configuration(
        &self,
        token: brokk_bifrost_core::analyzer::query_token::QueryToken<'_>,
        file: &ProjectFile,
    ) -> Option<GoFileBuildConfiguration> {
        use brokk_bifrost_go::build_constraints::{
            go_build_constraint_comments, go_file_build_constraint, go_tag_under, go_target_scopes,
        };
        let syntax = self.inner.prepared_syntax(token, file)?;
        let directives = go_build_constraint_comments(syntax.tree().root_node(), syntax.source());
        let constraint = go_file_build_constraint(file.rel_path(), &directives);
        let selected = self.selected_build();
        let included = match &constraint {
            Ok(None) => Some(true),
            Ok(Some(expr)) => expr.eval(&mut |tag| go_tag_under(&selected.build, tag)),
            Err(_) => None,
        };
        let (goos_scope, goarch_scope) = go_target_scopes(&constraint);
        Some(GoFileBuildConfiguration {
            selected,
            constraint,
            included,
            goos_scope,
            goarch_scope,
        })
    }

    /// The configuration of the active toolchain discovery profile, or the
    /// host's platform under Bifrost's configured overrides when none is active.
    pub fn selected_build(&self) -> GoSelectedBuild {
        let config = &self.inner.analyzer_config().go.dependency_discovery;
        let active = self.native_context_base_profile();
        let toolchain = self
            .toolchain_build
            .value
            .read()
            .expect("Go toolchain build lock poisoned")
            .as_ref()
            .filter(|(digest, _, _)| Some(*digest) == active)
            .map(|(_, build, _)| build.clone());
        let unconfigured = if toolchain.is_some() {
            GoBuildSettingSource::Toolchain
        } else {
            GoBuildSettingSource::Host
        };
        let source = |configured: bool| {
            if configured {
                GoBuildSettingSource::Configuration
            } else {
                unconfigured
            }
        };
        GoSelectedBuild {
            build: toolchain.unwrap_or_else(|| {
                brokk_bifrost_go::package_discovery::host_build_configuration(config)
            }),
            goos_source: source(config.goos.is_some()),
            goarch_source: source(config.goarch.is_some()),
        }
    }

    /// The host toolchain's GOROOT and GOMODCACHE of the profile `base`, from
    /// the hardened discovery capture that profile hashes, or `None` when this
    /// view has no toolchain selection of that profile. These are the only
    /// roots outside the checkout from which a provider read is authorized.
    fn host_roots(&self, base: &[u8; 32]) -> Option<provider_reads::GoHostRoots> {
        self.toolchain_build
            .value
            .read()
            .expect("Go toolchain build lock poisoned")
            .as_ref()
            .filter(|(digest, _, _)| digest == base)
            .map(|(_, _, roots)| roots.clone())
    }

    pub(crate) fn update_all_with_progress(
        &self,
        progress: Option<brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::BuildProgress>,
    ) -> Self {
        brokk_bifrost_core::analyzer::project_reads::without_project_reads(|| {
            invalidate_nearest_go_module_cache_for_root(self.inner.project().root());
            let inner = self.inner.update_all_with_progress(progress);
            Self {
                inner,
                summary_receipts: if self.inner.candidate_publication_active() {
                    Arc::default()
                } else {
                    Arc::clone(&self.summary_receipts)
                },
                requires_full_summary_reconciliation: Arc::new(std::sync::atomic::AtomicBool::new(
                    true,
                )),
                memo_caches: GoMemoCaches::new(
                    self.inner.analyzer_store().retention_budget(),
                    self.memo_caches.budget_bytes(),
                ),
                active_base_profile: self.active_base_profile.clone(),
                build_selection_error: self.build_selection_error.clone(),
                toolchain_build: self.toolchain_build.clone(),
                reconciled_context_receipts: if self.inner.candidate_publication_active() {
                    Arc::default()
                } else {
                    Arc::clone(&self.reconciled_context_receipts)
                },
            }
            .with_source_inventory()
        })
    }

    /// The selected Go snapshot the unit-summary differential test reads.
    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn selected_snapshot_for_test(
        &self,
    ) -> Option<brokk_bifrost_analysis::analyzer::store::WorkspaceSnapshotId> {
        self.inner.selected_workspace_snapshots().get("go").cloned()
    }

    #[doc(hidden)]
    pub fn native_context_base_profile(&self) -> Option<[u8; 32]> {
        workspace_facts::selected_profile_with_membership(self)
    }

    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn membership_scan_count_for_test(&self) -> usize {
        self.inner
            .active_query_request_memo::<workspace_facts::GoMembershipMemo>()
            .map_or(0, |memo| {
                memo.scans.load(std::sync::atomic::Ordering::Relaxed)
            })
    }

    #[doc(hidden)]
    pub fn context_profile_for_file(&self, path: &str) -> Option<[u8; 32]> {
        let base = self.native_context_base_profile()?;
        let snapshots = self.inner.selected_workspace_snapshots();
        let snapshot = snapshots.get("go")?;
        match self
            .inner
            .analyzer_store()
            .go_owner_context_for_file(snapshot, &base, path)
        {
            Ok(mut contexts) => {
                assert!(
                    contexts.len() <= 1,
                    "one workspace source belongs to one domain: {contexts:?}"
                );
                contexts.pop().map(|(_, profile)| profile)
            }
            Err(error) => {
                self.inner.record_store_error(error);
                None
            }
        }
    }

    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn context_profile_for_test(&self) -> Option<[u8; 32]> {
        self.get_analyzed_files().iter().find_map(|file| {
            self.context_profile_for_file(&brokk_bifrost_core::path_utils::rel_path_string(file))
        })
    }

    #[doc(hidden)]
    pub fn activate_native_context_profile(
        &self,
        snapshot: &brokk_bifrost_analysis::analyzer::store::WorkspaceSnapshotId,
        profile: [u8; 32],
    ) -> brokk_bifrost_analysis::analyzer::store::Result<bool> {
        if self.inner.selected_workspace_snapshots().get("go") != Some(snapshot) {
            return Ok(false);
        }
        #[cfg(test)]
        unit_summary_incremental_tests::check_busy(
            unit_summary_incremental_tests::BusySite::ProfileRead,
        )?;
        let Some(base) = self
            .inner
            .analyzer_store()
            .go_context_base_profile_digest(snapshot, profile)?
        else {
            return Ok(false);
        };
        self.set_profile(Some(base));
        Ok(true)
    }

    fn refresh_source_inventory(&self) -> brokk_bifrost_analysis::analyzer::store::Result<()> {
        use brokk_bifrost_analysis::analyzer::store::go_package_context::source_inventory_profile;
        let Some(snapshot) = self.inner.selected_workspace_snapshots().get("go").cloned() else {
            return Ok(());
        };
        let cancellation = brokk_bifrost_core::cancellation::CancellationToken::new();
        let outcome = match self.native_context_base_profile() {
            Some(active) if active != source_inventory_profile() => {
                self.reconcile_source_inventory_at(&snapshot, &cancellation)
            }
            _ => self.refresh_source_inventory_at(&snapshot, &cancellation),
        }?;
        match outcome {
            brokk_bifrost_analysis::analyzer::store::go_package_context::GoContextPublicationOutcome::Published(_) => Ok(()),
            brokk_bifrost_analysis::analyzer::store::go_package_context::GoContextPublicationOutcome::Cancelled => {
                Err(brokk_bifrost_analysis::analyzer::store::StoreError::cancelled("Go source-inventory publication cancelled"))
            }
            brokk_bifrost_analysis::analyzer::store::go_package_context::GoContextPublicationOutcome::InputsChanged => {
                brokk_bifrost_analysis::analyzer::dependency_support::refuse_external_discovery_reads();
                Ok(())
            }
        }
    }

    fn refresh_source_inventory_at(
        &self,
        snapshot: &brokk_bifrost_analysis::analyzer::store::WorkspaceSnapshotId,
        cancellation: &brokk_bifrost_core::cancellation::CancellationToken,
    ) -> brokk_bifrost_analysis::analyzer::store::Result<
        brokk_bifrost_analysis::analyzer::store::go_package_context::GoContextPublicationOutcome,
    > {
        use brokk_bifrost_analysis::analyzer::store::go_package_context::{
            GoContextPublicationOutcome, source_inventory_profile,
        };
        let outcome = self.reconcile_source_inventory_at(snapshot, cancellation)?;
        if matches!(outcome, GoContextPublicationOutcome::Published(_)) {
            if cancellation.is_cancelled() {
                return Ok(GoContextPublicationOutcome::Cancelled);
            }
            if !self.activate_native_context_profile(snapshot, source_inventory_profile())? {
                return Ok(GoContextPublicationOutcome::InputsChanged);
            }
        }
        Ok(outcome)
    }

    fn reconcile_source_inventory_at(
        &self,
        snapshot: &brokk_bifrost_analysis::analyzer::store::WorkspaceSnapshotId,
        cancellation: &brokk_bifrost_core::cancellation::CancellationToken,
    ) -> brokk_bifrost_analysis::analyzer::store::Result<
        brokk_bifrost_analysis::analyzer::store::go_package_context::GoContextPublicationOutcome,
    > {
        invalidate_nearest_go_module_cache_for_root(self.inner.project().root());
        use brokk_bifrost_analysis::analyzer::store::go_package_context::GoContextPublicationOutcome;
        if cancellation.is_cancelled() {
            return Ok(GoContextPublicationOutcome::Cancelled);
        }
        if self.inner.selected_workspace_snapshots().get("go") != Some(snapshot) {
            return Ok(GoContextPublicationOutcome::InputsChanged);
        }
        let outcome = self.inner.analyzer_store().publish_go_source_context(
            snapshot.clone(),
            self.inner.project().root(),
            cancellation,
        )?;
        if let GoContextPublicationOutcome::Published(identity) = &outcome {
            let profile = brokk_bifrost_analysis::analyzer::store::go_package_context::source_inventory_profile();
            self.note_summary_context_publication(profile, profile, identity.context_id);
        }
        Ok(if cancellation.is_cancelled() {
            GoContextPublicationOutcome::Cancelled
        } else {
            outcome
        })
    }

    #[cfg(test)]
    #[allow(clippy::too_many_arguments)]
    fn reconcile_discovered_unit_summaries(
        &self,
        store: &brokk_bifrost_analysis::analyzer::store::AnalyzerStore,
        snapshot: &brokk_bifrost_analysis::analyzer::store::WorkspaceSnapshotId,
        incarnation: brokk_bifrost_analysis::analyzer::store::WorkspaceProjectionIncarnation,
        context_id: i64,
        profile: [u8; 32],
        previous_context: Option<i64>,
        cancellation: &brokk_bifrost_core::cancellation::CancellationToken,
    ) -> brokk_bifrost_analysis::analyzer::store::Result<
        brokk_bifrost_analysis::analyzer::store::unit_summaries::UnitSummaryReconciliation,
    > {
        use brokk_bifrost_analysis::analyzer::store::go_package_context::{
            GoUnitSummaryAdmission, GoUnitSummaryRequest,
        };
        #[cfg(test)]
        unit_summary_incremental_tests::check_busy(
            unit_summary_incremental_tests::BusySite::SummaryWrite,
        )?;
        let admission = if !self
            .requires_full_summary_reconciliation
            .load(std::sync::atomic::Ordering::Acquire)
            && previous_context == Some(context_id)
        {
            GoUnitSummaryAdmission::Retained
        } else {
            GoUnitSummaryAdmission::Full
        };
        let result = store.reconcile_go_unit_summaries_in_projection(
            snapshot,
            incarnation,
            GoUnitSummaryRequest {
                context_id,
                profile,
                admission,
            },
            cancellation,
        );
        #[cfg(test)]
        if let Ok(report) = &result {
            unit_summary_incremental_tests::record_discovered(report);
        }
        result
    }

    fn refresh_retained_source_inventory(
        &self,
        changed: &BTreeSet<ProjectFile>,
        cancellation: &brokk_bifrost_core::cancellation::CancellationToken,
    ) -> brokk_bifrost_analysis::analyzer::store::Result<()> {
        invalidate_nearest_go_module_cache_for_root(self.inner.project().root());
        use brokk_bifrost_analysis::analyzer::store::go_package_context::source_inventory_profile;
        let Some(snapshot) = self.inner.selected_workspace_snapshots().get("go").cloned() else {
            return Ok(());
        };
        let store = self.inner.analyzer_store();
        let Some(context) =
            store.go_context_for_reconciliation(&snapshot, &source_inventory_profile())?
        else {
            return if self
                .native_context_base_profile()
                .is_none_or(|profile| profile == source_inventory_profile())
            {
                self.refresh_source_inventory()
            } else {
                Ok(())
            };
        };
        let paths = changed
            .iter()
            .filter(|file| file_language(file) == Language::Go)
            .map(brokk_bifrost_core::path_utils::rel_path_string)
            .collect::<Vec<_>>();
        let configuration_changed = changed.iter().any(|file| {
            brokk_bifrost_analysis::analyzer::is_language_configuration_input(Language::Go, file)
        });
        if !configuration_changed
            && store.go_source_inventory_membership_unchanged(
                &snapshot,
                &context,
                self.inner.project().root(),
                &paths,
                cancellation,
            )?
        {
            Ok(())
        } else {
            self.reconcile_source_inventory_at(&snapshot, cancellation)
                .map(|_| ())
        }
    }

    fn with_source_inventory(self) -> Self {
        if self.inner.candidate_publication_active() {
            return self;
        }
        if let Err(error) = self.refresh_source_inventory() {
            eprintln!("Go source inventory publication unavailable: {error}");
        }
        self
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn new(project: Arc<dyn Project>) -> Self {
        Self::new_with_config(project, AnalyzerConfig::default())
    }

    #[cfg(test)]
    pub(crate) fn package_identity_content_digest_for_test(
        &self,
        file: &ProjectFile,
    ) -> Option<[u8; 32]> {
        self.inner
            .workspace_package_identity_input_content_digest(file)
    }

    fn from_inner(inner: TreeSitterAnalyzer<GoAdapter>, memo_budget: u64) -> Self {
        let memo_caches = GoMemoCaches::new(inner.analyzer_store().retention_budget(), memo_budget);
        Self {
            inner,
            summary_receipts: Arc::default(),
            requires_full_summary_reconciliation: Arc::new(std::sync::atomic::AtomicBool::new(
                true,
            )),
            memo_caches,
            active_base_profile: WorkspaceAuthorityMemo::new(
                WorkspaceFactFamily::GoBuildSelection,
                GoSelectionValue::new(None),
            ),
            build_selection_error: WorkspaceAuthorityMemo::new(
                WorkspaceFactFamily::GoBuildSelection,
                GoSelectionValue::new("Go build selection discovery has not run".into()),
            ),
            toolchain_build: GoSelectionValue::new(None),
            reconciled_context_receipts: Arc::new(std::sync::Mutex::new(
                std::collections::HashMap::new(),
            )),
        }
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn new_with_config(project: Arc<dyn Project>, config: AnalyzerConfig) -> Self {
        let memo_budget = config.memo_cache_budget_bytes();
        invalidate_nearest_go_module_cache_for_root(project.root());
        let inner = TreeSitterAnalyzer::new_with_config(project, GoAdapter::default(), config);
        Self::from_inner(inner, memo_budget).with_source_inventory()
    }

    #[doc(hidden)]
    pub fn new_with_config_store_context(
        project: Arc<dyn Project>,
        config: AnalyzerConfig,
        store_context: AnalyzerStoreContext,
        progress: Option<BuildProgress>,
    ) -> Result<Self, brokk_bifrost_analysis::analyzer::store::StoreError> {
        let analyzer = TreeSitterAnalyzer::try_wrap_with_config(
            config,
            |config| {
                invalidate_nearest_go_module_cache_for_root(project.root());
                TreeSitterAnalyzer::new_with_config_storage_context_and_progress(
                    project,
                    GoAdapter::default(),
                    config,
                    store_context,
                    progress,
                )
            },
            Self::from_inner,
        )?;
        analyzer.refresh_source_inventory()?;
        Ok(analyzer)
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn from_project<P>(project: P) -> Self
    where
        P: Project + 'static,
    {
        Self::new(Arc::new(project))
    }

    pub(crate) fn declaration_candidates_by_fqn_limited(
        &self,
        fqn: &str,
        limit: usize,
        continue_query: impl FnMut() -> bool,
    ) -> LimitedQueryRows<CodeUnit> {
        self.inner
            .lookup_declarations_by_fqn_limited(fqn, limit, continue_query)
    }

    pub(crate) fn import_info_limited(
        &self,
        token: QueryToken<'_>,
        file: &ProjectFile,
        limit: usize,
    ) -> LimitedQueryRows<brokk_bifrost_core::analyzer::model::ImportInfo> {
        self.inner.import_info_of_limited(token, file, limit)
    }

    delegate_inner_methods! {
        pub(crate) fn signature_metadata_limited(
        &self,
        code_unit: &CodeUnit,
        limit: usize,
    ) -> LimitedQueryRows<SignatureMetadata>;
    }

    delegate_inner_methods! {
        pub(crate) fn signatures_limited(
        &self,
        code_unit: &CodeUnit,
        limit: usize,
    ) -> LimitedQueryRows<String>;
    }

    pub(crate) fn ranges_limited(
        &self,
        code_unit: &CodeUnit,
        limit: usize,
    ) -> LimitedQueryRows<brokk_bifrost_core::analyzer::model::Range> {
        self.inner.ranges_limited(code_unit, limit)
    }

    delegate_inner_methods! {
        #[doc(hidden)]
        pub fn reset_full_hydration_count_for_test(&self);
    }

    delegate_inner_methods! {
        #[doc(hidden)]
        pub fn full_hydration_count_for_test(&self) -> usize;
    }

    #[doc(hidden)]
    pub fn bulk_hydration_count_for_test(&self) -> usize {
        self.inner.bulk_hydration_count_for_test()
    }

    pub(crate) fn package_clause_of(&self, file: &ProjectFile) -> Option<String> {
        self.inner.content_qualifier_of(file)
    }

    pub(crate) fn workspace_path_index(&self) -> cache::GoPathIndexHandle {
        let value = self.memo_caches.workspace_path_index.read(
            &memo_attribution(self),
            |memo| {
                brokk_bifrost_analysis::analyzer::common::replayable_budgeted_arc_cell(
                    self,
                    memo,
                    || {
                        let completion_scope = brokk_bifrost_analysis::analyzer::AnalyzerQueryScope::capturing_read_incompleteness(self);
                        self.memo_caches
                            .workspace_path_index_build_count
                            .fetch_add(1, Ordering::Relaxed);
                        // Without the recorded refusals, a refused file is an unexplained
                        // missing clause and the index stays incomplete.
                        let refused = self
                            .inner
                            .selected_source_admission_refusals()
                            .unwrap_or_else(|error| {
                                self.inner.record_store_error(error);
                                Vec::new()
                            })
                            .into_iter()
                            .map(|row| row.file)
                            .collect();
                        let index = packages::GoWorkspacePathIndex::build_batched(
                            self.project(),
                            |files| {
                                let mut clauses = self.inner.content_qualifiers_of(files);
                                files.iter().map(|file| (file.clone(), clauses.remove(file))).collect()
                            },
                            &refused,
                            || {
                                workspace_facts::stable_completion(
                                    self,
                                    completion_scope.captured_read_incompleteness(),
                                )
                            },
                        );
                        let answer = StableDigest::from_array(index.read_answer());
                        (index, answer)
                    },
                )
            },
            |value| AuthorityInputs::Fact {
                language: Language::Go,
                subject: FactSubject::Whole,
                answer: value.value().1,
            },
        );
        cache::GoPathIndexHandle(value)
    }

    pub(crate) fn same_module(&self, left: &ProjectFile, right: &ProjectFile) -> Option<bool> {
        self.workspace_path_index().same_module(left, right)
    }

    pub(crate) fn workspace_package_inventory_complete(&self) -> bool {
        self.inner.workspace_package_inventory_complete()
    }

    /// The token one Go operation observes: its explicit token and the ambient
    /// query-scope token, either of which cancels the operation. The result
    /// keeps the explicit token's phase and result observers. Combine once at
    /// the operation root and hand the result down, so every session and
    /// absence walk below it polls the same token.
    pub(crate) fn effective_query_cancellation(
        &self,
        explicit: Option<&CancellationToken>,
    ) -> Option<CancellationToken> {
        match (explicit, self.inner.active_query_cancellation()) {
            (Some(explicit), Some(ambient)) => {
                Some(explicit.combined_with_observing_self(&ambient))
            }
            (Some(explicit), None) => Some(explicit.clone()),
            (None, Some(ambient)) => Some(ambient),
            (None, None) => None,
        }
    }

    /// Whether the whole listing proves package absence for the workspace.
    /// A bounded listing answers `false` and is read per import or per
    /// directory instead. Cancellation is an error and records no absence fact.
    #[cfg(test)]
    pub(crate) fn workspace_package_absence_authority(
        &self,
        cancellation: &CancellationToken,
    ) -> Result<bool, BoundedAbsenceCancelled> {
        let mut facts = Vec::new();
        let answer = self
            .absence_gate(cancellation, &mut facts)
            .map(|gate| matches!(gate, AbsenceGate::Allow));
        self.finish_absence_authority(answer, facts, cancellation)
    }

    /// Record the buffered absence facts only after the whole evaluation
    /// finished; a cancelled evaluation records `Cancelled` and no fact. A
    /// cancellation that arrives after the last checkpoint still cancels, so a
    /// positive authority is never recorded or returned past it.
    fn finish_absence_authority<T>(
        &self,
        answer: Result<T, BoundedAbsenceCancelled>,
        facts: Vec<(String, StableDigest)>,
        cancellation: &CancellationToken,
    ) -> Result<T, BoundedAbsenceCancelled> {
        match answer {
            Ok(value) if !cancellation.is_cancelled() => {
                for (name, digest) in facts {
                    self.record_absence_fact(name, digest);
                }
                Ok(value)
            }
            Ok(_) | Err(_) => {
                self.record_query_incomplete(
                    brokk_bifrost_analysis::analyzer::QueryReadIncomplete::Cancelled,
                );
                Err(BoundedAbsenceCancelled)
            }
        }
    }

    /// Evaluate the listing context once. It buffers the `listing-absence`
    /// fact the evaluation observed and answers whether the whole listing
    /// already proves absence (`Allow`), nothing can (`Deny`), or the bounded
    /// listing is read per import or per directory (`Bounded`).
    fn absence_gate(
        &self,
        cancellation: &CancellationToken,
        facts: &mut Vec<(String, StableDigest)>,
    ) -> Result<AbsenceGate, BoundedAbsenceCancelled> {
        use brokk_bifrost_go::packages::BoundedGoListing;
        if cancellation.is_cancelled() {
            return Err(BoundedAbsenceCancelled);
        }
        if !self.absence_ready() {
            return Ok(AbsenceGate::Deny);
        }
        let context = match self.absence_context(cancellation)? {
            AbsenceContext::Missing => {
                self.record_query_incomplete(brokk_bifrost_analysis::analyzer::QueryReadIncomplete::SemanticEvidenceUnavailable(
                    brokk_bifrost_core::analyzer::query_read_incomplete::SemanticEvidenceUnavailableCause::GoPackageInventoryIncomplete,
                ));
                return Ok(AbsenceGate::Deny);
            }
            AbsenceContext::Transient => {
                facts.push((
                    workspace_facts::LISTING_ABSENCE_FACT_NAME.to_owned(),
                    workspace_facts::listing_absence_fact_answer(
                        workspace_facts::ListingAbsenceFactState::Unsafe,
                    ),
                ));
                return Ok(AbsenceGate::Deny);
            }
            AbsenceContext::Ready(context) => context,
        };
        facts.push((
            workspace_facts::LISTING_ABSENCE_FACT_NAME.to_owned(),
            workspace_facts::listing_absence_fact_answer(self.fact_state_of(&context)),
        ));
        if !context.safe {
            return Ok(AbsenceGate::Deny);
        }
        Ok(match context.bounded {
            BoundedGoListing::NotBounded => AbsenceGate::Allow,
            BoundedGoListing::Unprovable => AbsenceGate::Deny,
            BoundedGoListing::Certified(..) => AbsenceGate::Bounded(context),
        })
    }

    /// The listing context. Cancellation and resolver failures are errors and
    /// are never retained, so neither poisons later queries.
    fn listing_absence_context(
        &self,
        cancellation: &CancellationToken,
    ) -> Result<Option<Arc<cache::ListingAbsenceContext>>, ConfigurationListingError> {
        use brokk_bifrost_go::packages::{BoundedGoListing, classify_bounded_go_listing};
        let project = self.inner.project();
        let membership =
            brokk_bifrost_analysis::analyzer::IAnalyzer::generation_membership(&self.inner);
        let Ok(listing) = membership.listing() else {
            return Ok(None);
        };
        if cancellation.is_cancelled() {
            return Err(ConfigurationListingError::Cancelled);
        }
        let cache = &self.memo_caches.listing_omissions_absence_safe;
        let entry = cache.read(&memo_attribution(self), |region, capture| {
            if let Some(hit) = brokk_bifrost_analysis::analyzer::common::BudgetedReplayingCache::get_entry(region, &()) {
                return Ok::<_, ConfigurationListingError>(hit);
            }
            let entry = capture.try_build_weighted(|| {
                let prerequisites = membership.configuration_omissions_complete()
                    && membership.listing_covered_prefixes().is_none()
                    && !project.is_live_sources_subset()
                    && !listing.omissions().iter().any(|o| matches!(o.reason, brokk_bifrost_core::analyzer::project::WorkspaceFileOmissionReason::NotSelected))
                    && brokk_bifrost_go::packages::classify_go_workspace_listing_omissions(project.root(), listing).opaque.is_empty();
                let bounded = classify_bounded_go_listing(listing);
                let roots = if prerequisites && matches!(bounded, BoundedGoListing::Certified(..)) {
                    brokk_bifrost_go::packages::bounded_go_module_roots_from_listing(project, listing, cancellation)?
                } else {
                    None
                };
                let safe = prerequisites
                    && match &bounded {
                        BoundedGoListing::NotBounded => true,
                        BoundedGoListing::Unprovable => false,
                        BoundedGoListing::Certified(resolver) => {
                            roots.is_some()
                                && brokk_bifrost_go::packages::bounded_go_manifest_and_vendor_complete(
                                    resolver.as_ref(),
                                    cancellation,
                                )?
                        }
                    };
                let context = Arc::new(cache::ListingAbsenceContext { safe, bounded, roots });
                let weight = context.retained_bytes();
                Ok::<_, ConfigurationListingError>((context, weight))
            })?;
            if cancellation.is_cancelled() {
                return Err(ConfigurationListingError::Cancelled);
            }
            Ok(cache.retain_entry(region, (), entry))
        })?;
        Ok(Some(Arc::clone(&entry)))
    }

    fn absence_context(
        &self,
        cancellation: &CancellationToken,
    ) -> Result<AbsenceContext, BoundedAbsenceCancelled> {
        match self.listing_absence_context(cancellation) {
            Ok(Some(context)) => Ok(AbsenceContext::Ready(context)),
            Ok(None) => Ok(AbsenceContext::Missing),
            Err(ConfigurationListingError::Unknown(_)) => Ok(AbsenceContext::Transient),
            Err(ConfigurationListingError::Cancelled) => Err(BoundedAbsenceCancelled),
        }
    }

    fn fact_state_of(
        &self,
        context: &cache::ListingAbsenceContext,
    ) -> workspace_facts::ListingAbsenceFactState {
        use brokk_bifrost_go::packages::BoundedGoListing;
        use workspace_facts::ListingAbsenceFactState;
        if !context.safe || !self.absence_ready() {
            return ListingAbsenceFactState::Unsafe;
        }
        match context.bounded {
            BoundedGoListing::NotBounded => ListingAbsenceFactState::FullSafe,
            BoundedGoListing::Certified(..) => ListingAbsenceFactState::BoundedManifestSafe,
            BoundedGoListing::Unprovable => ListingAbsenceFactState::Unsafe,
        }
    }

    fn absence_ready(&self) -> bool {
        self.workspace_package_inventory_complete()
            && !matches!(
                self.inner.project().build_authority(),
                brokk_bifrost_core::analyzer::project::ProjectBuildAuthority::MissingRevision
            )
    }

    fn record_absence_fact(&self, name: String, answer: StableDigest) {
        brokk_bifrost_analysis::analyzer::IAnalyzer::record_read(
            self,
            brokk_bifrost_analysis::analyzer::ReadKey::lookup(
                brokk_bifrost_analysis::analyzer::LookupKind::WorkspaceFact,
                brokk_bifrost_analysis::analyzer::LookupQuestion::WorkspaceFact {
                    family: WorkspaceFactFamily::GoWorkspacePaths,
                    language: Language::Go,
                    subject: FactSubject::Named { name: name.into() },
                },
                answer,
            ),
        );
    }

    /// The listing state the recorded `listing-absence` fact names, or `None`
    /// when no listing is available.
    pub(crate) fn listing_absence_fact_state(
        &self,
        cancellation: &CancellationToken,
    ) -> Result<Option<workspace_facts::ListingAbsenceFactState>, BoundedAbsenceCancelled> {
        Ok(match self.absence_context(cancellation)? {
            AbsenceContext::Missing => None,
            AbsenceContext::Transient => Some(workspace_facts::ListingAbsenceFactState::Unsafe),
            AbsenceContext::Ready(context) => Some(self.fact_state_of(&context)),
        })
    }

    /// Whether the whole listing proves package absence for the workspace.
    /// A bounded listing answers `false` here and is read per import or per
    /// directory; either way the recorded fact names which kind it was, so a
    /// read set captured over a full listing cannot replay over a bounded one.
    #[cfg(test)]
    pub(crate) fn listing_absence_safe(
        &self,
        cancellation: &CancellationToken,
    ) -> Result<Option<bool>, BoundedAbsenceCancelled> {
        let Some(state) = self.listing_absence_fact_state(cancellation)? else {
            return Ok(None);
        };
        self.record_absence_fact(
            workspace_facts::LISTING_ABSENCE_FACT_NAME.to_owned(),
            workspace_facts::listing_absence_fact_answer(state),
        );
        Ok(Some(
            state == workspace_facts::ListingAbsenceFactState::FullSafe,
        ))
    }

    /// Whether `ctx` proves every candidate directory of `import_path` free of
    /// omitted Go sources. A resolver failure is a deterministic `false` that
    /// is not retained; cancellation is an error.
    fn bounded_import_safe(
        &self,
        context: &cache::ListingAbsenceContext,
        import_path: &str,
        cancellation: &CancellationToken,
    ) -> Result<bool, BoundedAbsenceCancelled> {
        use brokk_bifrost_go::packages::{
            BoundedGoListing, bounded_go_candidate_package_directories,
        };
        let BoundedGoListing::Certified(resolver) = &context.bounded else {
            return Ok(false);
        };
        let Some((roots, unnamed)) = context.roots.as_ref() else {
            return Ok(false);
        };
        let Some(dirs) = bounded_go_candidate_package_directories(roots, unnamed, import_path)
        else {
            return Ok(false);
        };
        Self::dirs_without_omitted_go_files(resolver.as_ref(), &dirs, cancellation)
    }

    fn bounded_dir_safe(
        context: &cache::ListingAbsenceContext,
        dir: &str,
        cancellation: &CancellationToken,
    ) -> Result<bool, BoundedAbsenceCancelled> {
        let brokk_bifrost_go::packages::BoundedGoListing::Certified(resolver) = &context.bounded
        else {
            return Ok(false);
        };
        Self::dirs_without_omitted_go_files(resolver.as_ref(), &[dir.to_owned()], cancellation)
    }

    fn dirs_without_omitted_go_files(
        resolver: &dyn brokk_bifrost_core::analyzer::project::BoundedListingResolver,
        dirs: &[String],
        cancellation: &CancellationToken,
    ) -> Result<bool, BoundedAbsenceCancelled> {
        match brokk_bifrost_go::packages::bounded_go_dirs_have_no_omitted_go_files(
            resolver,
            dirs,
            cancellation,
        ) {
            Ok(safe) => Ok(safe),
            Err(ConfigurationListingError::Unknown(_)) => Ok(false),
            Err(ConfigurationListingError::Cancelled) => Err(BoundedAbsenceCancelled),
        }
    }

    /// The per-import answer behind a recorded `bounded-import-absence` fact.
    pub(crate) fn bounded_import_absence_safe(
        &self,
        import_path: &str,
        cancellation: &CancellationToken,
    ) -> Result<Option<bool>, BoundedAbsenceCancelled> {
        use brokk_bifrost_go::packages::BoundedGoListing;
        let context = match self.absence_context(cancellation)? {
            AbsenceContext::Missing => return Ok(None),
            AbsenceContext::Transient => return Ok(Some(false)),
            AbsenceContext::Ready(context) => context,
        };
        if !context.safe || !self.absence_ready() {
            return Ok(Some(false));
        }
        match &context.bounded {
            BoundedGoListing::NotBounded => Ok(Some(true)),
            BoundedGoListing::Unprovable => Ok(Some(false)),
            BoundedGoListing::Certified(..) => self
                .bounded_import_safe(&context, import_path, cancellation)
                .map(Some),
        }
    }

    /// The per-directory answer behind a recorded `bounded-dir-absence` fact.
    pub(crate) fn bounded_dir_absence_safe(
        &self,
        dir: &str,
        cancellation: &CancellationToken,
    ) -> Result<Option<bool>, BoundedAbsenceCancelled> {
        use brokk_bifrost_go::packages::BoundedGoListing;
        let context = match self.absence_context(cancellation)? {
            AbsenceContext::Missing => return Ok(None),
            AbsenceContext::Transient => return Ok(Some(false)),
            AbsenceContext::Ready(context) => context,
        };
        if !context.safe || !self.absence_ready() {
            return Ok(Some(false));
        }
        match &context.bounded {
            BoundedGoListing::NotBounded => Ok(Some(true)),
            BoundedGoListing::Unprovable => Ok(Some(false)),
            BoundedGoListing::Certified(..) => {
                Self::bounded_dir_safe(&context, dir, cancellation).map(Some)
            }
        }
    }

    /// Whether the listing proves `import_path` has no workspace package.
    pub(crate) fn workspace_package_absence_authority_for_import(
        &self,
        import_path: &str,
        cancellation: &CancellationToken,
    ) -> Result<bool, BoundedAbsenceCancelled> {
        let mut facts = Vec::new();
        let answer = (|| match self.absence_gate(cancellation, &mut facts)? {
            AbsenceGate::Deny => Ok(false),
            AbsenceGate::Allow => Ok(true),
            AbsenceGate::Bounded(context) => {
                let safe = self.bounded_import_safe(&context, import_path, cancellation)?;
                facts.push((
                    format!(
                        "{}{import_path}",
                        workspace_facts::BOUNDED_IMPORT_ABSENCE_FACT_PREFIX
                    ),
                    workspace_facts::listing_absence_answer(safe),
                ));
                Ok(safe)
            }
        })();
        self.finish_absence_authority(answer, facts, cancellation)
    }

    /// Whether the listing proves the directory of `file` has no unlisted Go
    /// source that could declare a package-scope name.
    pub(crate) fn workspace_dir_absence_authority(
        &self,
        file: &ProjectFile,
        cancellation: &CancellationToken,
    ) -> Result<bool, BoundedAbsenceCancelled> {
        self.workspace_unqualified_call_absence_authority(file, &[], cancellation)
    }

    /// Whether the listing proves the directory of `file` and the packages of
    /// every dot import free of unlisted Go sources. All facts are recorded
    /// only after every check finished.
    pub(crate) fn workspace_unqualified_call_absence_authority(
        &self,
        file: &ProjectFile,
        dot_imports: &[String],
        cancellation: &CancellationToken,
    ) -> Result<bool, BoundedAbsenceCancelled> {
        let mut facts = Vec::new();
        let answer = (|| {
            let context = match self.absence_gate(cancellation, &mut facts)? {
                AbsenceGate::Deny => return Ok(false),
                AbsenceGate::Allow => return Ok(true),
                AbsenceGate::Bounded(context) => context,
            };
            let own_dir =
                brokk_bifrost_core::path_utils::workspace_relative_slash_path(&file.parent());
            let mut all = true;
            let safe = Self::bounded_dir_safe(&context, &own_dir, cancellation)?;
            facts.push((
                format!(
                    "{}{own_dir}",
                    workspace_facts::BOUNDED_DIR_ABSENCE_FACT_PREFIX
                ),
                workspace_facts::listing_absence_answer(safe),
            ));
            all &= safe;
            let imports =
                std::collections::BTreeSet::from_iter(dot_imports.iter().map(String::as_str));
            for import in imports {
                let safe = self.bounded_import_safe(&context, import, cancellation)?;
                facts.push((
                    format!(
                        "{}{import}",
                        workspace_facts::BOUNDED_IMPORT_ABSENCE_FACT_PREFIX
                    ),
                    workspace_facts::listing_absence_answer(safe),
                ));
                all &= safe;
            }
            Ok(all)
        })();
        self.finish_absence_authority(answer, facts, cancellation)
    }

    pub(crate) fn workspace_declaration_identities_authoritative(&self) -> bool {
        self.inner.workspace_declaration_identities_authoritative()
    }

    /// Whether an indexed Go package-scope declaration shadows a predeclared
    /// builtin function or type, returning `None` when the declaration index
    /// cannot prove an answer. The lookup is bounded and hydrates only rows
    /// for `name`.
    ///
    /// `None` means the bounded declaration lookup could not prove absence or
    /// presence. `continue_query` lets workspace consumers charge and cancel
    /// candidate visits using their own query budget.
    pub fn predeclared_builtin_shadow_status_limited(
        &self,
        relative_path: &str,
        name: &str,
        limit: usize,
        mut continue_query: impl FnMut() -> bool,
    ) -> Option<bool> {
        if !self.workspace_declaration_identities_authoritative() {
            return None;
        }
        let file = self
            .inner
            .project()
            .file_by_rel_path(Path::new(relative_path))?;
        let package = self.go_package_of(&file)?;
        let index = self.workspace_path_index();
        let historical = index.has_missing_revision_build_authority();
        if !historical
            && index
                .unavailable_import_targets(&file, &package)
                .next()
                .is_some()
        {
            return None;
        }
        let caller_clause = if historical {
            Some(
                self.package_clause_of(&file)
                    .filter(|clause| !clause.is_empty())?,
            )
        } else {
            None
        };
        let caller_is_test = file
            .rel_path()
            .file_name()
            .and_then(|name| name.to_str())
            .is_some_and(|name| name.ends_with("_test.go"));
        let scope = historical.then(|| AnalyzerQueryScope::new(self));
        let candidates =
            self.inner
                .lookup_declarations_by_identifier_limited(name, limit, &mut continue_query);
        for candidate in &candidates.rows {
            if historical && !continue_query() {
                return None;
            }
            if candidate.terminal_name() != name {
                continue;
            }
            let top_level_function =
                candidate.is_function() && candidate.declaration_segment_count() == 1;
            let top_level_type = candidate.is_class() && candidate.declaration_segment_count() == 1;
            let package_variable_or_type = (candidate.is_field() || candidate.is_class())
                && candidate.declaration_segment_count() == 2
                && candidate
                    .fq_segment_texts()
                    .get(candidate.package_segment_count())
                    .is_some_and(|segment| segment == GO_MODULE_SCOPE_SEGMENT);
            if !(top_level_function || top_level_type || package_variable_or_type) {
                continue;
            }
            if historical {
                let target = candidate.source();
                if target.parent() != file.parent() {
                    continue;
                }
                let target_is_test = target
                    .rel_path()
                    .file_name()
                    .and_then(|name| name.to_str())
                    .is_some_and(|name| name.ends_with("_test.go"));
                if !caller_is_test && target_is_test {
                    continue;
                }
                if target != &file
                    && self.package_clause_of(target).as_ref() != caller_clause.as_ref()
                {
                    continue;
                }
                if target != &file
                    && !matches!(
                        self.file_build_configuration(
                            scope.as_ref().expect("historical scope").token(),
                            target
                        )
                        .map(|config| config.constraint),
                        Some(Ok(None))
                    )
                {
                    continue;
                }
            } else if candidate.package_name() != package {
                continue;
            }
            return Some(true);
        }
        if !historical && candidates.complete {
            Some(false)
        } else {
            None
        }
    }

    #[doc(hidden)]
    pub fn graph_inventory_complete(&self) -> bool {
        self.workspace_path_index().is_complete()
            && self.inner.indexed_source_inventory_complete()
            && self.workspace_declaration_identities_authoritative()
    }

    /// The usage graph's inventory check. The graph names every refused source
    /// as an exclusion, so a structure gap of a named refusal does not make the
    /// other files' edges unavailable. Hierarchy, dispatch and reverse imports
    /// keep [`Self::graph_inventory_complete`]: a refused source can hold an
    /// implementation or a reference they would otherwise claim is absent.
    ///
    /// Listing omissions that may hide Go inputs (`UnlistedInputs`) fail the
    /// strict check (hierarchy, dispatch, member families, reverse imports) but
    /// not this one: they leave the package identity of every listed file
    /// ready. Native graph projection then runs, and propagates
    /// `UnlistedInputs` into an incomplete projection with open inbound names
    /// (`unresolved_names = None`).
    pub(crate) fn graph_inventory_complete_with_named_refusals(&self) -> bool {
        let Ok(exclusions) = self.inner.selected_graph_source_exclusions() else {
            return false;
        };
        let excluded = exclusions.into_iter().map(|(file, _)| file).collect();
        self.workspace_path_index()
            .is_complete_excluding_sources(&excluded)
            && self.inner.indexed_source_inventory_complete()
            && self.workspace_declaration_identities_authoritative()
    }

    #[doc(hidden)]
    pub fn workspace_path_index_build_count_for_test(&self) -> usize {
        self.memo_caches.workspace_path_index_build_count()
    }

    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn import_facts_build_count_for_test(&self) -> usize {
        self.memo_caches
            .import_facts_build_count
            .load(Ordering::Relaxed)
    }

    fn workspace_indexes(
        &self,
        subject: FactSubject,
    ) -> Result<
        Arc<brokk_bifrost_core::retention_budget::Accounted<GoWorkspaceIndexes>>,
        GoGraphBuildError,
    > {
        // Completeness is a cheap readiness check and must still guard a warm
        // memo: an unavailable publication must not make an earlier index look
        // authoritative. Enumerate files only to describe that failure.
        if !self.graph_inventory_complete() {
            brokk_bifrost_analysis::analyzer::workspace_authority::record_workspace_authority_read(
                self,
                WorkspaceFactFamily::GoWorkspaceIndexes,
                AuthorityInputs::Unnamed,
            );
            let files: Vec<_> = self
                .get_analyzed_files()
                .into_iter()
                .filter(|file| file_language(file) == Language::Go)
                .collect();
            return Err(GoGraphBuildError::from_files(files));
        }
        self.memo_caches.workspace_indexes.read(
            &memo_attribution(self),
            |memo| {
                if let Some(hit) = memo.get() {
                    return Ok(hit);
                }
                let result =
                    brokk_bifrost_core::analyzer::pool_memo::install_on_dedicated_build_pool(
                        || {
                            // Keep workspace enumeration and its whole-language read on
                            // the cold build path. A warm root only borrows the shared
                            // canonical index; repeating `get_analyzed_files` here would
                            // record a broad Scope read in every root and invalidate roots
                            // for an edit to an unrelated Go file.
                            let files: Vec<_> = self
                                .get_analyzed_files()
                                .into_iter()
                                .filter(|file| file_language(file) == Language::Go)
                                .collect();
                            let scope = AnalyzerQueryScope::new(self);
                            let source = GoGraphSource {
                                token: scope.token(),
                                index: self,
                                imports: self,
                                workspace_paths: &self.workspace_path_index(),
                                package_clauses: self,
                                source_facts: self,
                            };
                            self.memo_caches
                                .workspace_indexes_build_count
                                .fetch_add(1, Ordering::Relaxed);
                            let result = build_go_workspace_indexes(source, &files);
                            if scope.store_error().is_some() {
                                Err(GoGraphBuildError::from_files(files.clone()))
                            } else {
                                if result.is_ok() {
                                    self.memo_caches
                                        .workspace_source_fact_load_count
                                        .fetch_add(files.len(), Ordering::Relaxed);
                                }
                                result
                            }
                        },
                    );
                result.map(|value| memo.get_or_build_pool_independent(|| value))
            },
            |result| match result {
                Ok(indexes) => AuthorityInputs::Fact {
                    language: Language::Go,
                    answer: StableDigest::from_array(match &subject {
                        FactSubject::Named { name } => indexes.hierarchy.read_answer(name),
                        FactSubject::Whole => indexes.usage_answer,
                        _ => unreachable!("Go workspace index question"),
                    }),
                    subject,
                },
                Err(_) => AuthorityInputs::Unnamed,
            },
        )
    }

    #[doc(hidden)]
    pub fn usage_edge_index(&self) -> Result<GoEdgeIndexHandle, GoGraphBuildError> {
        self.workspace_indexes(FactSubject::Whole)
            .map(GoEdgeIndexHandle)
    }

    /// Build count for the shared source-authoritative hierarchy/edge product.
    /// Both repeated inverse requests and hierarchy lookups reuse this one
    /// memoized workspace build.
    #[doc(hidden)]
    pub fn workspace_indexes_build_count_for_test(&self) -> usize {
        self.memo_caches.workspace_indexes_build_count()
    }

    /// Canonical Go fact files consumed by completed shared workspace builds.
    /// Workspace indexes use persisted source facts and do not perform a
    /// parser pass, so this replaces the old parse-count assertion honestly.
    #[doc(hidden)]
    pub fn workspace_source_fact_load_count_for_test(&self) -> usize {
        self.memo_caches.workspace_source_fact_load_count()
    }

    pub fn format_test_module(path: impl AsRef<Path>) -> String {
        let path = path.as_ref();
        let normalized = path
            .to_string_lossy()
            .replace('\\', "/")
            .trim()
            .trim_start_matches('/')
            .trim_end_matches('/')
            .trim_matches('.')
            .trim_matches('/')
            .to_string();
        if normalized.is_empty() {
            ".".to_string()
        } else {
            format!("./{normalized}")
        }
    }

    pub fn get_test_modules_static(files: &[ProjectFile]) -> Vec<String> {
        let mut modules: Vec<_> = files
            .iter()
            .map(|file| {
                Self::format_test_module(file.rel_path().parent().unwrap_or_else(|| Path::new(".")))
            })
            .collect();
        modules.sort();
        modules.dedup();
        modules
    }
}

impl GoPackageClauseProvider for GoAnalyzer {
    fn package_clause_of(&self, file: &ProjectFile) -> Option<String> {
        GoAnalyzer::package_clause_of(self, file)
    }
}

pub struct GoEdgeIndexHandle(
    Arc<brokk_bifrost_core::retention_budget::Accounted<GoWorkspaceIndexes>>,
);
impl std::ops::Deref for GoEdgeIndexHandle {
    type Target = GoEdgeIndex;
    fn deref(&self) -> &Self::Target {
        &self.0.edges
    }
}
struct GoHierarchyIndexHandle(
    Arc<brokk_bifrost_core::retention_budget::Accounted<GoWorkspaceIndexes>>,
);
impl std::ops::Deref for GoHierarchyIndexHandle {
    type Target = GoHierarchyIndex;
    fn deref(&self) -> &Self::Target {
        &self.0.hierarchy
    }
}

impl TypeAliasProvider for GoAnalyzer {
    fn is_type_alias(&self, code_unit: &CodeUnit) -> bool {
        self.inner.is_type_alias(code_unit)
    }
}

impl GoAnalyzer {
    /// Cache successful hierarchy builds; unavailable source publications are
    /// retried so a transient store failure cannot become a permanent proof.
    fn hierarchy_index(&self, name: &str) -> Result<GoHierarchyIndexHandle, GoGraphBuildError> {
        self.workspace_indexes(FactSubject::Named { name: name.into() })
            .map(GoHierarchyIndexHandle)
    }
}

impl TypeHierarchyProvider for GoAnalyzer {
    fn with_hierarchy_query(
        &self,
        run: &mut dyn FnMut(&mut dyn brokk_bifrost_core::analyzer::capabilities::HierarchyQuery),
    ) {
        #[cfg(any(test, feature = "test-support"))]
        if std::env::var_os("BIFROST_TRIAL_NATIVE_GO_HIERARCHY").is_some() {
            native_hierarchy::with_native_query(self, None, run);
            return;
        }
        run(&mut brokk_bifrost_core::analyzer::capabilities::ForwardingHierarchyQuery(self));
    }
    fn with_hierarchy_query_for(
        &self,
        _root: &CodeUnit,
        run: &mut dyn FnMut(&mut dyn brokk_bifrost_core::analyzer::capabilities::HierarchyQuery),
    ) {
        #[cfg(any(test, feature = "test-support"))]
        if std::env::var_os("BIFROST_TRIAL_NATIVE_GO_HIERARCHY").is_some() {
            native_hierarchy::with_native_query(self, Some(_root), run);
            return;
        }
        run(&mut brokk_bifrost_core::analyzer::capabilities::ForwardingHierarchyQuery(self));
    }
    fn get_direct_ancestors(
        &self,
        code_unit: &CodeUnit,
    ) -> brokk_bifrost_core::analyzer::capabilities::HierarchyAnswer {
        #[cfg(any(test, feature = "test-support"))]
        if std::env::var_os("BIFROST_TRIAL_NATIVE_GO_HIERARCHY").is_some() {
            let mut answer = None;
            self.with_hierarchy_query_for(code_unit, &mut |query| {
                answer = Some(query.direct_ancestors(code_unit))
            });
            return answer.expect("hierarchy query runs once");
        }
        match self.hierarchy_index(&code_unit.fq_name()) {
            Ok(index) => brokk_bifrost_core::analyzer::capabilities::HierarchyAnswer::complete(
                index.direct_ancestors(code_unit),
            ),
            // Without the index no ancestor was looked for, so an empty list
            // would claim the type has none.
            Err(_) => brokk_bifrost_core::analyzer::capabilities::HierarchyAnswer::incomplete(
                brokk_bifrost_core::analyzer::capabilities::HierarchyOpenReason::MemberFamily(
                    brokk_bifrost_core::analyzer::structural::resolution::MemberFamilyReason::HierarchyTruncated,
                ),
            ),
        }
    }

    fn get_direct_descendants(
        &self,
        code_unit: &CodeUnit,
    ) -> brokk_bifrost_core::analyzer::capabilities::HierarchyAnswer {
        #[cfg(any(test, feature = "test-support"))]
        if std::env::var_os("BIFROST_TRIAL_NATIVE_GO_HIERARCHY").is_some() {
            let mut answer = None;
            self.with_hierarchy_query_for(code_unit, &mut |query| {
                answer = Some(query.direct_descendants(code_unit))
            });
            return answer.expect("hierarchy query runs once");
        }
        match self.hierarchy_index(&code_unit.fq_name()) {
            Ok(index) => {
                let mut edges: Vec<_> = index.direct_descendants(code_unit).into_iter().collect();
                edges.sort();
                brokk_bifrost_core::analyzer::capabilities::HierarchyAnswer::complete(edges)
            }
            Err(_) => brokk_bifrost_core::analyzer::capabilities::HierarchyAnswer {
                open: vec![brokk_bifrost_core::analyzer::capabilities::HierarchyOpenReason::DescendantIndexUnavailable],
                ..brokk_bifrost_core::analyzer::capabilities::HierarchyAnswer::complete(Vec::new())
            },
        }
    }

    fn supports_type_hierarchy(&self, code_unit: &CodeUnit) -> bool {
        #[cfg(any(test, feature = "test-support"))]
        if std::env::var_os("BIFROST_TRIAL_NATIVE_GO_HIERARCHY").is_some() {
            return native_hierarchy::supports(self, code_unit);
        }
        self.hierarchy_index(&code_unit.fq_name())
            .is_ok_and(|index| index.supports(code_unit))
    }
    fn member_family_ancestors(
        &self,
        owner: &CodeUnit,
    ) -> brokk_bifrost_core::analyzer::capabilities::MemberFamilyAncestors {
        #[cfg(any(test, feature = "test-support"))]
        if std::env::var_os("BIFROST_TRIAL_NATIVE_GO_HIERARCHY").is_some() {
            let mut answer = None;
            self.with_hierarchy_query_for(owner, &mut |query| {
                answer = Some(query.member_family_ancestors(owner))
            });
            return answer.expect("hierarchy query runs once");
        }
        let answer = self.get_direct_ancestors(owner);
        brokk_bifrost_core::analyzer::capabilities::MemberFamilyAncestors {
            resolved: answer.edges,
            ambiguous: answer.ambiguous,
            unread: Vec::new(),
        }
    }
}

/// Go's method family: structural interface satisfaction (#1721, and the CHA
/// lever ICFG dispatch consumes at
/// `workspace_oracle::dispatch::virtual_dispatch_implementor_targets`).
///
/// Go has no override chains and writes nothing at either declaration site: a
/// type satisfies an interface exactly when its method set covers the
/// interface's. So `Overrides`/`OverriddenBy` never appear here, and the only
/// edges are `Implements` and its bounded inversion `ImplementedBy`, both read
/// out of the one satisfaction pass `GoHierarchyIndex` already runs. That pass
/// compares whole method keys -- each method's name, qualified by package when
/// the name is unexported, plus its parameter and result type tokens resolved
/// through the file's imports and type aliases -- so an edge exists only where
/// two declarations agree on structure, never where two names merely agree.
///
/// Only a method with a body joins a family as an implementor. An interface
/// method whose signature happens to match another interface's declares no
/// body, so it supplies nothing to implement and gets no `Implements` edge --
/// which is also why an interface method's own family is exactly its
/// implementors. Go's one real interface-to-interface relation is embedding,
/// and a promoted method has no declaration of its own to relate: the edge
/// lands on the interface that declares it.
///
/// `proven` therefore means "exhaustive over the indexed workspace": every Go
/// file parsed, the satisfaction pass ran within its pair cap, and neither end
/// of the answer touches an interface the pass skips. Anything else is
/// `incomplete`, and dispatch treats an unproven family as contributing no
/// target at all.
impl brokk_bifrost_analysis::analyzer::usages::member_family::MemberFamilyProvider for GoAnalyzer {
    fn member_family_capability(
        &self,
        member: &CodeUnit,
    ) -> brokk_bifrost_core::analyzer::structural::resolution::MemberFamilyCapability {
        go_member_family_capability(member)
    }

    fn member_family(
        &self,
        member: &CodeUnit,
        cancellation: Option<&brokk_bifrost_core::cancellation::CancellationToken>,
    ) -> brokk_bifrost_analysis::analyzer::usages::member_family::MemberFamilyAnswer {
        #[cfg(any(test, feature = "test-support"))]
        if std::env::var_os("BIFROST_TRIAL_NATIVE_GO_HIERARCHY").is_some() {
            return mark_unknown_module_descendants(
                native_hierarchy::member_family(self, member, cancellation),
                self.workspace_path_index()
                    .has_unknown_module_relation(member.source()),
            );
        }
        let answer = match self.hierarchy_index(&member.fq_name()) {
            Ok(index) => go_member_family(self, &index, member, cancellation),
            Err(_) => brokk_bifrost_analysis::analyzer::usages::member_family::MemberFamilyAnswer::incomplete(
                go_member_family_capability(member),
                brokk_bifrost_core::analyzer::structural::resolution::MemberFamilyReason::HierarchyTruncated,
            ),
        };
        mark_unknown_module_descendants(
            answer,
            self.workspace_path_index()
                .has_unknown_module_relation(member.source()),
        )
    }
}

fn mark_unknown_module_descendants(
    mut answer: brokk_bifrost_analysis::analyzer::usages::member_family::MemberFamilyAnswer,
    unknown: bool,
) -> brokk_bifrost_analysis::analyzer::usages::member_family::MemberFamilyAnswer {
    use brokk_bifrost_core::analyzer::structural::resolution::{
        MemberFamilyOutcome, MemberFamilyReason,
    };
    if unknown
        && matches!(
            answer.outcome,
            MemberFamilyOutcome::Proven | MemberFamilyOutcome::Incomplete
        )
    {
        let reason = MemberFamilyReason::HierarchyAmbiguous;
        if answer.descendants.is_proven() {
            answer.descendants.outcome = MemberFamilyOutcome::Incomplete;
            answer.descendants.reason = Some(reason);
        }
        answer.outcome = MemberFamilyOutcome::Incomplete;
        if answer.reason.is_none() {
            answer.reason = Some(reason);
        }
    }
    answer
}

/// What a Go declaration's own recorded structure can discriminate.
///
/// `ParameterTypeSpellings` is the measured level: the satisfaction pass reads
/// each parameter's and result's declared type node and resolves it through
/// the file's imports and aliases where it can, falling back to the written
/// token where it cannot. That is a strictly stronger discriminator than a
/// bare spelling but is not proof of type identity, so it must not claim
/// erasure.
pub fn go_member_family_capability(
    member: &CodeUnit,
) -> brokk_bifrost_core::analyzer::structural::resolution::MemberFamilyCapability {
    use brokk_bifrost_core::analyzer::structural::resolution::MemberFamilyCapability;
    if file_language(member.source()) != Language::Go {
        return MemberFamilyCapability::Unsupported;
    }
    MemberFamilyCapability::ParameterTypeSpellings
}

/// One Go member's family, read out of the workspace satisfaction index.
pub fn go_member_family(
    analyzer: &dyn IAnalyzer,
    index: &GoHierarchyIndex,
    member: &CodeUnit,
    cancellation: Option<&brokk_bifrost_core::cancellation::CancellationToken>,
) -> brokk_bifrost_analysis::analyzer::usages::member_family::MemberFamilyAnswer {
    use brokk_bifrost_core::analyzer::structural::resolution::MemberFamilyCapability;

    use brokk_bifrost_core::analyzer::structural::resolution::MemberFamilyReason;

    use brokk_bifrost_analysis::analyzer::usages::member_family::MemberFamilyAnswer;
    use brokk_bifrost_go::hierarchy::{GoMemberFamily, GoMemberFamilyEdge};

    let capability = go_member_family_capability(member);
    if capability == MemberFamilyCapability::Unsupported {
        return MemberFamilyAnswer::unsupported_answer();
    }
    if cancellation.is_some_and(brokk_bifrost_core::cancellation::CancellationToken::is_cancelled) {
        return MemberFamilyAnswer::incomplete(capability, MemberFamilyReason::HierarchyTruncated);
    }
    if !member.is_function() {
        return MemberFamilyAnswer::no_family(capability, MemberFamilyReason::NotAMethod);
    }
    let (implements, implemented_by) = match index.member_family(member) {
        GoMemberFamily::Proven {
            implements,
            implemented_by,
        } => (implements, implemented_by),
        GoMemberFamily::NotEnumerable => {
            return MemberFamilyAnswer::incomplete(
                capability,
                MemberFamilyReason::HierarchyTruncated,
            );
        }
        // A top-level Go function owns no type and joins no method family;
        // that is a complete answer. A function the index did not record while
        // its owner is a type is a fact the index is missing, not an exclusion.
        GoMemberFamily::NotTracked => {
            return match analyzer.parent_of(member) {
                Some(parent) if parent.is_class() => {
                    MemberFamilyAnswer::incomplete(capability, MemberFamilyReason::OwnerUnknown)
                }
                _ => MemberFamilyAnswer::no_family(capability, MemberFamilyReason::NotAMethod),
            };
        }
    };

    // Go promotion and satisfaction match whole method keys, and Go has no
    // overloading, so a member is singled out by structure alone.
    brokk_bifrost_analysis::analyzer::usages::member_family::proven_member_family_answer(
        capability,
        member,
        implements
            .into_iter()
            .map(|edge: GoMemberFamilyEdge| (edge.member, edge.owner)),
        implemented_by
            .into_iter()
            .map(|edge: GoMemberFamilyEdge| (edge.member, edge.owner)),
    )
}

impl TestDetectionProvider for GoAnalyzer {}

use brokk_bifrost_core::analyzer::code_unit_index::CodeUnitIndex;

impl CodeUnitIndex for GoAnalyzer {
    delegate_inner_methods! {
        /// Forwarded so the request-scoped memo on the inner analyzer answers
        /// (#2679); the trait default would rebuild uncached per call.
        fn class_range_index(
        &self,
        file: &ProjectFile,
    ) -> std::sync::Arc<brokk_bifrost_core::analyzer::usages::inverted_edges::ClassRangeIndex>;
    }

    delegate_inner_methods! {
        fn enclosing_code_unit(
        &self,
        file: &ProjectFile,
        range: &brokk_bifrost_analysis::analyzer::Range,
    ) -> Option<CodeUnit>;
    }

    delegate_inner_methods! {
        fn enclosing_code_unit_for_lines(
            &self,
            file: &ProjectFile,
            start_line: usize,
            end_line: usize,
        ) -> Option<CodeUnit>;
    }

    delegate_inner_methods! {
        fn top_level_declarations(&self, file: &ProjectFile) -> Vec<CodeUnit>;
    }

    delegate_inner_methods! {
        fn summary_file_projection(
        &self,
        file: &ProjectFile,
    ) -> Option<Arc<brokk_bifrost_analysis::analyzer::SummaryFileProjection>>;
    }

    delegate_inner_methods! {
        fn analyzed_files(&self) -> Vec<ProjectFile>;
    }

    delegate_inner_methods! {
        fn indexed_source(&self, file: &ProjectFile) -> Option<String>;
    }

    delegate_inner_methods! {
        fn owns_source_file(&self, file: &ProjectFile) -> bool;
        fn indexed_source_files(&self) -> brokk_bifrost_analysis::analyzer::QueryBatch<ProjectFile>;
        fn known_refused_sources(&self) -> Vec<(Language, brokk_bifrost_core::analyzer::query_batch::KnownNonIndexedFile)>;
    }

    delegate_inner_methods! {
        fn indexed_blob_oid(&self, file: &ProjectFile) -> Option<brokk_bifrost_analysis::analyzer::Oid>;
    }

    delegate_inner_methods! {
        fn location_declarations(&self, file: &ProjectFile) -> BTreeSet<CodeUnit>;
    }

    delegate_inner_methods! {
        fn location_ranges(&self, code_unit: &CodeUnit) -> Vec<brokk_bifrost_analysis::analyzer::Range>;
    }

    delegate_inner_methods! {
        fn indexed_source_matches(&self, file: &ProjectFile, source: &str) -> bool;
    }

    delegate_inner_methods! {
        fn is_analyzed(&self, file: &ProjectFile) -> bool;
    }

    delegate_inner_methods! {
        fn retain_analyzed(&self, candidates: &[ProjectFile]) -> Vec<ProjectFile>;
    }

    delegate_inner_methods! {
        fn parse_completeness(&self, file: &ProjectFile) -> brokk_bifrost_core::analyzer::model::ParseCompleteness;
    }

    fn all_declarations(&self) -> Box<dyn Iterator<Item = CodeUnit> + '_> {
        self.inner.all_declarations()
    }

    // Declaration identity uses the selected file's facts and the inner
    // package/name authority check. No sibling declaration inventory is read.
    // Go package names come from selected file facts; module/workspace naming
    // inputs remain protected by workspace_declaration_identities_authoritative.
    fn declarations_for_files_answer(
        &self,
        files: &[ProjectFile],
    ) -> brokk_bifrost_core::analyzer::query_read_incomplete::LookupOutcome<
        brokk_bifrost_core::analyzer::code_unit_index::FileDeclarationsInventory,
    > {
        self.inner.declarations_for_files_answer(files)
    }

    fn declarations_of_files(
        &self,
        files: &[ProjectFile],
    ) -> brokk_bifrost_core::hash::HashMap<ProjectFile, BTreeSet<CodeUnit>> {
        self.inner.declarations_of_files(files)
    }

    delegate_inner_methods! {
        fn declarations_sharing_name(&self, unit: &CodeUnit) -> Vec<CodeUnit>;
    }

    delegate_inner_methods! {
        fn declarations(&self, file: &ProjectFile) -> BTreeSet<CodeUnit>;
        fn declares(&self, file: &ProjectFile, unit: &CodeUnit) -> bool;
    }

    fn definitions(&self, fq_name: &str) -> Box<dyn Iterator<Item = CodeUnit> + '_> {
        self.inner.definitions(fq_name)
    }

    delegate_inner_methods! {
        fn prefetch_definitions(&self, fq_names: &[String]);
    }

    delegate_inner_methods! {
        fn direct_children(&self, code_unit: &CodeUnit) -> Vec<CodeUnit>;
    }

    delegate_inner_methods! {
        fn ranges(&self, code_unit: &CodeUnit) -> Vec<brokk_bifrost_analysis::analyzer::Range>;
    }

    delegate_inner_methods! {
        fn ranges_with_body_normalized_token_counts(&self, code_unit: &CodeUnit) -> Vec<(brokk_bifrost_analysis::analyzer::Range, Option<u32>)>;
    }

    fn ranges_with_limit(
        &self,
        code_unit: &CodeUnit,
        max_ranges: usize,
        cancellation: &brokk_bifrost_core::cancellation::CancellationToken,
    ) -> (Vec<brokk_bifrost_core::analyzer::model::Range>, usize, bool) {
        self.inner
            .ranges_with_limit(code_unit, max_ranges, cancellation)
    }

    fn signatures(&self, code_unit: &CodeUnit) -> Vec<String> {
        self.inner.signatures(code_unit)
    }

    delegate_inner_methods! {
        fn signature_metadata(&self, code_unit: &CodeUnit) -> Vec<SignatureMetadata>;
    }

    delegate_inner_methods! {
        fn languages(&self) -> BTreeSet<Language>;
    }

    delegate_inner_methods! {
        fn project(&self) -> &dyn Project;
    }

    delegate_inner_methods! {
        fn get_all_declarations(&self) -> Vec<CodeUnit>;
    }

    fn get_skeleton(&self, code_unit: &CodeUnit) -> Option<String> {
        self.inner
            .get_skeleton(code_unit)
            .map(|skeleton| go_type_skeleton(code_unit, skeleton))
    }

    fn get_skeleton_header(&self, code_unit: &CodeUnit) -> Option<String> {
        self.inner
            .get_skeleton_header(code_unit)
            .map(|skeleton| go_type_skeleton(code_unit, skeleton))
    }

    fn render_source_fragment(
        &self,
        code_unit: &CodeUnit,
        mut source: String,
        declaration_start: usize,
    ) -> String {
        let Some(declaration) = source.get(declaration_start..) else {
            return source;
        };
        let declaration_has_type_keyword = declaration.trim_start().starts_with("type ")
            || source
                .get(..declaration_start)
                .is_some_and(|prefix| prefix.trim_end().ends_with("type"));
        if code_unit.is_class() && !declaration_has_type_keyword {
            source.insert_str(declaration_start, "type ");
        }
        source
    }

    fn get_sources(&self, code_unit: &CodeUnit, include_comments: bool) -> BTreeSet<String> {
        if !code_unit.is_class() {
            return self.inner.get_sources(code_unit, include_comments);
        }

        let Some(content) = self.inner.indexed_source(code_unit.source()) else {
            return BTreeSet::new();
        };
        let mut ranges = self.inner.ranges(code_unit);
        ranges.sort_by_key(|range| range.start_byte);

        ranges
            .into_iter()
            .filter_map(|range| {
                let start_byte = if include_comments {
                    brokk_bifrost_core::analyzer::tree_walk::expanded_comment_start(
                        Language::Go,
                        &content,
                        range.start_byte,
                    )
                } else {
                    range.start_byte
                };
                let source = content.get(start_byte..range.end_byte)?.to_string();
                Some(self.render_source_fragment(
                    code_unit,
                    source,
                    range.start_byte.saturating_sub(start_byte),
                ))
            })
            .collect()
    }

    delegate_inner_methods! {
        fn search_definitions(&self, pattern: &str, auto_quote: bool) -> BTreeSet<CodeUnit>;
    }

    delegate_inner_methods! {
        fn search_definitions_by_suffix_pattern(
        &self,
        pattern: &str,
        terminal_identifiers: &[String],
        language: Language,
    ) -> BTreeSet<CodeUnit>;
    }

    delegate_inner_methods! {
        fn lookup_candidates_by_short_name(&self, symbol: &str) -> BTreeSet<CodeUnit>;
    }

    delegate_inner_methods! {
        fn has_complete_symbol_lookup_index(&self) -> bool;
    }

    fn lookup_candidates_by_identifier(&self, identifier: &str) -> BTreeSet<CodeUnit> {
        self.inner.lookup_declarations_by_identifier(identifier)
    }
}

impl IAnalyzer for GoAnalyzer {
    delegate_inner_methods! {
        fn indexed_source_files_of(&self, language: Language) -> brokk_bifrost_analysis::analyzer::QueryBatch<ProjectFile>;
        fn selected_generation_ignore_rules(&self, language: Language) -> Option<[u8; 32]>;
        fn selected_generation_source(&self, file: &ProjectFile, max_source_bytes: Option<usize>) -> Result<Option<(git2::Oid, brokk_bifrost_core::analyzer::project::ProjectSourceSnapshot)>, brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::PreparedSourceFailure>;
    }

    fn ensure_resolution_for_tool(
        &self,
        build: &brokk_bifrost_core::CancellationToken,
        wait: &brokk_bifrost_core::CancellationToken,
    ) -> Result<
        brokk_bifrost_analysis::analyzer::ResolutionEnsureOutcome,
        brokk_bifrost_analysis::analyzer::store::StoreError,
    > {
        brokk_bifrost_analysis::analyzer::resolution_backfill::ensure_standalone_resolution(
            Language::Go,
            Arc::new(self.clone()),
            build,
            wait,
        )
    }
    fn go_selected_build_configuration(
        &self,
    ) -> Option<brokk_bifrost_go::package_discovery::GoBuildConfiguration> {
        Some(self.selected_build_configuration())
    }
    #[allow(clippy::too_many_arguments, clippy::type_complexity)]
    fn selected_callable_result_type_identities(
        &self,
        analyzer: &dyn IAnalyzer,
        file: &ProjectFile,
        member: &brokk_bifrost_analysis::analyzer::semantic_model::overlay::ModelSymbolRef,
        cancellation: &brokk_bifrost_core::cancellation::CancellationToken,
    ) -> Option<(
        Option<(
            Vec<Option<brokk_bifrost_analysis::analyzer::resolution::CanonicalTypeIdentity>>,
            usize,
        )>,
        brokk_bifrost_analysis::analyzer::reuse_verdict::ReuseVerdict,
    )> {
        Some(go_selected_callable_result_type_identities(
            analyzer,
            file,
            member,
            cancellation,
        ))
    }

    #[allow(clippy::too_many_arguments, clippy::type_complexity)]
    fn explicit_binding_type_identity(
        &self,
        analyzer: &dyn IAnalyzer,
        file: &ProjectFile,
        source: &str,
        binding: brokk_bifrost_core::analyzer::model::Range,
        cancellation: &brokk_bifrost_core::cancellation::CancellationToken,
    ) -> Option<(
        brokk_bifrost_core::analyzer::usages::resolution_session::BoundedResolution<
            Option<brokk_bifrost_analysis::analyzer::resolution::CanonicalTypeIdentity>,
        >,
        brokk_bifrost_analysis::analyzer::reuse_verdict::ReuseVerdict,
    )> {
        Some(go_explicit_binding_type_identity(
            analyzer,
            file,
            source,
            binding,
            cancellation,
        ))
    }

    #[allow(clippy::too_many_arguments, clippy::type_complexity)]
    fn assignment_conversion_types_identical(
        &self,
        result: Option<brokk_bifrost_analysis::analyzer::resolution::CanonicalTypeIdentity>,
        binding: Option<brokk_bifrost_analysis::analyzer::resolution::CanonicalTypeIdentity>,
    ) -> Option<bool> {
        Some(go_assignment_conversion_types_identical(result, binding))
    }

    #[allow(clippy::too_many_arguments)]
    fn native_error_bound_function_value_obligations(
        &self,
        analyzer: &dyn IAnalyzer,
        file: &ProjectFile,
        exact_source: &str,
        range: brokk_bifrost_core::analyzer::model::Range,
        binding: &brokk_bifrost_analysis::analyzer::lexical_definitions::LexicalDefinition,
        callable_range: brokk_bifrost_core::analyzer::model::Range,
        cancellation: &brokk_bifrost_core::cancellation::CancellationToken,
    ) -> Option<brokk_bifrost_analysis::analyzer::i_analyzer::NativeFunctionValueObligations> {
        Some(go_native_error_bound_function_value_obligations(
            analyzer,
            file,
            exact_source,
            range,
            binding,
            callable_range,
            cancellation,
        ))
    }

    #[allow(clippy::too_many_arguments)]
    fn native_error_function_value_obligations(
        &self,
        analyzer: &dyn IAnalyzer,
        file: &ProjectFile,
        range: brokk_bifrost_core::analyzer::model::Range,
        cancellation: &brokk_bifrost_core::cancellation::CancellationToken,
    ) -> Option<brokk_bifrost_analysis::analyzer::i_analyzer::NativeFunctionValueObligations> {
        Some(go_native_error_function_value_obligations(
            analyzer,
            file,
            range,
            cancellation,
        ))
    }

    #[allow(clippy::too_many_arguments, clippy::type_complexity)]
    fn native_obligation_exclusion(
        &self,
        owner_fqn: &str,
        member: &str,
    ) -> Option<Option<&'static str>> {
        Some(go_native_obligation_exclusion(owner_fqn, member))
    }

    #[allow(clippy::too_many_arguments, clippy::type_complexity)]
    fn native_error_result_obligation(
        &self,
        analyzer: &dyn IAnalyzer,
        target: &CodeUnit,
        result_ordinal: u32,
    ) -> Option<
        Option<brokk_bifrost_core::analyzer::structural::native_obligation::NativeResultObligation>,
    > {
        Some(go_native_error_result_obligation(
            analyzer,
            target,
            result_ordinal,
        ))
    }

    fn failure_handler_file_body_shapes(
        &self,
        workspace: &brokk_bifrost_analysis::analyzer::workspace::WorkspaceAnalyzer,
        file: &ProjectFile,
        syntax: &brokk_bifrost_core::analyzer::prepared_syntax::PreparedSyntaxTree,
        cancellation: &brokk_bifrost_core::cancellation::CancellationToken,
    ) -> Option<(
        brokk_bifrost_analysis::hash::HashMap<
            brokk_bifrost_core::analyzer::model::Range,
            Vec<
                brokk_bifrost_analysis::analyzer::structural::failure_handlers::NativeFailureBranch,
            >,
        >,
        brokk_bifrost_analysis::analyzer::reuse_verdict::ReuseVerdict,
    )> {
        Some(go_failure_handler_file_body_shapes(
            workspace,
            file,
            syntax,
            cancellation,
        ))
    }
    fn build_configuration(
        &self,
        token: brokk_bifrost_core::analyzer::query_token::QueryToken<'_>,
        file: &ProjectFile,
    ) -> Option<Option<brokk_bifrost_analysis::analyzer::i_analyzer::FileBuildConfiguration>> {
        use brokk_bifrost_analysis::analyzer::i_analyzer::{
            BuildTargetScope, FileBuildConfiguration,
        };
        let scope = |value| match value {
            GoTargetScope::Any => BuildTargetScope::Any,
            GoTargetScope::Only(v) => {
                BuildTargetScope::Only(v.into_iter().map(str::to_owned).collect())
            }
            GoTargetScope::Unknown => BuildTargetScope::Unknown,
        };
        Some(
            self.file_build_configuration(token, file)
                .map(|c| FileBuildConfiguration {
                    os: c.selected.build.goos,
                    arch: c.selected.build.goarch,
                    cgo_enabled: c.selected.build.cgo_enabled,
                    tags: c.selected.build.tags,
                    os_source: c.selected.goos_source.label(),
                    arch_source: c.selected.goarch_source.label(),
                    constraint: match c.constraint {
                        Ok(expr) => expr.map(|e| e.render()),
                        Err(d) => Some(d),
                    },
                    included: c.included,
                    os_scope: scope(c.goos_scope),
                    arch_scope: scope(c.goarch_scope),
                }),
        )
    }

    delegate_inner_procedure_fact_methods!();

    fn dependency_file_evidence(
        &self,
    ) -> brokk_bifrost_analysis::analyzer::store::Result<
        brokk_bifrost_analysis::analyzer::semantic_model::DependencyFileEvidence,
    > {
        self.inner.dependency_file_evidence()
    }

    fn dependency_file_locations(
        &self,
    ) -> brokk_bifrost_analysis::analyzer::store::Result<
        Vec<(
            String,
            brokk_bifrost_analysis::analyzer::semantic_model::DependencyEvidenceLocation,
        )>,
    > {
        self.inner.dependency_file_locations()
    }

    forward_relational_definition_batch!();

    #[cfg(any(test, feature = "test-support"))]
    fn test_hooks(&self) -> &dyn brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerTestHooks {
        self
    }

    fn invalidate_cached_file_identities(&self) {
        self.inner.invalidate_cached_file_identities();
        invalidate_nearest_go_module_cache_for_root(self.inner.project().root());
    }

    fn invalidate_cached_file_identities_for(&self, changed_files: &BTreeSet<ProjectFile>) {
        invalidate_nearest_go_module_cache_for_root(self.inner.project().root());
        self.inner
            .invalidate_cached_file_identities_for(changed_files);
    }

    fn working_tree_identity(
        &self,
    ) -> Option<std::sync::Arc<brokk_bifrost_core::gitblob::WorkingTreeIdentity>> {
        self.inner.working_tree_identity()
    }

    brokk_bifrost_analysis::forward_query_read_ledger!();

    fn begin_query(
        &self,
        context: &Arc<brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryContext>,
    ) {
        self.inner.begin_query(context);
    }

    fn end_query(
        &self,
        context: &Arc<brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryContext>,
    ) {
        self.inner.end_query(context);
    }

    delegate_inner_methods! {
        fn prefetch_definitions(&self, fq_names: &[String]);
    }

    delegate_inner_methods! {
        fn workspace_file_index_cell(&self) -> Option<brokk_bifrost_analysis::analyzer::WorkspaceFileIndexCell>;
        fn workspace_file_inventory_cell(&self) -> Option<brokk_bifrost_analysis::analyzer::WorkspaceFileInventoryCell>;
    }

    delegate_inner_methods! {
        fn definition_lookup_memo(
        &self,
    ) -> Option<std::sync::Arc<brokk_bifrost_analysis::analyzer::DefinitionLookupMemo>>;
    }

    delegate_inner_methods! {
        fn import_statements(&self, file: &ProjectFile) -> Vec<String>;
    }

    delegate_inner_methods! {
        fn compute_cognitive_complexities(&self, file: &ProjectFile) -> Vec<(CodeUnit, u32)>;
    }

    fn update_with_listing(
        &self,
        changed_files: &BTreeSet<ProjectFile>,
        listing: Option<&brokk_bifrost_core::analyzer::project::SharedWorkspaceFileListing>,
    ) -> Self {
        IAnalyzer::update_with_listing_report(self, changed_files, listing).0
    }

    fn update_with_listing_report(
        &self,
        changed_files: &BTreeSet<ProjectFile>,
        listing: Option<&brokk_bifrost_core::analyzer::project::SharedWorkspaceFileListing>,
    ) -> (
        Self,
        brokk_bifrost_analysis::analyzer::read_verification::UpdateEffects,
    ) {
        brokk_bifrost_core::analyzer::project_reads::without_project_reads(|| {
            // Package facts are keyed by import path. A module-path change
            // therefore rekeys every Go file below this manifest, including files
            // absent from `changed_files`, and the inner update rebuilds for it
            // (see `GoAdapter::workspace_package_identity_digest`). Invalidate
            // first so neither path can reuse the old nearest-module answer.
            invalidate_nearest_go_module_cache_for_root(self.inner.project().root());
            let (inner, effects) = self
                .inner
                .update_with_listing_report(changed_files, listing);
            let updated = Self {
                inner,
                summary_receipts: if self.inner.candidate_publication_active() {
                    Arc::default()
                } else {
                    Arc::clone(&self.summary_receipts)
                },
                // A pending full pass (new analyzer, cancelled reconciliation, or
                // a configuration edit not yet reconciled) survives any edit.
                requires_full_summary_reconciliation: Arc::new(std::sync::atomic::AtomicBool::new(
                    self.requires_full_summary_reconciliation
                        .load(std::sync::atomic::Ordering::Acquire)
                        || changed_files.iter().any(|file| {
                            brokk_bifrost_analysis::analyzer::is_language_configuration_input(
                                Language::Go,
                                file,
                            )
                        }),
                )),
                memo_caches: GoMemoCaches::new(
                    self.inner.analyzer_store().retention_budget(),
                    self.memo_caches.budget_bytes(),
                ),
                active_base_profile: self.active_base_profile.clone(),
                build_selection_error: self.build_selection_error.clone(),
                toolchain_build: self.toolchain_build.clone(),
                reconciled_context_receipts: if self.inner.candidate_publication_active() {
                    Arc::default()
                } else {
                    Arc::clone(&self.reconciled_context_receipts)
                },
            };
            if !updated.inner.candidate_publication_active() {
                let cancellation = brokk_bifrost_core::cancellation::CancellationToken::new();
                if let Err(error) =
                    updated.refresh_retained_source_inventory(changed_files, &cancellation)
                {
                    updated.inner.record_store_error(error);
                }
            }
            (updated, effects.no_changes_or_unreported(changed_files))
        })
    }

    fn update_all(&self) -> Self {
        self.update_all_with_progress(None)
    }

    fn parse_errors(
        &self,
        file: &ProjectFile,
    ) -> Option<Vec<brokk_bifrost_core::analyzer::model::ParseError>> {
        self.inner.parse_errors(file)
    }

    fn semantic_diagnostics(
        &self,
        file: &ProjectFile,
        source: &str,
    ) -> brokk_bifrost_core::analyzer::model::SemanticDiagnosticReport {
        let scope = AnalyzerQueryScope::new(self);
        let token = scope.token();
        // The Go collector builds the complete report itself: it is the only
        // caller that knows which of its lookups checked a workspace lexical
        // scope, an indexed external package surface, or nothing at all.
        diagnostics::collect_go_semantic_diagnostics(self, token, file, source)
    }

    delegate_inner_methods! {
        fn is_access_expression(&self, file: &ProjectFile, start_byte: usize, end_byte: usize) -> bool;
    }

    delegate_inner_methods! {
        fn find_nearest_declaration(
            &self,
            file: &ProjectFile,
            start_byte: usize,
            end_byte: usize,
            ident: &str,
        ) -> Option<brokk_bifrost_analysis::analyzer::DeclarationInfo>;
    }

    fn search_symbol_candidates(
        &self,
        patterns: &brokk_bifrost_analysis::analyzer::i_analyzer::SearchSymbolPatternBatch,
        cancellation: Option<&brokk_bifrost_core::cancellation::CancellationToken>,
    ) -> brokk_bifrost_analysis::analyzer::i_analyzer::SearchSymbolCandidates {
        self.inner.search_symbol_candidates(patterns, cancellation)
    }

    fn import_analysis_provider(&self) -> Option<&dyn ImportAnalysisProvider> {
        Some(self)
    }

    fn type_alias_provider(&self) -> Option<&dyn TypeAliasProvider> {
        Some(self)
    }

    fn type_hierarchy_provider(&self) -> Option<&dyn TypeHierarchyProvider> {
        Some(self)
    }

    fn member_family_provider(
        &self,
    ) -> Option<&dyn brokk_bifrost_analysis::analyzer::usages::member_family::MemberFamilyProvider>
    {
        Some(self)
    }

    fn test_detection_provider(&self) -> Option<&dyn TestDetectionProvider> {
        Some(self)
    }

    delegate_inner_methods! {
        fn structural_fact_providers(
        &self,
    ) -> Vec<&dyn brokk_bifrost_analysis::analyzer::structural::StructuralFactProvider>;
    }

    fn generation_membership(
        &self,
    ) -> &Arc<brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::GenerationWorkspaceMembership>
    {
        IAnalyzer::generation_membership(&self.inner)
    }

    fn snapshot_caches(
        &self,
    ) -> Option<&brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerSnapshotCaches> {
        Some(self.inner.snapshot_caches())
    }

    delegate_inner_methods! {
        fn workspace_content_identities(
        &self,
    ) -> Option<brokk_bifrost_analysis::analyzer::content_identity::WorkspaceContentIdentities>;
    }

    delegate_inner_methods! {
        fn workspace_fact_indexes(
        &self,
    ) -> Vec<&dyn brokk_bifrost_analysis::analyzer::read_verification::WorkspaceFactIndex>;
    }

    delegate_inner_methods! {
        fn contains_tests(&self, file: &ProjectFile) -> bool;
    }

    fn in_test_region(
        &self,
        code_unit: &brokk_bifrost_core::analyzer::model::CodeUnit,
    ) -> Result<bool, brokk_bifrost_analysis::analyzer::QueryReadIncomplete> {
        self.inner.in_test_region(code_unit)
    }

    fn find_structural_clone_smells(
        &self,
        file: &ProjectFile,
        weights: CloneSmellWeights,
    ) -> Vec<CloneSmell> {
        self.find_structural_clone_smells_for_files(std::slice::from_ref(file), weights)
    }

    fn find_structural_clone_smells_for_files(
        &self,
        files: &[ProjectFile],
        weights: CloneSmellWeights,
    ) -> Vec<CloneSmell> {
        detect_language_structural_clone_smells(self, files, weights, Language::Go, |code_unit| {
            build_go_clone_candidate_data(self, code_unit, weights)
        })
    }

    fn find_test_assertion_smells(
        &self,
        file: &ProjectFile,
        weights: TestAssertionWeights,
    ) -> Vec<TestAssertionSmell> {
        let scope = AnalyzerQueryScope::new(self);
        let token = scope.token();
        if !self.contains_tests(file) || file_language(file) != Language::Go {
            return Vec::new();
        }
        let Some(source) = self.inner.file_source(file) else {
            return Vec::new();
        };
        let imports = self.inner.import_info_of(token, file);
        detect_go_test_assertion_smells(file, &source, &imports, &weights)
    }

    fn get_test_modules(&self, files: &[ProjectFile]) -> Vec<String> {
        Self::get_test_modules_static(files)
    }
}

#[cfg(any(test, feature = "test-support"))]
impl brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerTestHooks for GoAnalyzer {
    fn arm_selector_continuation_semantic_cache_invalidation_for_test(&self) {
        self.inner
            .test_hooks()
            .arm_selector_continuation_semantic_cache_invalidation_for_test();
    }

    fn invalidate_selector_continuation_semantic_cache_if_armed_for_test(&self) {
        self.inner
            .test_hooks()
            .invalidate_selector_continuation_semantic_cache_if_armed_for_test();
    }

    fn selector_continuation_semantic_cache_revival_census_for_test(
        &self,
    ) -> brokk_bifrost_semantic::analyzer::semantic::service::SemanticCacheRevivalCensus {
        self.inner
            .test_hooks()
            .selector_continuation_semantic_cache_revival_census_for_test()
    }

    fn arm_evaluation_root_continuation_semantic_cache_invalidation_for_test(&self) {
        self.inner
            .test_hooks()
            .arm_evaluation_root_continuation_semantic_cache_invalidation_for_test();
    }

    fn invalidate_evaluation_root_continuation_semantic_cache_if_armed_for_test(&self) {
        self.inner
            .test_hooks()
            .invalidate_evaluation_root_continuation_semantic_cache_if_armed_for_test();
    }

    fn evaluation_root_continuation_semantic_cache_revival_census_for_test(
        &self,
    ) -> brokk_bifrost_semantic::analyzer::semantic::service::SemanticCacheRevivalCensus {
        self.inner
            .test_hooks()
            .evaluation_root_continuation_semantic_cache_revival_census_for_test()
    }

    fn semantic_materialization_census_for_test(
        &self,
    ) -> Vec<(
        brokk_bifrost_analysis::analyzer::semantic::WorkspaceRelativePath,
        brokk_bifrost_semantic::analyzer::semantic::service::SemanticMaterializationCensus,
    )> {
        self.inner
            .test_hooks()
            .semantic_materialization_census_for_test()
    }

    brokk_bifrost_analysis::delegate_inner_test_hook_methods! {
        fn reset_relational_definition_batch_call_count_for_test(&self);
    }

    brokk_bifrost_analysis::delegate_inner_test_hook_methods! {
        fn relational_definition_batch_call_count_for_test(&self) -> usize;
    }

    brokk_bifrost_analysis::delegate_inner_test_hook_methods! {
        fn relational_definition_batch_callback_for_test(
            &self,
            callback: Arc<brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::RelationalBatchTestCallback>,
        ) -> brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::RelationalDefinitionBatchTestGuard;
    }

    fn record_resolve_definition_batch_with_source_call_for_test(&self) {
        self.inner
            .test_hooks()
            .record_resolve_definition_batch_with_source_call_for_test();
    }

    fn reset_resolve_definition_batch_with_source_call_count_for_test(&self) {
        self.inner
            .test_hooks()
            .reset_resolve_definition_batch_with_source_call_count_for_test();
    }

    fn resolve_definition_batch_with_source_call_count_for_test(&self) -> usize {
        self.inner
            .test_hooks()
            .resolve_definition_batch_with_source_call_count_for_test()
    }

    brokk_bifrost_analysis::delegate_inner_test_hook_methods! {
        fn reset_definition_candidates_query_count_for_test(&self);
    }

    brokk_bifrost_analysis::delegate_inner_test_hook_methods! {
        fn definition_candidates_query_count_for_test(&self) -> usize;
    }

    brokk_bifrost_analysis::delegate_inner_test_hook_methods! {
        fn reset_definition_prefetch_batch_count_for_test(&self);
    }

    brokk_bifrost_analysis::delegate_inner_test_hook_methods! {
        fn definition_prefetch_batch_count_for_test(&self) -> usize;
    }

    brokk_bifrost_analysis::delegate_inner_test_hook_methods! {
        fn reset_full_declaration_scan_count_for_test(&self);
    }

    brokk_bifrost_analysis::delegate_inner_test_hook_methods! {
        fn full_declaration_scan_count_for_test(&self) -> usize;
    }

    fn reset_candidate_hydration_count_for_test(&self) {
        self.inner.reset_full_hydration_count_for_test();
    }

    brokk_bifrost_analysis::delegate_inner_test_hook_methods! {
        fn full_candidate_hydration_count_for_test(&self) -> usize;
    }

    brokk_bifrost_analysis::delegate_inner_test_hook_methods! {
        fn bulk_candidate_hydration_count_for_test(&self) -> usize;
    }
}

static GO_NATIVE_USAGE_STRATEGY: native_usages::GoNativeUsageStrategy =
    native_usages::GoNativeUsageStrategy::new();

impl brokk_bifrost_analysis::analyzer::resolution_backfill::ResolutionBackfillProvider
    for GoAnalyzer
{
    fn resolution_epoch_rotated(&self) {
        let mut receipts = self.summary_receipts.lock().unwrap();
        self.requires_full_summary_reconciliation
            .store(true, std::sync::atomic::Ordering::Release);
        receipts.clear();
    }
    fn indexed_files(&self) -> Vec<ProjectFile> {
        self.inner.indexed_files_for_semantic_ir()
    }
    fn selected_blob_key(
        &self,
        file: &ProjectFile,
    ) -> brokk_bifrost_analysis::analyzer::semantic::SelectedBlobKey {
        brokk_bifrost_analysis::analyzer::resolution_backfill::ResolutionBackfillProvider::selected_blob_key(&self.inner, file)
    }
    fn selected_snapshots(
        &self,
    ) -> Arc<brokk_bifrost_analysis::analyzer::store::WorkspaceSnapshots> {
        self.inner.selected_workspace_snapshots()
    }
    fn store(&self) -> &Arc<brokk_bifrost_analysis::analyzer::store::AnalyzerStore> {
        self.inner.analyzer_store()
    }
    fn can_write(&self) -> bool {
        brokk_bifrost_analysis::analyzer::resolution_backfill::ResolutionBackfillProvider::can_write(
            &self.inner,
        )
    }
    fn resolution_epoch(&self) -> &'static str {
        brokk_bifrost_analysis::analyzer::resolution_backfill::ResolutionBackfillProvider::resolution_epoch(&self.inner)
    }
    fn warm_view_identity(
        &self,
    ) -> Option<(
        std::sync::Weak<dyn std::any::Any + Send + Sync>,
        StableDigest,
    )> {
        brokk_bifrost_analysis::analyzer::resolution_backfill::ResolutionBackfillProvider::warm_view_identity(&self.inner)
    }
    fn possible_projections(&self, file: &ProjectFile) -> &'static [&'static str] {
        brokk_bifrost_analysis::analyzer::resolution_backfill::ResolutionBackfillProvider::possible_projections(&self.inner, file)
    }
    fn prepare_resolution(
        &self,
        file: &ProjectFile,
        key: &brokk_bifrost_analysis::analyzer::store::BlobKey,
        max_source_bytes: usize,
        cancellation: &brokk_bifrost_core::CancellationToken,
    ) -> Result<
        Option<brokk_bifrost_analysis::analyzer::store::PreparedResolutionRows>,
        brokk_bifrost_analysis::analyzer::store::StoreError,
    > {
        brokk_bifrost_analysis::analyzer::resolution_backfill::ResolutionBackfillProvider::prepare_resolution(&self.inner, file, key, max_source_bytes, cancellation)
    }
    fn resolution_context_identity(&self) -> Option<StableDigest> {
        use brokk_bifrost_analysis::analyzer::semantic::LengthDelimitedDigest;
        let snapshots = self.inner.selected_workspace_snapshots();
        let snapshot = snapshots.get("go")?;
        let base = self.native_context_base_profile()?;
        let mut digest = LengthDelimitedDigest::new(b"go-summary-context:v1");
        digest.push(snapshot.workspace_id.as_str().as_bytes());
        digest.push(&snapshot.generation.get().to_le_bytes());
        digest.push(&snapshot.revision.to_le_bytes());
        digest.push(&base);
        digest.push(&[u8::from(
            self.requires_full_summary_reconciliation
                .load(std::sync::atomic::Ordering::Acquire),
        )]);
        for receipt in self
            .summary_receipts
            .lock()
            .unwrap()
            .iter()
            .filter(|r| r.snapshot == *snapshot && r.base_profile == base)
        {
            digest.push(&receipt.incarnation.get().to_le_bytes());
            if let Some(candidate) = &receipt.candidate {
                digest.push(candidate.as_bytes());
            }
            for (profile, (context, failed)) in &receipt.domains {
                digest.push(profile);
                digest.push(&context.to_le_bytes());
                for key in failed {
                    digest.push(key);
                }
            }
        }
        Some(digest.finish())
    }
    fn resolution_context_ready(
        &self,
        store: &Arc<brokk_bifrost_analysis::analyzer::store::AnalyzerStore>,
        epoch: &str,
        cancellation: &brokk_bifrost_core::CancellationToken,
    ) -> Result<bool, brokk_bifrost_analysis::analyzer::store::StoreError> {
        if cancellation.is_cancelled() {
            return Ok(false);
        }
        self.summary_context_ready(store, epoch, cancellation)
    }
    fn ensure_resolution_context(
        &self,
        store: &Arc<brokk_bifrost_analysis::analyzer::store::AnalyzerStore>,
        cancel: &brokk_bifrost_core::CancellationToken,
    ) -> Result<
        brokk_bifrost_analysis::analyzer::resolution_backfill::ResolutionContextEnsureOutcome,
        brokk_bifrost_analysis::analyzer::store::StoreError,
    > {
        use brokk_bifrost_analysis::analyzer::ResolutionNotPreparedSite as Site;
        use brokk_bifrost_analysis::analyzer::resolution_backfill::ResolutionContextEnsureOutcome as Outcome;
        use brokk_bifrost_analysis::analyzer::store::go_package_context::{
            GoUnitSummaryAdmission, GoUnitSummaryRequest,
        };
        let snapshots = self.inner.selected_workspace_snapshots();
        let Some(snapshot) = snapshots.get("go") else {
            return Ok(Outcome::NotPrepared(Site::SnapshotMissing));
        };
        let candidate =
            if brokk_bifrost_core::analyzer::carried_context::has_candidate_publication() {
                let Some(candidate) = store.current_candidate_fence_id(&snapshot.workspace_id)
                else {
                    return Ok(Outcome::NotPrepared(Site::CandidateFenceMissing));
                };
                Some(candidate)
            } else {
                None
            };
        // Per-file resolution is ready even when Go deliberately refuses its
        // native context (for example, changed discovery inputs). Record no
        // receipt and retain full reconciliation for a later publication.
        let Some(base) = self.native_context_base_profile() else {
            return Ok(Outcome::Ready);
        };
        let epoch = self.resolution_epoch();
        if store.ensure_resolution_producer_epoch_value("go", Language::Go, epoch)? {
            self.requires_full_summary_reconciliation
                .store(true, std::sync::atomic::Ordering::Release);
        }
        let incarnation = store.capture_workspace_projection_incarnation(snapshot)?;
        let domains = store.go_selected_summary_contexts(snapshot, &base)?;
        if domains.is_empty() {
            return Ok(Outcome::Ready);
        }
        let previous = self
            .summary_receipts
            .lock()
            .unwrap()
            .iter()
            .rev()
            .find(|r| {
                r.snapshot.workspace_id == snapshot.workspace_id
                    && r.snapshot.generation == snapshot.generation
                    && r.incarnation == incarnation
                    && r.candidate == candidate
                    && r.base_profile == base
                    && r.epoch == epoch
            })
            .cloned();
        let full = self
            .requires_full_summary_reconciliation
            .load(std::sync::atomic::Ordering::Acquire);
        let mut completed = std::collections::BTreeMap::new();
        #[cfg(test)]
        let mut reconciliation_counts = Vec::new();
        for (profile, context_id) in domains {
            if cancel.is_cancelled() {
                return Ok(Outcome::Cancelled);
            }
            let retained = !full
                && previous
                    .as_ref()
                    .filter(|r| {
                        r.snapshot.revision != snapshot.revision
                            || (r.stamp.is_some() && r.stamp == store.publication_stamp())
                    })
                    .and_then(|r| r.domains.get(&profile))
                    .is_some_and(|(id, _)| *id == context_id);
            let admission = if retained {
                GoUnitSummaryAdmission::Retained
            } else {
                GoUnitSummaryAdmission::Full
            };
            #[cfg(test)]
            unit_summary_incremental_tests::check_busy(
                unit_summary_incremental_tests::BusySite::SummaryWrite,
            )?;
            let report = store.reconcile_go_unit_summaries_in_projection(
                snapshot,
                incarnation,
                GoUnitSummaryRequest {
                    context_id,
                    profile,
                    admission,
                },
                cancel,
            )?;
            #[cfg(test)]
            {
                unit_summary_incremental_tests::record(&report);
                unit_summary_incremental_tests::record_discovered(&report);
                reconciliation_counts.push((report.units, report.admitted, report.statements));
            }
            if report.cancelled || cancel.is_cancelled() {
                return Ok(Outcome::Cancelled);
            }
            completed.insert(
                profile,
                (
                    context_id,
                    report
                        .failed_unit_keys
                        .into_iter()
                        .collect::<std::collections::BTreeSet<_>>(),
                ),
            );
        }
        // The receipt's publication stamp must include the statistics refresh;
        // otherwise failed-unit attempts would be invalidated by our own write.
        store.mark_pending_resolution_statistics();
        let version = store.pending_resolution_statistics_version();
        let _lock = match store.db_path() {
            Some(path) => {
                match brokk_bifrost_core::cache_gc::AnalyzerCacheBuildLock::acquire_cancellable(
                    path,
                    "refreshing Go summary planner statistics",
                    cancel,
                ) {
                    Ok(lock) => Some(lock),
                    Err(_) if cancel.is_cancelled() => return Ok(Outcome::Cancelled),
                    Err(error) => {
                        return Err(brokk_bifrost_analysis::analyzer::store::StoreError::new(
                            format!("could not lock analyzer cache: {error}"),
                        ));
                    }
                }
            }
            None => None,
        };
        if cancel.is_cancelled() {
            return Ok(Outcome::Cancelled);
        }
        store.refresh_planner_statistics_if_stale()?;
        store.clear_pending_resolution_statistics(version);
        #[cfg(test)]
        unit_summary_incremental_tests::run_after_reconcile();
        let failures: Vec<_> = completed
            .iter()
            .map(|(profile, (context, keys))| {
                (*profile, *context, keys.iter().copied().collect::<Vec<_>>())
            })
            .collect();
        let attempted: Vec<_> = failures
            .iter()
            .map(|(profile, context_id, failed_units)| {
                brokk_bifrost_resolution::store_rust_go_api::GoDomainAttemptedFailures {
                    profile: *profile,
                    context_id: *context_id,
                    failed_units,
                }
            })
            .collect();
        let ready = self.verify_and_record_summary_readiness(
            store,
            &GoReadinessVerification {
                snapshot,
                base: &base,
                epoch,
                incarnation,
                attempted: &attempted,
                candidate: candidate.as_deref(),
                update: GoReadinessUpdate::Reconciled {
                    completed: &completed,
                    #[cfg(test)]
                    reconciliation_counts: &reconciliation_counts,
                },
            },
            cancel,
        )?;
        if cancel.is_cancelled() {
            return Ok(Outcome::Cancelled);
        }
        if ready {
            Ok(Outcome::Ready)
        } else {
            Ok(Outcome::NotPrepared(Site::SummaryVerificationFailed))
        }
    }
}

impl brokk_bifrost_analysis::analyzer::multi_analyzer::LanguageAnalyzer for GoAnalyzer {
    fn listing_changed(
        &self,
        listing: Option<&brokk_bifrost_core::analyzer::project::SharedWorkspaceFileListing>,
    ) -> bool {
        self.inner.configuration_listing_changed(listing)
    }
    fn resolution_backfill_provider(
        &self,
    ) -> Option<
        &dyn brokk_bifrost_analysis::analyzer::resolution_backfill::ResolutionBackfillProvider,
    > {
        Some(self)
    }
    fn analyzer(&self) -> &dyn IAnalyzer {
        self
    }

    fn program_semantics_provider(
        &self,
    ) -> &dyn brokk_bifrost_analysis::analyzer::semantic::ProgramSemanticsProvider {
        self
    }

    fn import_analysis_provider(&self) -> Option<&dyn ImportAnalysisProvider> {
        Some(self)
    }

    fn type_hierarchy_provider(
        &self,
    ) -> Option<&dyn brokk_bifrost_core::analyzer::capabilities::TypeHierarchyProvider> {
        IAnalyzer::type_hierarchy_provider(self)
    }

    fn type_alias_provider(
        &self,
    ) -> Option<&dyn brokk_bifrost_core::analyzer::capabilities::TypeAliasProvider> {
        IAnalyzer::type_alias_provider(self)
    }

    fn test_detection_provider(&self) -> Option<&dyn TestDetectionProvider> {
        Some(self)
    }

    fn update(
        &self,
        changed_files: &BTreeSet<ProjectFile>,
        listing: Option<&brokk_bifrost_core::analyzer::project::SharedWorkspaceFileListing>,
    ) -> Box<dyn brokk_bifrost_analysis::analyzer::multi_analyzer::LanguageAnalyzer> {
        Box::new(IAnalyzer::update_with_listing(self, changed_files, listing))
    }

    fn update_all_with_progress(
        &self,
        progress: Option<BuildProgress>,
    ) -> Box<dyn brokk_bifrost_analysis::analyzer::multi_analyzer::LanguageAnalyzer> {
        Box::new(GoAnalyzer::update_all_with_progress(self, progress))
    }

    brokk_bifrost_analysis::delegate_generation_membership_updates!(
        GoAnalyzer,
        |next: &mut GoAnalyzer| next.memo_caches.renew_listing_omission_authority()
    );

    fn as_any(&self) -> &dyn std::any::Any {
        self
    }

    fn clone_box(
        &self,
    ) -> Box<dyn brokk_bifrost_analysis::analyzer::multi_analyzer::LanguageAnalyzer> {
        Box::new(Clone::clone(self))
    }
}

#[doc(hidden)]
pub struct GoSupport;

fn go_type_skeleton(code_unit: &CodeUnit, skeleton: String) -> String {
    if code_unit.is_class() && !skeleton.trim_start().starts_with("type ") {
        format!("type {skeleton}")
    } else {
        skeleton
    }
}

fn go_branch_reference_site(
    node: tree_sitter::Node<'_>,
) -> Option<brokk_bifrost_analysis::analyzer::structural::branch_relations::ReferenceSite> {
    use brokk_bifrost_analysis::analyzer::structural::branch_relations::{
        ReferenceKind, ReferenceSite,
    };
    let (focus, kind) = match node.kind() {
        "call_expression" => {
            let function = node.child_by_field_name("function")?;
            if function.kind() != "identifier" {
                return None;
            }
            (function, ReferenceKind::Method)
        }
        "identifier"
            if node.parent().is_some_and(|parent| {
                parent.kind() == "call_expression"
                    && parent.child_by_field_name("function") == Some(node)
            }) =>
        {
            return None;
        }
        "identifier" => (node, ReferenceKind::Field),
        _ => return None,
    };
    Some(ReferenceSite {
        range: (focus.start_byte(), focus.end_byte()),
        kind,
    })
}

fn go_selected_pointer_formal(
    workspace: &brokk_bifrost_analysis::analyzer::workspace::WorkspaceAnalyzer,
    procedure: &brokk_bifrost_analysis::analyzer::semantic::ProcedureHandle,
    ordinal: u32,
    request: &mut brokk_bifrost_analysis::analyzer::semantic::SemanticRequest<'_>,
) -> Result<Option<(usize, usize)>, brokk_bifrost_analysis::analyzer::semantic::SemanticProviderError>
{
    use brokk_bifrost_analysis::analyzer::semantic::{FormalMultiplicity, SemanticValueKind};
    if request.stop_observed()
        || procedure.artifact().key().language()
            != brokk_bifrost_core::analyzer::model::LanguageDialect::Standard(
                brokk_bifrost_core::analyzer::model::Language::Go,
            )
    {
        return Ok(None);
    }
    let mut formals = procedure.semantics().values().iter().filter(|value| {
        matches!(value.kind, SemanticValueKind::Parameter {
            ordinal: found,
            multiplicity: FormalMultiplicity::One,
            ..
        } if found == ordinal)
    });
    if formals.next().is_none() || formals.next().is_some() {
        return Ok(None);
    }
    let key = procedure.artifact().key();
    let Some(file) = workspace
        .analyzer()
        .project()
        .file_by_rel_path(std::path::Path::new(key.path().as_str()))
    else {
        return Ok(None);
    };
    let Some(snapshot) = workspace
        .held_program_semantics_artifact_source(&file, request)?
        .held_or_refused()?
    else {
        return Ok(None);
    };
    if snapshot.key() != key {
        return Ok(None);
    }
    let work = brokk_bifrost_analysis::analyzer::semantic::SemanticWork {
        nested_entries: snapshot.source().len(),
        ..Default::default()
    };
    if request.budget.check_admission(work).is_err() {
        request.budget.note_external_stop(
            brokk_bifrost_analysis::analyzer::semantic::SemanticBudgetDimension::NestedEntries,
        );
        return Ok(None);
    }
    request.budget.charge_work(work);
    let span = procedure.semantics().locator().anchor().span();
    let proof = crate::analyzer::usages::get_definition::go::direct_pointer_formal_pointee_at_span(
        &file,
        snapshot.source(),
        span.start_byte() as usize,
        span.end_byte() as usize,
        ordinal as usize,
    );
    Ok(if request.stop_observed() { None } else { proof })
}

fn go_selected_pointer_receiver(
    workspace: &brokk_bifrost_analysis::analyzer::workspace::WorkspaceAnalyzer,
    procedure: &brokk_bifrost_analysis::analyzer::semantic::ProcedureHandle,
    request: &mut brokk_bifrost_analysis::analyzer::semantic::SemanticRequest<'_>,
) -> Result<Option<(usize, usize)>, brokk_bifrost_analysis::analyzer::semantic::SemanticProviderError>
{
    if request.stop_observed()
        || procedure.artifact().key().language()
            != brokk_bifrost_core::analyzer::model::LanguageDialect::Standard(
                brokk_bifrost_core::analyzer::model::Language::Go,
            )
    {
        return Ok(None);
    }
    let key = procedure.artifact().key();
    let Some(file) = workspace
        .analyzer()
        .project()
        .file_by_rel_path(std::path::Path::new(key.path().as_str()))
    else {
        return Ok(None);
    };
    let Some(snapshot) = workspace
        .held_program_semantics_artifact_source(&file, request)?
        .held_or_refused()?
    else {
        return Ok(None);
    };
    if snapshot.key() != key {
        return Ok(None);
    }
    let work = brokk_bifrost_analysis::analyzer::semantic::SemanticWork {
        nested_entries: snapshot.source().len(),
        ..Default::default()
    };
    if request.budget.check_admission(work).is_err() {
        request.budget.note_external_stop(
            brokk_bifrost_analysis::analyzer::semantic::SemanticBudgetDimension::NestedEntries,
        );
        return Ok(None);
    }
    request.budget.charge_work(work);
    let span = procedure.semantics().locator().anchor().span();
    let proof =
        crate::analyzer::usages::get_definition::go::direct_pointer_receiver_pointee_at_span(
            &file,
            snapshot.source(),
            span.start_byte() as usize,
            span.end_byte() as usize,
        );
    Ok(if request.stop_observed() { None } else { proof })
}

fn go_selected_pointer_result(
    workspace: &brokk_bifrost_analysis::analyzer::workspace::WorkspaceAnalyzer,
    procedure: &brokk_bifrost_analysis::analyzer::semantic::ProcedureHandle,
    ordinal: u32,
    request: &mut brokk_bifrost_analysis::analyzer::semantic::SemanticRequest<'_>,
) -> Result<Option<(usize, usize)>, brokk_bifrost_analysis::analyzer::semantic::SemanticProviderError>
{
    if request.stop_observed()
        || procedure.artifact().key().language()
            != brokk_bifrost_core::analyzer::model::LanguageDialect::Standard(
                brokk_bifrost_core::analyzer::model::Language::Go,
            )
    {
        return Ok(None);
    }
    let key = procedure.artifact().key();
    let Some(file) = workspace
        .analyzer()
        .project()
        .file_by_rel_path(std::path::Path::new(key.path().as_str()))
    else {
        return Ok(None);
    };
    let Some(snapshot) = workspace
        .held_program_semantics_artifact_source(&file, request)?
        .held_or_refused()?
    else {
        return Ok(None);
    };
    if snapshot.key() != key {
        return Ok(None);
    }
    let work = brokk_bifrost_analysis::analyzer::semantic::SemanticWork {
        nested_entries: snapshot.source().len().saturating_add(2),
        ..Default::default()
    };
    if request.budget.check_admission(work).is_err() {
        request.budget.note_external_stop(
            brokk_bifrost_analysis::analyzer::semantic::SemanticBudgetDimension::NestedEntries,
        );
        return Ok(None);
    }
    request.budget.charge_work(work);
    let span = procedure.semantics().locator().anchor().span();
    let range =
        brokk_bifrost_analysis::analyzer::semantic::type_flow::analyzer_range_for_span(span);
    let Some(declaration) = workspace.analyzer().enclosing_code_unit(&file, &range) else {
        return Ok(None);
    };
    if !declaration.is_function()
        || declaration.is_synthetic()
        || declaration.source() != &file
        || crate::analyzer::usages::get_definition::go::result_binds_by_reference_at_ordinal(
            workspace.analyzer(),
            &file,
            snapshot.source(),
            &declaration,
            ordinal as usize,
        ) != Some(true)
    {
        return Ok(None);
    }
    let proof = crate::analyzer::usages::get_definition::go::direct_pointer_result_pointee_at_span(
        &file,
        snapshot.source(),
        span.start_byte() as usize,
        span.end_byte() as usize,
        ordinal as usize,
    );
    Ok(if request.stop_observed() { None } else { proof })
}

fn go_remaining_receiver_budget(
    budget: brokk_bifrost_core::analyzer::usages::receiver_analysis::ReceiverAnalysisBudget,
    work: brokk_bifrost_core::analyzer::usages::receiver_analysis::ReceiverAnalysisWork,
) -> brokk_bifrost_core::analyzer::usages::receiver_analysis::ReceiverAnalysisBudget {
    brokk_bifrost_core::analyzer::usages::receiver_analysis::ReceiverAnalysisBudget {
        max_summary_expansions: budget
            .max_summary_expansions
            .saturating_sub(work.summary_expansions),
        max_resolution_rounds: budget
            .max_resolution_rounds
            .saturating_sub(work.resolution_rounds),
        ..budget
    }
}

fn go_imported_pointer_formal_site(
    target: &brokk_bifrost_analysis::analyzer::semantic::ProcedureHandle,
    ordinal: u32,
    root: tree_sitter::Node<'_>,
    file: &brokk_bifrost_core::analyzer::model::ProjectFile,
    source: &str,
) -> Option<(
    brokk_bifrost_core::analyzer::model::Range,
    brokk_bifrost_core::analyzer::model::Range,
    brokk_bifrost_core::analyzer::usages::reference_site::ResolvedReferenceSite,
)> {
    use brokk_bifrost_analysis::analyzer::semantic::{FormalMultiplicity, SemanticValueKind};
    let mut formals = target.semantics().values().iter().filter(|value| {
        matches!(value.kind, SemanticValueKind::Parameter {
            ordinal: found, multiplicity: FormalMultiplicity::One, ..
        } if found == ordinal)
    });
    if formals.next().is_none() || formals.next().is_some() {
        return None;
    }
    let span = target.semantics().locator().anchor().span();
    let (binding, qualifier) =
        crate::analyzer::usages::get_definition::go::direct_imported_pointer_formal_at_span(
            root,
            span.start_byte() as usize,
            span.end_byte() as usize,
            ordinal as usize,
        )?;
    let site = brokk_bifrost_core::analyzer::usages::reference_site::ResolvedReferenceSite {
        path: brokk_bifrost_core::path_utils::rel_path_string(file),
        text: source.get(binding.start_byte..binding.end_byte)?.to_owned(),
        range: binding,
        focus_start_byte: binding.start_byte,
        focus_end_byte: binding.end_byte,
    };
    Some((binding, qualifier, site))
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ModeledFormalRefusal {
    NoDirectImportedPointerFormal,
    NominalOrIndirectionMismatch,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ModeledFormalVerdict {
    Identity,
    Unknown,
    Refused(ModeledFormalRefusal),
}

#[cfg(test)]
mod modeled_formal_certificate_tests {
    use super::*;
    use crate::inline_project::InlineTestProject;
    use brokk_bifrost_analysis::analyzer::semantic::oracle::traits::DispatchOracle;
    use brokk_bifrost_analysis::analyzer::semantic::workspace_oracle::heap::ModeledFreshResultOracle;
    use brokk_bifrost_analysis::analyzer::semantic::{
        OracleCallContext, SemanticBudget, SemanticRequest,
    };
    use brokk_bifrost_analysis::analyzer::semantic_model::{
        CatalogOptions, CompilerOptions, SemanticModelActivationControl,
        SemanticModelControlAction, SemanticModelControlScope, SemanticModelPackSelector,
        SemanticModelRuntimeOutcome, SemanticPackCatalog, SessionPackSource, SessionPackSourceKind,
        SourceFormat, acquire_active_semantic_models, compile_source,
    };
    use brokk_bifrost_core::analyzer::config::AnalyzerConfig;

    #[test]
    fn modeled_fresh_result_join_discriminates_imported_formals() {
        let source = r#"package lifecycle
import "example.com/resfs"
	type File struct{}
	func inspectFile(f *resfs.File) { _ = f }
	func inspectOther(f *resfs.Other) { _ = f }
	func inspectLocal(f *File) { _ = f }
	func inspectValue(f resfs.File) { _ = f }
	func Read(path string) {
	    f, err := resfs.Open(path)
	    if err != nil { return }
	    inspectFile(f)
	}
"#;
        let project = InlineTestProject::with_language(Language::Go)
            .file("go.mod", "module example.com/lifecycle\n\ngo 1.22\n")
            .file("app.go", source)
            .build();
        let workspace = brokk_bifrost_analysis::analyzer::workspace::WorkspaceAnalyzer::build_ephemeral_footgun(Arc::new(brokk_bifrost_core::analyzer::project::FilesystemProject::new(project.project_dyn().root()).unwrap()), AnalyzerConfig::default()).unwrap();
        let token = brokk_bifrost_core::CancellationToken::new();
        let ready = workspace
            .ensure_resolution_for_languages(&[Language::Go], &token, &token)
            .unwrap();
        assert!(
            matches!(
                ready,
                brokk_bifrost_analysis::analyzer::ResolutionEnsureOutcome::Ready(_)
            ),
            "{ready:?}"
        );
        let catalog = SemanticPackCatalog::open_ephemeral(CatalogOptions::default()).unwrap();
        let mut activation =
            brokk_bifrost_analysis::test_support::go_semantic_model_activation_request(None);
        for (id, bytes) in [
            (
                "test.9432.resfs-declarations",
                include_bytes!(
                    "../../../testdata/semantic-model-packs/9432-resfs-declarations.json"
                )
                .as_slice(),
            ),
            (
                "test.9432.resfs-summary",
                include_bytes!("../../../testdata/semantic-model-packs/9432-resfs-summary.json")
                    .as_slice(),
            ),
        ] {
            let compiled =
                compile_source(SourceFormat::Json, bytes, &CompilerOptions::default()).unwrap();
            catalog
                .register_session_pack(
                    &compiled,
                    &SessionPackSource {
                        kind: SessionPackSourceKind::Embedded,
                        source_id: format!("test:{id}"),
                    },
                )
                .unwrap();
            activation.controls.push(SemanticModelActivationControl {
                scope: SemanticModelControlScope::Workspace,
                action: SemanticModelControlAction::Enable,
                selector: SemanticModelPackSelector {
                    pack_id: id.into(),
                    version: None,
                    manifest_digest: None,
                },
            });
        }
        let cancellation = brokk_bifrost_core::cancellation::CancellationToken::new();
        let activated = acquire_active_semantic_models(
            workspace.analyzer(),
            &catalog,
            None,
            &activation,
            &cancellation,
        );
        assert!(
            matches!(activated, SemanticModelRuntimeOutcome::Ready { .. }),
            "{activated:?}"
        );
        let file = project.file("app.go");
        let mut budget = SemanticBudget::default();
        let artifact = workspace
            .materialize_program_semantics(
                &file,
                &mut SemanticRequest::new(&mut budget, &cancellation),
            )
            .unwrap()
            .available_value()
            .cloned()
            .expect("Go semantics materializes");
        let handles = artifact
            .procedures()
            .iter()
            .map(|procedure| artifact.procedure_handle(procedure.id()).unwrap())
            .collect::<Vec<_>>();
        let call = handles.iter().flat_map(|procedure| {
            procedure.semantics().call_sites().iter().map(move |row| {
                procedure.call_site_handle(row.id).unwrap()
            })
        }).find(|call| {
            let span = brokk_bifrost_analysis::analyzer::semantic::workspace_oracle::dispatch::exact_call_range(call).unwrap();
            &source[span.start_byte..span.end_byte] == "resfs.Open(path)"
        }).expect("exact modeled producer occurrence");
        let result_id = call
            .procedure()
            .semantics()
            .call_site(call.id())
            .unwrap()
            .normal_result_values()
            .next()
            .expect("result zero");
        let result = call.procedure().value_handle(result_id).unwrap();
        let oracle = workspace.semantic_oracle_provider();
        let dispatch = oracle
            .resolve_call(&call, &mut SemanticRequest::new(&mut budget, &cancellation))
            .unwrap();
        let origin = oracle
            .modeled_fresh_call_result_origin(
                &call,
                &result,
                &OracleCallContext::empty(),
                &dispatch,
                &mut SemanticRequest::new(&mut budget, &cancellation),
            )
            .unwrap()
            .expect("real selected Fresh origin");
        assert!(origin.proves_complete_fresh_result());
        // This checks direct constructor discrimination. It does not prove that
        // production inspect binding reaches this seam; #9486 retains the later
        // three-negative end-to-end obligation.
        for (name, expected) in [
            ("inspectFile", ModeledFormalVerdict::Identity),
            (
                "inspectOther",
                ModeledFormalVerdict::Refused(ModeledFormalRefusal::NominalOrIndirectionMismatch),
            ),
            (
                "inspectLocal",
                ModeledFormalVerdict::Refused(ModeledFormalRefusal::NoDirectImportedPointerFormal),
            ),
            (
                "inspectValue",
                ModeledFormalVerdict::Refused(ModeledFormalRefusal::NoDirectImportedPointerFormal),
            ),
        ] {
            let target = handles
                .iter()
                .find(|procedure| {
                    let span = procedure.semantics().locator().anchor().span();
                    source[span.start_byte() as usize..span.end_byte() as usize]
                        .contains(&format!("func {name}("))
                })
                .unwrap_or_else(|| panic!("formal procedure {name} has an exact anchor"));
            let mut budget = SemanticBudget::default();
            let actual = GoSupport
                .modeled_call_result_formal_verdict(
                    &workspace,
                    &origin,
                    target,
                    0,
                    &mut SemanticRequest::new(&mut budget, &cancellation),
                    &mut brokk_bifrost_analysis::analyzer::reuse_verdict::ReuseVerdict::Content,
                )
                .unwrap();
            assert_eq!(actual, expected, "{name}");
        }
    }
}

impl GoSupport {
    fn modeled_call_result_formal_verdict(
        &self,
        workspace: &brokk_bifrost_analysis::analyzer::workspace::WorkspaceAnalyzer,
        origin: &brokk_bifrost_analysis::analyzer::semantic::workspace_oracle::heap::ModeledFreshCallResultOrigin,
        target: &brokk_bifrost_analysis::analyzer::semantic::ProcedureHandle,
        target_ordinal: u32,
        request: &mut brokk_bifrost_analysis::analyzer::semantic::SemanticRequest<'_>,
        reuse: &mut brokk_bifrost_analysis::analyzer::reuse_verdict::ReuseVerdict,
    ) -> Result<
        ModeledFormalVerdict,
        brokk_bifrost_analysis::analyzer::semantic::SemanticProviderError,
    > {
        use crate::analyzer::go::native_points::{GoNativePointRequest, GoNativePointRequestOpen};
        use brokk_bifrost_analysis::analyzer::languages::BoundedReceiverQuery;
        use brokk_bifrost_analysis::analyzer::multi_analyzer::resolve_analyzer;
        use brokk_bifrost_analysis::analyzer::semantic::workspace_oracle::dispatch::exact_call_range;
        use brokk_bifrost_analysis::analyzer::store::resolution_operation::go_named::GoExternalPackageProvenance;
        use brokk_bifrost_core::analyzer::usages::receiver_analysis::ReceiverAnalysisBudget;
        use brokk_bifrost_core::analyzer::usages::reference_site::ResolvedReferenceSite;
        use brokk_bifrost_core::analyzer::usages::resolution_session::BoundedResolution;

        let unknown = || Ok(ModeledFormalVerdict::Unknown);
        if request.stop_observed()
            || origin.call.procedure().artifact().key().language()
                != brokk_bifrost_core::analyzer::model::LanguageDialect::Standard(
                    brokk_bifrost_core::analyzer::model::Language::Go,
                )
            || target.artifact().key().language()
                != brokk_bifrost_core::analyzer::model::LanguageDialect::Standard(
                    brokk_bifrost_core::analyzer::model::Language::Go,
                )
        {
            return unknown();
        }
        let analyzer = workspace.analyzer();
        let Some(go) = resolve_analyzer::<crate::analyzer::go::GoAnalyzer>(analyzer) else {
            return unknown();
        };
        let project = analyzer.project();
        let Some(source_file) = project.file_by_rel_path(std::path::Path::new(
            origin.call.procedure().artifact().key().path().as_str(),
        )) else {
            return unknown();
        };
        let Some(formal_file) = project.file_by_rel_path(std::path::Path::new(
            target.artifact().key().path().as_str(),
        )) else {
            return unknown();
        };
        let Some(source) = workspace
            .held_program_semantics_artifact_source(&source_file, request)?
            .held_or_refused()?
        else {
            return unknown();
        };
        let Some(formal_source) = workspace
            .held_program_semantics_artifact_source(&formal_file, request)?
            .held_or_refused()?
        else {
            return unknown();
        };
        if source.key() != origin.call.procedure().artifact().key()
            || formal_source.key() != target.artifact().key()
        {
            return unknown();
        }
        let source_work = brokk_bifrost_analysis::analyzer::semantic::SemanticWork {
            nested_entries: source
                .source()
                .len()
                .saturating_add(formal_source.source().len()),
            ..Default::default()
        };
        if request.budget.check_admission(source_work).is_err() {
            request.budget.note_external_stop(
                brokk_bifrost_analysis::analyzer::semantic::SemanticBudgetDimension::NestedEntries,
            );
            return unknown();
        }
        request.budget.charge_work(source_work);
        let _model_scope = match AnalyzerQueryScope::pin_selected_model_snapshot(analyzer) {
            Ok(scope) => scope,
            Err(_) => {
                reuse.join_in(execution_dependent(analyzer));
                return unknown();
            }
        };
        let scope = AnalyzerQueryScope::new(analyzer);
        let (Some(source_syntax), Some(formal_syntax)) = (
            go.inner.prepared_syntax(scope.token(), &source_file),
            go.inner.prepared_syntax(scope.token(), &formal_file),
        ) else {
            return unknown();
        };
        if source_syntax.source() != source.source()
            || formal_syntax.source() != formal_source.source()
            || source_syntax.tree().root_node().has_error()
            || formal_syntax.tree().root_node().has_error()
        {
            return unknown();
        }
        let call_range = exact_call_range(&origin.call)?;
        let source_tree = source_syntax.tree();
        let Some(call_node) = source_tree
            .root_node()
            .named_descendant_for_byte_range(call_range.start_byte, call_range.end_byte)
        else {
            return unknown();
        };
        if call_node.kind() != "call_expression"
            || call_node.start_byte() != call_range.start_byte
            || call_node.end_byte() != call_range.end_byte
        {
            return unknown();
        }
        let Some(callee) = call_node.child_by_field_name("function") else {
            return unknown();
        };
        if callee.kind() != "selector_expression" {
            return unknown();
        }
        let Some(field) = callee.child_by_field_name("field") else {
            return unknown();
        };
        let producer_site = ResolvedReferenceSite {
            path: brokk_bifrost_core::path_utils::rel_path_string(&source_file),
            text: source.source()[callee.start_byte()..callee.end_byte()].to_owned(),
            range: brokk_bifrost_core::analyzer::model::Range {
                start_byte: callee.start_byte(),
                end_byte: callee.end_byte(),
                start_line: callee.start_position().row + 1,
                end_line: callee.end_position().row + 1,
            },
            focus_start_byte: field.start_byte(),
            focus_end_byte: field.end_byte(),
        };
        let Some(selector) = brokk_bifrost_go::references::go_selector_descriptor(
            source_tree.root_node(),
            &producer_site,
        ) else {
            return unknown();
        };
        if selector.focus_segment != 1
            || selector.members.len() != 1
            || !matches!(selector.base.kind(), "identifier" | "package_identifier")
        {
            return unknown();
        }
        let qualifier = brokk_bifrost_core::analyzer::model::Range {
            start_byte: selector.base.start_byte(),
            end_byte: selector.base.end_byte(),
            start_line: selector.base.start_position().row + 1,
            end_line: selector.base.end_position().row + 1,
        };
        let Some((binding, formal_qualifier, formal_site)) = go_imported_pointer_formal_site(
            target,
            target_ordinal,
            formal_syntax.tree().root_node(),
            &formal_file,
            formal_source.source(),
        ) else {
            return Ok(ModeledFormalVerdict::Refused(
                ModeledFormalRefusal::NoDirectImportedPointerFormal,
            ));
        };
        let mut native = match GoNativePointRequest::open_for_file(
            go,
            &source_file,
            analyzer.semantic_model_overlay_read().published(),
            request.cancellation,
        ) {
            Ok(GoNativePointRequestOpen::Ready(selected)) => selected,
            Ok(GoNativePointRequestOpen::Cancelled) => return unknown(),
            Ok(GoNativePointRequestOpen::Unavailable { .. }) => {
                reuse.join_in(execution_dependent(analyzer));
                return unknown();
            }
            Err(error) => {
                analyzer.record_query_failure(error);
                return unknown();
            }
        };
        let budget = ReceiverAnalysisBudget::default();
        let producer_query = BoundedReceiverQuery {
            analyzer,
            file: &source_file,
            source: source.source(),
            tree: Some(source_tree),
            site: &producer_site,
            budget,
            cancellation: Some(request.cancellation),
        };
        let BoundedResolution::Complete {
            value: producer,
            work: producer_work,
        } = native.resolve_definition_with_evidence(producer_query)
        else {
            return unknown();
        };
        let Some(identity) = producer.external_callee_identity.as_ref() else {
            return unknown();
        };
        if identity.owner_fqn() != origin.target.owner_fqn()
            || identity.member() != origin.target.member()
            || producer
                .exact_external_call
                .as_ref()
                .is_none_or(|proof| proof.parameter_count != origin.target.arity())
        {
            return unknown();
        }
        let remaining = go_remaining_receiver_budget(budget, producer_work);
        let BoundedResolution::Complete {
            value: Some(producer_import),
            work: producer_import_work,
        } = (match native.selected_model_import_at_qualifier(
            BoundedReceiverQuery {
                budget: remaining,
                ..producer_query
            },
            qualifier,
        ) {
            Ok(value) => value,
            Err(error) => {
                analyzer.record_query_failure(error);
                return unknown();
            }
        })
        else {
            return unknown();
        };
        let member = if let Some(selection) = producer.model_member_selection.as_ref() {
            let Some(candidate) = selection.selected_candidate() else {
                return unknown();
            };
            if !selection.complete
                || selection.native_target_count != 0
                || !candidate.complete
                || !candidate.selection_complete
                || !candidate.owner_path_members_exact
            {
                return unknown();
            }
            candidate.member.clone()
        } else {
            let Some(member) = native.selected_imported_package_callable(
                &producer_import,
                &origin.target,
                request.cancellation,
            ) else {
                return unknown();
            };
            member
        };
        let consumed = producer_work.saturating_add(producer_import_work);
        let formal_query = BoundedReceiverQuery {
            analyzer,
            file: &formal_file,
            source: formal_source.source(),
            tree: Some(formal_syntax.tree()),
            site: &formal_site,
            budget: go_remaining_receiver_budget(budget, consumed),
            cancellation: Some(request.cancellation),
        };
        let BoundedResolution::Complete {
            value: Some(formal_proof),
            work: formal_work,
        } = (match native.selected_imported_pointer_formal(formal_query, binding, formal_qualifier)
        {
            Ok(value) => value,
            Err(error) => {
                analyzer.record_query_failure(error);
                return unknown();
            }
        })
        else {
            return unknown();
        };
        let formal_type = formal_proof.canonical;
        let formal_import = formal_proof.import;
        let Some((results, model_work)) =
            native.selected_callable_result_type_identities(&member, request.cancellation)
        else {
            return unknown();
        };
        let Some(Some(result_type)) = results.get(origin.ordinal as usize) else {
            return unknown();
        };
        let (
            GoExternalPackageProvenance::SemanticModel {
                symbol_id: producer_symbol,
                pack_id: producer_pack,
                pack_digest: producer_digest,
                ..
            },
            GoExternalPackageProvenance::SemanticModel {
                symbol_id: formal_symbol,
                pack_id: formal_pack,
                pack_digest: formal_digest,
                ..
            },
        ) = (
            &producer_import.import.provenance,
            &formal_import.import.provenance,
        )
        else {
            return unknown();
        };
        debug_assert_eq!(
            producer_import.mount,
            brokk_bifrost_resolution::resolution::local_identity::SelectedResolutionMountOrdinal::new(
                producer_import.binder.ordinal().expect("selected binder has a mount"),
            ),
        );
        debug_assert_eq!(
            formal_import.mount,
            brokk_bifrost_resolution::resolution::local_identity::SelectedResolutionMountOrdinal::new(
                formal_import.binder.ordinal().expect("selected binder has a mount"),
            ),
        );
        if producer_import.context.selection_id != formal_import.context.selection_id
            || producer_import.context.revision != formal_import.context.revision
            || producer_import.import.import_path != formal_import.import.import_path
            || producer_symbol != formal_symbol
            || producer_pack != formal_pack
            || producer_digest != formal_digest
            || member.provider.pack_id != *producer_pack
            || member.provider.pack_digest != *producer_digest
        {
            return unknown();
        }
        if !matches!((result_type, formal_type),
                (brokk_bifrost_resolution::resolution::CanonicalTypeIdentity::Nominal {
                    digest: left, indirection: 1,
                }, brokk_bifrost_resolution::resolution::CanonicalTypeIdentity::Nominal {
                    digest: right, indirection: 1,
                }) if *left == right)
        {
            return Ok(ModeledFormalVerdict::Refused(
                ModeledFormalRefusal::NominalOrIndirectionMismatch,
            ));
        }
        let work = consumed.saturating_add(formal_work);
        let charged = brokk_bifrost_analysis::analyzer::semantic::SemanticWork {
            nested_entries: work
                .scope_nodes
                .saturating_add(work.setup_nodes)
                .saturating_add(work.summary_expansions)
                .saturating_add(work.resolution_rounds)
                .saturating_add(model_work),
            ..Default::default()
        };
        if request.budget.check_admission(charged).is_err() {
            request.budget.note_external_stop(
                brokk_bifrost_analysis::analyzer::semantic::SemanticBudgetDimension::NestedEntries,
            );
            return unknown();
        }
        request.budget.charge_work(charged);
        Ok(if request.stop_observed() {
            ModeledFormalVerdict::Unknown
        } else {
            ModeledFormalVerdict::Identity
        })
    }
}

fn source_callable_collect_nodes<'tree>(
    nodes: impl IntoIterator<Item = tree_sitter::Node<'tree>>,
    scope_step: &mut dyn FnMut() -> bool,
) -> Option<Vec<tree_sitter::Node<'tree>>> {
    let mut collected = Vec::new();
    for node in nodes {
        if !scope_step() {
            return None;
        }
        collected.push(node);
    }
    Some(collected)
}

struct PreparedResultUse(GoCallResultUseIndex);

impl brokk_bifrost_analysis::analyzer::usages::effects::PreparedCallResultUse
    for PreparedResultUse
{
    fn at_span(
        &self,
        start_byte: usize,
        end_byte: usize,
    ) -> Result<
        &brokk_bifrost_analysis::analyzer::CallResultUseSite,
        brokk_bifrost_analysis::analyzer::CallResultUseOpenReason,
    > {
        self.0.at_span(start_byte, end_byte)
    }
}

impl LanguageSupport for GoSupport {
    /// Every file the Go command reads by its own name or extension.
    ///
    /// This is complete without looking at `//go:embed`. Go refuses a pattern
    /// that names a directory symlink or a path through one, and skips such a
    /// link inside an embedded directory, even with `embedfollowsymlinks=1`. A
    /// Go file behind the link could embed its neighbors, but that file is
    /// itself covered here.
    fn directory_link_entry_requires_coverage(&self, file: &ProjectFile) -> bool {
        self.default_reads_directory_link_entry(file)
            || dependency_discovery::is_staged_go_workspace_input(file.rel_path())
            || matches!(
                file.rel_path().extension().and_then(|ext| ext.to_str()),
                // The remaining extensions `go/build` assigns to a package.
                Some("m" | "mm" | "hxx" | "f" | "F" | "for" | "f90" | "sx" | "swig" | "swigcxx")
            )
    }

    fn identity_optional_child(
        &self,
        parent: tree_sitter::Node<'_>,
        children: &[(Option<&'static str>, tree_sitter::Node<'_>)],
        index: usize,
    ) -> bool {
        parent.kind() == "statement_list"
            && !children[index].1.is_named()
            && children[index].1.kind() == ";"
    }

    fn identity_trailing_comma_kinds(&self) -> &'static [&'static str] {
        &["argument_list", "literal_value"]
    }

    fn is_result_list_preserving_flow(
        &self,
        effect: &brokk_bifrost_analysis::analyzer::semantic::SemanticEffect,
        events: &[brokk_bifrost_analysis::analyzer::semantic::SemanticEvent],
        target: &brokk_bifrost_analysis::analyzer::semantic::SemanticValueKind,
    ) -> bool {
        semantic::is_result_list_preserving_flow(effect, events, target)
    }

    fn supports_light_adapter(&self) -> bool {
        true
    }

    fn light_adapter(
        &self,
    ) -> Option<Box<dyn brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::LanguageAdapter>>
    {
        Some(Box::new(self::adapter::GoAdapter::default()))
    }

    fn light_adapter_for_project(
        &self,
        project: Arc<dyn brokk_bifrost_core::analyzer::project::Project>,
    ) -> Option<Box<dyn brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::LanguageAdapter>>
    {
        use brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::LanguageAdapter as _;
        let adapter = self::adapter::GoAdapter::default();
        Some(Box::new(adapter.for_project(project).unwrap_or(adapter)))
    }

    fn prepare_call_result_use(
        &self,
        root: tree_sitter::Node<'_>,
        source: &str,
    ) -> Option<Box<dyn brokk_bifrost_analysis::analyzer::usages::effects::PreparedCallResultUse>>
    {
        Some(Box::new(PreparedResultUse(GoCallResultUseIndex::new(
            root, source,
        ))))
    }

    fn identity_receiver_lookup(
        &self,
    ) -> brokk_bifrost_analysis::analyzer::structural::identity::ReceiverLookupPolicy {
        brokk_bifrost_analysis::analyzer::structural::identity::ReceiverLookupPolicy::ReceiverOnly
    }

    fn policy_lowering_identity(
        &self,
        _models: Option<
            &brokk_bifrost_analysis::analyzer::semantic_model::ActiveSemanticModelSnapshot,
        >,
    ) -> Option<brokk_bifrost_analysis::analyzer::semantic::service::SemanticAdapterIdentity> {
        Some(
            brokk_bifrost_analysis::analyzer::semantic::service::ProgramSemanticsLowerer::identity(
                &semantic::GoSemanticLowerer,
            ),
        )
    }

    fn fresh_logical_instance(
        &self,
        node: tree_sitter::Node<'_>,
        allocation: &brokk_bifrost_analysis::analyzer::semantic::AllocationSite,
        artifact: &brokk_bifrost_analysis::analyzer::semantic::SemanticArtifact,
        source: &str,
    ) -> brokk_bifrost_analysis::analyzer::languages::FreshEndpoint {
        use brokk_bifrost_analysis::analyzer::languages::FreshEndpoint;
        use brokk_bifrost_analysis::analyzer::semantic::{AllocationKind, GoPredeclaredBuiltin};
        if node.kind() != "call_expression"
            || node.has_error()
            || allocation.kind != AllocationKind::Object
        {
            return FreshEndpoint::Unknown("address-of or aggregate-copy transport is not proven");
        }
        let Some(function) = node.child_by_field_name("function") else {
            return FreshEndpoint::Unknown("Go call function unavailable");
        };
        if function.kind() != "identifier"
            || function.utf8_text(source.as_bytes()).ok() != Some("new")
        {
            return FreshEndpoint::Unknown("not a bare Go new call");
        }
        let arguments =
            brokk_bifrost_core::analyzer::tree_walk::named_children_by_field(node, "arguments");
        if !matches!(arguments.as_slice(), [argument] if semantic::is_go_type_syntax(argument.kind()))
        {
            return FreshEndpoint::Unknown("Go new requires one type argument");
        }
        if !artifact
            .go_predeclared_builtin_assumptions()
            .contains(&GoPredeclaredBuiltin::New)
        {
            return FreshEndpoint::Unknown("builtin new assumption not recorded");
        }
        FreshEndpoint::Proven
    }

    fn source_callable_application(
        &self,
        owner: tree_sitter::Node<'_>,
        scope_step: &mut dyn FnMut() -> bool,
    ) -> Option<brokk_bifrost_analysis::analyzer::languages::SourceCallableApplication> {
        (scope_step() && owner.kind() == "func_literal").then_some(
            brokk_bifrost_analysis::analyzer::languages::SourceCallableApplication::NoReceiver,
        )
    }

    fn source_callable_initializer_matches(
        &self,
        declaration: tree_sitter::Node<'_>,
        name: &Range,
        callable: &Range,
        scope_step: &mut dyn FnMut() -> bool,
    ) -> bool {
        if !scope_step() {
            return false;
        }
        // Native lexical publication uses the enclosing declaration when it
        // contains one spec. Normalize that grammar wrapper before matching
        // the same name and initializer fields as a grouped var spec.
        let declaration = if declaration.kind() == "var_declaration" {
            let mut spec = None;
            let mut cursor = declaration.walk();
            for child in declaration.named_children(&mut cursor) {
                if !scope_step() {
                    return false;
                }
                if child.is_extra() {
                    continue;
                }
                if child.kind() != "var_spec" || spec.replace(child).is_some() {
                    return false;
                }
            }
            let Some(spec) = spec else {
                return false;
            };
            spec
        } else {
            declaration
        };
        let (names, values) = match declaration.kind() {
            "short_var_declaration" => {
                let (Some(names), Some(values)) = (
                    declaration.child_by_field_name("left"),
                    declaration.child_by_field_name("right"),
                ) else {
                    return false;
                };
                if !scope_step() || !scope_step() {
                    return false;
                }
                let names = if names.kind() == "expression_list" {
                    let mut cursor = names.walk();
                    let Some(nodes) = source_callable_collect_nodes(
                        names.named_children(&mut cursor),
                        scope_step,
                    ) else {
                        return false;
                    };
                    nodes
                } else {
                    if !scope_step() {
                        return false;
                    }
                    vec![names]
                };
                let values = if values.kind() == "expression_list" {
                    let mut cursor = values.walk();
                    let Some(nodes) = source_callable_collect_nodes(
                        values.named_children(&mut cursor),
                        scope_step,
                    ) else {
                        return false;
                    };
                    nodes
                } else {
                    if !scope_step() {
                        return false;
                    }
                    vec![values]
                };
                (names, values)
            }
            "var_spec" => {
                let mut names_cursor = declaration.walk();
                let Some(names) = source_callable_collect_nodes(
                    declaration.children_by_field_name("name", &mut names_cursor),
                    scope_step,
                ) else {
                    return false;
                };
                let Some(values) = declaration.child_by_field_name("value") else {
                    return false;
                };
                if !scope_step() {
                    return false;
                }
                let mut values_cursor = values.walk();
                let values = if values.kind() == "expression_list" {
                    let Some(nodes) = source_callable_collect_nodes(
                        values.named_children(&mut values_cursor),
                        scope_step,
                    ) else {
                        return false;
                    };
                    nodes
                } else {
                    if !scope_step() {
                        return false;
                    }
                    vec![values]
                };
                (names, values)
            }
            _ => return false,
        };
        names.len() == values.len()
            && names.iter().zip(values).any(|(binder, initializer)| {
                scope_step()
                    && binder.start_byte() == name.start_byte
                    && binder.end_byte() == name.end_byte
                    && initializer.start_byte() == callable.start_byte
                    && initializer.end_byte() == callable.end_byte
            })
    }

    fn identity_conversion_from_modeled_call_result(
        &self,
        workspace: &brokk_bifrost_analysis::analyzer::workspace::WorkspaceAnalyzer,
        origin: &brokk_bifrost_analysis::analyzer::semantic::workspace_oracle::heap::ModeledFreshCallResultOrigin,
        target: &brokk_bifrost_analysis::analyzer::semantic::ProcedureHandle,
        target_ordinal: u32,
        request: &mut brokk_bifrost_analysis::analyzer::semantic::SemanticRequest<'_>,
        reuse: &mut brokk_bifrost_core::analyzer::reuse_verdict::ReuseVerdict,
    ) -> Result<
        brokk_bifrost_analysis::analyzer::languages::SelectedIdentityConversion,
        brokk_bifrost_analysis::analyzer::semantic::SemanticProviderError,
    > {
        use brokk_bifrost_analysis::analyzer::languages::SelectedIdentityConversion as Conversion;
        Ok(
            match self.modeled_call_result_formal_verdict(
                workspace,
                origin,
                target,
                target_ordinal,
                request,
                reuse,
            )? {
                ModeledFormalVerdict::Identity => Conversion::Identity,
                ModeledFormalVerdict::Unknown | ModeledFormalVerdict::Refused(_) => {
                    Conversion::Unknown
                }
            },
        )
    }

    fn identity_conversion_from_call_result(
        &self,
        workspace: &brokk_bifrost_analysis::analyzer::workspace::WorkspaceAnalyzer,
        source: &brokk_bifrost_analysis::analyzer::semantic::ProcedureHandle,
        result_ordinal: u32,
        target: &brokk_bifrost_analysis::analyzer::semantic::ProcedureHandle,
        target_ordinal: u32,
        request: &mut brokk_bifrost_analysis::analyzer::semantic::SemanticRequest<'_>,
        _reuse: &mut brokk_bifrost_core::analyzer::reuse_verdict::ReuseVerdict,
    ) -> Result<
        brokk_bifrost_analysis::analyzer::languages::SelectedIdentityConversion,
        brokk_bifrost_analysis::analyzer::semantic::SemanticProviderError,
    > {
        use brokk_bifrost_analysis::analyzer::languages::SelectedIdentityConversion as Conversion;
        if source.artifact().key() != target.artifact().key() {
            return Ok(Conversion::Unknown);
        }
        let result = go_selected_pointer_result(workspace, source, result_ordinal, request)?;
        let formal = go_selected_pointer_formal(workspace, target, target_ordinal, request)?;
        Ok(
            if result.is_some() && result == formal && !request.stop_observed() {
                Conversion::Identity
            } else {
                Conversion::Unknown
            },
        )
    }
    fn captured_value_static_type_is_reference(
        &self,
        workspace: &brokk_bifrost_analysis::analyzer::workspace::WorkspaceAnalyzer,
        procedure: &brokk_bifrost_analysis::analyzer::semantic::ProcedureHandle,
        captured: brokk_bifrost_analysis::analyzer::semantic::ValueId,
        origin_result: brokk_bifrost_analysis::analyzer::semantic::ValueId,
        request: &mut brokk_bifrost_analysis::analyzer::semantic::SemanticRequest<'_>,
        reuse: &mut brokk_bifrost_core::analyzer::reuse_verdict::ReuseVerdict,
    ) -> Result<bool, brokk_bifrost_analysis::analyzer::semantic::SemanticProviderError> {
        use crate::analyzer::go::native_points::{GoNativePointRequest, GoNativePointRequestOpen};
        use brokk_bifrost_analysis::analyzer::languages::BoundedReceiverQuery;
        use brokk_bifrost_analysis::analyzer::multi_analyzer::resolve_analyzer;
        use brokk_bifrost_analysis::analyzer::store::resolution_operation::go_receiver_anchor::GoStaticMembership;
        use brokk_bifrost_core::analyzer::usages::resolution_session::BoundedResolution;
        use brokk_bifrost_resolution::resolution::{ResolutionCompletion, ResolutionSlotValue};

        let declared_result_is_pointer =
            |ty: brokk_bifrost_resolution::resolution::ResolutionTypeRef| ty.indirection() > 0;

        let Some(value) = procedure.semantics().value(captured) else {
            return Ok(false);
        };
        let Some(mapping) = procedure.semantics().source_mapping(value.source) else {
            return Ok(false);
        };
        let span = mapping.locator.anchor().span();
        let start = span.start_byte() as usize;
        let end = span.end_byte() as usize;
        let analyzer = workspace.analyzer();
        let Some(go) = resolve_analyzer::<GoAnalyzer>(analyzer) else {
            return Ok(false);
        };
        let Some(file) = analyzer.project().file_by_rel_path(std::path::Path::new(
            procedure.artifact().key().path().as_str(),
        )) else {
            return Ok(false);
        };
        let Some(source) = workspace
            .held_program_semantics_artifact_source(&file, request)?
            .held_or_refused()?
        else {
            return Ok(false);
        };
        if source.key() != procedure.artifact().key() {
            return Ok(false);
        }
        let source_work = brokk_bifrost_analysis::analyzer::semantic::SemanticWork {
            nested_entries: source.source().len(),
            ..Default::default()
        };
        if request.budget.check_admission(source_work).is_err() {
            return Ok(false);
        }
        request.budget.charge_work(source_work);
        let _model_scope = match AnalyzerQueryScope::pin_selected_model_snapshot(analyzer) {
            Ok(scope) => scope,
            Err(_) => {
                reuse.join_in(execution_dependent(analyzer));
                return Ok(false);
            }
        };
        let scope = AnalyzerQueryScope::new(analyzer);
        let Some(syntax) = go.inner.prepared_syntax(scope.token(), &file) else {
            return Ok(false);
        };
        if syntax.source() != source.source() || syntax.tree().root_node().has_error() {
            return Ok(false);
        }
        let site = brokk_bifrost_core::analyzer::usages::reference_site::ResolvedReferenceSite {
            path: brokk_bifrost_core::path_utils::rel_path_string(&file),
            text: source.source().get(start..end).unwrap_or_default().into(),
            range: brokk_bifrost_core::analyzer::model::Range {
                start_byte: start,
                end_byte: end,
                start_line: span.start().line() as usize + 1,
                end_line: span.end().line() as usize + 1,
            },
            focus_start_byte: start,
            focus_end_byte: end,
        };
        let mut native = match GoNativePointRequest::open_for_file(
            go,
            &file,
            analyzer.semantic_model_overlay_read().published(),
            request.cancellation,
        ) {
            Ok(GoNativePointRequestOpen::Ready(selected)) => selected,
            Ok(GoNativePointRequestOpen::Cancelled) => return Ok(false),
            Ok(GoNativePointRequestOpen::Unavailable { .. }) => {
                reuse.join_in(execution_dependent(analyzer));
                return Ok(false);
            }
            Err(error) => {
                analyzer.record_query_failure(error);
                return Ok(false);
            }
        };
        let query = BoundedReceiverQuery {
            analyzer,
            file: &file,
            source: source.source(),
            tree: Some(syntax.tree()),
            site: &site,
            budget: Default::default(),
            cancellation: Some(request.cancellation),
        };
        // A call result has its own source mapping. Select the call through the
        // semantic result row, then use the parsed selector's receiver as the
        // positioned native type query. This also gives the declared result
        // ordinal for multi-result methods.
        let mut producers = procedure
            .semantics()
            .call_sites()
            .iter()
            .filter_map(|call| {
                call.normal_result_values()
                    .position(|result| result == origin_result)
                    .map(|ordinal| (call, ordinal))
            });
        if let (Some((call, ordinal)), None) = (producers.next(), producers.next())
            && let Some(call_mapping) = procedure.semantics().source_mapping(call.source)
        {
            let call_span = call_mapping.locator.anchor().span();
            let call_start = call_span.start_byte() as usize;
            let call_end = call_span.end_byte() as usize;
            let call_node = syntax
                .tree()
                .root_node()
                .named_descendant_for_byte_range(call_start, call_end);
            if let Some(call_node) = call_node.filter(|node| {
                call.receiver.is_some()
                    && node.kind() == "call_expression"
                    && node.start_byte() == call_start
                    && node.end_byte() == call_end
            }) && let Some(selector) = call_node
                .child_by_field_name("function")
                .filter(|node| node.kind() == "selector_expression")
            {
                let Some(receiver_node) = selector.child_by_field_name("operand") else {
                    return Ok(false);
                };
                let Some(member_node) = selector.child_by_field_name("field") else {
                    return Ok(false);
                };
                let Some(member_name) = source.source().get(member_node.byte_range()) else {
                    return Ok(false);
                };
                let receiver_site =
                    brokk_bifrost_core::analyzer::usages::reference_site::ResolvedReferenceSite {
                        path: brokk_bifrost_core::path_utils::rel_path_string(&file),
                        text: source
                            .source()
                            .get(receiver_node.byte_range())
                            .unwrap_or_default()
                            .into(),
                        range: brokk_bifrost_core::analyzer::model::Range {
                            start_byte: receiver_node.start_byte(),
                            end_byte: receiver_node.end_byte(),
                            start_line: receiver_node.start_position().row + 1,
                            end_line: receiver_node.end_position().row + 1,
                        },
                        focus_start_byte: receiver_node.start_byte(),
                        focus_end_byte: receiver_node.end_byte(),
                    };
                let receiver_query = BoundedReceiverQuery {
                    site: &receiver_site,
                    ..query
                };
                let mut receiver = None;
                let resolved = native.resolve_type_with_evidence(receiver_query, |evidence| {
                    let answer = &evidence.answer;
                    let [frontier] = answer.projected_frontiers() else {
                        return;
                    };
                    let [ResolutionSlotValue::Runtime { ty, .. }] = frontier.possible_values()
                    else {
                        return;
                    };
                    let [shape] = answer.projected_type_shapes() else {
                        return;
                    };
                    if answer.completion() == &ResolutionCompletion::Complete
                        && answer.binding().completion() == &ResolutionCompletion::Complete
                        && frontier.completion() == &ResolutionCompletion::Complete
                        && shape.completion() == &ResolutionCompletion::Complete
                        && shape.supported()
                        && shape.root_slot() == frontier.slot()
                    {
                        receiver = Some(*ty);
                    }
                });
                if !matches!(resolved, BoundedResolution::Complete { value, .. } if value.status == brokk_bifrost_analysis::analyzer::usages::get_type::TypeLookupStatus::Resolved)
                {
                    return Ok(false);
                }
                let Some(receiver) = receiver else {
                    return Ok(false);
                };
                let member = native.go_static_type_member(
                    receiver_query,
                    receiver,
                    member_name,
                    receiver_node.kind() == "identifier",
                );
                let member = match member {
                    Ok(BoundedResolution::Complete {
                        value: Some(member),
                        ..
                    }) => member,
                    Ok(_) => return Ok(false),
                    Err(error) => {
                        analyzer.record_query_failure(error);
                        return Ok(false);
                    }
                };
                if member.completion != ResolutionCompletion::Complete
                    || member.membership() != GoStaticMembership::Present
                {
                    return Ok(false);
                }
                let [candidate] = member.candidates.as_slice() else {
                    return Ok(false);
                };
                if !candidate.signature_types_complete {
                    return Ok(false);
                }
                let Some(signature) = &candidate.signature else {
                    return Ok(false);
                };
                if ordinal == 0
                    && (signature
                        .result_owner_type_parameter()
                        .is_some_and(|binding| binding.change().indirection_delta() <= 0)
                        || signature
                            .result_type_parameter()
                            .is_some_and(|binding| binding.change().indirection_delta() <= 0))
                {
                    return Ok(false);
                }
                let Some(result) = signature.result_types().get(ordinal) else {
                    return Ok(false);
                };
                let pointer = candidate.signature_types.iter().find(|state| state.slot() == result.slot())
                            .is_some_and(|state| {
                                state.completion() == &ResolutionCompletion::Complete
                                    && matches!(state.possible_values(), [ResolutionSlotValue::Runtime { ty, .. }] if declared_result_is_pointer(*ty))
                            });
                return Ok(pointer && !request.stop_observed());
            }
        }
        let mut pointer = false;
        let result = native.resolve_type_with_evidence(query, |evidence| {
            let answer = &evidence.answer;
            let [frontier] = answer.projected_frontiers() else {
                return;
            };
            let [ResolutionSlotValue::Runtime { ty, .. }] = frontier.possible_values() else {
                return;
            };
            let [shape] = answer.projected_type_shapes() else {
                return;
            };
            pointer = answer.completion() == &ResolutionCompletion::Complete
                && answer.binding().completion() == &ResolutionCompletion::Complete
                && frontier.completion() == &ResolutionCompletion::Complete
                && shape.completion() == &ResolutionCompletion::Complete
                && shape.supported()
                && shape.root_slot() == frontier.slot()
                && declared_result_is_pointer(*ty);
        });
        Ok(
            matches!(result, BoundedResolution::Complete { value, .. } if value.status == brokk_bifrost_analysis::analyzer::usages::get_type::TypeLookupStatus::Resolved)
                && pointer
                && !request.stop_observed(),
        )
    }
    #[allow(clippy::too_many_arguments)]
    fn assignment_conversion_preserves_identity(
        &self,
        workspace: &brokk_bifrost_analysis::analyzer::workspace::WorkspaceAnalyzer,
        procedure: &brokk_bifrost_analysis::analyzer::semantic::ProcedureHandle,
        converted: brokk_bifrost_analysis::analyzer::semantic::ValueId,
        target: brokk_bifrost_analysis::analyzer::semantic::ValueId,
        callee: &brokk_bifrost_analysis::analyzer::semantic::ProcedureHandle,
        ordinal: u32,
        request: &mut brokk_bifrost_analysis::analyzer::semantic::SemanticRequest<'_>,
        reuse: &mut brokk_bifrost_core::analyzer::reuse_verdict::ReuseVerdict,
    ) -> Result<bool, brokk_bifrost_analysis::analyzer::semantic::SemanticProviderError> {
        use brokk_bifrost_analysis::analyzer::semantic::{SemanticValueKind, SourceMappingKind};
        use brokk_bifrost_core::analyzer::usages::resolution_session::BoundedResolution;
        let semantics = procedure.semantics();
        let Some(converted_value) = semantics.value(converted) else {
            return Ok(false);
        };
        if !matches!(&converted_value.kind, SemanticValueKind::LanguageDefined(name) if name.as_ref() == "go.assignment_conversion")
        {
            return Ok(false);
        }
        let Some(converted_mapping) = semantics
            .source_mapping(converted_value.source)
            .filter(|mapping| mapping.kind == SourceMappingKind::Exact)
        else {
            return Ok(false);
        };
        let Some(binding_mapping) = semantics
            .value(target)
            .and_then(|value| semantics.source_mapping(value.source))
            .filter(|mapping| mapping.kind == SourceMappingKind::Exact)
        else {
            return Ok(false);
        };
        let range = |mapping: &brokk_bifrost_analysis::analyzer::semantic::SourceMapping| {
            let span = mapping.locator.anchor().span();
            brokk_bifrost_core::analyzer::model::Range {
                start_byte: span.start_byte() as usize,
                end_byte: span.end_byte() as usize,
                start_line: span.start().line() as usize + 1,
                end_line: span.end().line() as usize + 1,
            }
        };
        let call_range = range(converted_mapping);
        let binding_range = range(binding_mapping);
        let analyzer = workspace.analyzer();
        let Some(file) = analyzer.project().file_by_rel_path(std::path::Path::new(
            procedure.artifact().key().path().as_str(),
        )) else {
            return Ok(false);
        };
        let Some(source) = workspace
            .held_program_semantics_artifact_source(&file, request)?
            .held_or_refused()?
        else {
            return Ok(false);
        };
        if source.key() != procedure.artifact().key() {
            return Ok(false);
        }
        let source_work = brokk_bifrost_analysis::analyzer::semantic::SemanticWork {
            nested_entries: source.source().len(),
            ..Default::default()
        };
        if request.budget.check_admission(source_work).is_err() {
            return Ok(false);
        }
        request.budget.charge_work(source_work);
        analyzer.record_read(
            brokk_bifrost_analysis::analyzer::ReadKey::semantic_artifact(callee.artifact().key()),
        );
        let selected = |answer| match answer {
            BoundedResolution::Complete { value, work } => Some((value, work)),
            BoundedResolution::Exceeded { .. }
            | BoundedResolution::Unavailable { .. }
            | BoundedResolution::Cancelled { .. } => None,
        };
        let (binding, binding_reuse) = type_identity_proof::go_explicit_binding_type_identity(
            analyzer,
            &file,
            source.source(),
            binding_range,
            request.cancellation,
        );
        reuse.join_in(binding_reuse);
        let Some((binding, binding_work)) = selected(binding) else {
            return Ok(false);
        };
        let Some((result, result_work)) =
            selected(type_identity_proof::go_call_result_type_identity(
                analyzer,
                &file,
                source.source(),
                call_range,
                ordinal,
                request.cancellation,
                reuse,
            ))
        else {
            return Ok(false);
        };
        let work = binding_work.saturating_add(result_work);
        let charge = brokk_bifrost_analysis::analyzer::semantic::SemanticWork {
            nested_entries: work
                .setup_nodes
                .saturating_add(work.scope_nodes)
                .saturating_add(work.resolution_rounds)
                .saturating_add(work.summary_expansions),
            ..Default::default()
        };
        if request.budget.check_admission(charge).is_err() {
            return Ok(false);
        }
        request.budget.charge_work(charge);
        Ok(!request.stop_observed()
            && type_identity_proof::go_assignment_conversion_types_identical(result, binding))
    }
    fn requires_selected_receiver_witness(&self) -> bool {
        true
    }

    fn selected_method_has_pointer_receiver(
        &self,
        workspace: &brokk_bifrost_analysis::analyzer::workspace::WorkspaceAnalyzer,
        callee: &brokk_bifrost_analysis::analyzer::semantic::ProcedureHandle,
        request: &mut brokk_bifrost_analysis::analyzer::semantic::SemanticRequest<'_>,
    ) -> Result<bool, brokk_bifrost_analysis::analyzer::semantic::SemanticProviderError> {
        Ok(go_selected_pointer_receiver(workspace, callee, request)?.is_some())
    }
    fn ownership_class_of_formal(
        &self,
        workspace: &brokk_bifrost_analysis::analyzer::workspace::WorkspaceAnalyzer,
        callee: &brokk_bifrost_analysis::analyzer::semantic::ProcedureHandle,
        formal: brokk_bifrost_analysis::analyzer::semantic::ProcedurePortKind,
        request: &mut brokk_bifrost_analysis::analyzer::semantic::SemanticRequest<'_>,
        reuse: &mut brokk_bifrost_core::analyzer::reuse_verdict::ReuseVerdict,
    ) -> Result<
        brokk_bifrost_analysis::analyzer::languages::SelectedCallResultOwnership,
        brokk_bifrost_analysis::analyzer::semantic::SemanticProviderError,
    > {
        use crate::analyzer::go::native_points::{GoNativePointRequest, GoNativePointRequestOpen};
        use brokk_bifrost_analysis::analyzer::languages::BoundedReceiverQuery;
        use brokk_bifrost_analysis::analyzer::languages::SelectedCallResultOwnership as Ownership;
        use brokk_bifrost_analysis::analyzer::multi_analyzer::resolve_analyzer;
        use brokk_bifrost_core::analyzer::usages::resolution_session::BoundedResolution;
        let brokk_bifrost_analysis::analyzer::semantic::ProcedurePortKind::Parameter { ordinal } =
            formal
        else {
            return Ok(Ownership::Unknown);
        };
        if go_selected_pointer_formal(workspace, callee, ordinal, request)?.is_some() {
            return Ok(Ownership::Reference);
        }
        if request.stop_observed() {
            return Ok(Ownership::Unknown);
        }
        let analyzer = workspace.analyzer();
        let Some(go) = resolve_analyzer::<crate::analyzer::go::GoAnalyzer>(analyzer) else {
            return Ok(Ownership::Unknown);
        };
        let Some(file) = analyzer.project().file_by_rel_path(std::path::Path::new(
            callee.artifact().key().path().as_str(),
        )) else {
            return Ok(Ownership::Unknown);
        };
        let Some(source) = workspace
            .held_program_semantics_artifact_source(&file, request)?
            .held_or_refused()?
        else {
            return Ok(Ownership::Unknown);
        };
        if source.key() != callee.artifact().key() {
            return Ok(Ownership::Unknown);
        }
        let source_work = brokk_bifrost_analysis::analyzer::semantic::SemanticWork {
            nested_entries: source.source().len(),
            ..Default::default()
        };
        if request.budget.check_admission(source_work).is_err() {
            request.budget.note_external_stop(
                brokk_bifrost_analysis::analyzer::semantic::SemanticBudgetDimension::NestedEntries,
            );
            return Ok(Ownership::Unknown);
        }
        request.budget.charge_work(source_work);
        let _model_scope = match AnalyzerQueryScope::pin_selected_model_snapshot(analyzer) {
            Ok(scope) => scope,
            Err(_) => {
                reuse.join_in(execution_dependent(analyzer));
                return Ok(Ownership::Unknown);
            }
        };
        let scope = AnalyzerQueryScope::new(analyzer);
        let Some(syntax) = go.inner.prepared_syntax(scope.token(), &file) else {
            return Ok(Ownership::Unknown);
        };
        if syntax.source() != source.source() || syntax.tree().root_node().has_error() {
            return Ok(Ownership::Unknown);
        }
        let Some((binding, qualifier, site)) = go_imported_pointer_formal_site(
            callee,
            ordinal,
            syntax.tree().root_node(),
            &file,
            source.source(),
        ) else {
            return Ok(Ownership::Unknown);
        };
        let mut native = match GoNativePointRequest::open_for_file(
            go,
            &file,
            analyzer.semantic_model_overlay_read().published(),
            request.cancellation,
        ) {
            Ok(GoNativePointRequestOpen::Ready(selected)) => selected,
            Ok(GoNativePointRequestOpen::Cancelled) => return Ok(Ownership::Unknown),
            Ok(GoNativePointRequestOpen::Unavailable { .. }) => {
                reuse.join_in(execution_dependent(analyzer));
                return Ok(Ownership::Unknown);
            }
            Err(error) => {
                analyzer.record_query_failure(error);
                return Ok(Ownership::Unknown);
            }
        };
        let query = BoundedReceiverQuery {
            analyzer,
            file: &file,
            source: source.source(),
            tree: Some(syntax.tree()),
            site: &site,
            budget: Default::default(),
            cancellation: Some(request.cancellation),
        };
        let BoundedResolution::Complete {
            value: Some(_formal),
            work,
        } = (match native.selected_imported_pointer_formal(query, binding, qualifier) {
            Ok(proof) => proof,
            Err(error) => {
                analyzer.record_query_failure(error);
                return Ok(Ownership::Unknown);
            }
        })
        else {
            return Ok(Ownership::Unknown);
        };
        let charged = brokk_bifrost_analysis::analyzer::semantic::SemanticWork {
            nested_entries: work
                .scope_nodes
                .saturating_add(work.setup_nodes)
                .saturating_add(work.summary_expansions)
                .saturating_add(work.resolution_rounds),
            ..Default::default()
        };
        if request.budget.check_admission(charged).is_err() {
            request.budget.note_external_stop(
                brokk_bifrost_analysis::analyzer::semantic::SemanticBudgetDimension::NestedEntries,
            );
            return Ok(Ownership::Unknown);
        }
        request.budget.charge_work(charged);
        Ok(if request.stop_observed() {
            Ownership::Unknown
        } else {
            Ownership::Reference
        })
    }

    fn identity_conversion_between_formals(
        &self,
        workspace: &brokk_bifrost_analysis::analyzer::workspace::WorkspaceAnalyzer,
        source: &brokk_bifrost_analysis::analyzer::semantic::ProcedureHandle,
        source_ordinal: u32,
        target: &brokk_bifrost_analysis::analyzer::semantic::ProcedureHandle,
        target_ordinal: u32,
        request: &mut brokk_bifrost_analysis::analyzer::semantic::SemanticRequest<'_>,
    ) -> Result<
        brokk_bifrost_analysis::analyzer::languages::SelectedIdentityConversion,
        brokk_bifrost_analysis::analyzer::semantic::SemanticProviderError,
    > {
        use brokk_bifrost_analysis::analyzer::languages::SelectedIdentityConversion as Conversion;
        // A common, versioned source and one package-scoped pointee declaration
        // prove whole-type identity without equating spellings across packages.
        if source.artifact().key() != target.artifact().key() {
            return Ok(Conversion::Unknown);
        }
        let source_type = go_selected_pointer_formal(workspace, source, source_ordinal, request)?;
        let target_type = go_selected_pointer_formal(workspace, target, target_ordinal, request)?;
        Ok(
            if source_type.is_some() && source_type == target_type && !request.stop_observed() {
                Conversion::Identity
            } else {
                Conversion::Unknown
            },
        )
    }

    fn certifies_caller_inventory(&self) -> bool {
        true
    }

    fn implicit_entry_point(&self, analyzer: &dyn IAnalyzer, candidate: &CodeUnit) -> Option<bool> {
        go_implicit_entry_point(analyzer, candidate)
    }

    fn is_implicit_entry_point_at_declaration(
        &self,
        _analyzer: &dyn IAnalyzer,
        candidate: &CodeUnit,
        declaration: tree_sitter::Node<'_>,
        source: &str,
    ) -> bool {
        candidate.is_function()
            && brokk_bifrost_go::entry_point::go_is_wasmexport_declaration(declaration, source)
    }

    fn lexical_definitions_are_authoritative(&self) -> bool {
        false
    }

    fn branch_body_reference_site(
        &self,
        node: tree_sitter::Node<'_>,
        _source: &str,
    ) -> Option<brokk_bifrost_analysis::analyzer::structural::branch_relations::ReferenceSite> {
        go_branch_reference_site(node)
    }

    fn branch_condition_reference_site(
        &self,
        node: tree_sitter::Node<'_>,
        _source: &str,
    ) -> Option<brokk_bifrost_analysis::analyzer::structural::branch_relations::ReferenceSite> {
        go_branch_reference_site(node)
    }

    fn supports_selected_resolution_overlays(&self) -> bool {
        true
    }

    /// Record the full Go build selection: domain set, memberships and providers.
    /// This is a conservative superset of every GoBuildSelection question.
    /// A language hook may record more than asked, never less; narrower recording
    /// must pass the question through to its owner.
    fn record_selected_build_dependency(
        &self,
        analyzer: &dyn IAnalyzer,
        family: WorkspaceFactFamily,
        snapshot: &brokk_bifrost_analysis::analyzer::store::WorkspaceSnapshotId,
        base_profile: [u8; 32],
    ) -> brokk_bifrost_analysis::analyzer::store::Result<()> {
        if family != WorkspaceFactFamily::GoBuildSelection {
            brokk_bifrost_core::analyzer::memo_attribution::ReadReuseRefusal::refuse_read_reuse(
                &brokk_bifrost_analysis::analyzer::selected_services::AnalyzerSelectedServices(
                    analyzer,
                ),
            );
            return Err(brokk_bifrost_analysis::analyzer::store::StoreError::new(
                "Go build recorder does not own this workspace fact family",
            ));
        }
        let go = resolve_analyzer::<GoAnalyzer>(analyzer).ok_or_else(|| {
            brokk_bifrost_analysis::analyzer::store::StoreError::new(
                "selected Go analyzer unavailable",
            )
        })?;
        if go.inner.selected_workspace_snapshots().get("go") != Some(snapshot) {
            return Err(brokk_bifrost_analysis::analyzer::store::StoreError::new(
                "Go build recording belongs to another selection",
            ));
        }
        if go.native_context_base_profile() != Some(base_profile) {
            return Err(brokk_bifrost_analysis::analyzer::store::StoreError::new(
                "Go build recording belongs to another base profile",
            ));
        }
        go.current_query_read_completion().map_err(|reason| {
            brokk_bifrost_analysis::analyzer::store::StoreError::new(format!(
                "Go build recording incomplete: {reason:?}"
            ))
        })
    }

    fn workspace_fact_answer(
        &self,
        analyzer: &dyn IAnalyzer,
        family: WorkspaceFactFamily,
        language: Language,
        subject: &FactSubject,
    ) -> Option<StableDigest> {
        workspace_facts::answer(analyzer, family, language, subject)
    }

    fn closed_receiver_summary_closes_external_body(&self) -> bool {
        true
    }

    fn static_class_conversion_needs_actual(
        &self,
        formal: brokk_bifrost_analysis::analyzer::semantic::StaticTypeClass,
    ) -> bool {
        use brokk_bifrost_analysis::analyzer::semantic::StaticTypeClass;
        // Only interface formals can box an actual. Concrete formals do not
        // need its class; an unknown formal cannot prove any conversion.
        formal == StaticTypeClass::Interface
    }

    fn static_class_argument_conversion(
        &self,
        formal: brokk_bifrost_analysis::analyzer::semantic::StaticTypeClass,
        actual: brokk_bifrost_analysis::analyzer::semantic::StaticTypeClass,
        actual_kind: &brokk_bifrost_analysis::analyzer::semantic::SemanticValueKind,
    ) -> Option<
        Result<
            Option<brokk_bifrost_analysis::analyzer::semantic::ValueTransfer>,
            brokk_bifrost_analysis::analyzer::usages::call_conversion::ConversionUnknown,
        >,
    > {
        use brokk_bifrost_analysis::analyzer::semantic::StaticTypeClass as Class;
        use brokk_bifrost_analysis::analyzer::semantic::{
            SemanticValueKind, TransferKind, TransferOperation, ValueTransfer,
        };
        use brokk_bifrost_analysis::analyzer::usages::call_conversion::ConversionUnknown;
        match formal {
            Class::Unknown => return Some(Err(ConversionUnknown::UnresolvedTargetType)),
            // Go assignability to a concrete formal introduces no boxing,
            // regardless of whether the actual's static class was retained.
            Class::Value | Class::Pointer | Class::Reference => return None,
            Class::Interface => {}
        }
        // The interface wrapper is distinct from its payload, including a nil
        // pointer. Untyped nil has no dynamic type to box; lowering distinguishes
        // it from a typed nil or an unknown expression.
        if matches!(actual_kind, SemanticValueKind::Null) {
            return Some(Ok(None));
        }
        Some(match actual {
            Class::Unknown => Err(ConversionUnknown::UnresolvedSourceType),
            Class::Interface => Ok(None),
            Class::Value | Class::Pointer | Class::Reference => Ok(Some(ValueTransfer {
                kind: TransferKind::Boxing,
                operation: TransferOperation::None,
            })),
        })
    }

    fn call_argument_partition_is_complete(
        &self,
        analyzer: &dyn IAnalyzer,
        shape: &brokk_bifrost_analysis::analyzer::usages::call_shape::CallShapeReport,
        cancellation: Option<&brokk_bifrost_analysis::analyzer::semantic::CancellationToken>,
    ) -> bool {
        crate::analyzer::usages::get_definition::go::go_call_argument_partition_is_complete(
            analyzer,
            shape,
            cancellation,
        )
    }

    fn value_type_barrier_context<'a>(
        &self,
        analyzer: &'a dyn IAnalyzer,
        _cancellation: &brokk_bifrost_core::cancellation::CancellationToken,
    ) -> Result<
        Option<Box<dyn brokk_bifrost_analysis::analyzer::semantic::ValueTypeBarrierContext + 'a>>,
        brokk_bifrost_analysis::analyzer::semantic::SemanticProviderError,
    > {
        let _model_scope =
            AnalyzerQueryScope::pin_selected_model_snapshot(analyzer).map_err(|_| {
                brokk_bifrost_analysis::analyzer::semantic::SemanticProviderError::source_access(
                    "Go model snapshot conflicts with the outer overlay",
                )
            })?;
        Ok(Some(value_type_barriers::open(analyzer)))
    }

    fn value_type_barrier(
        &self,
        _analyzer: &dyn IAnalyzer,
        observation: &brokk_bifrost_analysis::analyzer::semantic::BarrierObservation,
        predicate: brokk_bifrost_analysis::analyzer::semantic::ValueTypePredicate,
        request: &mut brokk_bifrost_analysis::analyzer::semantic::SemanticRequest<'_>,
    ) -> Result<
        brokk_bifrost_analysis::analyzer::semantic::ValueTypeBarrierDecision,
        brokk_bifrost_analysis::analyzer::semantic::SemanticProviderError,
    > {
        request.classify_value_type_barrier(observation, predicate)
    }

    fn observed_value_type(
        &self,
        _analyzer: &dyn IAnalyzer,
        observation: &brokk_bifrost_analysis::analyzer::semantic::BarrierObservation,
        request: &mut brokk_bifrost_analysis::analyzer::semantic::SemanticRequest<'_>,
    ) -> Result<
        brokk_bifrost_analysis::analyzer::semantic::ObservedValueType,
        brokk_bifrost_analysis::analyzer::semantic::SemanticProviderError,
    > {
        use brokk_bifrost_analysis::analyzer::semantic::{
            ObservedValueType, ValueTypeBarrierReason,
        };
        let Some(context) = request.value_type_barrier_context() else {
            return Ok(ObservedValueType::Undecided(
                ValueTypeBarrierReason::UnavailableObservation,
            ));
        };
        context.observed_type(observation, request)
    }

    #[cfg(any(test, feature = "test-support"))]
    fn probe_assignment_value(
        &self,
        query: brokk_bifrost_analysis::analyzer::languages::BoundedReceiverQuery<'_>,
        request: &brokk_bifrost_core::analyzer::usages::reference_site::SourceLocationRequest,
        cancellation: &brokk_bifrost_core::cancellation::CancellationToken,
    ) -> Result<
        Option<
            brokk_bifrost_core::analyzer::usages::resolution_session::BoundedResolution<
                brokk_bifrost_analysis::analyzer::native_points::NativeAssignmentValueProbe,
            >,
        >,
        String,
    > {
        use brokk_bifrost_analysis::analyzer::native_points::adapt_assignment_value_probe;

        use brokk_bifrost_analysis::analyzer::native_points::map_bounded;

        use brokk_bifrost_analysis::analyzer::native_points::unavailable_assignment_value_probe;

        use brokk_bifrost_resolution::resolution::local_identity::SelectedSemanticLocator;

        use brokk_bifrost_analysis::analyzer::store::resolution_operation::SelectedResolutionLocated;

        use brokk_bifrost_analysis::analyzer::store::resolution_operation::SelectedResolutionOperationOutcome;

        use brokk_bifrost_core::analyzer::usages::resolution_session::BoundedResolution;

        use brokk_bifrost_core::analyzer::usages::receiver_analysis::ReceiverAnalysisWork;
        use brokk_bifrost_core::path_utils::rel_path_string;
        let analyzer = query.analyzer;
        let _model_scope = AnalyzerQueryScope::pin_selected_model_snapshot(analyzer)
            .map_err(|_| "Go model snapshot conflicts with the outer overlay".to_owned())?;
        let site = query.site;
        let budget = query.budget;
        let language = Language::Go;

        use brokk_bifrost_analysis::analyzer::multi_analyzer::resolve_analyzer;

        use crate::analyzer::go::native_points::GoNativePointRequest;

        use crate::analyzer::go::native_points::GoNativePointRequestOpen;
        let go = resolve_analyzer::<crate::analyzer::go::GoAnalyzer>(analyzer)
            .ok_or("assignment-value probe has no Go analyzer")?;
        let mut go_request = match GoNativePointRequest::open_for_file(
            go,
            query.file,
            analyzer.semantic_model_overlay_read().published(),
            cancellation,
        )
        .map_err(|error| error.to_string())?
        {
            GoNativePointRequestOpen::Ready(request) => request,
            GoNativePointRequestOpen::Unavailable { kind, message } => {
                return Ok(Some(BoundedResolution::Complete {
                    value: unavailable_assignment_value_probe(site, kind, message),
                    work: ReceiverAnalysisWork::default(),
                }));
            }
            GoNativePointRequestOpen::Cancelled => {
                return Ok(Some(BoundedResolution::Cancelled {
                    work: ReceiverAnalysisWork::default(),
                }));
            }
        };
        let locator = SelectedSemanticLocator::for_reference_range(
            "go",
            rel_path_string(&request.file),
            site.focus_start_byte,
            site.focus_end_byte,
        );
        let Some(answer) = go_request
            .resolve_assignment_value_bounded(
                &rel_path_string(&request.file),
                &locator,
                budget,
                cancellation,
            )
            .map_err(|error| error.to_string())?
        else {
            return Ok(Some(BoundedResolution::Complete {
                value: unavailable_assignment_value_probe(
                    site,
                    "native_context_unavailable",
                    "selected Go file import/demand context is unavailable".into(),
                ),
                work: ReceiverAnalysisWork::default(),
            }));
        };
        Ok(Some(map_bounded(answer, |outcome| match outcome {
            SelectedResolutionOperationOutcome::Native(SelectedResolutionLocated::Found(
                answer,
            )) => adapt_assignment_value_probe(analyzer, site, language, answer),
            SelectedResolutionOperationOutcome::Native(SelectedResolutionLocated::Missing(_)) => {
                unavailable_assignment_value_probe(
                    site,
                    "native_reference_unavailable",
                    "assignment-value probe has no exact selected reference".into(),
                )
            }
            SelectedResolutionOperationOutcome::Unavailable(reason) => {
                unavailable_assignment_value_probe(
                    site,
                    "native_unavailable",
                    format!("{reason:?}"),
                )
            }
            SelectedResolutionOperationOutcome::Stale(reason) => {
                unavailable_assignment_value_probe(site, "native_stale", format!("{reason:?}"))
            }
            SelectedResolutionOperationOutcome::Cancelled(completion) => {
                unavailable_assignment_value_probe(
                    site,
                    "native_cancelled",
                    format!("{completion:?}"),
                )
            }
        })))
    }

    fn workspace_semantic_diagnostics(
        &self,
        workspace: &brokk_bifrost_analysis::analyzer::multi_analyzer::MultiAnalyzer,
        token: brokk_bifrost_core::analyzer::query_token::QueryToken<'_>,
        file: &ProjectFile,
        source: &str,
    ) -> Option<brokk_bifrost_core::analyzer::model::SemanticDiagnosticReport> {
        // Go classifies references that leave the workspace against the
        // activated exact API packs (#1623), and the semantic-model overlay
        // and the retained Go module graph belong to the dispatching analyzer,
        // not to the delegate. Passing `workspace` is what lets a Go file's import
        // of an indexed module resolve instead of reporting nothing known.
        Some(diagnostics::collect_go_semantic_diagnostics(
            workspace, token, file, source,
        ))
    }

    fn knowledge(
        &self,
    ) -> &'static dyn brokk_bifrost_core::analyzer::language_knowledge::LanguageKnowledge {
        &brokk_bifrost_go::GoKnowledge
    }

    fn call_relation_target_is_conversion(
        &self,
        site_kind: brokk_bifrost_core::analyzer::resolution_facts::ResolutionSiteKind,
        namespace: brokk_bifrost_core::analyzer::resolution_facts::ResolutionNamespace,
        target: &CodeUnit,
    ) -> bool {
        site_kind
            == brokk_bifrost_core::analyzer::resolution_facts::ResolutionSiteKind::CallableReference
            && namespace
                == brokk_bifrost_core::analyzer::resolution_facts::ResolutionNamespace::TypeOrValue
            && target.is_class()
    }

    fn build_analyzer(
        &self,
        project: Arc<dyn brokk_bifrost_core::analyzer::project::Project>,
        config: brokk_bifrost_core::analyzer::config::AnalyzerConfig,
        store_context: brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::AnalyzerStoreContext,
        progress: Option<brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::BuildProgress>,
    ) -> Result<
        brokk_bifrost_analysis::analyzer::multi_analyzer::AnalyzerDelegate,
        brokk_bifrost_analysis::analyzer::store::StoreError,
    > {
        Ok(
            brokk_bifrost_analysis::analyzer::multi_analyzer::AnalyzerDelegate::new(
                GoAnalyzer::new_with_config_store_context(
                    project,
                    config,
                    store_context,
                    progress,
                )?,
            ),
        )
    }

    fn is_configuration_input(&self, file: &ProjectFile) -> bool {
        matches!(
            file.rel_path().file_name().and_then(|name| name.to_str()),
            Some("go.mod" | "go.sum")
        )
    }

    fn native_member_attribution(
        &self,
        _analyzer: &dyn brokk_bifrost_analysis::analyzer::i_analyzer::IAnalyzer,
        context: &brokk_bifrost_analysis::analyzer::store::resolution_operation::native_units::ProjectedNativeMemberContext,
        outcome: brokk_bifrost_core::analyzer::structural::resolution::CandidateOutcome,
    ) -> Option<brokk_bifrost_analysis::analyzer::languages::NativeMemberAttribution> {
        use brokk_bifrost_core::analyzer::structural::resolution::HierarchyRelation;

        use brokk_bifrost_core::analyzer::structural::resolution::MemberDispatchTier;

        use brokk_bifrost_core::analyzer::structural::resolution::PrecedenceTier;
        // Go's existing callable-applicability rows carry no member route;
        // member-selection and wrong-declaration-space rows retain theirs.
        if matches!(
            outcome,
            brokk_bifrost_core::analyzer::structural::resolution::CandidateOutcome::Rejected(
                brokk_bifrost_core::analyzer::structural::resolution::RejectionReason::CallableApplicabilityDeferred
            )
        ) {
            return None;
        }
        let interface_owner = context.go_interface_owner?;
        let depth = context.owner_path.len() - 1;
        Some(
            brokk_bifrost_analysis::analyzer::languages::NativeMemberAttribution {
                dispatch_tier: if interface_owner {
                    MemberDispatchTier::TraitOrInterface
                } else if depth == 0 {
                    MemberDispatchTier::InherentOrDirect
                } else {
                    MemberDispatchTier::InheritedOrPromoted
                },
                relations: vec![HierarchyRelation::Embedded; depth],
                precedence_tier: if depth == 0 {
                    PrecedenceTier::OwnMember
                } else {
                    PrecedenceTier::InheritedMember
                },
            },
        )
    }

    fn modeled_external_package_identity(
        &self,
        overlay: &brokk_bifrost_analysis::analyzer::semantic_model::overlay::SemanticModelOverlay,
        import_path: &str,
    ) -> Option<ModeledExternalPackageIdentity> {
        let identity = package_identity::GoOverlayPackages::new(Some(overlay))
            .modeled_package_identity(import_path)?;
        Some(ModeledExternalPackageIdentity {
            package_name: identity.package_name,
            symbol_id: identity.symbol_id,
            pack_id: identity.pack_id,
            pack_digest: identity.pack_digest,
            record_id: identity.record_id,
        })
    }

    fn materialize_callable_factory(
        &self,
        oracle: &brokk_bifrost_analysis::analyzer::semantic::workspace_oracle::WorkspaceSemanticOracle<'_>,
        call: &brokk_bifrost_semantic::analyzer::semantic::ir::CallSiteHandle,
        proof: &brokk_bifrost_analysis::analyzer::usages::get_definition::ExactExternalCallProof,
        request: &mut brokk_bifrost_analysis::analyzer::semantic::SemanticRequest<'_>,
    ) -> Result<
        Option<
            brokk_bifrost_analysis::analyzer::semantic::SemanticOutcome<
                brokk_bifrost_analysis::analyzer::semantic::oracle::dispatch::DispatchResult,
            >,
        >,
        brokk_bifrost_analysis::analyzer::semantic::SemanticProviderError,
    > {
        let analyzer = oracle.workspace().analyzer();
        let _model_scope =
            AnalyzerQueryScope::pin_selected_model_snapshot(analyzer).map_err(|_| {
                brokk_bifrost_analysis::analyzer::semantic::SemanticProviderError::source_access(
                    "Go model snapshot conflicts with the outer overlay",
                )
            })?;
        let selected = selected_go_model_snapshot(analyzer);
        let stored = oracle.active_semantic_model_snapshot();
        if !matches!((&selected, &stored), (None, None))
            && !matches!((&selected, &stored), (Some(a), Some(b)) if Arc::ptr_eq(a, b))
        {
            return Err(
                brokk_bifrost_analysis::analyzer::semantic::SemanticProviderError::source_access(
                    "Go oracle snapshot differs from the request",
                ),
            );
        }
        oracle.materialize_go_callable_factory(call, proof, request)
    }

    fn default_definition_points(
        &self,
    ) -> Option<&'static dyn brokk_bifrost_analysis::analyzer::languages::StructuralReceiverResolver>
    {
        self.structural_receiver()
    }

    #[cfg(any(test, feature = "test-support"))]
    fn native_rollout_points(
        &self,
    ) -> Option<&'static dyn brokk_bifrost_analysis::analyzer::languages::StructuralReceiverResolver>
    {
        self.structural_receiver()
    }

    fn selected_graph_fallback_active(&self, analyzer: &dyn IAnalyzer) -> bool {
        resolve_analyzer::<GoAnalyzer>(analyzer)
            .expect("Go stage has a Go analyzer")
            .build_selection_error()
            .is_some()
    }

    fn selected_graph_fallback_exclusion(
        &self,
        analyzer: &dyn IAnalyzer,
        file: &ProjectFile,
        modules: &[brokk_bifrost_go::packages::GoModuleRoot],
    ) -> Option<brokk_bifrost_analysis::analyzer::store::resolution_operation::graph_stage::GraphFileSkipReason>{
        resolve_analyzer::<GoAnalyzer>(analyzer)
            .expect("Go stage has a Go analyzer")
            .fallback_graph_exclusion(file, modules)
    }

    fn unnamed_module_root_for_file(
        &self,
        analyzer: &dyn IAnalyzer,
        file: &ProjectFile,
    ) -> Option<std::path::PathBuf> {
        resolve_analyzer::<GoAnalyzer>(analyzer)?
            .workspace_path_index()
            .unnamed_module_root(file)
            .map(std::path::Path::to_path_buf)
    }

    fn stable_package_function_value_proof(
        &self,
        analyzer: &dyn IAnalyzer,
        variable: &CodeUnit,
        declaring_source: &str,
    ) -> Option<Result<StablePackageFunctionValueProof, String>> {
        package_function_value::prove_stable_package_function_value(
            analyzer,
            variable,
            declaring_source,
        )
        .map(|proof| {
            proof.map(|proof| StablePackageFunctionValueProof {
                initializer_start: proof.initializer_start,
                initializer_end: proof.initializer_end,
                references: proof.references,
                scope: proof.scope,
            })
        })
    }

    fn virtual_dispatch_target_is_applicable(
        &self,
        analyzer: &dyn IAnalyzer,
        declaration: &CodeUnit,
        target_file: &ProjectFile,
    ) -> bool {
        resolve_analyzer::<GoAnalyzer>(analyzer)
            .is_some_and(|go| go.same_module(declaration.source(), target_file) == Some(true))
    }

    fn predeclared_builtin_shadow_status_limited(
        &self,
        analyzer: &dyn IAnalyzer,
        relative_path: &str,
        name: &str,
        limit: usize,
        query_step: &mut dyn FnMut(PredeclaredBuiltinQueryStep) -> bool,
    ) -> Option<bool> {
        let go = resolve_analyzer::<GoAnalyzer>(analyzer)?;
        if !query_step(PredeclaredBuiltinQueryStep::BeginLookup) {
            return None;
        }
        go.predeclared_builtin_shadow_status_limited(relative_path, name, limit, || {
            query_step(PredeclaredBuiltinQueryStep::VisitCandidate)
        })
    }

    fn procedure_syntax_roles(
        &self,
    ) -> Option<brokk_bifrost_analysis::analyzer::languages::ProcedureSyntaxRoles> {
        Some(semantic::PROCEDURE_SYNTAX_ROLES)
    }

    fn signature_metadata_limited(
        &self,
        analyzer: &dyn IAnalyzer,
        unit: &CodeUnit,
        limit: usize,
    ) -> Option<LimitedQueryRows<SignatureMetadata>> {
        brokk_bifrost_analysis::analyzer::languages::with_resolved_analyzer::<GoAnalyzer, _>(
            analyzer,
            |go| go.signature_metadata_limited(unit, limit),
        )
    }

    fn signatures_limited(
        &self,
        analyzer: &dyn IAnalyzer,
        unit: &CodeUnit,
        limit: usize,
    ) -> Option<LimitedQueryRows<String>> {
        resolve_analyzer::<GoAnalyzer>(analyzer).map(|go| go.signatures_limited(unit, limit))
    }

    fn declaration_ranges_limited(
        &self,
        analyzer: &dyn IAnalyzer,
        unit: &CodeUnit,
        limit: usize,
    ) -> Option<LimitedQueryRows<Range>> {
        brokk_bifrost_analysis::analyzer::languages::with_resolved_analyzer::<GoAnalyzer, _>(
            analyzer,
            |go| go.ranges_limited(unit, limit),
        )
    }

    fn forward_query_provider<'a>(
        &self,
        analyzer: &'a dyn IAnalyzer,
    ) -> Option<&'a dyn ForwardQueryProvider> {
        resolve_analyzer::<GoAnalyzer>(analyzer).map(|value| value as _)
    }

    fn ecosystem(&self) -> UsageEcosystem {
        UsageEcosystem::Go
    }

    fn dependency_pack_resolver(
        &self,
    ) -> Option<&'static dyn brokk_bifrost_analysis::analyzer::semantic_model::dependency::DependencyResolver>{
        Some(&dependency_packs::GoDependencyResolver)
    }

    fn is_vendored_copy_of(
        &self,
        project: &dyn brokk_bifrost_analysis::analyzer::Project,
        file: &ProjectFile,
        evidence: &brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelMatchedEvidence,
        record: &mut dyn FnMut(&brokk_bifrost_core::analyzer::project::IdentityWalkInput),
    ) -> bool {
        use build_evidence::{GO_MODULE_ECOSYSTEM, GoVersion};
        let Some(module) = evidence
            .module
            .as_ref()
            .filter(|_| evidence.ecosystem == GO_MODULE_ECOSYSTEM)
        else {
            return false;
        };
        let Some((vendored, vendored_version)) =
            brokk_bifrost_go::packages::go_vendored_module_in_project(project, file, record)
        else {
            return false;
        };
        vendored == module.name
            && module.version.as_deref().is_some_and(|version| {
                matches!(
                    (
                        GoVersion::parse(GO_MODULE_ECOSYSTEM, version),
                        GoVersion::parse(GO_MODULE_ECOSYSTEM, &vendored_version),
                    ),
                    (Ok(activated), Ok(vendored)) if activated == vendored
                )
            })
    }

    fn reconcile_workspace_build_context(
        &self,
        workspace: &brokk_bifrost_analysis::analyzer::WorkspaceAnalyzer,
        changed: Option<&BTreeSet<ProjectFile>>,
    ) -> brokk_bifrost_analysis::analyzer::store::Result<
        brokk_bifrost_analysis::analyzer::read_verification::UpdateEffects,
    > {
        let Some(go) = resolve_analyzer::<GoAnalyzer>(workspace.analyzer()) else {
            return Ok(
                brokk_bifrost_analysis::analyzer::read_verification::UpdateEffects::Paths(
                    Default::default(),
                ),
            );
        };
        if let Some(changed)=changed && !changed.iter().any(|file| file.rel_path().extension().is_some_and(|extension|extension=="go")
            || <Self as brokk_bifrost_analysis::analyzer::store::StoreLanguageSupport>::is_configuration_input_path(self,file.rel_path())) {return Ok(brokk_bifrost_analysis::analyzer::read_verification::UpdateEffects::Paths(Default::default()));}
        let limits =
            brokk_bifrost_analysis::analyzer::semantic_model::DependencyPackLimits::default();
        let cancellation = brokk_bifrost_core::cancellation::CancellationToken::new();
        if let Some(changed) = changed
            && go.inner.candidate_publication_active()
        {
            go.refresh_retained_source_inventory(changed, &cancellation)?;
        }
        // The discovery that does the work is the one whose reads belong in the
        // captured evidence: the repeat that refresh_updated_workspace_context
        // runs finds every domain reconciled and records none of them (#13912).
        // The build's ExplicitRefresh forces every domain, and its capture lets
        // the following semantic_pack.discover[go] consume that discovery instead
        // of reconciling the workspace a second time (#17206).
        let trigger = if changed.is_some() {
            dependency_packs::GoReconciliationTrigger::SourceChange
        } else {
            dependency_packs::GoReconciliationTrigger::ExplicitRefresh
        };
        let (captured, error) = dependency_packs::capture_go_reconciliation(
            workspace,
            go.inner.analyzer_config(),
            &limits,
            &cancellation,
            trigger,
        );
        if let Some(error) = error {
            return Err(error);
        }
        if let Some(captured) = captured.filter(|capture| !capture.outcome.cancelled) {
            workspace.store_captured_dependency_discovery(
                brokk_bifrost_analysis::analyzer::DependencyPackEcosystem::Go,
                captured,
            );
        }
        Ok(
            brokk_bifrost_analysis::analyzer::read_verification::UpdateEffects::AllMayHaveChanged(
                "Go build-context reconciliation",
            ),
        )
    }

    fn refresh_updated_workspace_context(
        &self,
        workspace: &brokk_bifrost_analysis::analyzer::WorkspaceAnalyzer,
        changed_files: &BTreeSet<ProjectFile>,
        config: &brokk_bifrost_core::analyzer::config::AnalyzerConfig,
        limits: &brokk_bifrost_analysis::analyzer::semantic_model::DependencyPackLimits,
        cancellation: &brokk_bifrost_core::cancellation::CancellationToken,
    ) -> brokk_bifrost_analysis::analyzer::store::Result<()> {
        if !changed_files.iter().any(|file| {
            Language::from_path(file.rel_path()) == Language::Go
                || self.is_file_dependency_input(file.rel_path())
        }) {
            return Ok(());
        }
        // The update that published this snapshot already discovered and captured
        // what changed; repeating it would replace the evidence with a discovery
        // that found every domain reconciled. Only a discovery that did not finish
        // is retried.
        if workspace.captured_dependency_discovery_is_complete(
            brokk_bifrost_analysis::analyzer::DependencyPackEcosystem::Go,
        ) {
            return Ok(());
        }
        let (captured, error) = dependency_packs::capture_go_reconciliation(
            workspace,
            config,
            limits,
            cancellation,
            dependency_packs::GoReconciliationTrigger::SourceChange,
        );
        if let Some(error) = error {
            return Err(error);
        }
        if let Some(captured) = captured.filter(|capture| !capture.outcome.cancelled) {
            workspace.store_captured_dependency_discovery(
                brokk_bifrost_analysis::analyzer::DependencyPackEcosystem::Go,
                captured,
            );
        }
        Ok(())
    }

    fn resolve_workspace_dependencies(
        &self,
        workspace: &brokk_bifrost_analysis::analyzer::workspace::WorkspaceAnalyzer,
        config: &brokk_bifrost_core::analyzer::config::AnalyzerConfig,
        limits: &brokk_bifrost_analysis::analyzer::semantic_model::DependencyPackLimits,
        cancellation: &brokk_bifrost_core::cancellation::CancellationToken,
    ) -> brokk_bifrost_analysis::analyzer::semantic_model::DependencyDiscoveryOutcome {
        let discovery_project = match workspace.dependency_discovery_project() {
            Ok(project) => project,
            Err(_) => return brokk_bifrost_analysis::analyzer::semantic_model::DependencyDiscoveryOutcome::generation_listing_unavailable(cancellation),
        };
        match dependency_packs::resolve_selected_go_dependencies(
            workspace,
            config,
            limits,
            cancellation,
        ) {
            Ok(mut outcome) => {
                dependency_discovery::append_vendor_activation_rows(
                    &mut outcome,
                    &config.go,
                    discovery_project.as_ref(),
                    limits,
                    Some(cancellation),
                );
                outcome
            }
            Err(error) => {
                let mut outcome =
                    brokk_bifrost_analysis::analyzer::semantic_model::DependencyDiscoveryOutcome::complete(
                        Vec::new(),
                    );
                outcome.complete = false;
                outcome.cancelled = cancellation.is_cancelled();
                dependency_discovery::push_bounded_diagnostic(&mut outcome, limits, brokk_bifrost_analysis::analyzer::semantic_model::DependencyPackDiagnostic::new(brokk_bifrost_analysis::analyzer::semantic_model::DependencyPackDiagnosticFields {
                    severity: brokk_bifrost_analysis::analyzer::semantic_model::DependencyPackDiagnosticSeverity::Error,
                    code: "go.native_context_store_failure".into(), dependency_id: None, location: None,
                    message: error.to_string(),
                }));
                outcome
            }
        }
    }

    fn reference_usage_strategy(
        &self,
    ) -> &'static dyn brokk_bifrost_analysis::analyzer::usages::traits::GraphUsageAnalyzer {
        &GO_NATIVE_USAGE_STRATEGY
    }

    fn reference_graph_backend(
        &self,
    ) -> brokk_bifrost_analysis::analyzer::languages::LanguageGraphBackend {
        brokk_bifrost_analysis::analyzer::languages::LanguageGraphBackend::Native(
            &native_graph::GoNativeWorkspaceGraphProvider,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn definition_allocation_selector_method(
        &self,
        analyzer: &dyn brokk_bifrost_analysis::analyzer::i_analyzer::IAnalyzer,
        _token: brokk_bifrost_core::analyzer::query_token::QueryToken<'_>,
        file: &brokk_bifrost_core::analyzer::model::ProjectFile,
        source: &str,
        _root: tree_sitter::Node<'_>,
        allocation: tree_sitter::Node<'_>,
        member: &str,
        _byte: usize,
        budget: brokk_bifrost_core::analyzer::usages::receiver_analysis::ReceiverAnalysisBudget,
        cancellation: Option<&brokk_bifrost_core::cancellation::CancellationToken>,
        reuse: &mut brokk_bifrost_core::analyzer::reuse_verdict::ReuseVerdict,
    ) -> brokk_bifrost_core::analyzer::usages::resolution_session::BoundedResolution<
        Option<brokk_bifrost_core::analyzer::model::CodeUnit>,
    > {
        use brokk_bifrost_analysis::analyzer::languages::BoundedReceiverQuery;
        use brokk_bifrost_analysis::analyzer::store::resolution_operation::go_receiver_anchor::GoStaticMembership;
        use brokk_bifrost_analysis::analyzer::usages::get_type::TypeLookupStatus;
        use brokk_bifrost_core::analyzer::usages::resolution_session::{
            BoundedResolution, ResolutionSession,
        };
        let complete_none = |work| BoundedResolution::Complete { value: None, work };
        let _model_scope = match AnalyzerQueryScope::pin_selected_model_snapshot(analyzer) {
            Ok(scope) => scope,
            Err(_) => {
                reuse.join_in(execution_dependent(analyzer));
                return complete_none(Default::default());
            }
        };
        let Some(go) = resolve_analyzer::<GoAnalyzer>(analyzer) else {
            return complete_none(Default::default());
        };
        let cancellation = go
            .effective_query_cancellation(cancellation)
            .unwrap_or_default();
        let opened = native_points::GoNativePointRequest::open_for_file(
            go,
            file,
            analyzer.semantic_model_overlay_read().published(),
            &cancellation,
        );
        let mut request = match opened {
            Ok(native_points::GoNativePointRequestOpen::Ready(request)) => request,
            Ok(native_points::GoNativePointRequestOpen::Cancelled) => {
                return BoundedResolution::Cancelled {
                    work: Default::default(),
                };
            }
            Ok(native_points::GoNativePointRequestOpen::Unavailable { .. }) => {
                return complete_none(Default::default());
            }
            Err(error) => {
                go.record_query_failure(error);
                return complete_none(Default::default());
            }
        };
        let start = allocation.start_byte();
        let end = allocation.end_byte();
        let site = brokk_bifrost_core::analyzer::usages::reference_site::ResolvedReferenceSite {
            path: brokk_bifrost_core::path_utils::rel_path_string(file),
            text: source.get(start..end).unwrap_or_default().to_owned(),
            range: brokk_bifrost_core::analyzer::model::Range {
                start_byte: start,
                end_byte: end,
                start_line: allocation.start_position().row,
                end_line: allocation.end_position().row,
            },
            focus_start_byte: start,
            focus_end_byte: end,
        };
        let query = BoundedReceiverQuery {
            analyzer,
            file,
            source,
            tree: None,
            site: &site,
            budget,
            cancellation: Some(&cancellation),
        };
        let mut selected_type = None;
        let type_answer = request.resolve_type_with_evidence(query, |evidence| {
            selected_type =
                brokk_bifrost_analysis::analyzer::native_points::selected_value_type_for_barrier(
                    &evidence.answer,
                    evidence.query_result_slot,
                )
                .ok()
                .flatten();
        });
        let (type_outcome, type_work) = match type_answer {
            BoundedResolution::Complete { value, work } => (value, work),
            BoundedResolution::Exceeded { limit, work } => {
                return BoundedResolution::Exceeded { limit, work };
            }
            BoundedResolution::Unavailable { reason, work } => {
                return BoundedResolution::Unavailable { reason, work };
            }
            BoundedResolution::Cancelled { work } => return BoundedResolution::Cancelled { work },
        };
        if type_outcome.status != TypeLookupStatus::Resolved {
            return complete_none(type_work);
        }
        let Some(receiver) = selected_type else {
            return complete_none(type_work);
        };
        let remaining = budget.remaining_after(&type_work);
        // An allocated value has the value method set even if its syntax is a
        // place. Only an allocated pointer admits pointer receiver methods.
        let member_answer = request.go_static_type_member(
            BoundedReceiverQuery {
                budget: remaining,
                ..query
            },
            receiver,
            member,
            false,
        );
        let member_answer = match member_answer {
            Ok(answer) => answer,
            Err(error) => {
                go.record_query_failure(error);
                return complete_none(type_work);
            }
        };
        let (selected_member, member_work) = match member_answer {
            BoundedResolution::Complete { value, work } => (value, work),
            BoundedResolution::Exceeded { limit, work } => {
                return BoundedResolution::Exceeded {
                    limit,
                    work: type_work.saturating_add(work),
                };
            }
            BoundedResolution::Unavailable { reason, work } => {
                return BoundedResolution::Unavailable {
                    reason,
                    work: type_work.saturating_add(work),
                };
            }
            BoundedResolution::Cancelled { work } => {
                return BoundedResolution::Cancelled {
                    work: type_work.saturating_add(work),
                };
            }
        };
        let work = type_work.saturating_add(member_work);
        let Some(selection) = selected_member else {
            return complete_none(work);
        };
        if selection.completion
            != brokk_bifrost_resolution::resolution::ResolutionCompletion::Complete
            || selection.membership() != GoStaticMembership::Present
        {
            return complete_none(work);
        }
        let [candidate] = selection.candidates.as_slice() else {
            return complete_none(work);
        };
        let remaining = budget.remaining_after(&work);
        let projected =
            request.project_allocation_method(candidate.definition, remaining, &cancellation);
        let (method, projection_work) = match projected {
            BoundedResolution::Complete { value, work } => (value, work),
            BoundedResolution::Exceeded {
                limit,
                work: projection_work,
            } => {
                return BoundedResolution::Exceeded {
                    limit,
                    work: work.saturating_add(projection_work),
                };
            }
            BoundedResolution::Unavailable {
                reason,
                work: projection_work,
            } => {
                return BoundedResolution::Unavailable {
                    reason,
                    work: work.saturating_add(projection_work),
                };
            }
            BoundedResolution::Cancelled {
                work: projection_work,
            } => {
                return BoundedResolution::Cancelled {
                    work: work.saturating_add(projection_work),
                };
            }
        };
        let work = work.saturating_add(projection_work);
        let Some(method) = method else {
            return complete_none(work);
        };
        let remaining = budget.remaining_after(&work);
        let session = ResolutionSession::bounded(remaining, Some(&cancellation));
        let support =
            crate::analyzer::usages::get_definition::go::AnalyzerGoDefinitionProvider::bounded(
                go,
                &session,
                analyzer.semantic_model_overlay_read().published(),
            );
        let concrete = crate::analyzer::usages::get_definition::go::go_method_is_interface_method(
            analyzer, &support, &method,
        ) == Some(false);
        match session.finish(concrete.then_some(method)) {
            BoundedResolution::Complete {
                value,
                work: check_work,
            } => BoundedResolution::Complete {
                value,
                work: work.saturating_add(check_work),
            },
            BoundedResolution::Exceeded {
                limit,
                work: check_work,
            } => BoundedResolution::Exceeded {
                limit,
                work: work.saturating_add(check_work),
            },
            BoundedResolution::Unavailable {
                reason,
                work: check_work,
            } => BoundedResolution::Unavailable {
                reason,
                work: work.saturating_add(check_work),
            },
            BoundedResolution::Cancelled { work: check_work } => BoundedResolution::Cancelled {
                work: work.saturating_add(check_work),
            },
        }
    }

    /// Optional split-receipt route; specialized navigation batches may refuse.
    fn resolve_call_targets_with_receipts(
        &self,
        _analyzer: &dyn brokk_bifrost_analysis::analyzer::IAnalyzer,
        _token: brokk_bifrost_analysis::analyzer::QueryToken<'_>,
        _requests: Vec<
            brokk_bifrost_analysis::analyzer::usages::get_definition::DefinitionLookupRequest,
        >,
        _file: brokk_bifrost_analysis::analyzer::ProjectFile,
        _source: std::sync::Arc<str>,
        _cancellation: Option<&brokk_bifrost_core::cancellation::CancellationToken>,
    ) -> Option<brokk_bifrost_analysis::analyzer::usages::get_definition::SplitCallTargetBatch>
    {
        // Go's specialized navigation batch has no split receipt yet.
        None
    }

    #[allow(clippy::too_many_arguments)]
    fn resolve_definition_call_target_batch(
        &self,
        analyzer: &dyn brokk_bifrost_analysis::analyzer::i_analyzer::IAnalyzer,
        token: brokk_bifrost_core::analyzer::query_token::QueryToken<'_>,
        requests: Vec<
            brokk_bifrost_analysis::analyzer::usages::get_definition::DefinitionLookupRequest,
        >,
        file: brokk_bifrost_core::analyzer::model::ProjectFile,
        source: std::sync::Arc<str>,
        _primary_tree: Option<tree_sitter::Tree>,
        _preparation: Option<
            &brokk_bifrost_analysis::analyzer::usages::get_definition::PreparedDefinitionSource,
        >,
        cancellation: Option<&brokk_bifrost_core::cancellation::CancellationToken>,
        reuse: &mut brokk_bifrost_core::analyzer::reuse_verdict::ReuseVerdict,
    ) -> Vec<brokk_bifrost_analysis::analyzer::usages::get_definition::CallTargetLookupOutcome>
    {
        crate::analyzer::usages::get_definition::go::resolve_definition_call_target_batch(
            analyzer,
            token,
            requests,
            file,
            source,
            cancellation,
            reuse,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn resolve_definition_call_target_batch_with_carry(
        &self,
        analyzer: &dyn brokk_bifrost_analysis::analyzer::i_analyzer::IAnalyzer,
        token: brokk_bifrost_core::analyzer::query_token::QueryToken<'_>,
        requests: Vec<
            brokk_bifrost_analysis::analyzer::usages::get_definition::DefinitionLookupRequest,
        >,
        file: brokk_bifrost_core::analyzer::model::ProjectFile,
        source: std::sync::Arc<str>,
        _primary_tree: Option<tree_sitter::Tree>,
        cancellation: Option<&brokk_bifrost_core::cancellation::CancellationToken>,
        carry: brokk_bifrost_analysis::analyzer::usages::get_definition::DefinitionLanguageCarry,
        reuse: &mut brokk_bifrost_core::analyzer::reuse_verdict::ReuseVerdict,
    ) -> (
        Vec<brokk_bifrost_analysis::analyzer::usages::get_definition::CallTargetLookupOutcome>,
        brokk_bifrost_analysis::analyzer::usages::get_definition::DefinitionLanguageCarry,
    ) {
        // Go's own batch owns its context and carries nothing.
        let outcomes =
            crate::analyzer::usages::get_definition::go::resolve_definition_call_target_batch(
                analyzer,
                token,
                requests,
                file,
                source,
                cancellation,
                reuse,
            );
        (outcomes, carry)
    }

    fn definition_batch_resolver<'a>(
        &self,
        analyzer: &'a dyn brokk_bifrost_analysis::analyzer::i_analyzer::IAnalyzer,
        _cancellation: Option<&brokk_bifrost_core::cancellation::CancellationToken>,
    ) -> Option<
        Box<
            dyn brokk_bifrost_analysis::analyzer::usages::get_definition::DefinitionBatchResolver<
                    'a,
                > + 'a,
        >,
    > {
        Some(crate::analyzer::usages::get_definition::go::definition_batch_resolver(analyzer))
    }

    fn definition_call_reference_candidate(&self, node: tree_sitter::Node<'_>) -> bool {
        crate::analyzer::usages::get_definition::go::go_call_reference_candidate(node)
    }

    fn definition_boundary_evidence(
        &self,
        analyzer: &dyn brokk_bifrost_analysis::analyzer::i_analyzer::IAnalyzer,
        _token: brokk_bifrost_core::analyzer::query_token::QueryToken<'_>,
        _file: &brokk_bifrost_core::analyzer::model::ProjectFile,
        name: &str,
        reuse: &mut brokk_bifrost_core::analyzer::reuse_verdict::ReuseVerdict,
    ) -> Option<(
        brokk_bifrost_core::analyzer::structural::resolution::BoundaryStatus,
        Option<String>,
    )> {
        use brokk_bifrost_core::analyzer::model::Language;

        use brokk_bifrost_core::analyzer::structural::resolution::BoundaryStatus;
        let _model_scope = match AnalyzerQueryScope::pin_selected_model_snapshot(analyzer) {
            Ok(scope) => scope,
            Err(_) => {
                reuse.join_in(execution_dependent(analyzer));
                return None;
            }
        };
        Some((|| {
            // Go's boundary evidence is the same pair the Python and JS/TS arm
            // reads, resolved through the shared Go package identity so a
            // trace, a definition, and a diagnostic classify one import path
            // identically. Import paths are slash-separated, so the declared
            // check walks them by segment rather than by dot.
            let overlay = analyzer.semantic_model_overlay_read().published();
            let packages =
                crate::analyzer::go::package_identity::GoOverlayPackages::new(overlay.as_deref());
            if let Some(symbol) = packages.unique_symbol(name) {
                return (BoundaryStatus::ExternalIndexed, Some(symbol.id.clone()));
            }
            let declared = analyzer
                .dependency_discovery_evidence(Language::Go)
                .is_some_and(|evidence| {
                    evidence.truncated() || evidence.declares_go_import_path(name)
                });
            if declared {
                (BoundaryStatus::ExternalDeclaredUnindexed, None)
            } else {
                (BoundaryStatus::ExternalUnknown, None)
            }
        })())
    }

    fn allocation_binds_by_reference_at_offset(
        &self,
        file: &ProjectFile,
        source: &str,
        offset: usize,
    ) -> Option<bool> {
        crate::analyzer::usages::get_definition::go::allocation_binds_by_reference_at_offset(
            file, source, offset,
        )
    }

    fn allocation_boxes_reference_payload_at_offset(
        &self,
        file: &ProjectFile,
        source: &str,
        offset: usize,
    ) -> Option<bool> {
        crate::analyzer::usages::get_definition::go::allocation_boxes_reference_payload_at_offset(
            file, source, offset,
        )
    }

    fn result_binds_by_reference_at_ordinal(
        &self,
        analyzer: &dyn IAnalyzer,
        file: &ProjectFile,
        source: &str,
        declaration: &CodeUnit,
        ordinal: usize,
    ) -> Option<bool> {
        crate::analyzer::usages::get_definition::go::result_binds_by_reference_at_ordinal(
            analyzer,
            file,
            source,
            declaration,
            ordinal,
        )
    }

    fn parameter_binds_by_reference_at_span(
        &self,
        file: &ProjectFile,
        source: &str,
        start: usize,
        end: usize,
        ordinal: usize,
    ) -> Option<bool> {
        crate::analyzer::usages::get_definition::go::parameter_binds_by_reference_at_span(
            file, source, start, end, ordinal,
        )
    }

    fn parameter_preserves_backing_at_span(
        &self,
        file: &ProjectFile,
        source: &str,
        start: usize,
        end: usize,
        ordinal: usize,
    ) -> Option<bool> {
        crate::analyzer::usages::get_definition::go::parameter_preserves_backing_at_span(
            file, source, start, end, ordinal,
        )
    }

    fn parameter_boxes_reference_payload_at_span(
        &self,
        file: &ProjectFile,
        source: &str,
        start: usize,
        end: usize,
        ordinal: usize,
    ) -> Option<bool> {
        crate::analyzer::usages::get_definition::go::parameter_boxes_reference_payload_at_span(
            file, source, start, end, ordinal,
        )
    }

    fn parameter_is_reference_free_at_ordinal(
        &self,
        analyzer: &dyn IAnalyzer,
        file: &ProjectFile,
        source: &str,
        declaration: &CodeUnit,
        ordinal: usize,
    ) -> Option<bool> {
        crate::analyzer::usages::get_definition::go::parameter_is_reference_free_at_ordinal(
            analyzer,
            file,
            source,
            declaration,
            ordinal,
        )
    }

    fn modeled_method_selection_at_offset(
        &self,
        analyzer: &dyn IAnalyzer,
        file: &ProjectFile,
        source: &str,
        offset: usize,
    ) -> Option<String> {
        crate::analyzer::usages::get_definition::go::modeled_method_selection_at_offset(
            analyzer, file, source, offset,
        )
    }

    fn lexical_binding_repeats_at_offset(
        &self,
        file: &ProjectFile,
        source: &str,
        offset: usize,
    ) -> Option<bool> {
        crate::analyzer::usages::get_definition::go::lexical_binding_repeats_at_offset(
            file, source, offset,
        )
    }

    fn declaration_site_at_offset(
        &self,
        analyzer: &dyn IAnalyzer,
        file: &ProjectFile,
        source: &str,
        offset: usize,
    ) -> Option<CodeUnit> {
        crate::analyzer::usages::get_definition::go::field_declaration_at_offset(
            analyzer, file, source, offset,
        )
    }

    fn dead_code(&self) -> DeadCodeSupport {
        DeadCodeSupport {
            strategy: Some(&GO_NATIVE_USAGE_STRATEGY),
            bulk: None,
        }
    }

    fn dead_code_outside_build_files(
        &self,
        analyzer: &dyn IAnalyzer,
    ) -> brokk_bifrost_analysis::analyzer::store::Result<
        brokk_bifrost_core::hash::HashSet<ProjectFile>,
    > {
        use brokk_bifrost_analysis::analyzer::multi_analyzer::resolve_analyzer;
        use brokk_bifrost_analysis::analyzer::store::StoreError;
        let go = resolve_analyzer::<GoAnalyzer>(analyzer)
            .ok_or_else(|| StoreError::new("outside-build files: no Go analyzer"))?;
        let snapshots = go.inner.selected_workspace_snapshots();
        let snapshot = snapshots
            .get("go")
            .ok_or_else(|| StoreError::new("outside-build files: no selected Go snapshot"))?;
        let base = go
            .native_context_base_profile()
            .ok_or_else(|| StoreError::new("outside-build files: no selected Go build"))?;
        let paths = go
            .inner
            .analyzer_store()
            .go_files_outside_selected_build(snapshot, &base)?;
        Ok(paths
            .into_iter()
            .map(|path| ProjectFile::new(go.project().root().to_path_buf(), path))
            .collect())
    }

    fn dead_code_needs_precise_scan(
        &self,
        _analyzer: &dyn IAnalyzer,
        _candidate: &CodeUnit,
    ) -> bool {
        // Every Go candidate uses native inverse search. An interface call x.M()
        // resolves to the interface method, leaving the concrete T.M without a
        // forward inbound edge, and inverse search handles interface families and
        // promoted members. For functions and top-level types the shared graph
        // projection would also be correct, but it projects the whole workspace:
        // on cli/cli one function candidate cost 556 prepared contexts, while
        // seven inverse searches together prepared 128.
        true
    }

    fn structural_receiver(&self) -> Option<&'static dyn StructuralReceiverResolver> {
        Some(&native_points::GoNativeRolloutPoints)
    }

    fn refine_selector_call_target(
        &self,
        lookup: &mut brokk_bifrost_analysis::analyzer::usages::call_relations::CallDispatchLookup,
        analyzer: &dyn IAnalyzer,
        token: QueryToken<'_>,
        file: &ProjectFile,
        source: &str,
        tree: &tree_sitter::Tree,
        callee_range: &Range,
        cancellation: Option<&brokk_bifrost_core::cancellation::CancellationToken>,
        member_selection: Option<
            &brokk_bifrost_analysis::analyzer::semantic::DeferredMemberSelection,
        >,
        reuse: &mut brokk_bifrost_core::analyzer::reuse_verdict::ReuseVerdict,
    ) {
        let _model_scope = match AnalyzerQueryScope::pin_selected_model_snapshot(analyzer) {
            Ok(scope) => scope,
            Err(_) => {
                lookup.truncated = true;
                reuse.join_in(execution_dependent(analyzer));
                return;
            }
        };
        selector_calls::apply_go_typed_selector_target_at_call(
            lookup,
            analyzer,
            token,
            file,
            source,
            tree,
            callee_range,
            cancellation,
            member_selection,
        );
    }

    fn parse_tree_for_type_lookup(
        &self,
        _file: &ProjectFile,
        _language: Language,
        source: &str,
    ) -> Option<tree_sitter::Tree> {
        brokk_bifrost_go::parse::parse_go(source)
    }

    fn open_receiver_request<'a>(
        &self,
        analyzer: &'a dyn IAnalyzer,
        cancellation: &brokk_bifrost_core::cancellation::CancellationToken,
    ) -> Option<Box<dyn brokk_bifrost_analysis::analyzer::languages::ReceiverRequest + 'a>> {
        let _model_scope = AnalyzerQueryScope::pin_selected_model_snapshot(analyzer).ok()?;
        let semantic_model_input = SemanticModelInput::capture(analyzer);
        let go = resolve_analyzer::<GoAnalyzer>(analyzer)?;
        // Retain only a Ready request. An open is attempted with the first
        // point's cancellation token, so a Cancelled or Unavailable open must
        // not answer later points of this service: they reopen through the
        // per-point fallback, which records its own store failures. The store
        // error is still recorded here before it is discarded (#8411).
        match brokk_bifrost_analysis::analyzer::native_points::retained_native_point_result(
            analyzer,
            native_points::GoNativePointRequest::open(
                go,
                analyzer.semantic_model_overlay_read().published(),
                cancellation,
            ),
        ) {
            brokk_bifrost_analysis::analyzer::native_points::NativePointOpen::Ready(request) => {
                Some(Box::new(native_points::GoScopedReceiverRequest {
                    analyzer,
                    semantic_model_input,
                    request,
                }))
            }
            brokk_bifrost_analysis::analyzer::native_points::NativePointOpen::Unavailable {
                ..
            }
            | brokk_bifrost_analysis::analyzer::native_points::NativePointOpen::Cancelled => None,
        }
    }

    fn call_relation_provider(
        &self,
    ) -> Option<
        &'static dyn brokk_bifrost_analysis::analyzer::usages::call_relations::CallRelationProvider,
    > {
        Some(&native_call_relations::GoNativeCallRelations)
    }

    fn rename_provider(
        &self,
    ) -> Option<&'static dyn brokk_bifrost_analysis::analyzer::rename::RenameProvider> {
        Some(&native_rename::GoNativeRenameProvider)
    }

    fn selected_inverse_reference_provider(
        &self,
    ) -> Option<
        &'static dyn brokk_bifrost_analysis::analyzer::structural::reference_edges::SelectedInverseReferenceProvider,
    >{
        Some(&selected_reverse::GoNativeSelectedInverseProvider)
    }
}

mod dependency_packs {
    use brokk_bifrost_analysis::analyzer::multi_analyzer::resolve_analyzer;

    use brokk_bifrost_analysis::analyzer::semantic_model::DependencyDiscoveryOutcome;

    use brokk_bifrost_analysis::analyzer::semantic_model::DependencyPackAdapter;

    use brokk_bifrost_analysis::analyzer::semantic_model::DependencyPackLimits;

    use brokk_bifrost_analysis::analyzer::semantic_model::dependency::DependencyResolver;

    use brokk_bifrost_analysis::analyzer::semantic_model::DependencyResolverBounds;

    use brokk_bifrost_analysis::analyzer::semantic_model::DependencyPackPreparationOutcome;

    use brokk_bifrost_analysis::analyzer::semantic_model::catalog::SemanticPackCatalog;

    use brokk_bifrost_analysis::analyzer::workspace::build_tool_dependency_resolver_bounds;

    use brokk_bifrost_core::analyzer::config::AnalyzerConfig;

    use brokk_bifrost_core::analyzer::project::Project;

    use brokk_bifrost_core::analyzer::config::GoDependencyDiscoveryMode;

    use crate::analyzer::GoDependencyPackAdapter;

    use brokk_bifrost_analysis::analyzer::workspace::WorkspaceAnalyzer;

    use crate::analyzer::resolve_go_semantic_pack_dependencies;
    pub(crate) struct GoDependencyResolver;

    impl DependencyResolver for GoDependencyResolver {
        fn adapter(&self) -> &'static dyn DependencyPackAdapter {
            &GoDependencyPackAdapter
        }

        fn dependency_inputs(&self) -> &'static [&'static str] {
            &["go.mod", "go.sum", "go.work", "go.work.sum", "modules.txt"]
        }

        fn is_discovery_membership_candidate(&self, rel_path: &std::path::Path) -> bool {
            use brokk_bifrost_analysis::analyzer::store::WorkspaceConfigurationInput;
            use brokk_bifrost_core::analyzer::model::Language;
            use std::path::Component;

            if Language::from_path(rel_path) == Language::Go
                || WorkspaceConfigurationInput::is_native_input(Language::Go, rel_path)
            {
                return true;
            }
            if rel_path
                .file_name()
                .and_then(std::ffi::OsStr::to_str)
                .is_some_and(|name| {
                    matches!(
                        name,
                        "go.mod" | "go.sum" | "go.work" | "go.work.sum" | "modules.txt"
                    )
                })
            {
                return true;
            }
            rel_path
                .components()
                .any(|component| matches!(component, Component::Normal(name) if name == "vendor"))
        }

        fn bounds(&self, config: &AnalyzerConfig) -> DependencyResolverBounds {
            let discovery = &config.go.dependency_discovery;
            let runs_tools = discovery.mode != GoDependencyDiscoveryMode::Disabled;
            // `go list` under the bounded-process runner, with a cleared
            // environment and the module cache the configuration names.
            build_tool_dependency_resolver_bounds(runs_tools.then_some(discovery.timeout), None)
        }

        fn prepare(
            &self,
            config: &AnalyzerConfig,
            catalog: &SemanticPackCatalog,
            dependencies: &[brokk_bifrost_analysis::analyzer::semantic_model::ResolvedDependency],
            limits: &DependencyPackLimits,
            cancellation: Option<&brokk_bifrost_core::cancellation::CancellationToken>,
            release_selection: &brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelReleaseSelection,
        ) -> DependencyPackPreparationOutcome {
            if config.go.dependency_discovery.mode == GoDependencyDiscoveryMode::CuratedPackEvidence
            {
                return brokk_bifrost_analysis::analyzer::semantic_model::dependency::prepare_compatible_installed_semantic_packs_for_release(
                    catalog,
                    dependencies,
                    limits,
                    cancellation,
                    release_selection,
                );
            }
            // Vendored rows have no source set and use compatible installed packs.
            brokk_bifrost_analysis::analyzer::semantic_model::dependency::prepare_dependency_semantic_packs_with_installed_route(
                catalog,
                self.adapter(),
                dependencies,
                limits,
                cancellation,
                release_selection,
                |dependency| dependency.artifacts.is_empty(),
            )
        }

        fn resolve(
            &self,
            config: &AnalyzerConfig,
            project: &dyn Project,
            _digests: &brokk_bifrost_core::content_digest::ContentDigestCache,
            _verifications: &brokk_bifrost_core::analyzer::external_selection::ToolchainVerifications,
            limits: &DependencyPackLimits,
            cancellation: Option<&brokk_bifrost_core::cancellation::CancellationToken>,
        ) -> DependencyDiscoveryOutcome {
            let mut outcome =
                resolve_go_semantic_pack_dependencies(&config.go, project, limits, cancellation);
            crate::analyzer::go::dependency_discovery::append_vendor_activation_rows(
                &mut outcome,
                &config.go,
                project,
                limits,
                cancellation,
            );
            outcome
        }
    }

    #[derive(Clone, Copy, PartialEq, Eq)]
    pub(super) enum GoReconciliationTrigger {
        DependencyActivation,
        SourceChange,
        ExplicitRefresh,
    }

    pub(crate) fn resolve_selected_go_dependencies(
        workspace: &WorkspaceAnalyzer,
        config: &AnalyzerConfig,
        limits: &DependencyPackLimits,
        cancellation: &brokk_bifrost_core::cancellation::CancellationToken,
    ) -> brokk_bifrost_analysis::analyzer::store::Result<DependencyDiscoveryOutcome> {
        reconcile_selected_go_domains(
            workspace,
            config,
            limits,
            cancellation,
            GoReconciliationTrigger::DependencyActivation,
        )
        .map(|outcome| outcome.expect("Go dependency activation always computes discovery"))
    }

    /// One Go reconciliation's discovery, captured with the reads it makes
    /// (including those of its domain workers). The edit path captures a
    /// SourceChange; the build path captures its ExplicitRefresh so the following
    /// activation consumes that discovery instead of reconciling again. A store
    /// failure is reported in the outcome's diagnostics and also returned, so the
    /// caller can fail on it.
    /// A SourceChange that did not compute root discovery yields no capture,
    /// so activation runs it.
    pub(super) fn capture_go_reconciliation(
        workspace: &WorkspaceAnalyzer,
        config: &AnalyzerConfig,
        limits: &DependencyPackLimits,
        cancellation: &brokk_bifrost_core::cancellation::CancellationToken,
        trigger: GoReconciliationTrigger,
    ) -> (
        Option<brokk_bifrost_analysis::analyzer::semantic_model::CapturedDependencyDiscovery>,
        Option<brokk_bifrost_analysis::analyzer::store::StoreError>,
    ) {
        use brokk_bifrost_analysis::analyzer::semantic_model::dependency::DependencyResolver;
        let mut adjusted_limits = *limits;
        GoDependencyResolver.adjust_limits(config, &mut adjusted_limits);
        let mut failure = None;
        let mut skipped = false;
        let captured =
            brokk_bifrost_analysis::analyzer::semantic_model::capture_dependency_discovery(
                workspace.analyzer(),
                config,
                adjusted_limits,
                || {
                    let discovery_project = match workspace.dependency_discovery_project() {
                        Ok(project) => project,
                        Err(_) => {
                            return DependencyDiscoveryOutcome::generation_listing_unavailable(
                                cancellation,
                            );
                        }
                    };
                    let mut outcome = match reconcile_selected_go_domains(
                        workspace,
                        config,
                        &adjusted_limits,
                        cancellation,
                        trigger,
                    ) {
                        Ok(Some(outcome)) => outcome,
                        Ok(None) => {
                            // The read recorder requires an outcome even when we discard it.
                            skipped = true;
                            return DependencyDiscoveryOutcome::complete(Vec::new());
                        }
                        Err(error) => {
                            let mut outcome = DependencyDiscoveryOutcome::complete(Vec::new());
                            outcome.complete = false;
                            outcome.cancelled = cancellation.is_cancelled();
                            crate::analyzer::go::dependency_discovery::push_bounded_diagnostic(&mut outcome, &adjusted_limits, brokk_bifrost_analysis::analyzer::semantic_model::DependencyPackDiagnostic::new(brokk_bifrost_analysis::analyzer::semantic_model::DependencyPackDiagnosticFields {
                                severity: brokk_bifrost_analysis::analyzer::semantic_model::DependencyPackDiagnosticSeverity::Error,
                                code: "go.native_context_store_failure".into(), dependency_id: None,
                                location: None, message: error.to_string(),
                            }));
                            failure = Some(error);
                            outcome
                        }
                    };
                    crate::analyzer::go::dependency_discovery::append_vendor_activation_rows(
                        &mut outcome,
                        &config.go,
                        discovery_project.as_ref(),
                        &adjusted_limits,
                        Some(cancellation),
                    );
                    outcome
                },
            );
        ((!skipped).then_some(captured), failure)
    }

    fn domain_environment_failure(
        mut canonical: brokk_bifrost_go::package_discovery::GoPackageDiscovery,
        error: String,
        limits: &DependencyPackLimits,
    ) -> crate::analyzer::go::dependency_discovery::GoDiscoveryOutcome {
        canonical.failure = Some(error.clone());
        let mut semantic_packs = DependencyDiscoveryOutcome::complete(Vec::new());
        semantic_packs.complete = false;
        crate::analyzer::go::dependency_discovery::push_bounded_diagnostic(&mut semantic_packs, limits, brokk_bifrost_analysis::analyzer::semantic_model::DependencyPackDiagnostic::new(brokk_bifrost_analysis::analyzer::semantic_model::DependencyPackDiagnosticFields {
            severity: brokk_bifrost_analysis::analyzer::semantic_model::DependencyPackDiagnosticSeverity::Error,
            code: "go.env_failed".into(), dependency_id: None, location: None, message: error,
        }));
        crate::analyzer::go::dependency_discovery::GoDiscoveryOutcome {
            canonical: Some(canonical),
            semantic_packs,
            failure: None,
            retained_bytes: 0,
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#19895: domain environment failure exceeded the diagnostic limit"
    )]
    fn domain_environment_failure_respects_limit_and_preserves_failure() {
        use brokk_bifrost_go::package_discovery::{
            GoDiscoveryDomain, GoEnvironment, GoPackageDiscovery, selected_build_configuration,
        };
        let config = brokk_bifrost_core::analyzer::config::GoDependencyDiscoveryConfig::default();
        let canonical = GoPackageDiscovery {
            domain: GoDiscoveryDomain::default(),
            input_digest: None,
            failure: None,
            packages: Vec::new(),
            environment: GoEnvironment {
                goroot: Default::default(),
                gopath: Default::default(),
                gomodcache: Default::default(),
                goversion: String::new(),
                gowork: String::new(),
                goos: "linux".into(),
                goarch: "amd64".into(),
                settings: Default::default(),
            },
            build_configuration: selected_build_configuration(&config, "linux", "amd64"),
            workspace_patterns: Vec::new(),
            vendor: false,
        };
        for limit in [0, 10] {
            let limits = DependencyPackLimits {
                max_diagnostics: limit,
                max_diagnostic_message_bytes: 3,
                ..Default::default()
            };
            let outcome =
                domain_environment_failure(canonical.clone(), "original failure".into(), &limits);
            assert_eq!(
                outcome.canonical.unwrap().failure.as_deref(),
                Some("original failure")
            );
            assert_eq!(
                outcome.semantic_packs.diagnostics.len(),
                usize::from(limit > 0)
            );
            assert_eq!(
                outcome.semantic_packs.suppressed_diagnostics.errors,
                usize::from(limit == 0)
            );
            if limit > 0 {
                assert_eq!(outcome.semantic_packs.diagnostics[0].message, "ori");
            }
        }
    }

    fn record_native_context_refusal(
        outcome: &mut DependencyDiscoveryOutcome,
        limits: &DependencyPackLimits,
        message: String,
    ) {
        outcome.complete = false;
        crate::analyzer::go::dependency_discovery::push_bounded_diagnostic(outcome, limits, brokk_bifrost_analysis::analyzer::semantic_model::DependencyPackDiagnostic::new(brokk_bifrost_analysis::analyzer::semantic_model::DependencyPackDiagnosticFields {
            severity: brokk_bifrost_analysis::analyzer::semantic_model::DependencyPackDiagnosticSeverity::Warning,
            code: "go.native_context_inputs_changed".into(),
            dependency_id: None,
            location: None,
            message,
        }));
    }

    fn verified_reused_context_receipts(
        go: &super::GoAnalyzer,
        context_id: i64,
    ) -> Option<Vec<brokk_bifrost_analysis::analyzer::semantic_model::ExternalDiscoveryRead>> {
        let receipts = go
            .reconciled_context_receipts
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(&context_id)
            .cloned()?;
        if receipts.is_empty()
            || !receipts.iter().all(|receipt| {
                !matches!(
                    receipt,
                    brokk_bifrost_analysis::analyzer::semantic_model::ExternalDiscoveryRead::OverBudgetFile { .. }
                        | brokk_bifrost_analysis::analyzer::semantic_model::ExternalDiscoveryRead::Unverifiable(_)
                ) && receipt.still_matches()
            })
        {
            return None;
        }
        Some(receipts)
    }

    /// None means a source edit reconciled native contexts without computing
    /// the root discovery required for pack activation.
    pub(super) fn reconcile_selected_go_domains(
        workspace: &WorkspaceAnalyzer,
        config: &AnalyzerConfig,
        limits: &DependencyPackLimits,
        cancellation: &brokk_bifrost_core::cancellation::CancellationToken,
        trigger: GoReconciliationTrigger,
    ) -> brokk_bifrost_analysis::analyzer::store::Result<Option<DependencyDiscoveryOutcome>> {
        use brokk_bifrost_analysis::analyzer::store::go_package_context::GoContextPublicationOutcome;

        use brokk_bifrost_analysis::analyzer::store::go_package_context::GoInputObservationOutcome;

        use brokk_bifrost_analysis::analyzer::store::go_package_context::profile_digest;
        let project = workspace.analyzer().project();
        let Some(store) = workspace.store() else {
            return Ok(Some(
                crate::analyzer::go::dependency_discovery::discover_go_packages(
                    &config.go,
                    project,
                    limits,
                    Some(cancellation),
                )
                .semantic_packs,
            ));
        };
        let Some(go) = resolve_analyzer::<crate::analyzer::GoAnalyzer>(workspace.analyzer()) else {
            return Ok(Some(DependencyDiscoveryOutcome::complete(Vec::new())));
        };
        // A scoped operation owns a distinct projection even when its root and
        // numeric generation/revision match the persisted root workspace.
        let snapshots = go.inner.selected_workspace_snapshots();
        let Some(selected) = snapshots.get("go").cloned() else {
            return Ok(Some(DependencyDiscoveryOutcome::complete(Vec::new())));
        };
        if config.go.dependency_discovery.mode == GoDependencyDiscoveryMode::Disabled {
            let discovered = crate::analyzer::go::dependency_discovery::discover_go_packages(
                &config.go,
                project,
                limits,
                Some(cancellation),
            );
            go.record_build_selection(&discovered)?;
            return Ok(Some(discovered.semantic_packs));
        }
        let incarnation = store.capture_workspace_projection_incarnation(&selected)?;
        let (base_environment, before, prior_heads, domains) = if trigger
            == GoReconciliationTrigger::ExplicitRefresh
        {
            let before = Some(store.observe_go_context_inputs(&selected, project, cancellation)?);
            #[cfg(test)]
            super::unit_summary_incremental_tests::note_pending_publication_observation();
            // Keep only this query's result through discovery: the canonical profile
            // is known after go env, but CAS must use the head before go list ran.
            let prior_heads = store.go_prior_context_heads(&selected)?;
            let domains = store.go_discovery_domain_inputs(&selected, project.root())?;
            let base_environment =
                match crate::analyzer::go::dependency_discovery::domain_environment(
                    &config.go,
                    project,
                    &Default::default(),
                    cancellation,
                ) {
                    Ok((environment, _)) => environment,
                    Err(_) => {
                        let discovered =
                            crate::analyzer::go::dependency_discovery::discover_go_packages(
                                &config.go,
                                project,
                                limits,
                                Some(cancellation),
                            );
                        go.record_build_selection(&discovered)?;
                        return Ok(Some(discovered.semantic_packs));
                    }
                };
            (base_environment, before, prior_heads, domains)
        } else {
            let base_environment =
                match crate::analyzer::go::dependency_discovery::domain_environment(
                    &config.go,
                    project,
                    &Default::default(),
                    cancellation,
                ) {
                    Ok((environment, _)) => environment,
                    Err(_) => {
                        let discovered =
                            crate::analyzer::go::dependency_discovery::discover_go_packages(
                                &config.go,
                                project,
                                limits,
                                Some(cancellation),
                            );
                        go.record_build_selection(&discovered)?;
                        return Ok(Some(discovered.semantic_packs));
                    }
                };
            let before = Some(store.observe_go_context_inputs(&selected, project, cancellation)?);
            #[cfg(test)]
            super::unit_summary_incremental_tests::note_pending_publication_observation();
            // Keep only this query's result through discovery: the canonical profile
            // is known after go env, but CAS must use the head before go list ran.
            let prior_heads = store.go_prior_context_heads(&selected)?;
            let domains = store.go_discovery_domain_inputs(&selected, project.root())?;
            (base_environment, before, prior_heads, domains)
        };
        let observed_workspace_go_sources = match before.as_ref() {
            Some(
                brokk_bifrost_analysis::analyzer::store::go_package_context::GoInputObservationOutcome::Ready(
                    obs,
                ),
            ) if obs.all_workspace_go_sources_observed => Some(obs),
            _ => None,
        };
        let selected = &selected;
        let root_key = domains
            .iter()
            .filter(|(domain, _)| domain.directory.is_empty())
            .max_by_key(|(domain, _)| !domain.gowork_path.is_empty())
            .map(|(domain, _)| (domain.directory.clone(), domain.gowork_path.clone()));
        let base_template = crate::analyzer::go::dependency_discovery::GoPackageDiscovery {
            domain: Default::default(),
            input_digest: None,
            failure: None,
            packages: Vec::new(),
            build_configuration:
                crate::analyzer::go::dependency_discovery::selected_build_configuration(
                    &config.go.dependency_discovery,
                    &base_environment.goos,
                    &base_environment.goarch,
                ),
            environment: base_environment.clone(),
            workspace_patterns: config.go.dependency_discovery.workspace_patterns.clone(),
            vendor: false,
        };
        store.close_absent_go_domains(
            selected,
            incarnation,
            brokk_bifrost_analysis::analyzer::store::go_package_context::base_profile_digest(
                &base_template,
            ),
            &domains,
        )?;
        if domains.is_empty() {
            let publication = if go.inner.selected_workspace_snapshots().get("go") != Some(selected)
            {
                GoContextPublicationOutcome::InputsChanged
            } else {
                go.set_profile(None);
                go.refresh_source_inventory_at(selected, cancellation)?
            };
            let mut outcome = if trigger == GoReconciliationTrigger::SourceChange
                || matches!(publication, GoContextPublicationOutcome::Cancelled)
            {
                DependencyDiscoveryOutcome::complete(Vec::new())
            } else {
                crate::analyzer::go::dependency_discovery::discover_go_packages(
                    &config.go,
                    project,
                    limits,
                    Some(cancellation),
                )
                .semantic_packs
            };
            match publication {
                GoContextPublicationOutcome::Published(_) => {}
                GoContextPublicationOutcome::Cancelled => {
                    brokk_bifrost_analysis::analyzer::dependency_support::refuse_external_discovery_reads();
                    outcome.cancelled = true;
                    outcome.complete = false;
                }
                GoContextPublicationOutcome::InputsChanged => {
                    brokk_bifrost_analysis::analyzer::dependency_support::refuse_external_discovery_reads();
                    let message = "Go source inventory could not be activated at the captured selected snapshot".to_owned();
                    eprintln!("go.native_context_inputs_changed: {message}");
                    record_native_context_refusal(&mut outcome, limits, message);
                }
            }
            if trigger == GoReconciliationTrigger::SourceChange {
                return Ok(None);
            }
            if outcome.complete && !outcome.cancelled && !cancellation.is_cancelled() {
                brokk_bifrost_analysis::analyzer::dependency_support::declare_external_discovery_reads_complete();
            }
            return Ok(Some(outcome));
        }
        let base = brokk_bifrost_analysis::analyzer::store::go_package_context::base_profile_digest(
            &base_template,
        );
        {
            *go.toolchain_build
                .value
                .write()
                .expect("Go toolchain build lock poisoned") = Some((
                base,
                base_template.build_configuration.clone(),
                super::provider_reads::GoHostRoots {
                    goroot: base_template.environment.goroot.clone(),
                    gomodcache: base_template.environment.gomodcache.clone(),
                },
            ));
            go.set_profile(Some(base));
            go.set_selection_error(String::new());
        }
        let width = std::thread::available_parallelism()
            .map(usize::from)
            .unwrap_or(1)
            .min(8);
        /// One discovered domain waiting for the after-observation of the
        /// publication batch it belongs to (#17206).
        struct PendingGoContextPublication {
            domain: brokk_bifrost_go::package_discovery::GoDiscoveryDomain,
            canonical: crate::analyzer::go::dependency_discovery::GoPackageDiscovery,
            semantic_packs: DependencyDiscoveryOutcome,
            fork_snapshot: Option<
                brokk_bifrost_analysis::analyzer::dependency_support::ExternalDiscoveryReads,
            >,
        }
        let mut aggregate = DependencyDiscoveryOutcome::complete(Vec::new());
        let mut root_reused = false;
        let mut worker_failures = Vec::new();
        let mut native_refusals = Vec::new();
        let mut native_cancelled = false;
        let mut pending = Vec::new();
        let mut pending_bytes = 0usize;
        // Bound retained discoveries by the old in-flight limit: the worker
        // width times one domain's `go list` stdout cap. The common case fits
        // in one batch, so it keeps one after-observation per pass.
        let publication_budget = width
            .saturating_mul(crate::analyzer::go::dependency_discovery::MAX_GO_LIST_STDOUT_BYTES);
        #[cfg(test)]
        let publication_budget =
            super::unit_summary_incremental_tests::pending_publication_budget()
                .unwrap_or(publication_budget);
        let mut refused_after: Option<GoInputObservationOutcome> = None;
        let receipt_cache =
            crate::analyzer::go::dependency_discovery::GoReconciliationReceiptCache::default();
        #[cfg(test)]
        let non_root_worker_busy = super::unit_summary_incremental_tests::busy_armed(
            super::unit_summary_incremental_tests::BusySite::NonRootWorker,
        );
        let publish_pending = |pending: &mut Vec<PendingGoContextPublication>,
                               after: Option<GoInputObservationOutcome>,
                               aggregate: &mut DependencyDiscoveryOutcome,
                               native_refusals: &mut Vec<String>,
                               native_cancelled: &mut bool|
         -> brokk_bifrost_analysis::analyzer::store::Result<()> {
            for PendingGoContextPublication {
                domain,
                canonical,
                mut semantic_packs,
                fork_snapshot,
            } in std::mem::take(pending)
            {
                let profile = profile_digest(&canonical);
                let mut input_change = None;
                let publication =
                    match (after.as_ref(), before.as_ref()) {
                        (
                            Some(GoInputObservationOutcome::Ready(after)),
                            Some(GoInputObservationOutcome::Ready(before)),
                        ) => {
                            let expected = prior_heads.iter().cloned().find_map(
                                |(prior_profile, identity)| {
                                    (prior_profile == profile).then_some(identity)
                                },
                            );
                            store.publish_go_package_context(
                                selected.clone(),
                                project.root().to_path_buf(),
                                expected,
                                before,
                                after,
                                canonical,
                                cancellation,
                            )?
                        }
                        (_, Some(GoInputObservationOutcome::Cancelled)) => {
                            GoContextPublicationOutcome::Cancelled
                        }
                        (_, Some(GoInputObservationOutcome::InputsChanged(change))) => {
                            input_change = Some(change.clone());
                            GoContextPublicationOutcome::InputsChanged
                        }
                        (Some(GoInputObservationOutcome::Cancelled), _) => {
                            GoContextPublicationOutcome::Cancelled
                        }
                        (Some(GoInputObservationOutcome::InputsChanged(change)), _) => {
                            input_change = Some(change.clone());
                            GoContextPublicationOutcome::InputsChanged
                        }
                        _ => GoContextPublicationOutcome::InputsChanged,
                    };
                let publication = match publication {
                    GoContextPublicationOutcome::Published(identity) => {
                        let activated = !root_key.as_ref().is_some_and(|key| {
                            key.0 == domain.directory && key.1 == domain.gowork_path
                        }) || go
                            .activate_native_context_profile(selected, profile)?;
                        if activated {
                            GoContextPublicationOutcome::Published(identity)
                        } else {
                            GoContextPublicationOutcome::InputsChanged
                        }
                    }
                    other => other,
                };
                match publication {
                    GoContextPublicationOutcome::Published(identity) => {
                        go.note_summary_context_publication(base, profile, identity.context_id);
                        {
                            let mut cache = go
                                .reconciled_context_receipts
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner);
                            let verifiable_keys = fork_snapshot.and_then(|snapshot| {
                                if snapshot.is_refused()
                                    || snapshot.keys.iter().any(|receipt| {
                                        matches!(
                                            receipt,
                                            brokk_bifrost_analysis::analyzer::semantic_model::ExternalDiscoveryRead::OverBudgetFile { .. }
                                                | brokk_bifrost_analysis::analyzer::semantic_model::ExternalDiscoveryRead::Unverifiable(_)
                                        )
                                    })
                                {
                                    None
                                } else {
                                    Some(snapshot.keys)
                                }
                            });
                            if let Some(keys) = verifiable_keys {
                                if !cache.contains_key(&identity.context_id)
                                    && cache.len() >= super::MAX_RECONCILED_CONTEXT_RECEIPTS
                                {
                                    cache.clear();
                                }
                                cache.insert(identity.context_id, keys);
                            } else {
                                cache.remove(&identity.context_id);
                            }
                        }
                        brokk_bifrost_core::profiling::note_with(|| {
                            format!("go.native_context published={identity:?}")
                        });
                    }
                    GoContextPublicationOutcome::Cancelled => {
                        brokk_bifrost_analysis::analyzer::dependency_support::refuse_external_discovery_reads();
                        *native_cancelled = true;
                        semantic_packs.cancelled = true;
                        semantic_packs.complete = false;
                    }
                    GoContextPublicationOutcome::InputsChanged => {
                        brokk_bifrost_analysis::analyzer::dependency_support::refuse_external_discovery_reads();
                        // Without the first disagreement, the refusal was the
                        // before/after comparison or the publication's head check.
                        let message = format!(
                            "Go source or configuration no longer matches the selected revision ({}); native package context was not activated",
                            input_change.map_or_else(
                                || "inputs or selected snapshot changed while discovery ran"
                                    .to_owned(),
                                |change| format!("{change:?}")
                            )
                        );
                        eprintln!("go.native_context_inputs_changed: domain {domain:?}: {message}");
                        native_refusals.push(message);
                    }
                }
                if root_key
                    .as_ref()
                    .is_some_and(|key| key.0 == domain.directory && key.1 == domain.gowork_path)
                {
                    *aggregate = semantic_packs;
                }
            }
            Ok(())
        };
        let flush_pending = |pending: &mut Vec<PendingGoContextPublication>,
                             refused_after: &mut Option<GoInputObservationOutcome>,
                             aggregate: &mut DependencyDiscoveryOutcome,
                             native_refusals: &mut Vec<String>,
                             native_cancelled: &mut bool|
         -> brokk_bifrost_analysis::analyzer::store::Result<()> {
            if pending.is_empty() {
                return Ok(());
            }
            // The observation is a whole-workspace inventory check whose result
            // cannot depend on the domain, so one observation after every worker
            // in this batch joined is the evidence for its publications (#17206).
            // A failure refuses the batch and every later domain exactly as a
            // per-domain failure does; the stored refusal is reused so later
            // batches are refused without another listing. The optimistic window
            // grows to the batch; the next read verification or watcher update
            // still sees an edit inside it.
            let after = match refused_after.as_ref() {
                Some(refusal) => Some(refusal.clone()),
                None => match before.as_ref() {
                    Some(GoInputObservationOutcome::Ready(_)) => {
                        let observed =
                            store.observe_go_context_inputs(selected, project, cancellation)?;
                        #[cfg(test)]
                        super::unit_summary_incremental_tests::note_pending_publication_observation(
                        );
                        match observed {
                            GoInputObservationOutcome::Ready(_) => Some(observed),
                            refusal => {
                                *refused_after = Some(refusal.clone());
                                Some(refusal)
                            }
                        }
                    }
                    _ => None,
                },
            };
            publish_pending(pending, after, aggregate, native_refusals, native_cancelled)
        };
        for chunk in domains.chunks(width) {
            // Each worker reports its external reads into its own recording fork so
            // publication-time receipts are captured even during workspace construction,
            // and the forks join the discovery's capture below in domain order (#13517).
            let capture = brokk_bifrost_analysis::analyzer::dependency_support::ExternalDiscoveryCapture::current();
            let forks = chunk
                .iter()
                .map(|_| {
                    brokk_bifrost_analysis::analyzer::dependency_support::ExternalDiscoveryCapture::new_recording()
                })
                .collect::<Vec<_>>();
            let carried = brokk_bifrost_core::analyzer::carried_context::CarriedContext::current();
            let outcomes = std::thread::scope(|scope| {
                let read_attribution =
                    brokk_bifrost_analysis::analyzer::ReadAttribution::for_request();
                let handles=chunk.iter().zip(&forks).map(|((domain,input_digest),fork)| {
                    let carried = carried.clone();
                    let read_attribution = read_attribution.clone();
                    let base_environment=base_environment.clone();
                    let root_key=&root_key;
                    let receipt_cache = &receipt_cache;
                    scope.spawn(move || carried.run(move || -> brokk_bifrost_analysis::analyzer::store::Result<_> {
                        let _read_attribution = read_attribution.install();
                        let _capture = fork.install();
                        #[cfg(test)]
                        if non_root_worker_busy && !domain.directory.is_empty() {
                            return Err(super::unit_summary_incremental_tests::sqlite_busy());
                        }
                        use crate::analyzer::go::dependency_discovery::{domain_environment, discover_domain, GoPackageDiscovery};
                        let mut environment=base_environment;
                        // The project's own spelling of GOWORK: discovery that runs in a
                        // private staged copy rebases to the same coordinate, so the
                        // base template and every discovered canonical agree even though
                        // the tool ran elsewhere.
                        environment.gowork=if domain.gowork_path.is_empty(){"off".into()}else{project.root().join(&domain.gowork_path).to_string_lossy().into_owned()};
                        let mut canonical=GoPackageDiscovery {
                            domain:domain.clone(),input_digest:Some(*input_digest),failure:None,packages:Vec::new(),
                            build_configuration:crate::analyzer::go::dependency_discovery::selected_build_configuration(
                                &config.go.dependency_discovery,&environment.goos,&environment.goarch),
                            environment,
                            workspace_patterns:config.go.dependency_discovery.workspace_patterns.clone(),vendor:false,
                        };
                        let profile=profile_digest(&canonical);
                        if let Some(context)=store.go_context_for_reconciliation(selected,&profile)? {
                            let (digest,complete)=store.go_reconciliation_inputs(selected,&context)?;
                            let root=root_key.as_ref().is_some_and(|key|key.0==domain.directory && key.1==domain.gowork_path);
                            let force=trigger==GoReconciliationTrigger::ExplicitRefresh
                                || (trigger==GoReconciliationTrigger::DependencyActivation && (root || !complete));
                            if digest.as_slice()==input_digest && !force
                                && let Some(receipts) = verified_reused_context_receipts(go, context.context_id)
                            {
                                for receipt in receipts {
                                    brokk_bifrost_analysis::analyzer::dependency_support::report_external_discovery_read(receipt);
                                }
                                return Ok((domain.clone(),None,Some((context,profile))));
                            }
                        }
                        let mut discovered=match domain_environment(&config.go,project,domain,cancellation) {
                            Ok(environment)=>discover_domain(&config.go,project,limits,cancellation,domain,environment,Some(receipt_cache),observed_workspace_go_sources),
                            Err(error)=>{
                                domain_environment_failure(canonical.clone(), error, limits)
                            }
                        };
                        if discovered.canonical.is_none() && !cancellation.is_cancelled() {
                            canonical.failure=Some(discovered.failure_message().map(str::to_owned).unwrap_or_else(||"Go domain discovery unavailable".into()));
                            discovered.canonical=Some(canonical);
                        }
                        if let Some(canonical)=discovered.canonical.as_mut() {
                            canonical.input_digest=Some(*input_digest);
                        }
                        Ok((domain.clone(),Some(discovered),None))
                    }))
                }).collect::<Vec<_>>();
                // Join every scoped worker even when a sibling fails or panics.
                handles
                    .into_iter()
                    .map(|handle| match handle.join() {
                        Ok(result) => result,
                        Err(panic) => Err(
                            brokk_bifrost_analysis::analyzer::store::StoreError::new(format!(
                                "Go domain worker in {chunk:?} panicked: {}",
                                panic
                                    .downcast_ref::<String>()
                                    .map(String::as_str)
                                    .or_else(|| panic.downcast_ref::<&str>().copied())
                                    .map(str::to_owned)
                                    .unwrap_or_else(|| format!("{panic:?}"))
                            )),
                        ),
                    })
                    .collect::<Vec<_>>()
            });
            let fork_snapshots = forks.iter().map(|fork| fork.snapshot()).collect::<Vec<_>>();
            for fork in forks {
                capture.merge(fork);
            }
            for (outcome, fork_snapshot) in outcomes.into_iter().zip(fork_snapshots) {
                let (domain, discovered, reused) = match outcome {
                    Ok(outcome) => outcome,
                    Err(error)
                        if error.is_stale_resolution()
                            || error.is_revision_retired()
                            || error.is_stale_generation() =>
                    {
                        // Another writer superseded the capture. This is the
                        // same structured retry boundary as a publication CAS
                        // refusal, never a missing-row hard failure.
                        native_refusals.push(error.to_string());
                        continue;
                    }
                    Err(error) => {
                        worker_failures.push(error);
                        continue;
                    }
                };
                if let Some((_identity, profile)) = reused {
                    let is_root = root_key.as_ref().is_some_and(|key| {
                        key.0 == domain.directory && key.1 == domain.gowork_path
                    });
                    root_reused |= is_root;
                    if is_root && !go.activate_native_context_profile(selected, profile)? {
                        brokk_bifrost_analysis::analyzer::dependency_support::refuse_external_discovery_reads();
                        let message = "Reused Go native package context could not be activated at the captured selected snapshot".to_owned();
                        eprintln!("go.native_context_inputs_changed: domain {domain:?}: {message}");
                        native_refusals.push(message);
                        continue;
                    }
                    continue;
                }
                let mut discovered = discovered.expect("a domain was reused or discovered");
                let Some(canonical) = discovered.canonical.take() else {
                    if !discovered.semantic_packs.complete {
                        native_refusals.push(format!(
                            "Go context discovery did not finish for {domain:?}"
                        ));
                    }
                    continue;
                };
                let retained_bytes = discovered.retained_bytes;
                if !pending.is_empty()
                    && pending_bytes.saturating_add(retained_bytes) > publication_budget
                {
                    flush_pending(
                        &mut pending,
                        &mut refused_after,
                        &mut aggregate,
                        &mut native_refusals,
                        &mut native_cancelled,
                    )?;
                    pending_bytes = 0;
                }
                pending.push(PendingGoContextPublication {
                    domain,
                    canonical,
                    semantic_packs: discovered.semantic_packs,
                    fork_snapshot,
                });
                pending_bytes = pending_bytes.saturating_add(retained_bytes);
            }
        }
        flush_pending(
            &mut pending,
            &mut refused_after,
            &mut aggregate,
            &mut native_refusals,
            &mut native_cancelled,
        )?;

        if root_key.is_none() && trigger != GoReconciliationTrigger::SourceChange {
            aggregate = crate::analyzer::go::dependency_discovery::discover_go_packages(
                &config.go,
                project,
                limits,
                Some(cancellation),
            )
            .semantic_packs;
        }
        if !worker_failures.is_empty() {
            brokk_bifrost_analysis::analyzer::dependency_support::refuse_external_discovery_reads();
            let context = format!("Go domain workers failed: {worker_failures:?}");
            return Err(worker_failures.remove(0).context(context));
        }
        if trigger == GoReconciliationTrigger::SourceChange && (root_reused || root_key.is_none()) {
            return Ok(None);
        }
        for refusal in native_refusals {
            record_native_context_refusal(&mut aggregate, limits, refusal);
        }
        aggregate.cancelled |= native_cancelled;
        if aggregate.complete && !aggregate.cancelled && !cancellation.is_cancelled() {
            brokk_bifrost_analysis::analyzer::dependency_support::declare_external_discovery_reads_complete();
        }
        Ok(Some(aggregate))
    }
}

#[cfg(test)]
mod hierarchy_tests {
    //! Lives here rather than beside the builder in `brokk-bifrost-go`: the
    //! fixture needs a real `GoAnalyzer` to supply the `CodeUnitIndex` and
    //! `ImportAnalysisProvider` the hierarchy is built from.

    use crate::analyzer::go::*;

    use brokk_bifrost_core::analyzer::project::TestProject;

    use crate::inline_project::InlineTestProject;
    use brokk_bifrost_analysis::analyzer::QueryReadIncomplete;
    use brokk_bifrost_test_macros::hardwon;
    use std::fs;
    use tempfile::tempdir;

    #[test]
    #[hardwon("#22395: a positive absence authority was recorded after the query was cancelled")]
    fn terminal_cancellation_voids_a_positive_absence_authority() {
        use brokk_bifrost_analysis::analyzer::{LookupQuestion, ReadKey, WorkspaceFactFamily};
        let repo = tempdir().unwrap();
        fs::write(repo.path().join("go.mod"), "module example.test/app\n").unwrap();
        fs::write(repo.path().join("main.go"), "package app\n").unwrap();
        let go = GoAnalyzer::new(std::sync::Arc::new(TestProject::new(
            repo.path().to_path_buf(),
            Language::Go,
        )));
        let recorded_facts = |token: &CancellationToken| {
            let fact = vec![(
                "listing-absence".to_owned(),
                StableDigest::from_array([7; 32]),
            )];
            let (answer, reads) =
                brokk_bifrost_analysis::analyzer::capture_query_reads(&go, || {
                    go.finish_absence_authority(Ok(true), fact, token)
                });
            let facts = reads
                .keys()
                .iter()
                .filter(|key| {
                    matches!(
                        key,
                        ReadKey::Lookup {
                            question: LookupQuestion::WorkspaceFact {
                                family: WorkspaceFactFamily::GoWorkspacePaths,
                                ..
                            },
                            ..
                        }
                    )
                })
                .count();
            (answer, facts)
        };
        assert_eq!(recorded_facts(&CancellationToken::new()), (Ok(true), 1));
        let cancelled = CancellationToken::new();
        cancelled.cancel();
        assert_eq!(
            recorded_facts(&cancelled),
            (Err(BoundedAbsenceCancelled), 0)
        );
    }

    #[test]
    #[hardwon("#17042: unknown historical module boundaries leave virtual dispatch incomplete")]
    fn historical_dispatch_keeps_same_directory_target_and_reports_unknown_siblings() {
        use brokk_bifrost_analysis::analyzer::languages::LanguageSupport;
        use brokk_bifrost_analysis::analyzer::semantic::workspace_oracle::dispatch::{
            ImplementorTargets, virtual_dispatch_implementor_targets,
        };
        use brokk_bifrost_analysis::analyzer::usages::member_family::proven_member_family_answer;
        use brokk_bifrost_core::analyzer::project::{
            FileSetProject, Project, ProjectBuildAuthority, ProjectFileSnapshot,
        };
        use brokk_bifrost_core::analyzer::project_reads::WorkspacePathKind;
        use brokk_bifrost_core::analyzer::structural::resolution::{
            MemberFamilyCapability, MemberFamilyOutcome,
        };
        use std::path::{Path, PathBuf};
        struct Historical(FileSetProject);
        impl Project for Historical {
            fn root(&self) -> &Path {
                self.0.root()
            }
            fn analyzer_languages(&self) -> BTreeSet<Language> {
                self.0.analyzer_languages()
            }
            fn all_files(&self) -> std::io::Result<BTreeSet<ProjectFile>> {
                self.0.all_files()
            }
            fn all_files_with_omissions(
                &self,
            ) -> std::io::Result<brokk_bifrost_core::analyzer::project::SharedWorkspaceFileListing>
            {
                // The wrapped file set stands for a complete historical listing.
                Ok(
                    brokk_bifrost_core::analyzer::project::SharedWorkspaceFileListing::new(
                        std::sync::Arc::new(self.all_files()?),
                        std::sync::Arc::default(),
                    ),
                )
            }
            fn analyzable_files(
                &self,
                language: Language,
            ) -> std::io::Result<BTreeSet<ProjectFile>> {
                self.0.analyzable_files(language)
            }
            fn file_by_rel_path(&self, path: &Path) -> Option<ProjectFile> {
                self.0.file_by_rel_path(path)
            }
            fn lookup_literal(&self, path: &Path) -> (Option<ProjectFile>, WorkspacePathKind) {
                self.0.lookup_literal(path)
            }
            fn read_file_snapshot(
                &self,
                file: &ProjectFile,
            ) -> std::io::Result<ProjectFileSnapshot> {
                fs::read(file.abs_path()).map(ProjectFileSnapshot::disk)
            }
            fn build_authority(&self) -> ProjectBuildAuthority<'_> {
                ProjectBuildAuthority::MissingRevision
            }
        }
        let repo = tempdir().unwrap();
        let sources = [
            (
                "pkg/types.go",
                "package pkg\ntype Runner interface { Run() }\ntype Empty interface { Missing() }\ntype Local struct{}\nfunc (Local) Run() {}\n",
            ),
            (
                "other/types.go",
                "package other\ntype Remote struct{}\nfunc (Remote) Run() {}\n",
            ),
        ];
        for (path, source) in sources {
            let path = repo.path().join(path);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, source).unwrap();
        }
        let project = Historical(
            FileSetProject::new(repo.path(), sources.map(|(path, _)| PathBuf::from(path)))
                .with_missing_revision_build_authority(),
        );
        let go = GoAnalyzer::new(Arc::new(project));
        let declaration = member(&go, "Runner", "Run");
        let local = member(&go, "Local", "Run");
        let remote = member(&go, "Remote", "Run");
        assert_eq!(
            go.same_module(declaration.source(), local.source()),
            Some(true)
        );
        assert_eq!(go.same_module(declaration.source(), remote.source()), None);
        assert!(GoSupport.virtual_dispatch_target_is_applicable(&go, &declaration, local.source()));
        assert!(!GoSupport.virtual_dispatch_target_is_applicable(
            &go,
            &declaration,
            remote.source()
        ));
        // An open upstream hierarchy can return no edges at all. Independently
        // check that our coverage adjustment preserves an edge it does supply.
        let owner = go.parent_of(&local).expect("local method owner");
        let supplied = proven_member_family_answer(
            MemberFamilyCapability::ParameterTypeSpellings,
            &declaration,
            [],
            [(local.clone(), owner)],
        );
        let adjusted = mark_unknown_module_descendants(supplied, true);
        assert_eq!(adjusted.outcome, MemberFamilyOutcome::Incomplete);
        assert!(!adjusted.descendants.is_proven());
        assert!(adjusted.edges.iter().any(|edge| edge.target == local));
        let result = virtual_dispatch_implementor_targets(
            &go,
            &declaration,
            &brokk_bifrost_core::cancellation::CancellationToken::new(),
        );
        match result {
            ImplementorTargets::Unproven { established, .. } => {
                assert!(
                    !established
                        .iter()
                        .any(|unit| unit.owner_identifier() == Some("Remote")),
                    "{established:?}"
                );
            }
            other => panic!("historical dispatch must remain incomplete: {other:?}"),
        }
        let empty = member(&go, "Empty", "Missing");
        assert!(matches!(
            virtual_dispatch_implementor_targets(
                &go,
                &empty,
                &brokk_bifrost_core::cancellation::CancellationToken::new()
            ),
            ImplementorTargets::Unproven { .. }
        ));
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21422: old Go resolution bundles must rebuild underlying-name lookups"
    )]
    fn underlying_name_lookup_rebuilds_after_persistent_epoch_rotation() {
        use brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::store_context_from_shared_store;
        use brokk_bifrost_store::analyzer::store::AnalyzerStore;
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("source");
        std::fs::create_dir(&root).unwrap();
        std::fs::write(root.join("go.mod"), "module example.com/cache\n\ngo 1.24\n").unwrap();
        std::fs::write(
            root.join("main.go"),
            "package main\ntype W struct{}\ntype D W\n",
        )
        .unwrap();
        let db = temp.path().join("cache.db");
        let project = Arc::new(TestProject::new(root, Language::Go));
        let store = Arc::new(AnalyzerStore::open_persistent(&db).unwrap());
        let context = store_context_from_shared_store(project.as_ref(), store.clone(), false);
        let go = GoAnalyzer::new_with_config_store_context(
            project.clone(),
            Default::default(),
            context,
            None,
        )
        .unwrap();
        super::persist_analyzed_go_files_for_test(&go, "initial publication");
        super::prepare_go_for_test(&go);
        let count = store.conn.execute(|conn| {
            conn.query_row(
                "SELECT count(*) FROM resolution_typed_fact_lookups WHERE relation=46",
                [],
                |row| row.get::<_, i64>(0),
            )
            .unwrap()
        });
        assert!(count > 0, "initial lookup was not published");
        store.conn.execute_fixture(|conn| {
            conn.execute("UPDATE resolution_producer_epochs SET producer_epoch='21422-old' WHERE lang='go'", []).unwrap();
            conn.execute("UPDATE resolution_fragment_interiors SET producer_epoch='21422-old' WHERE lang='go'", []).unwrap();
            conn.execute("DELETE FROM resolution_typed_fact_lookups WHERE relation=46", []).unwrap();
        });
        drop(go);
        drop(store);
        let reopened = Arc::new(AnalyzerStore::open_persistent(&db).unwrap());
        let context = store_context_from_shared_store(project.as_ref(), reopened.clone(), false);
        let go =
            GoAnalyzer::new_with_config_store_context(project, Default::default(), context, None)
                .unwrap();
        super::persist_analyzed_go_files_for_test(&go, "rotated publication");
        super::prepare_go_for_test(&go);
        let rebuilt = reopened.conn.execute(|conn| {
            conn.query_row(
                "SELECT count(*) FROM resolution_typed_fact_lookups WHERE relation=46",
                [],
                |row| row.get::<_, i64>(0),
            )
            .unwrap()
        });
        assert_eq!(rebuilt, count);
    }

    #[test]
    fn shared_store_views_share_tree_cache_owner() {
        use brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::store_context_from_shared_store;
        use brokk_bifrost_store::analyzer::store::AnalyzerStore;
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("source");
        std::fs::create_dir(&root).unwrap();
        std::fs::write(root.join("go.mod"), "module example.com/cache\n").unwrap();
        std::fs::write(root.join("main.go"), "package main\n").unwrap();
        let project = Arc::new(TestProject::new(root, Language::Go));
        let store =
            Arc::new(AnalyzerStore::open_persistent(&temp.path().join("cache.db")).unwrap());
        let context = store_context_from_shared_store(project.as_ref(), store, false);
        let first = GoAnalyzer::new_with_config_store_context(
            project.clone(),
            Default::default(),
            context.clone(),
            None,
        )
        .unwrap();
        let second =
            GoAnalyzer::new_with_config_store_context(project, Default::default(), context, None)
                .unwrap();
        assert!(Arc::ptr_eq(
            &first.memo_caches.tree_cache,
            &second.memo_caches.tree_cache
        ));
        let owner = Arc::downgrade(&first.memo_caches.tree_cache);
        drop(first);
        drop(second);
        assert!(owner.upgrade().is_none());
    }

    fn status(analyzer: &GoAnalyzer, path: &str, name: &str) -> Option<bool> {
        analyzer.predeclared_builtin_shadow_status_limited(path, name, 64, || true)
    }

    #[test]
    #[hardwon("#17042: provisional Go package names cannot prove a foreign builtin shadow")]
    fn historical_builtin_shadow_is_local_and_absence_stays_open() {
        use brokk_bifrost_core::analyzer::project::{
            FileSetProject, Project, ProjectBuildAuthority, ProjectFileSnapshot,
        };
        use brokk_bifrost_core::analyzer::project_reads::WorkspacePathKind;
        struct Historical(FileSetProject);
        impl Project for Historical {
            fn root(&self) -> &Path {
                self.0.root()
            }
            fn analyzer_languages(&self) -> BTreeSet<Language> {
                self.0.analyzer_languages()
            }
            fn all_files(&self) -> std::io::Result<BTreeSet<ProjectFile>> {
                self.0.all_files()
            }
            fn all_files_with_omissions(
                &self,
            ) -> std::io::Result<brokk_bifrost_core::analyzer::project::SharedWorkspaceFileListing>
            {
                // The wrapped file set stands for a complete historical listing.
                Ok(
                    brokk_bifrost_core::analyzer::project::SharedWorkspaceFileListing::new(
                        std::sync::Arc::new(self.all_files()?),
                        std::sync::Arc::default(),
                    ),
                )
            }
            fn analyzable_files(
                &self,
                language: Language,
            ) -> std::io::Result<BTreeSet<ProjectFile>> {
                self.0.analyzable_files(language)
            }
            fn file_by_rel_path(&self, path: &Path) -> Option<ProjectFile> {
                self.0.file_by_rel_path(path)
            }
            fn lookup_literal(&self, path: &Path) -> (Option<ProjectFile>, WorkspacePathKind) {
                self.0.lookup_literal(path)
            }
            fn read_file_snapshot(
                &self,
                file: &ProjectFile,
            ) -> std::io::Result<ProjectFileSnapshot> {
                fs::read(file.abs_path()).map(ProjectFileSnapshot::disk)
            }
            fn build_authority(&self) -> ProjectBuildAuthority<'_> {
                ProjectBuildAuthority::MissingRevision
            }
        }
        let repo = tempdir().unwrap();
        let files = [
            ("go.mod", "module example.test/root\n"),
            ("example.test/dep/a.go", "package dep\nfunc run() {}\n"),
            (
                "example.test/dep/local.go",
                "package dep\nfunc append() {}\n",
            ),
            (
                "example.test/dep/other.go",
                "package different\nfunc cap() {}\n",
            ),
            (
                "example.test/dep/helper_test.go",
                "package dep\nfunc close() {}\n",
            ),
            ("other/go.mod", "module example.test/dep\n"),
            ("other/b.go", "package dep\nfunc len() {}\n"),
        ];
        for (path, contents) in files {
            let path = repo.path().join(path);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, contents).unwrap();
        }
        let project = Historical(
            FileSetProject::new(
                repo.path(),
                files.map(|(path, _)| std::path::PathBuf::from(path)),
            )
            .with_missing_revision_build_authority(),
        );
        let go = GoAnalyzer::new(Arc::new(project));
        let caller = ProjectFile::new(repo.path(), "example.test/dep/a.go");
        let foreign = ProjectFile::new(repo.path(), "other/b.go");
        assert!(go.workspace_declaration_identities_authoritative());
        assert_eq!(go.go_package_of(&caller), go.go_package_of(&foreign));
        assert_eq!(status(&go, "example.test/dep/a.go", "len"), None);
        assert_eq!(status(&go, "example.test/dep/a.go", "append"), Some(true));
        assert_eq!(status(&go, "example.test/dep/a.go", "cap"), None);
        assert_eq!(status(&go, "example.test/dep/a.go", "close"), None);
        assert_eq!(
            status(&go, "example.test/dep/helper_test.go", "close"),
            Some(true)
        );
    }

    fn analyzer(files: &[(&str, &str)]) -> GoAnalyzer {
        let temp = tempdir().unwrap();
        let root = temp.keep();
        fs::write(root.join("go.mod"), "module example.com/app\n\ngo 1.22\n").unwrap();
        for (path, source) in files {
            let path = root.join(path);
            if let Some(parent) = path.parent() {
                fs::create_dir_all(parent).unwrap();
            }
            fs::write(path, source).unwrap();
        }
        // The fixture directory holds every input, so its listing is certified.
        let analyzer = GoAnalyzer::from_project(
            brokk_bifrost_core::analyzer::project::FilesystemProject::new(root).unwrap(),
        );
        persist_live_go_sources_for_test(&analyzer);
        analyzer
    }

    #[test]
    #[hardwon(
        "#19174: an excluded file's incomplete clause read poisoned the retained Go path index"
    )]
    fn excluded_incomplete_clause_does_not_poison_path_index() {
        use brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::FORCED_PARSE_TIMEOUT_PATHS;
        struct ForcedPath(std::path::PathBuf);
        impl Drop for ForcedPath {
            fn drop(&mut self) {
                FORCED_PARSE_TIMEOUT_PATHS
                    .lock()
                    .unwrap()
                    .retain(|path| path != &self.0);
            }
        }
        for import_first in [false, true] {
            let root = tempdir().unwrap();
            fs::write(root.path().join("go.mod"), "module example.com/app\n").unwrap();
            fs::write(root.path().join("main.go"), "package app\nfunc Main() {}\n").unwrap();
            fs::create_dir(root.path().join("excluded")).unwrap();
            fs::write(root.path().join("excluded/go.mod"), "go 1.22\n").unwrap();
            let excluded = ProjectFile::new(root.path(), "excluded/broken.go");
            fs::write(excluded.abs_path(), "package broken\nfunc Broken() {}\n").unwrap();
            let guard = ForcedPath(excluded.abs_path());
            FORCED_PARSE_TIMEOUT_PATHS
                .lock()
                .unwrap()
                .push(guard.0.clone());
            let go =
                GoAnalyzer::from_project(TestProject::new(root.path().to_path_buf(), Language::Go));
            let scope = AnalyzerQueryScope::capturing_read_incompleteness(&go);
            go.inner
                .content_qualifiers_of(std::slice::from_ref(&excluded));
            assert!(
                !scope.captured_read_incompleteness().is_empty(),
                "excluded clause read must be incomplete"
            );
            assert!(scope.captured_read_incompleteness().iter().any(|reason| matches!(
                reason.base_cause(),
                QueryReadIncomplete::SemanticEvidenceUnavailable(
                    brokk_bifrost_core::analyzer::query_read_incomplete::SemanticEvidenceUnavailableCause::Detail(_)
                )
            )), "non-C++ parse timeout must keep its untyped provider cause: {:?}", scope.captured_read_incompleteness());
            drop(scope);
            if import_first {
                drop(go.import_facts());
            } else {
                drop(go.workspace_path_index());
                drop(go.import_facts());
            }
            for _ in 0..2 {
                let scope = AnalyzerQueryScope::capturing_read_incompleteness(&go);
                drop(go.workspace_path_index());
                assert!(
                    scope.captured_read_incompleteness().is_empty(),
                    "excluded clause must not affect path index: {:?}",
                    scope.captured_read_incompleteness()
                );
            }
            assert_eq!(
                go.workspace_path_index_build_count_for_test(),
                1,
                "path index must be retained"
            );
        }
    }

    #[test]
    #[hardwon("#22437: an uncertified file set hid a Go caller behind a complete graph")]
    fn uncertified_file_set_cannot_close_go_inbound_names() {
        // Without a canonical build context even the full listing's graph is
        // incomplete, so the certified control needs Go discovery.
        if !std::process::Command::new("go")
            .arg("version")
            .output()
            .is_ok_and(|output| output.status.success())
        {
            eprintln!("uncertified file-set graph regression requires Go discovery");
            return;
        }
        use brokk_bifrost_analysis::analyzer::usages::workspace_graph::canonical_workspace_graph::SelectedWorkspaceUsageGraphProjectionOutcome as Outcome;
        use brokk_bifrost_core::analyzer::project::{FileSetProject, FilesystemProject, Project};
        use brokk_bifrost_core::analyzer::query_batch::QueryIncompleteReason;
        use std::sync::Arc;
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        std::fs::create_dir(root.join("hidden")).unwrap();
        for (path, source) in [
            ("go.mod", "module example.test/app\n\ngo 1.22\n"),
            (
                "main.go",
                "package app\nfunc Main(){Helper()}\nfunc Helper(){}\n",
            ),
            (
                "hidden/x.go",
                "package hidden\nimport \"example.test/app\"\nfunc X(){app.Helper()}\n",
            ),
        ] {
            std::fs::write(root.join(path), source).unwrap();
        }
        let full = Arc::new(FilesystemProject::new(root).unwrap());
        let files = ["main.go", "go.mod"];
        let subset = FileSetProject::new(root, files.map(std::path::PathBuf::from))
            .with_omissions(Default::default())
            .with_live_delegate(
                full.clone(),
                Arc::new(
                    files
                        .map(|s| ProjectFile::new(root, s))
                        .into_iter()
                        .collect(),
                ),
            );
        let build = |project: Arc<dyn Project>| {
            let go = GoAnalyzer::new(project.clone());
            persist_live_go_sources_for_test(&go);
            let discovery = dependency_discovery::discover_go_packages(
                &brokk_bifrost_core::analyzer::config::AnalyzerConfig::default().go,
                project.as_ref(),
                &brokk_bifrost_analysis::analyzer::semantic_model::DependencyPackLimits::default(),
                None,
            );
            go.record_build_selection(&discovery).unwrap();
            let files = go.get_analyzed_files().into_iter().collect::<Vec<_>>();
            let projection = native_graph::build_go_native_workspace_graph_for_files(
                &go,
                &files,
                &CancellationToken::new(),
            )
            .unwrap();
            (go.graph_inventory_complete(), projection)
        };
        let (false, Outcome::Incomplete(partial)) = build(Arc::new(subset)) else {
            panic!("the hidden caller must leave the graph open");
        };
        assert_eq!(partial.edges.len(), 1);
        assert!(partial.unresolved_names.is_none());
        assert!(
            partial
                .incomplete_inventory
                .unwrap()
                .contains(&QueryIncompleteReason::unknown_inventory())
        );
        let (true, Outcome::Complete(all)) = build(full) else {
            panic!("the full listing must include both callers");
        };
        assert_eq!(all.edges.len(), 2);
    }

    #[hardwon(
        "#8790: a stable StructureUnavailable made the complete-only path index refuse and rebuild on every use"
    )]
    #[test]
    fn workspace_path_index_replays_structural_refusal() {
        // The default structural line bound is 16,000 bytes. Go does not
        // admit a source line above it as structural data.
        let source = format!("package app\n//{}\n", "x".repeat(16_001));
        let go = analyzer(&[("oversized.go", &source)]);
        let file = ProjectFile::new(go.project().root(), "oversized.go");
        for _ in 0..3 {
            let scope = AnalyzerQueryScope::capturing_read_incompleteness(&go);
            go.workspace_path_index();
            assert!(
                scope
                    .captured_read_incompleteness()
                    .contains(&QueryReadIncomplete::StructureUnavailable(file.clone())),
                "path index must replay the structural refusal"
            );
        }
        assert_eq!(go.workspace_path_index_build_count_for_test(), 1);

        fs::write(file.abs_path(), "package app\n").unwrap();
        let updated = IAnalyzer::update(&go, &BTreeSet::from([file.clone()]));
        let scope = AnalyzerQueryScope::capturing_read_incompleteness(&updated);
        updated.workspace_path_index();
        assert!(
            !scope
                .captured_read_incompleteness()
                .contains(&QueryReadIncomplete::StructureUnavailable(file))
        );
        // An update creates a fresh analyzer and memo counter: one build in
        // each snapshot is two real builds across the edit.
        assert_eq!(updated.workspace_path_index_build_count_for_test(), 1);
        assert_eq!(
            go.workspace_path_index_build_count_for_test()
                + updated.workspace_path_index_build_count_for_test(),
            2
        );
    }

    #[hardwon("#10694: one Go source refused after parsing emptied the whole workspace's Go graph")]
    #[test]
    fn graph_inventory_retains_named_refusal_without_closing_resolution() {
        let source = format!("package app\nvar audioData{} int8\n", "A".repeat(20_000));
        let go = analyzer(&[
            ("oversized.go", &source),
            ("other/routes.go", "package other\nfunc Route() {}\n"),
        ]);
        assert!(!go.workspace_path_index().is_complete());
        // Hierarchy, dispatch and reverse imports stay open over the refusal.
        assert!(!go.graph_inventory_complete());
        assert!(go.graph_inventory_complete_with_named_refusals());
        let exclusions = go.inner.selected_graph_source_exclusions().unwrap();
        assert_eq!(exclusions.len(), 1);
        assert_eq!(
            exclusions[0].0,
            ProjectFile::new(go.project().root(), "oversized.go")
        );
        assert!(!exclusions[0].1.is_empty());
    }

    #[test]
    fn canonical_method_sets_preserve_array_lengths_channels_and_repeated_parameters() {
        let project = InlineTestProject::with_language(Language::Go)
            .file("go.mod", "module example.com/app\n\ngo 1.24\n")
            .file("types.go", "package app\n\
                type Contract interface { Run(a,b [4]int, tail ...chan<- int) (int,error) }\n\
                type Exact struct{}\n\
                type DifferentLength struct{}\n\
                type DifferentDirection struct{}\n\
                func (Exact) Run(a,b [4]int, tail ...chan<- int) (int,error) { return 0,nil }\n\
                func (DifferentLength) Run(a,b [5]int, tail ...chan<- int) (int,error) { return 0,nil }\n\
                func (DifferentDirection) Run(a,b [4]int, tail ...<-chan int) (int,error) { return 0,nil }\n")
            .build();
        let analyzer = GoAnalyzer::new(project.certified_project_dyn());
        let index = analyzer.hierarchy_index("").unwrap();
        let contract = analyzer
            .get_all_declarations()
            .into_iter()
            .find(|unit| unit.is_class() && unit.identifier() == "Contract")
            .unwrap();
        let descendants = index.direct_descendants(&contract);
        assert!(
            descendants.iter().any(|unit| unit.identifier() == "Exact"),
            "{descendants:?}"
        );
        assert!(
            !descendants
                .iter()
                .any(|unit| matches!(unit.identifier(), "DifferentLength" | "DifferentDirection")),
            "distinct source method sets must not compare equal: {descendants:?}"
        );
    }

    #[test]
    #[hardwon("#22948: Go ancestors read Complete and empty when the hierarchy index failed")]
    fn graph_index_reports_a_missing_canonical_package_clause() {
        let project = InlineTestProject::with_language(Language::Go)
            .file("go.mod", "module example.com/app\n\ngo 1.24\n")
            .file("broken.go", "// no package clause\nfunc Broken() {}\n")
            .file(
                "good.go",
                "package app\ntype Runner interface { Run() }\ntype Worker struct{}\nfunc (Worker) Run() {}\n",
            )
            .build();
        let analyzer = GoAnalyzer::new(project.project_dyn());
        let error = match analyzer.usage_edge_index() {
            Ok(_) => panic!("a missing package clause must not produce a complete graph"),
            Err(error) => error,
        };
        assert!(
            error.unavailable_files.contains(&project.file("broken.go")),
            "missing package clause must identify the unavailable file: {error:?}"
        );
        for _ in 0..2 {
            assert!(
                analyzer.hierarchy_index("").is_err(),
                "unavailable canonical input must not cache an empty hierarchy"
            );
        }
        let worker = analyzer
            .declarations(&project.file("good.go"))
            .into_iter()
            .find(|unit| unit.identifier() == "Worker")
            .expect("the valid sibling file declares Worker");
        // Both reads go through the public provider: the failed build is
        // retried, and neither read may claim Worker satisfies nothing.
        for _ in 0..2 {
            let answer = analyzer.get_direct_ancestors(&worker);
            assert_eq!(
                answer.open,
                vec![
                    brokk_bifrost_core::analyzer::capabilities::HierarchyOpenReason::MemberFamily(
                        brokk_bifrost_core::analyzer::structural::resolution::MemberFamilyReason::HierarchyTruncated,
                    )
                ],
                "{answer:?}"
            );
            assert!(!answer.is_complete(), "{answer:?}");
            assert!(answer.stopped_short(), "{answer:?}");
            assert!(answer.edges.is_empty(), "{answer:?}");
        }
    }

    #[test]
    fn usage_graph_keeps_cross_file_receiver_method_in_canonical_inventory() {
        use brokk_bifrost_analysis::analyzer::usages::traits::UsageAnalyzer;

        let project = InlineTestProject::with_language(Language::Go)
            .file("go.mod", "module example.com/app\n\ngo 1.24\n")
            .file(
                "api/types.go",
                "package api\n\ntype Worker struct{}\n",
            )
            .file(
                "api/method.go",
                "package api\n\nfunc (Worker) Run() {}\n",
            )
            .file(
                "caller.go",
                "package main\n\nimport \"example.com/app/api\"\n\nfunc call(worker api.Worker) { worker.Run() }\n",
            )
            .build();
        let analyzer = GoAnalyzer::new(project.project_dyn());
        super::prepare_go_for_test(&analyzer);
        let target = analyzer
            .get_all_declarations()
            .into_iter()
            .find(|unit| unit.fq_name() == "example.com/app/api.Worker.Run")
            .expect("receiver method should be indexed in its defining file");
        let candidates = analyzer.get_analyzed_files().into_iter().collect();
        let hits = GO_NATIVE_USAGE_STRATEGY
            .find_usages(&analyzer, std::slice::from_ref(&target), &candidates, 100)
            .into_either()
            .expect("cross-file receiver method should have a complete graph");

        assert_eq!(hits.len(), 1, "expected one caller: {hits:#?}");
        let hit = hits.first().expect("one caller hit");
        assert_eq!(hit.file, project.file("caller.go"));
        assert_eq!(hit.enclosing.identifier(), "call");
    }

    #[test]
    fn structural_relation_records_satisfied_interface() {
        let analyzer = analyzer(&[(
            "service.go",
            "package app\ntype Runner interface { Run() error }\ntype Worker struct{}\nfunc (Worker) Run() error { return nil }\n",
        )]);
        let scope = AnalyzerQueryScope::new(&analyzer);
        let token = scope.token();
        let index = GoHierarchyIndex::build(GoGraphSource {
            token,
            index: &analyzer,
            imports: &analyzer,
            workspace_paths: &analyzer.workspace_path_index(),
            package_clauses: &analyzer,
            source_facts: &analyzer,
        })
        .unwrap();
        assert!(index.relations().iter().any(|relation| {
            relation.kind == TypeRelationKind::StructuralSatisfaction
                && relation.from.identifier() == "Worker"
                && relation.to.identifier() == "Runner"
        }));
    }

    /// The member of `owner` named `identifier`, by exact declaration identity.
    fn member(analyzer: &GoAnalyzer, owner: &str, identifier: &str) -> CodeUnit {
        analyzer
            .get_all_declarations()
            .into_iter()
            .find(|unit| {
                unit.is_function()
                    && unit.identifier() == identifier
                    && unit.owner_identifier() == Some(owner)
            })
            .unwrap_or_else(|| panic!("no declaration {owner}.{identifier}"))
    }

    /// The members the family answer says implement `member`, by short name.
    fn implementors(analyzer: &GoAnalyzer, member: &CodeUnit) -> Vec<String> {
        use brokk_bifrost_core::analyzer::structural::resolution::MethodFamilyRelation;

        use brokk_bifrost_analysis::analyzer::usages::member_family::MemberFamilyProvider;
        let answer = analyzer.member_family(member, None);
        assert!(
            answer.is_proven(),
            "family for {} is not proven: {:?} {:?}",
            member.fq_name(),
            answer.outcome,
            answer.reason
        );
        let mut names: Vec<_> = answer
            .edges
            .iter()
            .filter(|edge| edge.relation == MethodFamilyRelation::ImplementedBy)
            .map(|edge| edge.target.short_name().to_string())
            .collect();
        names.sort();
        names
    }

    #[test]
    fn interface_method_resolves_to_its_implementors() {
        let analyzer = analyzer(&[(
            "service.go",
            "package app\n\
             type Runner interface { Run(id int) error }\n\
             type Worker struct{}\n\
             func (Worker) Run(id int) error { return nil }\n\
             type Pointer struct{}\n\
             func (*Pointer) Run(id int) error { return nil }\n",
        )]);
        let declaration = member(&analyzer, "Runner", "Run");
        assert_eq!(
            implementors(&analyzer, &declaration),
            vec!["Pointer.Run".to_string(), "Worker.Run".to_string()],
            "a pointer receiver implements the interface for *Pointer, and its \
             body is still the code that runs"
        );
    }

    #[test]
    fn repeated_inline_interface_projections_keep_their_own_members() {
        let project = InlineTestProject::with_language(Language::Go)
            .file("go.mod", "module example.com/app\n\ngo 1.24\n")
            .file(
                "service.go",
                "package app\n\
                 type Outer struct {\n\
                     A, B interface { Run() error }\n\
                 }\n\
                 type Worker struct{}\n\
                 func (Worker) Run() error { return nil }\n",
            )
            .build();
        let analyzer = GoAnalyzer::new(project.certified_project_dyn());
        persist_live_go_sources_for_test(&analyzer);

        assert_eq!(
            implementors(&analyzer, &member(&analyzer, "A", "Run")),
            vec!["Worker.Run".to_string()]
        );
        assert_eq!(
            implementors(&analyzer, &member(&analyzer, "B", "Run")),
            vec!["Worker.Run".to_string()]
        );
    }

    #[test]
    #[hardwon(
        "#9370: forward Go method family of Worker.Run reported Complete while omitting inline interface field projections"
    )]
    fn forward_family_with_inline_interface_fields_is_incomplete() {
        use brokk_bifrost_core::analyzer::structural::resolution::MemberFamilyOutcome;

        let project = InlineTestProject::with_language(Language::Go)
            .file("go.mod", "module example.com/app\n\ngo 1.24\n")
            .file(
                "service.go",
                "package app\ntype Outer struct { A, B interface { Run() error } }\n\
                 type Checker interface { Check() error }\n\
                 type Worker struct{}\nfunc (Worker) Run() error { return nil }\n\
                 func (Worker) Check() error { return nil }\n",
            )
            .build();
        let analyzer = GoAnalyzer::new(project.project_dyn());
        super::prepare_go_for_test(&analyzer);
        // Call the native provider directly: the public provider selects it only
        // when the trial environment switch is set, which CI does not set.
        let control = super::native_hierarchy::member_family(
            &analyzer,
            &member(&analyzer, "Worker", "Check"),
            None,
        );
        assert!(control.is_proven(), "{control:?}");
        assert!(
            control
                .edges
                .iter()
                .any(|edge| edge.target == member(&analyzer, "Checker", "Check")),
            "{control:?}"
        );
        // Worker.Run implements the inline interface fields Outer.A and Outer.B,
        // which have no declaring interface identity yet; the answer must not
        // claim to be complete without them.
        let answer = super::native_hierarchy::member_family(
            &analyzer,
            &member(&analyzer, "Worker", "Run"),
            None,
        );
        assert_eq!(
            answer.ancestors.outcome,
            MemberFamilyOutcome::Incomplete,
            "{answer:?}"
        );
    }

    #[test]
    fn non_nominal_aliases_do_not_become_element_type_relations_or_poison_peers() {
        let project = InlineTestProject::with_language(Language::Go)
            .file("go.mod", "module example.com/app\n\ngo 1.24\n")
            .file(
                "service.go",
                "package app\n\
                 type Runner interface { Run() error }\n\
                 type Worker struct{}\n\
                 func (Worker) Run() error { return nil }\n\
                 type SliceAlias = []Worker\n\
                 type TextAlias = string\n",
            )
            .build();
        let analyzer = GoAnalyzer::new(project.certified_project_dyn());
        persist_live_go_sources_for_test(&analyzer);
        let index = analyzer.hierarchy_index("").unwrap();
        let slice_alias = analyzer
            .get_all_declarations()
            .into_iter()
            .find(|unit| unit.is_field() && unit.identifier() == "SliceAlias")
            .expect("slice alias declaration");
        assert!(
            index.direct_ancestors(&slice_alias).is_empty(),
            "a slice alias must not inherit the element type's interface relations"
        );
        assert_eq!(
            implementors(&analyzer, &member(&analyzer, "Runner", "Run")),
            vec!["Worker.Run".to_string()],
            "valid predeclared and non-nominal aliases must not make unrelated families incomplete"
        );
    }

    #[test]
    fn missing_workspace_alias_target_is_not_complete_empty_evidence() {
        use brokk_bifrost_core::analyzer::structural::resolution::MemberFamilyOutcome;

        use brokk_bifrost_analysis::analyzer::usages::member_family::MemberFamilyProvider;
        let project = InlineTestProject::with_language(Language::Go)
            .file("go.mod", "module example.com/app\n\ngo 1.24\n")
            .file("dep/types.go", "package dep\ntype Present struct{}\n")
            .file(
                "service.go",
                "package app\nimport \"example.com/app/dep\"\n\
                type Alias = dep.Missing\n\
                type Runner interface { Run() }\n\
                type Worker struct{}\nfunc (Worker) Run() {}\n",
            )
            .build();
        let analyzer = GoAnalyzer::new(project.project_dyn());
        persist_live_go_sources_for_test(&analyzer);
        let answer = analyzer.member_family(&member(&analyzer, "Runner", "Run"), None);
        assert_eq!(
            answer.outcome,
            MemberFamilyOutcome::Incomplete,
            "{answer:?}"
        );
    }

    #[test]
    fn a_type_that_satisfies_an_interface_by_embedding_reports_the_embedded_method() {
        let analyzer = analyzer(&[(
            "service.go",
            "package app\n\
             type Runner interface { Run(id int) error }\n\
             type Base struct{}\n\
             func (Base) Run(id int) error { return nil }\n\
             type Derived struct{ Base }\n",
        )]);
        let declaration = member(&analyzer, "Runner", "Run");
        assert_eq!(
            implementors(&analyzer, &declaration),
            vec!["Base.Run".to_string()],
            "Derived satisfies Runner through promotion, and the declaration \
             that runs is Base's"
        );
    }

    #[test]
    fn an_embedded_interfaces_method_keeps_its_own_declaration_as_the_family_root() {
        let analyzer = analyzer(&[(
            "service.go",
            "package app\n\
             type Starter interface { Start() error }\n\
             type Runner interface { Starter; Run() error }\n\
             type Worker struct{}\n\
             func (Worker) Start() error { return nil }\n\
             func (Worker) Run() error { return nil }\n",
        )]);
        assert_eq!(
            implementors(&analyzer, &member(&analyzer, "Starter", "Start")),
            vec!["Worker.Start".to_string()]
        );
        assert_eq!(
            implementors(&analyzer, &member(&analyzer, "Runner", "Run")),
            vec!["Worker.Run".to_string()]
        );
    }

    #[test]
    fn the_forward_and_inverse_directions_name_the_same_pair() {
        use brokk_bifrost_core::analyzer::structural::resolution::MethodFamilyRelation;

        use brokk_bifrost_analysis::analyzer::usages::member_family::MemberFamilyProvider;
        let analyzer = analyzer(&[(
            "service.go",
            "package app\n\
             type Runner interface { Run() error }\n\
             type Worker struct{}\n\
             func (Worker) Run() error { return nil }\n",
        )]);
        let declaration = member(&analyzer, "Runner", "Run");
        let implementor = member(&analyzer, "Worker", "Run");
        let forward = analyzer.member_family(&implementor, None);
        assert!(forward.is_proven());
        assert_eq!(
            forward
                .edges
                .iter()
                .filter(|edge| edge.relation == MethodFamilyRelation::Implements)
                .map(|edge| edge.target.clone())
                .collect::<Vec<_>>(),
            vec![declaration.clone()]
        );
        assert_eq!(forward.roots, vec![declaration.clone()]);
        let inverse = analyzer.member_family(&declaration, None);
        assert_eq!(
            inverse
                .edges
                .iter()
                .filter(|edge| edge.relation == MethodFamilyRelation::ImplementedBy)
                .map(|edge| edge.target.clone())
                .collect::<Vec<_>>(),
            vec![implementor]
        );
        assert_eq!(inverse.roots, vec![declaration]);
    }

    #[test]
    fn an_interface_with_type_terms_leaves_both_ends_of_its_family_incomplete() {
        use brokk_bifrost_core::analyzer::structural::resolution::MemberFamilyOutcome;

        use brokk_bifrost_core::analyzer::structural::resolution::MemberFamilyReason;

        use brokk_bifrost_analysis::analyzer::usages::member_family::MemberFamilyProvider;
        let analyzer = analyzer(&[(
            "service.go",
            "package app\n\
             type Labelled interface { ~int | ~int64; Label() string }\n\
             type Counter struct{}\n\
             func (Counter) Label() string { return \"counter\" }\n\
             type Plain interface { Run() error }\n\
             type Worker struct{}\n\
             func (Worker) Run() error { return nil }\n",
        )]);
        for unit in [
            member(&analyzer, "Labelled", "Label"),
            member(&analyzer, "Counter", "Label"),
        ] {
            let answer = analyzer.member_family(&unit, None);
            assert_eq!(
                answer.outcome,
                MemberFamilyOutcome::Incomplete,
                "an interface carrying type terms has no complete method-set \
                 inventory, so neither end of {} may claim an exhaustive family",
                unit.fq_name()
            );
            // The native hierarchy classifies the gap by cause. Until the Go
            // hierarchy routing swap, the default route is the legacy index,
            // which maps every NotEnumerable family to HierarchyTruncated;
            // drop that branch with the swap.
            let expected = if std::env::var_os("BIFROST_TRIAL_NATIVE_GO_HIERARCHY").is_some() {
                MemberFamilyReason::CoverageIncomplete
            } else {
                MemberFamilyReason::HierarchyTruncated
            };
            assert_eq!(
                answer.reason,
                Some(expected),
                "the gap is in the content of the family, not a budget stop"
            );
            assert!(answer.edges.is_empty());
        }
        assert_eq!(
            implementors(&analyzer, &member(&analyzer, "Plain", "Run")),
            vec!["Worker.Run".to_string()],
            "an unrelated interface in the same workspace still answers"
        );
    }

    #[test]
    fn package_scope_lookup_finds_sibling_functions_variables_and_types() {
        let project = InlineTestProject::with_language(Language::Go)
            .file("go.mod", "module example.com/app\n\ngo 1.24\n")
            .file(
                "main.go",
                "package app\nfunc Run() { _ = max(1, 2); _ = min(1, 2); _ = len([]int{}) }\n",
            )
            .file(
                "util.go",
                "package app\nfunc max(a, b int) int { return a }\nvar min func(int, int) int\ntype len []int\n",
            )
            .build();
        let analyzer = GoAnalyzer::new(project.project_dyn());

        assert_eq!(status(&analyzer, "main.go", "max"), Some(true));
        assert_eq!(status(&analyzer, "main.go", "min"), Some(true));
        assert_eq!(status(&analyzer, "main.go", "len"), Some(true));
    }

    #[test]
    fn package_scope_lookup_proves_absence_for_a_single_file_package() {
        let project = InlineTestProject::with_language(Language::Go)
            .file("go.mod", "module example.com/app\n\ngo 1.24\n")
            .file(
                "main.go",
                "package app\nfunc Run() { _ = max(1, 2); _ = min(1, 2); _ = len([]int{}) }\n",
            )
            .build();
        let analyzer = GoAnalyzer::new(project.project_dyn());

        assert_eq!(status(&analyzer, "main.go", "max"), Some(false));
        assert_eq!(status(&analyzer, "main.go", "min"), Some(false));
        assert_eq!(status(&analyzer, "main.go", "len"), Some(false));
    }
}

pub(crate) mod selector_calls {

    use brokk_bifrost_core::cancellation::CancellationToken;

    use brokk_bifrost_core::analyzer::structural::resolution::BoundaryStatus;

    use brokk_bifrost_core::analyzer::usages::model::UsageProof;

    use brokk_bifrost_analysis::analyzer::usages::call_relations::CallDispatchBoundaryKind;

    use brokk_bifrost_analysis::analyzer::usages::call_relations::CallDispatchLookup;

    use brokk_bifrost_core::analyzer::usages::resolution_session::BoundedResolution;

    use brokk_bifrost_analysis::analyzer::usages::get_definition::CallApplicationKind;

    use brokk_bifrost_analysis::analyzer::usages::get_definition::DefinitionLookupStatus;

    use brokk_bifrost_analysis::analyzer::i_analyzer::IAnalyzer;

    use brokk_bifrost_core::analyzer::model::ProjectFile;

    use brokk_bifrost_core::analyzer::model::Range;
    use brokk_bifrost_core::analyzer::query_token::QueryToken;
    fn go_selector_call_parts<'tree>(
        tree: &'tree tree_sitter::Tree,
        callee_range: &Range,
        source: &str,
    ) -> Option<(tree_sitter::Node<'tree>, tree_sitter::Node<'tree>, String)> {
        let root = tree.root_node();
        let mut node =
            root.descendant_for_byte_range(callee_range.start_byte, callee_range.end_byte)?;
        let (selector, member) = loop {
            if node.kind() == "selector_expression"
                && let Some(field) = node.child_by_field_name("field")
                && callee_range.start_byte <= field.start_byte()
                && field.end_byte() <= callee_range.end_byte
            {
                break (node, field);
            }
            node = node.parent()?;
        };
        let call = selector.parent()?;
        if call.kind() != "call_expression"
            || !call
                .child_by_field_name("function")
                .is_some_and(|function| function.id() == selector.id())
        {
            return None;
        }
        let receiver = selector.child_by_field_name("operand")?;
        let member_name = source.get(member.byte_range())?.to_owned();
        Some((receiver, selector, member_name))
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn apply_go_typed_selector_target_at_call(
        lookup: &mut CallDispatchLookup,
        analyzer: &dyn IAnalyzer,
        token: QueryToken<'_>,
        file: &ProjectFile,
        source: &str,
        tree: &tree_sitter::Tree,
        callee_range: &Range,
        cancellation: Option<&CancellationToken>,
        member_selection: Option<
            &brokk_bifrost_analysis::analyzer::semantic::DeferredMemberSelection,
        >,
    ) {
        let Some((_receiver, callable, _member)) =
            go_selector_call_parts(tree, callee_range, source)
        else {
            return;
        };
        let call_node = callable
            .parent()
            .expect("selected callable has call_expression parent");
        apply_go_typed_selector_target_for_call_node(
            lookup,
            analyzer,
            token,
            file,
            source,
            tree,
            callable,
            call_node,
            cancellation,
            member_selection,
        );
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn apply_go_typed_selector_target_for_call_node(
        lookup: &mut CallDispatchLookup,
        analyzer: &dyn IAnalyzer,
        _token: QueryToken<'_>,
        file: &ProjectFile,
        source: &str,
        tree: &tree_sitter::Tree,
        callable: tree_sitter::Node<'_>,
        call_node: tree_sitter::Node<'_>,
        cancellation: Option<&CancellationToken>,
        member_selection: Option<
            &brokk_bifrost_analysis::analyzer::semantic::DeferredMemberSelection,
        >,
    ) {
        let Some(field) = callable.child_by_field_name("field") else {
            return;
        };
        let Some(member) = source.get(field.byte_range()).map(str::to_owned) else {
            return;
        };
        lookup.receiver_owner_relation =
            brokk_bifrost_analysis::analyzer::semantic::ReceiverOwnerRelation::Unknown;
        let site = brokk_bifrost_core::analyzer::usages::reference_site::ResolvedReferenceSite {
            path: brokk_bifrost_core::path_utils::rel_path_string(file),
            text: member.clone(),
            range: Range {
                start_byte: field.start_byte(),
                end_byte: field.end_byte(),
                start_line: field.start_position().row + 1,
                end_line: field.end_position().row + 1,
            },
            focus_start_byte: field.start_byte(),
            focus_end_byte: field.end_byte(),
        };
        let effective_cancellation =
            brokk_bifrost_analysis::analyzer::multi_analyzer::resolve_analyzer::<
                crate::analyzer::go::GoAnalyzer,
            >(analyzer)
            .and_then(|go| go.effective_query_cancellation(cancellation))
            .or_else(|| cancellation.cloned());
        let cancellation = effective_cancellation.as_ref();
        let query = brokk_bifrost_analysis::analyzer::languages::BoundedReceiverQuery {
            analyzer, file, source, tree: Some(tree), site: &site,
            budget: brokk_bifrost_core::analyzer::usages::receiver_analysis::ReceiverAnalysisBudget::default(), cancellation,
        };
        if lookup.model_member_selection.is_none()
            && lookup.exact_external_call.as_ref().is_some_and(|proof| {
                proof.call_application() == CallApplicationKind::BoundReceiver
                    && proof.dispatch_extensibility().is_none()
            })
        {
            lookup.go_selector_member = Some(member.clone());
        }
        if let Some(selection) = lookup.model_member_selection.as_deref() {
            let temporary;
            let descriptor = if let Some(descriptor) = member_selection {
                descriptor
            } else {
                temporary = super::model_receiver::transient_selection(query, selection)
                    .expect("structured selector builds transient descriptor");
                &temporary
            };
            let session = brokk_bifrost_core::analyzer::usages::resolution_session::ResolutionSession::bounded(query.budget, cancellation);
            let super::model_receiver::GoModelReceiverSelection::Handled(selected) =
                super::model_receiver::go_selected_model_receiver_call_at_call(
                    query,
                    Some(selection),
                    descriptor,
                    &session,
                    Some(call_node),
                )
            else {
                unreachable!("native model selection is handled");
            };
            match session.finish(()) {
                BoundedResolution::Complete { .. } => {}
                BoundedResolution::Exceeded { .. } => {
                    lookup.budget_exhausted = true;
                    return;
                }
                BoundedResolution::Unavailable { .. } => {
                    lookup.status = Some(brokk_bifrost_analysis::analyzer::usages::get_definition::DefinitionLookupStatus::Unavailable);
                    lookup
                        .diagnostic_kinds
                        .push("native_input_unavailable".into());
                    return;
                }
                BoundedResolution::Cancelled { .. } => {
                    lookup.cancelled = true;
                    return;
                }
            }
            if selection.native_target_count <= 1 {
                lookup.targets.clear();
            } else {
                for target in &mut lookup.targets {
                    target.proof = UsageProof::Unproven;
                }
            }
            // Preserve incomplete evidence from native selection and call
            // applicability. Replace only the external spelling/proof itself.
            lookup
                .boundaries
                .retain(|boundary| !matches!(boundary, CallDispatchBoundaryKind::External { .. }));
            lookup.status = Some(selected.outcome.status);
            lookup.boundary = (selected.outcome.status
                == DefinitionLookupStatus::UnresolvableImportBoundary)
                .then_some(BoundaryStatus::ExternalIndexed);
            lookup.go_interface_receiver = selected.interface;
            lookup.go_selector_member = Some(member);
            lookup.member_receiver_preparation = selected.preparation;
            lookup.call_application = selected
                .proof
                .as_ref()
                .map_or(CallApplicationKind::Unknown, |proof| {
                    proof.call_application()
                });
            lookup.dispatch_extensibility = selected
                .proof
                .as_ref()
                .and_then(|proof| proof.dispatch_extensibility());
            lookup.exact_external_call = selected.proof;
            // An open selection without a candidate does not say that the
            // callee is external.
            if lookup.boundary.is_some() || !selection.candidates.is_empty() {
                lookup.boundaries.push(CallDispatchBoundaryKind::External {
                    from_import_boundary: false,
                    callee_text: selected
                        .outcome
                        .reference
                        .map(|site| site.text.into_boxed_str()),
                    normalized_static_owner: None,
                    external_callee_identity: selected.identity,
                });
            }
            lookup.boundaries.extend(
                selected.reasons.into_iter().map(|reason| {
                    CallDispatchBoundaryKind::UnresolvedReason(reason.into_boxed_str())
                }),
            );
            return;
        }
        // The selected definition already owns candidates, status, ambiguity and
        // coverage. This adapter applies only optional facts tied to the same
        // projected target; a missing fact never upgrades a target.
        let Some(evidence) = lookup.source_member_evidence.as_deref() else {
            return;
        };
        if lookup.status != Some(DefinitionLookupStatus::Resolved) || lookup.targets.len() != 1 {
            return;
        }
        lookup.go_selector_member = Some(member);
        let definition = &lookup.targets[0].definition;
        let associated: Vec<_> = evidence
            .iter()
            .filter(|row| &row.definition == definition)
            .collect();
        if associated.is_empty() {
            return;
        }
        if associated.iter().all(|row| {
            row.kind == brokk_bifrost_core::analyzer::resolution_facts::ResolutionMemberKind::Field
        }) {
            let anchor = associated[0].field_anchor;
            if anchor.is_some() && associated.iter().all(|row| row.field_anchor == anchor) {
                // A field load is not the eventual function-value call target.
                lookup.member_field_anchor = anchor;
            }
            return;
        }
        if !associated.iter().all(|row| {
            row.kind == brokk_bifrost_core::analyzer::resolution_facts::ResolutionMemberKind::Method
        }) {
            return;
        }
        if associated
            .iter()
            .all(|row| row.call_application == CallApplicationKind::BoundReceiver)
        {
            lookup.call_application = CallApplicationKind::BoundReceiver;
        }
        lookup.go_interface_receiver = associated
            .iter()
            .all(|row| row.method_owner_is_interface == Some(true));
        let preparation = associated[0].receiver_preparation;
        if preparation.is_some()
            && associated
                .iter()
                .all(|row| row.receiver_preparation == preparation)
        {
            lookup.member_receiver_preparation = preparation;
        }
        let owner_relation = associated[0].receiver_owner_relation;
        if associated
            .iter()
            .all(|row| row.receiver_owner_relation == owner_relation)
        {
            lookup.receiver_owner_relation = owner_relation;
        }
    }
}

mod provider_reads;
mod workspace_facts;
/// Classify Go's runtime/test entry points from the persisted package clause.
/// Only a function named `main` needs that fact; the Go crate owns the pure shape and
/// test-file rules, while this shim supplies the analyzer's structured property.
#[doc(hidden)]
pub fn go_implicit_entry_point(analyzer: &dyn IAnalyzer, candidate: &CodeUnit) -> Option<bool> {
    let package_clause = (candidate.is_function() && candidate.identifier() == "main")
        .then(|| {
            resolve_analyzer::<GoAnalyzer>(analyzer)
                .and_then(|go| go.package_clause_of(candidate.source()))
        })
        .flatten();
    brokk_bifrost_go::entry_point::go_implicit_entry_point(candidate, package_clause.as_deref())
}
pub use type_identity_proof::{
    go_assignment_conversion_types_identical, go_explicit_binding_type_identity,
    go_selected_callable_result_type_identities,
};

#[cfg(test)]
mod unit_summary_incremental_tests;

impl brokk_bifrost_resolution::resolution::solver_language_hooks::SolverLanguageHooks
    for GoSupport
{
    fn call_applicability_adapter(
        &self,
    ) -> Option<
        &'static dyn brokk_bifrost_resolution::resolution::fact_resolution::call_applicability::CallApplicabilityAdapter,
    >
{
        Some(&call_applicability::GO_CALL_APPLICABILITY_ADAPTER)
    }
}

#[cfg(test)]
mod identity_walk_answer_tests {
    use crate::analyzer::go::*;
    use crate::inline_project::InlineTestProject;
    use brokk_bifrost_analysis::analyzer::capture_query_reads;
    use brokk_bifrost_analysis::analyzer::read_ledger::{
        MetadataPathState, workspace_metadata_read_key, workspace_metadata_read_path,
    };
    use brokk_bifrost_core::gitblob::ParseVariant;
    use git2::{ObjectType, Oid};

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#16984: an appearing go.mod certified its new blob for old declarations"
    )]
    fn a_manifest_that_appears_after_the_generation_is_not_attributed() {
        let fixture = InlineTestProject::with_language(Language::Go)
            .file("cmd/app/main.go", "package main\n\nfunc run() {}\n")
            .build();
        let analyzer = GoAnalyzer::new(fixture.project_dyn());
        let file = fixture.file("cmd/app/main.go");
        let source = std::fs::read_to_string(fixture.root().join("cmd/app/main.go")).unwrap();
        let oid = Oid::hash_object(ObjectType::Blob, source.as_bytes()).unwrap();
        let capture = |analyzer: &GoAnalyzer| {
            let (_, reads) = capture_query_reads(&analyzer.inner, || {
                let _ = analyzer
                    .inner
                    .file_read_key(&file, oid, ParseVariant::Empty);
            });
            reads
        };
        let before = capture(&analyzer);
        let absent = workspace_metadata_read_key(Language::Go, "go.mod", MetadataPathState::Absent);
        assert!(
            before.keys().contains(&absent),
            "the generation without a manifest records its absence: {before:?}"
        );

        std::fs::write(
            fixture.root().join("go.mod"),
            "module example.test/late\n\ngo 1.22\n",
        )
        .unwrap();
        let after = capture(&analyzer);
        assert!(
            after
                .keys()
                .iter()
                .filter_map(workspace_metadata_read_path)
                .all(|(language, path)| language != Language::Go || path != "go.mod"),
            "the old generation must not record the new manifest: {after:?}"
        );
        assert!(
            after.unattributed_reads() > 0,
            "the disagreeing live answer fails closed: {after:?}"
        );
        assert_eq!(
            brokk_bifrost_analysis::analyzer::derivation_host::head_read_verifies_for_test(
                &analyzer.inner,
                &absent,
            ),
            (false, false),
            "the recorded absence no longer verifies against the live authority"
        );
    }
}

#[cfg(test)]
mod pending_publication_tests {
    use super::*;
    use crate::inline_project::InlineTestProject;
    use brokk_bifrost_analysis::analyzer::WorkspaceAnalyzer;
    use brokk_bifrost_core::analyzer::config::AnalyzerConfig;
    use brokk_bifrost_test_macros::hardwon;
    use std::collections::BTreeSet;

    fn go_is_installed() -> bool {
        std::process::Command::new("go")
            .arg("version")
            .output()
            .is_ok()
    }

    #[test]
    #[hardwon(
        "#17206: review found every discovered Go domain stayed retained until the whole discovery pass finished"
    )]
    fn pending_publication_budget_batches_observations_and_publishes_every_context() {
        if !go_is_installed() {
            return;
        }
        let budget = unit_summary_incremental_tests::with_pending_publication_budget(1);
        let mut project = InlineTestProject::with_language(Language::Go)
            .file("go.mod", "module example.test/root\n\ngo 1.23\n")
            .file("main.go", "package main\n\nfunc main() {}\n");
        for index in 0..3 {
            project = project
                .file(
                    format!("mods/case{index}/go.mod"),
                    format!("module example.test/case{index}\n\ngo 1.23\n"),
                )
                .file(
                    format!("mods/case{index}/main.go"),
                    "package main\n\nfunc main() {}\n",
                );
        }
        let project = project.build();
        let workspace = WorkspaceAnalyzer::build_ephemeral_for_languages_footgun(
            project.project_dyn(),
            AnalyzerConfig::default(),
            &BTreeSet::from([Language::Go]),
        )
        .expect("ephemeral Go workspace");
        let go =
            brokk_bifrost_analysis::analyzer::resolve_analyzer::<GoAnalyzer>(workspace.analyzer())
                .expect("Go analyzer");
        for path in [
            "main.go",
            "mods/case0/main.go",
            "mods/case1/main.go",
            "mods/case2/main.go",
        ] {
            assert!(
                go.context_profile_for_file(path).is_some(),
                "context for {path} must be published"
            );
        }
        // A one-byte budget puts every discovered domain in its own batch:
        // one before-observation plus one after-observation per domain.
        let batches = 4;
        assert_eq!(
            unit_summary_incremental_tests::pending_publication_observations(),
            1 + batches,
            "expected one before-observation and one after-observation per batch"
        );
        drop(budget);
    }

    #[cfg(unix)]
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21069: a directory link holding Go sources left the workspace path index complete"
    )]
    fn directory_link_hiding_go_sources_leaves_graph_inventory_incomplete() {
        use brokk_bifrost_core::analyzer::project::FilesystemProject;
        let analyzer = |link_target_file: (&str, &str)| {
            let temp = tempfile::tempdir().unwrap();
            let root = temp.path().to_path_buf();
            let outside = root.join("real");
            std::fs::create_dir(&outside).unwrap();
            std::fs::write(root.join("go.mod"), "module example.com/app\n\ngo 1.22\n").unwrap();
            std::fs::write(root.join("main.go"), "package app\n").unwrap();
            std::fs::write(outside.join(link_target_file.0), link_target_file.1).unwrap();
            std::os::unix::fs::symlink("real", root.join("linked")).unwrap();
            let git = std::process::Command::new("git")
                .args(["init", "--quiet"])
                .current_dir(&root)
                .status()
                .unwrap();
            assert!(git.success());
            let analyzer = GoAnalyzer::from_project(FilesystemProject::new(root).unwrap());
            persist_live_go_sources_for_test(&analyzer);
            (temp, analyzer)
        };
        let (_hiding_dir, hiding) = analyzer(("hidden.go", "package hidden\n"));
        assert!(!hiding.workspace_path_index().is_complete());
        assert!(!hiding.graph_inventory_complete());
        assert!(hiding.graph_inventory_complete_with_named_refusals());

        let (_docs_dir, docs_only) = analyzer(("README.md", "docs\n"));
        assert!(docs_only.workspace_path_index().is_complete());
        assert!(docs_only.graph_inventory_complete());
        assert!(docs_only.graph_inventory_complete_with_named_refusals());
    }
}

#[cfg(test)]
mod activation_tests {
    use super::*;
    use brokk_bifrost_core::analyzer::project::TestProject;

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#14752: nested edits captured empty complete Go discovery and lost root packs"
    )]
    fn go_nested_edit_preserves_root_activation() {
        use brokk_bifrost_analysis::analyzer::semantic_model::{
            DependencyPackLimits, HostActivationContext, SemanticModelActivationRequest,
            SemanticModelRuntimeLimits, catalog::SemanticPackCatalog,
        };
        use brokk_bifrost_analysis::analyzer::workspace::{
            DependencyPackEcosystem, DependencyPackWorkspaceContext, WorkspaceAnalyzer,
        };
        use brokk_bifrost_core::cancellation::CancellationToken;
        if !std::process::Command::new("go")
            .arg("version")
            .output()
            .is_ok_and(|out| out.status.success())
        {
            eprintln!("skipping nested-module activation regression: Go discovery requires go");
            return;
        }
        for vendor in [false, true] {
            let temp = tempfile::tempdir().unwrap();
            let fix = temp.path().canonicalize().unwrap();
            let root = &fix.join("workspace");
            let write = |f: std::path::PathBuf, content: &str| {
                std::fs::create_dir_all(f.parent().unwrap()).unwrap();
                std::fs::write(f, content).unwrap();
            };
            let cache = fix.join("modules");
            for (dir, name, v, hash) in [
                (
                    root.join("tools"),
                    "tools",
                    "v1.0.0",
                    "h1:0hsTpF2Z6ND5Daexrh01TkOwurOtxMvRzGnOPdVJ+Yg=",
                ),
                (
                    root.clone(),
                    "root",
                    "v1.2.0",
                    "h1:R2NRVHpEIH8q6KPeIWVELvhoqACx8EdzHFk7MvCZT5M=",
                ),
            ] {
                write(
                    dir.join("go.mod"),
                    &format!(
                        "module example.com/{name}\n\ngo 1.22\n\nrequire example.org/dep {v}\n"
                    ),
                );
                write(
                    dir.join("caller.go"),
                    &format!(
                        "package {name}\nimport \"example.org/dep\"\nfunc Call() {{ dep.Hello() }}\n"
                    ),
                );
                if vendor {
                    write(
                        dir.join("vendor/modules.txt"),
                        &format!("# example.org/dep {v}\n## explicit; go 1.22\nexample.org/dep\n"),
                    );
                    write(
                        dir.join("vendor/example.org/dep/dep.go"),
                        "package dep\nfunc Hello() {}\n",
                    );
                } else {
                    // Checksums from go mod download for these exact module files.
                    let module = "module example.org/dep\n\ngo 1.22\n";
                    let download = cache.join("cache/download/example.org/dep/@v");
                    write(
                        download.join(format!("{v}.info")),
                        &format!(r#"{{"Version":"{v}"}}"#),
                    );
                    write(download.join(format!("{v}.mod")), module);
                    write(download.join(format!("{v}.ziphash")), hash);
                    let extracted = cache.join(format!("example.org/dep@{v}"));
                    write(extracted.join("go.mod"), module);
                    write(extracted.join("dep.go"), "package dep\nfunc Hello() {}\n");
                    write(
                        dir.join("go.sum"),
                        &format!(
                            "example.org/dep {v} {hash}\nexample.org/dep {v}/go.mod h1:6uNMxUgFC6WGOvrFDRvrm4Xt8eXio8t2fRopltnmUow=\n"
                        ),
                    );
                }
            }
            let mut config = AnalyzerConfig::default();
            config.go.dependency_discovery.gomodcache = Some(cache);
            config.go.dependency_discovery.gopath = Some(fix.join("gopath"));
            let build = || {
                WorkspaceAnalyzer::build_ephemeral_for_languages_footgun(
                    Arc::new(TestProject::new(root, Language::Go)),
                    config.clone(),
                    &BTreeSet::from([Language::Go]),
                )
                .unwrap()
            };
            let catalog =
                SemanticPackCatalog::open_ephemeral(Default::default()).expect("ephemeral catalog");
            let activation = SemanticModelActivationRequest {
                release_selection: Default::default(),
                host_activation: HostActivationContext::library_none(),
                approximate_standard_libraries: Vec::new(),
                bifrost_version: semver::Version::parse(env!("CARGO_PKG_VERSION")).unwrap(),
                evidence: Vec::new(),
                controls: Vec::new(),
                limits: SemanticModelRuntimeLimits::default(),
            };
            let cancellation = CancellationToken::new();
            let inspect = |ws: &WorkspaceAnalyzer| {
                let ctx = DependencyPackWorkspaceContext {
                    catalog: &catalog,
                    persistence: None,
                    activation: &activation,
                    limits: DependencyPackLimits::default(),
                    cancellation: &cancellation,
                };
                let installed =
                    ws.activate_dependency_packs(&config, &[DependencyPackEcosystem::Go], ctx);
                let discovery = &installed.ecosystems[0].discovery;
                (
                    discovery.complete,
                    discovery
                        .dependencies
                        .iter()
                        .map(|row| row.id.clone())
                        .collect::<Vec<_>>(),
                )
            };
            let ws = build();
            let expected = (true, vec!["go:curated:example.org/dep@v1.2.0".to_owned()]);
            assert_eq!(inspect(&ws), expected);
            write(
                root.join("tools/caller.go"),
                "package tools\nimport \"example.org/dep\"\nfunc Call() { dep.Hello(); dep.Hello() }\n",
            );
            let ws = ws.update(&BTreeSet::from([ProjectFile::new(root, "tools/caller.go")]));
            let updated = inspect(&ws);
            let fresh = inspect(&build());
            assert_eq!(fresh, expected);
            assert_eq!(updated, fresh, "vendor={vendor}");
        }
    }
}

#[cfg(test)]
thread_local! {
    static CANCEL_POINT: std::cell::RefCell<Option<(&'static str, CancellationToken)>> = const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
pub(crate) fn cancel_at(point: &str) {
    CANCEL_POINT.with_borrow_mut(|slot| {
        if slot.as_ref().is_some_and(|(name, _)| *name == point) {
            slot.take().unwrap().1.cancel();
        }
    });
}

#[cfg(test)]
struct CancelGuard;

#[cfg(test)]
impl CancelGuard {
    fn assert_fired(self) {
        assert!(CANCEL_POINT.with_borrow(Option::is_none));
    }
}

#[cfg(test)]
impl Drop for CancelGuard {
    fn drop(&mut self) {
        CANCEL_POINT.set(None);
    }
}

#[cfg(test)]
fn arm_cancel_at(point: &'static str, token: &CancellationToken) -> CancelGuard {
    CANCEL_POINT.set(Some((point, token.clone())));
    CancelGuard
}
