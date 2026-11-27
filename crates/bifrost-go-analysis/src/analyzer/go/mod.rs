use brokk_bifrost_analysis::analyzer::semantic::StableDigest;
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
    receiver: brokk_bifrost_analysis::analyzer::resolution::ResolutionSlotValue,
    value: brokk_bifrost_analysis::analyzer::resolution::ResolutionSlotValue,
) -> brokk_bifrost_analysis::analyzer::resolution::ResolutionSlotValue {
    use brokk_bifrost_analysis::analyzer::resolution::ResolutionSlotValue;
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

    fn member_value(
        &self,
        receiver: Option<brokk_bifrost_analysis::analyzer::resolution::ResolutionSlotValue>,
        value: brokk_bifrost_analysis::analyzer::resolution::ResolutionSlotValue,
    ) -> Option<brokk_bifrost_analysis::analyzer::resolution::ResolutionSlotValue> {
        Some(go_member_value(receiver?, value))
    }

    fn precedence_rules(
        &self,
    ) -> &'static dyn brokk_bifrost_analysis::analyzer::resolution::precedence::PrecedenceRules
    {
        use brokk_bifrost_analysis::analyzer::resolution::precedence;
        &precedence::GoPrecedenceRules
    }

    fn supports_direct_type_shapes(&self) -> bool {
        true
    }

    fn selected_definition_module_anchor(
        &self,
        selection: &brokk_bifrost_analysis::analyzer::store::resolution_selection::SelectedResolutionMountInventory<'_>,
        mount: brokk_bifrost_analysis::analyzer::resolution::SelectedResolutionMountOrdinal,
        _project: &dyn brokk_bifrost_analysis::analyzer::Project,
        _file: &brokk_bifrost_analysis::analyzer::ProjectFile,
    ) -> brokk_bifrost_analysis::analyzer::store::Result<
        Option<brokk_bifrost_core::analyzer::fq_name::FqName>,
    > {
        brokk_bifrost_analysis::analyzer::store::resolution_operation::native_units::go_definition_module_anchor(selection, mount)
    }

    fn callable_results_instantiate_nested_generic_projections(&self) -> bool {
        true
    }

    fn model_callable_owner_language(
        &self,
    ) -> Option<brokk_bifrost_analysis::analyzer::resolution::ExternalOwnerLanguage> {
        Some(brokk_bifrost_analysis::analyzer::resolution::ExternalOwnerLanguage::Go)
    }

    fn go_member_definition_namespaces(
        &self,
        kind: brokk_bifrost_core::analyzer::resolution_facts::ResolutionMemberKind,
    ) -> Option<brokk_bifrost_analysis::analyzer::resolution::GoDefinitionNamespaces> {
        use brokk_bifrost_core::analyzer::resolution_facts::ResolutionMemberKind;
        let bits = match kind {
            ResolutionMemberKind::Field => 2,
            ResolutionMemberKind::Method => 2 | 4,
            _ => return None,
        };
        Some(brokk_bifrost_analysis::analyzer::resolution::GoDefinitionNamespaces::member(bits))
    }

    fn is_configuration_input_path(&self, path: &std::path::Path) -> bool {
        matches!(
            path.file_name().and_then(|name| name.to_str()),
            Some("go.mod" | "go.sum" | "go.work" | "go.work.sum")
        ) || path.ends_with(std::path::Path::new("vendor/modules.txt"))
    }
    fn selected_dependency_file_evidence(
        &self,
        _root: &std::path::Path,
        selected: &[(
            ProjectFile,
            brokk_bifrost_analysis::analyzer::ProjectSourceSnapshot,
            Option<bool>,
        )],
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
        build_evidence::collect_go_build_evidence(&snapshots, limits, None)
    }
    fn root_source_horizon_follows_provenance(&self) -> bool {
        true
    }
    fn call_applicability_adapter(
        &self,
    ) -> Option<
        &'static dyn brokk_bifrost_analysis::analyzer::resolution::fact_resolution::call_applicability::CallApplicabilityAdapter,
    >
{
        Some(&call_applicability::GO_CALL_APPLICABILITY_ADAPTER)
    }
    fn type_component_projection(
        &self,
        transfer: brokk_bifrost_core::analyzer::resolution_facts::ResolutionTypeTransferKind,
        constructor: Option<
            brokk_bifrost_core::analyzer::resolution_facts::ResolutionTypeConstructorKind,
        >,
        intrinsic: Option<brokk_bifrost_analysis::analyzer::resolution::universe::UniverseEntry>,
        operand: brokk_bifrost_analysis::analyzer::resolution::ResolutionSlotValue,
    ) -> Option<brokk_bifrost_analysis::analyzer::languages::TypeComponentProjection> {
        use brokk_bifrost_analysis::analyzer::languages::{
            TypeComponentProjection, TypeComponentSelection as Selection,
        };
        use brokk_bifrost_analysis::analyzer::resolution::universe::GoRangeType;
        use brokk_bifrost_core::analyzer::resolution_facts::{
            ResolutionTypeComponentKind as Component, ResolutionTypeConstructorKind as Constructor,
            ResolutionTypeTransferKind as Transfer,
        };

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
pub(crate) mod source_publication;
#[doc(hidden)]
pub mod source_storage;
pub(crate) mod type_identity_proof;
mod value_type_barriers;

use crate::analyzer::go::semantic::GoCallableMaterialization;

use brokk_bifrost_core::analyzer::model::Range;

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
use brokk_bifrost_go::packages::invalidate_nearest_go_module_cache;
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
    requires_full_summary_reconciliation: std::sync::atomic::AtomicBool,
    inner: TreeSitterAnalyzer<GoAdapter>,
    memo_caches: GoMemoCaches,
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

const MAX_RECONCILED_CONTEXT_RECEIPTS: usize = 512;

impl Clone for GoAnalyzer {
    fn clone(&self) -> Self {
        Self {
            inner: self.inner.clone(),
            memo_caches: self.memo_caches.clone(),
            active_base_profile: self.active_base_profile.clone(),
            build_selection_error: self.build_selection_error.clone(),
            toolchain_build: self.toolchain_build.clone(),
            reconciled_context_receipts: Arc::clone(&self.reconciled_context_receipts),
            requires_full_summary_reconciliation: std::sync::atomic::AtomicBool::new(
                self.requires_full_summary_reconciliation
                    .load(std::sync::atomic::Ordering::Acquire),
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
    let GoInputObservationOutcome::Ready(before) = store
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
        store,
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
        analyzer.inner.analyzer_store(),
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
    let roles = analyzer
        .inner
        .analyzer_store()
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
        store, context.context_id, import_path,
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
        let report = store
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
    ) -> Option<Arc<brokk_bifrost_go::source_facts::GoFileSourceFacts>> {
        self.inner
            .canonical_go_source_facts(file, &self.memo_caches.source_facts)
    }
}

impl GoAnalyzer {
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
        } else if outcome.canonical.is_none()
            || outcome
                .semantic_packs
                .diagnostics
                .iter()
                .any(|diagnostic| diagnostic.code == "go.list_failed")
        {
            outcome
                .semantic_packs
                .diagnostics
                .iter()
                .find(|diagnostic| diagnostic.code == "go.list_failed")
                .or_else(|| outcome.semantic_packs.diagnostics.first())
                .map(|diagnostic| diagnostic.message.clone())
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
            invalidate_nearest_go_module_cache();
            let inner = self.inner.update_all_with_progress(progress);
            Self {
                inner,
                requires_full_summary_reconciliation: std::sync::atomic::AtomicBool::new(true),
                memo_caches: GoMemoCaches::new(self.memo_caches.budget_bytes()),
                active_base_profile: self.active_base_profile.clone(),
                build_selection_error: self.build_selection_error.clone(),
                toolchain_build: self.toolchain_build.clone(),
                reconciled_context_receipts: Arc::clone(&self.reconciled_context_receipts),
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
    #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
    pub fn activate_native_context_profile(
        &self,
        snapshot: &brokk_bifrost_analysis::analyzer::store::WorkspaceSnapshotId,
        profile: [u8; 32],
    ) -> bool {
        if self.inner.selected_workspace_snapshots().get("go") != Some(snapshot) {
            return false;
        }
        let base=self.inner.analyzer_store().read_conn().and_then(|conn| {
            conn.query_row("SELECT base_profile_digest FROM go_context_selections WHERE workspace_id=?1 AND generation=?2 AND profile_digest=?3",
                rusqlite::params![snapshot.workspace_id.as_str(),snapshot.generation.get(),profile],
                |row|Ok(row.get::<_,Vec<u8>>(0)?.try_into().expect("schema checks base profile width"))).map_err(Into::into)
        });
        let base = match base {
            Ok(base) => base,
            Err(error) => {
                self.inner.record_store_error(error);
                return false;
            }
        };
        self.set_profile(Some(base));
        true
    }

    fn refresh_source_inventory(&self) -> brokk_bifrost_analysis::analyzer::store::Result<()> {
        use brokk_bifrost_analysis::analyzer::store::go_package_context::source_inventory_profile;
        let Some(snapshot) = self.inner.selected_workspace_snapshots().get("go").cloned() else {
            return Ok(());
        };
        let cancellation = brokk_bifrost_core::cancellation::CancellationToken::new();
        match self.native_context_base_profile() {
            Some(active) if active != source_inventory_profile() => {
                self.reconcile_source_inventory_at(&snapshot, &cancellation)
            }
            _ => self.refresh_source_inventory_at(&snapshot, &cancellation),
        }
        .map(|_| ())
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
            if !self.activate_native_context_profile(snapshot, source_inventory_profile()) {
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
        invalidate_nearest_go_module_cache();
        use brokk_bifrost_analysis::analyzer::store::go_package_context::GoContextPublicationOutcome;
        if cancellation.is_cancelled() {
            return Ok(GoContextPublicationOutcome::Cancelled);
        }
        if self.inner.selected_workspace_snapshots().get("go") != Some(snapshot) {
            return Ok(GoContextPublicationOutcome::InputsChanged);
        }
        let store = self.inner.analyzer_store();
        let incarnation = store.capture_workspace_projection_incarnation(snapshot)?;
        let previous = store.go_context_for_reconciliation(
            snapshot,
            &brokk_bifrost_analysis::analyzer::store::go_package_context::source_inventory_profile(
            ),
        )?;
        let outcome = self.inner.analyzer_store().publish_go_source_context(
            snapshot.clone(),
            self.inner.project().root(),
            cancellation,
        )?;
        if let GoContextPublicationOutcome::Published(identity) = &outcome {
            if !self
                .requires_full_summary_reconciliation
                .load(std::sync::atomic::Ordering::Acquire)
                && previous.is_some_and(|prior| prior.context_id == identity.context_id)
            {
                self.reconcile_retained_source_inventory_units(
                    snapshot,
                    incarnation,
                    identity.context_id,
                    cancellation,
                );
            } else {
                self.reconcile_source_inventory_units(
                    snapshot,
                    incarnation,
                    identity.context_id,
                    cancellation,
                );
            }
        }
        Ok(if cancellation.is_cancelled() {
            GoContextPublicationOutcome::Cancelled
        } else {
            outcome
        })
    }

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
        use brokk_bifrost_analysis::analyzer::store::go_unit_summaries::{
            GoUnitSummaries, RetainedGoUnitSummaries,
        };
        let language = GoUnitSummaries {
            context_id,
            profile,
        };
        let result = if !self
            .requires_full_summary_reconciliation
            .load(std::sync::atomic::Ordering::Acquire)
            && previous_context == Some(context_id)
        {
            store.reconcile_unit_summaries_in_projection(
                snapshot,
                incarnation,
                RetainedGoUnitSummaries(language),
                cancellation,
            )
        } else {
            store.reconcile_unit_summaries_in_projection(
                snapshot,
                incarnation,
                language,
                cancellation,
            )
        };
        #[cfg(test)]
        if let Ok(report) = &result {
            unit_summary_incremental_tests::record_discovered(report);
        }
        result
    }

    fn reconcile_source_inventory_units(
        &self,
        snapshot: &brokk_bifrost_analysis::analyzer::store::WorkspaceSnapshotId,
        incarnation: brokk_bifrost_analysis::analyzer::store::WorkspaceProjectionIncarnation,
        context_id: i64,
        cancellation: &brokk_bifrost_core::cancellation::CancellationToken,
    ) {
        self.reconcile_source_inventory_units_using(snapshot, incarnation,
            brokk_bifrost_analysis::analyzer::store::go_unit_summaries::GoUnitSummaries {
                context_id, profile: brokk_bifrost_analysis::analyzer::store::go_package_context::source_inventory_profile(),
            }, cancellation);
    }

    fn reconcile_retained_source_inventory_units(
        &self,
        snapshot: &brokk_bifrost_analysis::analyzer::store::WorkspaceSnapshotId,
        incarnation: brokk_bifrost_analysis::analyzer::store::WorkspaceProjectionIncarnation,
        context_id: i64,
        cancellation: &brokk_bifrost_core::cancellation::CancellationToken,
    ) {
        use brokk_bifrost_analysis::analyzer::store::go_unit_summaries::{
            GoUnitSummaries, RetainedGoUnitSummaries,
        };
        self.reconcile_source_inventory_units_using(snapshot, incarnation, RetainedGoUnitSummaries(GoUnitSummaries {
            context_id, profile: brokk_bifrost_analysis::analyzer::store::go_package_context::source_inventory_profile(),
        }), cancellation);
    }

    fn reconcile_source_inventory_units_using(
        &self,
        snapshot: &brokk_bifrost_analysis::analyzer::store::WorkspaceSnapshotId,
        incarnation: brokk_bifrost_analysis::analyzer::store::WorkspaceProjectionIncarnation,
        language: impl brokk_bifrost_analysis::analyzer::store::unit_summaries::UnitSummaryLanguage
        + Send
        + 'static,
        cancellation: &brokk_bifrost_core::cancellation::CancellationToken,
    ) {
        // The context is published before its package summaries. Failed units
        // use the existing writer's withdrawal and reader fallback semantics.
        let timing =
            brokk_bifrost_core::profiling::scope("go.unit_summaries.reconcile.source_inventory");
        let reconciliation = self
            .inner
            .analyzer_store()
            .reconcile_unit_summaries_in_projection(snapshot, incarnation, language, cancellation);
        drop(timing);
        brokk_bifrost_core::profiling::note_with(|| {
            format!("go.unit_summaries source_inventory reconciled={reconciliation:?}")
        });
        #[cfg(test)]
        if let Ok(report) = &reconciliation {
            unit_summary_incremental_tests::record(report);
        }
        match &reconciliation {
            Ok(report) if report.failed.is_empty() => {}
            Ok(report) => eprintln!(
                "go.unit_summary_failed: Go unit summaries were not published for {:?}",
                report.failed
            ),
            Err(error) => {
                eprintln!("go.unit_summary_failed: Go unit summaries were not reconciled: {error}")
            }
        }
    }

    // Reconcile package/unit inventory for reported and configuration changes within membership.
    fn refresh_retained_source_inventory(
        &self,
        changed: &BTreeSet<ProjectFile>,
        cancellation: &brokk_bifrost_core::cancellation::CancellationToken,
    ) -> brokk_bifrost_analysis::analyzer::store::Result<()> {
        invalidate_nearest_go_module_cache();
        use brokk_bifrost_analysis::analyzer::store::go_package_context::source_inventory_profile;
        let Some(snapshot) = self.inner.selected_workspace_snapshots().get("go").cloned() else {
            return Ok(());
        };
        let store = self.inner.analyzer_store();
        let incarnation = store.capture_workspace_projection_incarnation(&snapshot)?;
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
            self.reconcile_retained_source_inventory_units(
                &snapshot,
                incarnation,
                context.context_id,
                cancellation,
            );
            Ok(())
        } else {
            self.reconcile_source_inventory_at(&snapshot, cancellation)
                .map(|_| ())
        }
    }

    fn with_source_inventory(self) -> Self {
        if let Err(error) = self.refresh_source_inventory() {
            eprintln!("Go source inventory publication unavailable: {error}");
        }
        self
    }

    #[doc(hidden)]
    pub fn clone_with_project(&self, project: Arc<dyn Project>) -> Self {
        Self {
            inner: self.inner.clone_with_project(project),
            requires_full_summary_reconciliation: std::sync::atomic::AtomicBool::new(
                self.requires_full_summary_reconciliation
                    .load(std::sync::atomic::Ordering::Acquire),
            ),
            memo_caches: GoMemoCaches::new(self.memo_caches.budget_bytes()),
            active_base_profile: self.active_base_profile.clone(),
            build_selection_error: self.build_selection_error.clone(),
            toolchain_build: self.toolchain_build.clone(),
            reconciled_context_receipts: Arc::clone(&self.reconciled_context_receipts),
        }
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn new(project: Arc<dyn Project>) -> Self {
        Self::new_with_config(project, AnalyzerConfig::default())
    }

    fn from_inner(inner: TreeSitterAnalyzer<GoAdapter>, memo_budget: u64) -> Self {
        Self {
            inner,
            requires_full_summary_reconciliation: std::sync::atomic::AtomicBool::new(true),
            memo_caches: GoMemoCaches::new(memo_budget),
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
        invalidate_nearest_go_module_cache();
        let inner = TreeSitterAnalyzer::new_with_config(project, GoAdapter, config);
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
                invalidate_nearest_go_module_cache();
                TreeSitterAnalyzer::new_with_config_storage_context_and_progress(
                    project,
                    GoAdapter,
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

    pub(crate) fn workspace_path_index(&self) -> Arc<packages::GoWorkspacePathIndex> {
        let value = self.memo_caches.workspace_path_index.read(
            &memo_attribution(self),
            |memo| {
                brokk_bifrost_analysis::analyzer::common::replayable_query_cache_cell(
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
                        let index = packages::GoWorkspacePathIndex::build(
                            self.project(),
                            |file| self.package_clause_of(file),
                            &refused,
                            || {
                                workspace_facts::stable_completion(
                                    self,
                                    completion_scope.captured_read_incompleteness(),
                                )
                            },
                        );
                        let answer = StableDigest::from_array(index.read_answer());
                        (Arc::new(index), answer)
                    },
                )
            },
            |value| AuthorityInputs::Fact {
                language: Language::Go,
                subject: FactSubject::Whole,
                answer: value.1,
            },
        );
        value.0
    }

    pub(crate) fn same_module(&self, left: &ProjectFile, right: &ProjectFile) -> bool {
        self.workspace_path_index().same_module(left, right)
    }

    pub(crate) fn workspace_package_inventory_complete(&self) -> bool {
        self.inner.workspace_package_inventory_complete()
    }

    pub(crate) fn workspace_declaration_identities_authoritative(&self) -> bool {
        self.inner.workspace_declaration_identities_authoritative()
    }

    /// Whether an indexed Go package-scope declaration shadows a predeclared
    /// builtin, returning `None` when the declaration index cannot prove an
    /// answer. The lookup is bounded and hydrates only rows for `name`.
    /// Check whether a same-package declaration shadows a predeclared builtin.
    ///
    /// `None` means the bounded declaration lookup could not prove absence or
    /// presence. `continue_query` lets workspace consumers charge and cancel
    /// candidate visits using their own query budget.
    pub fn predeclared_builtin_shadow_status_limited(
        &self,
        relative_path: &str,
        name: &str,
        limit: usize,
        continue_query: impl FnMut() -> bool,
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
        if index
            .unavailable_import_targets(&file, &package)
            .next()
            .is_some()
        {
            return None;
        }
        let candidates =
            self.inner
                .lookup_declarations_by_identifier_limited(name, limit, continue_query);
        let has_package_declaration = candidates.rows.iter().any(|candidate| {
            if candidate.terminal_name() != name || candidate.package_name() != package {
                return false;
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
            top_level_function || top_level_type || package_variable_or_type
        });
        if has_package_declaration {
            Some(true)
        } else if candidates.complete {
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

    fn workspace_indexes(
        &self,
        subject: FactSubject,
    ) -> Result<Arc<GoWorkspaceIndexes>, GoGraphBuildError> {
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
                memo.get_or_try_build_on_dedicated_pool(|| {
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
                        type_aliases: self,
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
                })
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
    pub fn usage_edge_index(&self) -> Result<Arc<GoEdgeIndex>, GoGraphBuildError> {
        self.workspace_indexes(FactSubject::Whole)
            .map(|indexes| Arc::clone(&indexes.edges))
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

impl TypeAliasProvider for GoAnalyzer {
    fn is_type_alias(&self, code_unit: &CodeUnit) -> bool {
        self.inner.is_type_alias(code_unit)
    }
}

impl GoAnalyzer {
    /// Cache successful hierarchy builds; unavailable source publications are
    /// retried so a transient store failure cannot become a permanent proof.
    fn hierarchy_index(&self, name: &str) -> Result<Arc<GoHierarchyIndex>, GoGraphBuildError> {
        self.workspace_indexes(FactSubject::Named { name: name.into() })
            .map(|indexes| Arc::clone(&indexes.hierarchy))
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
        let edges = self
            .hierarchy_index(&code_unit.fq_name())
            .map(|index| index.direct_ancestors(code_unit))
            .unwrap_or_default();
        brokk_bifrost_core::analyzer::capabilities::HierarchyAnswer::complete(edges)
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
            return native_hierarchy::member_family(self, member, cancellation);
        }
        match self.hierarchy_index(&member.fq_name()) {
            Ok(index) => go_member_family(self, &index, member, cancellation),
            Err(_) => brokk_bifrost_analysis::analyzer::usages::member_family::MemberFamilyAnswer::incomplete(
                go_member_family_capability(member),
                brokk_bifrost_core::analyzer::structural::resolution::MemberFamilyReason::HierarchyTruncated,
            ),
        }
    }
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
    ) -> brokk_bifrost_core::analyzer::query_read_incomplete::LookupOutcome<Vec<CodeUnit>> {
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
        invalidate_nearest_go_module_cache();
    }

    fn invalidate_cached_file_identities_for(&self, changed_files: &BTreeSet<ProjectFile>) {
        invalidate_nearest_go_module_cache();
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
            invalidate_nearest_go_module_cache();
            let (inner, effects) = self
                .inner
                .update_with_listing_report(changed_files, listing);
            let updated = Self {
                inner,
                // A pending full pass (new analyzer, cancelled reconciliation, or
                // a configuration edit not yet reconciled) survives any edit.
                requires_full_summary_reconciliation: std::sync::atomic::AtomicBool::new(
                    self.requires_full_summary_reconciliation
                        .load(std::sync::atomic::Ordering::Acquire)
                        || changed_files.iter().any(|file| {
                            brokk_bifrost_analysis::analyzer::is_language_configuration_input(
                                Language::Go,
                                file,
                            )
                        }),
                ),
                memo_caches: GoMemoCaches::new(self.memo_caches.budget_bytes()),
                active_base_profile: self.active_base_profile.clone(),
                build_selection_error: self.build_selection_error.clone(),
                toolchain_build: self.toolchain_build.clone(),
                reconciled_context_receipts: Arc::clone(&self.reconciled_context_receipts),
            };
            let cancellation = brokk_bifrost_core::cancellation::CancellationToken::new();
            if let Err(error) =
                updated.refresh_retained_source_inventory(changed_files, &cancellation)
            {
                eprintln!("Go source inventory publication unavailable: {error}");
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
        fn extract_call_receiver(&self, reference: &str) -> Option<String>;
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

impl brokk_bifrost_analysis::analyzer::multi_analyzer::LanguageAnalyzer for GoAnalyzer {
    fn analyzer(&self) -> &dyn IAnalyzer {
        self
    }

    fn program_semantics_provider(
        &self,
    ) -> &dyn brokk_bifrost_analysis::analyzer::semantic::ProgramSemanticsProvider {
        self
    }

    fn clone_with_project(
        &self,
        project: Arc<dyn Project>,
    ) -> Box<dyn brokk_bifrost_analysis::analyzer::multi_analyzer::LanguageAnalyzer> {
        Box::new(GoAnalyzer::clone_with_project(self, project))
    }

    fn clone_for_index_warm(
        &self,
        project: Arc<dyn Project>,
    ) -> Box<dyn brokk_bifrost_analysis::analyzer::multi_analyzer::LanguageAnalyzer> {
        Box::new(GoAnalyzer::clone_with_project(self, project))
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

    brokk_bifrost_analysis::delegate_generation_membership_updates!(GoAnalyzer);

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
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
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
            brokk_bifrost_analysis::analyzer::resolution::local_identity::SelectedResolutionMountOrdinal::new(
                producer_import.binder.ordinal().expect("selected binder has a mount"),
            ),
        );
        debug_assert_eq!(
            formal_import.mount,
            brokk_bifrost_analysis::analyzer::resolution::local_identity::SelectedResolutionMountOrdinal::new(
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
                (brokk_bifrost_analysis::analyzer::resolution::CanonicalTypeIdentity::Nominal {
                    digest: left, indirection: 1,
                }, brokk_bifrost_analysis::analyzer::resolution::CanonicalTypeIdentity::Nominal {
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
        use brokk_bifrost_analysis::analyzer::resolution::{
            ResolutionCompletion, ResolutionSlotValue,
        };
        use brokk_bifrost_analysis::analyzer::store::resolution_operation::go_receiver_anchor::GoStaticMembership;
        use brokk_bifrost_core::analyzer::usages::resolution_session::BoundedResolution;

        let declared_result_is_pointer =
            |ty: brokk_bifrost_analysis::analyzer::resolution::ResolutionTypeRef| {
                ty.indirection() > 0
            };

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
                        .is_some_and(|binding| binding.indirection_delta() <= 0)
                        || signature
                            .result_type_parameter()
                            .is_some_and(|binding| binding.indirection_delta() <= 0))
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

        use brokk_bifrost_analysis::analyzer::resolution::local_identity::SelectedSemanticLocator;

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
            )) => adapt_assignment_value_probe(site, language, answer),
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
            .is_some_and(|go| go.same_module(declaration.source(), target_file))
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
            brokk_bifrost_go::packages::go_vendored_module(file, record)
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
        if changed.is_some() {
            // The discovery that does the work is the one whose reads belong in
            // the captured evidence: the repeat that refresh_updated_workspace_context
            // runs finds every domain reconciled and records none of them (#13912).
            let (captured, error) = dependency_packs::capture_go_edit_discovery(
                workspace,
                go.inner.analyzer_config(),
                &limits,
                &cancellation,
            );
            if let Some(error) = error {
                return Err(error);
            }
            if !captured.outcome.cancelled {
                workspace.store_captured_dependency_discovery(
                    brokk_bifrost_analysis::analyzer::DependencyPackEcosystem::Go,
                    captured,
                );
            }
        } else {
            dependency_packs::reconcile_selected_go_domains(
                workspace,
                go.inner.analyzer_config(),
                &limits,
                &cancellation,
                dependency_packs::GoReconciliationTrigger::ExplicitRefresh,
            )?;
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
        let (captured, _error) =
            dependency_packs::capture_go_edit_discovery(workspace, config, limits, cancellation);
        if !captured.outcome.cancelled {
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
                outcome.diagnostics.push(brokk_bifrost_analysis::analyzer::semantic_model::DependencyPackDiagnostic::new(brokk_bifrost_analysis::analyzer::semantic_model::DependencyPackDiagnosticFields {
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
        let cancellation = cancellation.cloned().unwrap_or_default();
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
            != brokk_bifrost_analysis::analyzer::resolution::ResolutionCompletion::Complete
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

    #[allow(clippy::too_many_arguments)]
    fn resolve_definition_dispatch<'a>(
        &self,
        analyzer: &'a dyn brokk_bifrost_analysis::analyzer::i_analyzer::IAnalyzer,
        token: brokk_bifrost_core::analyzer::query_token::QueryToken<'_>,
        context: &mut brokk_bifrost_analysis::analyzer::usages::get_definition::DefinitionBatchContext<'a, '_>,
        request: &brokk_bifrost_analysis::analyzer::usages::get_definition::DefinitionLookupRequest,
        source: &std::sync::Arc<str>,
        tree: &Option<tree_sitter::Tree>,
        site: &brokk_bifrost_core::analyzer::usages::reference_site::ResolvedReferenceSite,
        operation: Option<brokk_bifrost_analysis::navigation::NavigationOperation>,
        cancellation: Option<&brokk_bifrost_core::cancellation::CancellationToken>,
        go_session: Option<
            &brokk_bifrost_core::analyzer::usages::resolution_session::ResolutionSession,
        >,
    ) -> std::ops::ControlFlow<
        brokk_bifrost_analysis::analyzer::usages::get_definition::DefinitionResolution,
        brokk_bifrost_analysis::analyzer::usages::get_definition::DefinitionResolution,
    > {
        crate::analyzer::usages::get_definition::go::resolve_definition_dispatch(
            analyzer,
            token,
            context,
            request,
            source,
            tree,
            site,
            operation,
            cancellation,
            go_session,
            None,
        )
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
        let snapshot = selected_go_model_snapshot(analyzer);
        let go = resolve_analyzer::<GoAnalyzer>(analyzer)?;
        if let Ok(native_points::GoNativePointRequestOpen::Ready(opened)) =
            native_points::GoNativePointRequest::open(
                go,
                analyzer.semantic_model_overlay_read().published(),
                cancellation,
            )
        {
            Some(Box::new(native_points::GoScopedReceiverRequest {
                analyzer,
                snapshot,
                request: opened,
            }))
        } else {
            None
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
            // Vendored module rows carry no source set to produce from, so,
            // like curated evidence, they select only compatible installed or
            // reviewed workspace packs (#9052).
            let (vendored, produced): (Vec<_>, Vec<_>) = dependencies
                .iter()
                .cloned()
                .partition(|dependency| dependency.artifacts.is_empty());
            let mut outcome = brokk_bifrost_analysis::analyzer::semantic_model::dependency::prepare_dependency_semantic_packs_for_release(
                catalog,
                self.adapter(),
                &produced,
                limits,
                cancellation,
                release_selection,
            );
            if outcome.cancelled || vendored.is_empty() {
                return outcome;
            }
            let installed = brokk_bifrost_analysis::analyzer::semantic_model::dependency::prepare_compatible_installed_semantic_packs_for_release(
                catalog,
                &vendored,
                limits,
                cancellation,
                release_selection,
            );
            outcome.installed_packs.extend(installed.installed_packs);
            outcome.evidence.extend(installed.evidence);
            outcome.diagnostics.extend(installed.diagnostics);
            outcome.suppressed_diagnostics += installed.suppressed_diagnostics;
            outcome.complete &= installed.complete;
            outcome.cancelled = installed.cancelled;
            outcome.profile.dependencies_considered += installed.profile.dependencies_considered;
            outcome.profile.installed_packs += installed.profile.installed_packs;
            outcome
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
    }

    /// One Go edit's discovery, captured with the reads it makes (including those
    /// of its domain workers). A store failure is reported in the outcome's
    /// diagnostics and also returned, so the update path can fail on it.
    pub(super) fn capture_go_edit_discovery(
        workspace: &WorkspaceAnalyzer,
        config: &AnalyzerConfig,
        limits: &DependencyPackLimits,
        cancellation: &brokk_bifrost_core::cancellation::CancellationToken,
    ) -> (
        brokk_bifrost_analysis::analyzer::semantic_model::CapturedDependencyDiscovery,
        Option<brokk_bifrost_analysis::analyzer::store::StoreError>,
    ) {
        use brokk_bifrost_analysis::analyzer::semantic_model::dependency::DependencyResolver;
        let mut adjusted_limits = *limits;
        GoDependencyResolver.adjust_limits(config, &mut adjusted_limits);
        let mut failure = None;
        let captured =
            brokk_bifrost_analysis::analyzer::semantic_model::capture_dependency_discovery(
                workspace.analyzer(),
                || {
                    let discovery_project = match workspace.dependency_discovery_project() {
                        Ok(project) => project,
                        Err(_) => {
                            return DependencyDiscoveryOutcome::generation_listing_unavailable(
                                cancellation,
                            );
                        }
                    };
                    let mut outcome = match reconcile_go_dependencies_after_edit(
                        workspace,
                        config,
                        &adjusted_limits,
                        cancellation,
                    ) {
                        Ok(outcome) => outcome,
                        Err(error) => {
                            let mut outcome = DependencyDiscoveryOutcome::complete(Vec::new());
                            outcome.complete = false;
                            outcome.cancelled = cancellation.is_cancelled();
                            outcome.diagnostics.push(brokk_bifrost_analysis::analyzer::semantic_model::DependencyPackDiagnostic::new(brokk_bifrost_analysis::analyzer::semantic_model::DependencyPackDiagnosticFields {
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
        (captured, failure)
    }

    pub(super) fn reconcile_go_dependencies_after_edit(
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
            GoReconciliationTrigger::SourceChange,
        )
    }

    fn record_native_context_refusal(outcome: &mut DependencyDiscoveryOutcome, message: String) {
        outcome.complete = false;
        outcome.diagnostics.push(brokk_bifrost_analysis::analyzer::semantic_model::DependencyPackDiagnostic::new(brokk_bifrost_analysis::analyzer::semantic_model::DependencyPackDiagnosticFields {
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

    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
    )]
    pub(super) fn reconcile_selected_go_domains(
        workspace: &WorkspaceAnalyzer,
        config: &AnalyzerConfig,
        limits: &DependencyPackLimits,
        cancellation: &brokk_bifrost_core::cancellation::CancellationToken,
        trigger: GoReconciliationTrigger,
    ) -> brokk_bifrost_analysis::analyzer::store::Result<DependencyDiscoveryOutcome> {
        use brokk_bifrost_analysis::analyzer::store::go_package_context::GoContextPublicationOutcome;

        use brokk_bifrost_analysis::analyzer::store::go_package_context::GoInputObservationOutcome;

        use brokk_bifrost_analysis::analyzer::store::go_package_context::profile_digest;
        let project = workspace.analyzer().project();
        let Some(store) = workspace.store() else {
            return Ok(
                crate::analyzer::go::dependency_discovery::discover_go_packages(
                    &config.go,
                    project,
                    limits,
                    Some(cancellation),
                )
                .semantic_packs,
            );
        };
        let Some(go) = resolve_analyzer::<crate::analyzer::GoAnalyzer>(workspace.analyzer()) else {
            return Ok(DependencyDiscoveryOutcome::complete(Vec::new()));
        };
        // A scoped operation owns a distinct projection even when its root and
        // numeric generation/revision match the persisted root workspace.
        let snapshots = go.inner.selected_workspace_snapshots();
        let Some(selected) = snapshots.get("go").cloned() else {
            return Ok(DependencyDiscoveryOutcome::complete(Vec::new()));
        };
        if config.go.dependency_discovery.mode == GoDependencyDiscoveryMode::Disabled {
            let discovered = crate::analyzer::go::dependency_discovery::discover_go_packages(
                &config.go,
                project,
                limits,
                Some(cancellation),
            );
            go.record_build_selection(&discovered)?;
            return Ok(discovered.semantic_packs);
        }
        let incarnation = store.capture_workspace_projection_incarnation(&selected)?;
        let (base_environment, overlays, before, prior_heads, domains) = if trigger
            == GoReconciliationTrigger::ExplicitRefresh
        {
            let overlays =
                    brokk_bifrost_analysis::analyzer::store::go_package_context::GoOverlaySnapshot::capture(
                        project,
                    )?;
            let before = Some(store.observe_go_context_inputs_with_overlay(
                &selected,
                project,
                cancellation,
                &overlays,
            )?);
            // Keep only this query's result through discovery: the canonical profile
            // is known after go env, but CAS must use the head before go list ran.
            let prior_heads = {
                let conn = store.read_conn()?;
                let mut query = conn.prepare_cached(
                    brokk_bifrost_analysis::analyzer::store::go_package_context::PRIOR_HEADS_SQL,
                )?;
                query.query_map(rusqlite::params![selected.workspace_id.as_str(),selected.generation.get(),selected.revision,
                        brokk_bifrost_analysis::analyzer::store::go_package_context::derivation_identity()], |row| {
                            Ok((row.get::<_, Vec<u8>>(0)?.try_into().expect("schema checks profile digest width"),
                                brokk_bifrost_analysis::analyzer::store::go_package_context::GoContextIdentity {
                                    revision: selected.revision,
                                    selection_id:row.get(1)?,context_id:row.get(2)?,
                                    publication_digest:row.get::<_, Vec<u8>>(3)?.try_into().expect("schema checks publication digest width"),
                                }))
                        })?.collect::<std::result::Result<Vec<([u8;32],brokk_bifrost_analysis::analyzer::store::go_package_context::GoContextIdentity)>,_>>()?
            };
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
                        return Ok(discovered.semantic_packs);
                    }
                };
            (base_environment, overlays, before, prior_heads, domains)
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
                        return Ok(discovered.semantic_packs);
                    }
                };
            let overlays =
                    brokk_bifrost_analysis::analyzer::store::go_package_context::GoOverlaySnapshot::capture(
                        project,
                    )?;
            let before = Some(store.observe_go_context_inputs_with_overlay(
                &selected,
                project,
                cancellation,
                &overlays,
            )?);
            // Keep only this query's result through discovery: the canonical profile
            // is known after go env, but CAS must use the head before go list ran.
            let prior_heads = {
                let conn = store.read_conn()?;
                let mut query = conn.prepare_cached(
                    brokk_bifrost_analysis::analyzer::store::go_package_context::PRIOR_HEADS_SQL,
                )?;
                query.query_map(rusqlite::params![selected.workspace_id.as_str(),selected.generation.get(),selected.revision,
                        brokk_bifrost_analysis::analyzer::store::go_package_context::derivation_identity()], |row| {
                            Ok((row.get::<_, Vec<u8>>(0)?.try_into().expect("schema checks profile digest width"),
                                brokk_bifrost_analysis::analyzer::store::go_package_context::GoContextIdentity {
                                    revision: selected.revision,
                                    selection_id:row.get(1)?,context_id:row.get(2)?,
                                    publication_digest:row.get::<_, Vec<u8>>(3)?.try_into().expect("schema checks publication digest width"),
                                }))
                        })?.collect::<std::result::Result<Vec<([u8;32],brokk_bifrost_analysis::analyzer::store::go_package_context::GoContextIdentity)>,_>>()?
            };
            let domains = store.go_discovery_domain_inputs(&selected, project.root())?;
            (base_environment, overlays, before, prior_heads, domains)
        };
        let observed_workspace_go_sources = match before.as_ref() {
            Some(
                brokk_bifrost_analysis::analyzer::store::go_package_context::GoInputObservationOutcome::Ready(
                    obs,
                ),
            ) if obs.all_workspace_go_sources_observed => Some(obs),
            _ => None,
        };
        let snapshot = Some(selected.clone());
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
                    record_native_context_refusal(&mut outcome, message);
                }
            }
            if !outcome.cancelled && !cancellation.is_cancelled() {
                go.requires_full_summary_reconciliation
                    .store(false, std::sync::atomic::Ordering::Release);
                brokk_bifrost_analysis::analyzer::dependency_support::declare_external_discovery_reads_complete();
            }
            return Ok(outcome);
        }
        {
            let base =
                brokk_bifrost_analysis::analyzer::store::go_package_context::base_profile_digest(
                    &base_template,
                );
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
        let mut aggregate = DependencyDiscoveryOutcome::complete(Vec::new());
        let mut worker_failures = Vec::new();
        let receipt_cache =
            crate::analyzer::go::dependency_discovery::GoReconciliationReceiptCache::default();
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
            let outcomes = std::thread::scope(|scope| {
                let read_attribution =
                    brokk_bifrost_analysis::analyzer::ReadAttribution::for_request();
                let handles=chunk.iter().zip(&forks).map(|((domain,input_digest),fork)| {
                    let read_attribution = read_attribution.clone();
                    let base_environment=base_environment.clone();
                    let root_key=&root_key;
                    let overlays=&overlays;
                    let receipt_cache = &receipt_cache;
                    scope.spawn(move || -> brokk_bifrost_analysis::analyzer::store::Result<_> {
                        let _read_attribution = read_attribution.install();
                        let _capture = fork.install();
                        use crate::analyzer::go::dependency_discovery::{domain_environment, discover_domain, GoPackageDiscovery};
                        let mut environment=base_environment;
                        environment.gowork=if domain.gowork_path.is_empty(){"off".into()}else{project.root().join(&domain.gowork_path).to_string_lossy().into_owned()};
                        let mut canonical=GoPackageDiscovery {
                            domain:domain.clone(),input_digest:Some(*input_digest),failure:None,packages:Vec::new(),
                            build_configuration:crate::analyzer::go::dependency_discovery::selected_build_configuration(
                                &config.go.dependency_discovery,&environment.goos,&environment.goarch),
                            environment,
                            workspace_patterns:config.go.dependency_discovery.workspace_patterns.clone(),vendor:false,
                        };
                        let profile=profile_digest(&canonical);
                        let changed_membership;
                        if let Some(context)=store.go_context_for_reconciliation(selected,&profile)? {
                            let (digest,complete)=store.go_reconciliation_inputs(selected,&context)?;
                            let root=root_key.as_ref().is_some_and(|key|key.0==domain.directory && key.1==domain.gowork_path);
                            let force=trigger==GoReconciliationTrigger::ExplicitRefresh
                                || (trigger==GoReconciliationTrigger::DependencyActivation && (root || !complete));
                            let mut reuse_unverified = false;
                            if digest.as_slice()==input_digest && !force {
                                if let Some(receipts) = verified_reused_context_receipts(go, context.context_id) {
                                    for receipt in receipts {
                                        brokk_bifrost_analysis::analyzer::dependency_support::report_external_discovery_read(receipt);
                                    }
                                    return Ok((domain.clone(),None,Some((context,profile))));
                                }
                                reuse_unverified = true;
                            }
                            // Equal membership digests prove that transient placement
                            // keeps build constraints (both forms), package name, cgo
                            // and imports. Body-only buffers need no new tool evidence.
                            // File-name membership (_test.go, _linux.go, leading _ or .)
                            // changes only on disk and is outside this overlay trigger.
                            let placement = store.go_overlay_placement(selected, project.root(), Some(&context), domain, overlays)?;
                            changed_membership = placement.changed_membership;
                            if placement.reuse_context && !force && !reuse_unverified
                                && let Some(receipts) = verified_reused_context_receipts(go, context.context_id)
                            {
                                for receipt in receipts {
                                    brokk_bifrost_analysis::analyzer::dependency_support::report_external_discovery_read(receipt);
                                }
                                return Ok((domain.clone(),None,Some((context,profile))));
                            }
                        } else {
                            changed_membership = store.go_overlay_placement(selected, project.root(), None, domain, overlays)?.changed_membership;
                        }
                        // Body-only buffers are overlaid only when some buffer
                        // changed membership. Disk-only discovery needs no replacements:
                        // equal membership digests give the same go list answer.
                        let disk_only = Default::default();
                        let discovery_overlays = if changed_membership { overlays } else { &disk_only };
                        let mut discovered=match domain_environment(&config.go,project,domain,cancellation) {
                            Ok(environment)=>discover_domain(&config.go,project,limits,cancellation,domain,environment,discovery_overlays,Some(receipt_cache),observed_workspace_go_sources),
                            Err(error)=>{
                                canonical.failure=Some(error.clone());
                                let mut semantic_packs=DependencyDiscoveryOutcome::complete(Vec::new());
                                semantic_packs.complete=false;
                                semantic_packs.diagnostics.push(brokk_bifrost_analysis::analyzer::semantic_model::DependencyPackDiagnostic::new(brokk_bifrost_analysis::analyzer::semantic_model::DependencyPackDiagnosticFields {
                                    severity:brokk_bifrost_analysis::analyzer::semantic_model::DependencyPackDiagnosticSeverity::Error,
                                    code:"go.env_failed".into(),dependency_id:None,location:None,message:error,
                                }));
                                crate::analyzer::go::dependency_discovery::GoDiscoveryOutcome {canonical:Some(canonical.clone()),semantic_packs}
                            }
                        };
                        if discovered.canonical.is_none() && !cancellation.is_cancelled() {
                            canonical.failure=Some(discovered.semantic_packs.diagnostics.first().map(|diagnostic|diagnostic.message.clone()).unwrap_or_else(||"Go domain discovery unavailable".into()));
                            discovered.canonical=Some(canonical);
                        }
                        if let Some(canonical)=discovered.canonical.as_mut() {
                            canonical.input_digest=Some(*input_digest);
                            if let Some(error)=discovered.semantic_packs.diagnostics.iter().find(|diagnostic|diagnostic.code=="go.list_failed") {
                                canonical.failure=Some(error.message.clone());
                            }
                        }
                        Ok((domain.clone(),Some(discovered),None))
                    })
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
                        record_native_context_refusal(&mut aggregate, error.to_string());
                        continue;
                    }
                    Err(error) => {
                        worker_failures.push(error.to_string());
                        continue;
                    }
                };
                if let Some((identity, profile)) = reused {
                    if root_key
                        .as_ref()
                        .is_some_and(|key| key.0 == domain.directory && key.1 == domain.gowork_path)
                        && !go.activate_native_context_profile(selected, profile)
                    {
                        brokk_bifrost_analysis::analyzer::dependency_support::refuse_external_discovery_reads();
                        let message = "Reused Go native package context could not be activated at the captured selected snapshot".to_owned();
                        eprintln!("go.native_context_inputs_changed: domain {domain:?}: {message}");
                        record_native_context_refusal(&mut aggregate, message);
                        continue;
                    }
                    match go.reconcile_discovered_unit_summaries(
                        store,
                        selected,
                        incarnation,
                        identity.context_id,
                        profile,
                        Some(identity.context_id),
                        cancellation,
                    ) {
                        Ok(report) if report.failed.is_empty() => {}
                        report => eprintln!(
                            "go.unit_summary_failed: domain {domain:?}, reconciliation {report:?}"
                        ),
                    }
                    continue;
                }
                let mut discovered = discovered.expect("a domain was reused or discovered");
                let Some(canonical) = discovered.canonical.take() else {
                    aggregate.complete &= discovered.semantic_packs.complete;
                    continue;
                };
                let profile = profile_digest(&canonical);
                let mut input_change = None;
                let publication =
                    match (snapshot.clone(), before.clone()) {
                        (Some(snapshot), Some(GoInputObservationOutcome::Ready(before))) => {
                            let expected = prior_heads.iter().cloned().find_map(
                                |(prior_profile, identity)| {
                                    (prior_profile == profile).then_some(identity)
                                },
                            );
                            match store.observe_go_context_inputs_with_overlay(
                                &snapshot,
                                project,
                                cancellation,
                                &overlays,
                            )? {
                                GoInputObservationOutcome::Ready(after) => store
                                    .publish_go_package_context(
                                        snapshot,
                                        project.root().to_path_buf(),
                                        expected,
                                        &before,
                                        &after,
                                        canonical,
                                        cancellation,
                                    )?,
                                GoInputObservationOutcome::InputsChanged(change) => {
                                    input_change = Some(change);
                                    GoContextPublicationOutcome::InputsChanged
                                }
                                GoInputObservationOutcome::Cancelled => {
                                    GoContextPublicationOutcome::Cancelled
                                }
                            }
                        }
                        (_, Some(GoInputObservationOutcome::Cancelled)) => {
                            GoContextPublicationOutcome::Cancelled
                        }
                        (_, Some(GoInputObservationOutcome::InputsChanged(change))) => {
                            input_change = Some(change);
                            GoContextPublicationOutcome::InputsChanged
                        }
                        _ => GoContextPublicationOutcome::InputsChanged,
                    };
                let publication = match publication {
                    GoContextPublicationOutcome::Published(identity) => {
                        let activated = !root_key.as_ref().is_some_and(|key| {
                            key.0 == domain.directory && key.1 == domain.gowork_path
                        }) || go.activate_native_context_profile(selected, profile);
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
                        // The head is the membership authority the unit summaries are
                        // derived from, so they are reconciled after it and never before.
                        // The summaries are optional (readers fall back), so a store error
                        // here is a diagnostic, not a failure of the activation whose head
                        // was already published.
                        let timing =
                            brokk_bifrost_core::profiling::scope("go.unit_summaries.reconcile");
                        let previous = prior_heads
                            .iter()
                            .find(|(old_profile, _)| *old_profile == profile)
                            .map(|(_, old)| old.context_id);
                        let reconciliation = go.reconcile_discovered_unit_summaries(
                            store,
                            selected,
                            incarnation,
                            identity.context_id,
                            profile,
                            previous,
                            cancellation,
                        );
                        drop(timing);
                        brokk_bifrost_core::profiling::note_with(|| {
                            format!("go.unit_summaries reconciled={reconciliation:?}")
                        });
                        let failure = match &reconciliation {
                            Ok(reconciliation) if reconciliation.failed.is_empty() => None,
                            Ok(reconciliation) => Some(format!(
                                "Go unit summaries were not published for {:?}",
                                reconciliation.failed
                            )),
                            Err(error) => {
                                Some(format!("Go unit summaries were not reconciled: {error}"))
                            }
                        };
                        if let Some(message) = failure {
                            discovered.semantic_packs.diagnostics.push(brokk_bifrost_analysis::analyzer::semantic_model::DependencyPackDiagnostic::new(brokk_bifrost_analysis::analyzer::semantic_model::DependencyPackDiagnosticFields {
                        severity: brokk_bifrost_analysis::analyzer::semantic_model::DependencyPackDiagnosticSeverity::Warning,
                        code: "go.unit_summary_failed".into(), dependency_id: None, location: None,
                        message,
                    }));
                        }
                    }
                    GoContextPublicationOutcome::Cancelled => {
                        brokk_bifrost_analysis::analyzer::dependency_support::refuse_external_discovery_reads();
                        discovered.semantic_packs.cancelled = true;
                        discovered.semantic_packs.complete = false;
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
                        record_native_context_refusal(&mut discovered.semantic_packs, message);
                    }
                }
                if root_key
                    .as_ref()
                    .is_some_and(|key| key.0 == domain.directory && key.1 == domain.gowork_path)
                {
                    aggregate = discovered.semantic_packs;
                }
            }
        }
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
            return Err(brokk_bifrost_analysis::analyzer::store::StoreError::new(
                format!("Go domain workers failed: {worker_failures:?}"),
            ));
        }
        if !aggregate.cancelled && !cancellation.is_cancelled() {
            go.requires_full_summary_reconciliation
                .store(false, std::sync::atomic::Ordering::Release);
            brokk_bifrost_analysis::analyzer::dependency_support::declare_external_discovery_reads_complete();
        }
        Ok(aggregate)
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

    fn status(analyzer: &GoAnalyzer, path: &str, name: &str) -> Option<bool> {
        analyzer.predeclared_builtin_shadow_status_limited(path, name, 64, || true)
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
        GoAnalyzer::from_project(TestProject::new(root, Language::Go))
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
        let analyzer = GoAnalyzer::new(project.project_dyn());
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
    fn graph_index_reports_a_missing_canonical_package_clause() {
        let project = InlineTestProject::with_language(Language::Go)
            .file("go.mod", "module example.com/app\n\ngo 1.24\n")
            .file("broken.go", "// no package clause\nfunc Broken() {}\n")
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
            type_aliases: &analyzer,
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
        let analyzer = GoAnalyzer::new(project.project_dyn());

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
        let analyzer = GoAnalyzer::new(project.project_dyn());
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
            lookup.boundaries.push(CallDispatchBoundaryKind::External {
                from_import_boundary: false,
                callee_text: selected
                    .outcome
                    .reference
                    .map(|site| site.text.into_boxed_str()),
                normalized_static_owner: None,
                external_callee_identity: selected.identity,
            });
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
