//! Bounded typed-fact reads for one exact selected resolution inventory.
//!
//! The source borrows the retained connection and TEMP mount inventory opened
//! by `resolution_selection`. Every keyed request is translated back to exact
//! selected storage coordinates through the operation-local `MountRebaser`;
//! shared semantics are expanded only across the selected mounts. SQL remains
//! selected-first and keyset-paged, and parent rows are emitted only after all
//! ordered children and completion reasons have been decoded.

mod conditional_seeds;
pub(super) use conditional_seeds::ResolvedReceiverProofQuestion;
pub(super) mod external_owners;
pub(super) mod go_members;
mod go_model;
pub(in crate::analyzer::store) use go_model::GoPackageDeclaration;
pub(super) mod java_access;
pub(super) mod java_inheritance;
#[cfg(test)]
mod m2a_corrupt_tests;
mod model_declarations;
pub(super) mod rust_members;
mod source_access;

use std::collections::{BTreeSet, HashMap};

/// Shared placement proof for ordinary and staged lexical scope readers.
/// The chain is ordered from the reference outward; absent or ambiguous scopes
/// never establish a proof.
pub(super) fn generated_item_scope_proof<T: Eq + Copy>(chain: &[T], binders: &[T], gap: T) -> bool {
    let [binder] = binders else { return false };
    let mut gap_positions = chain
        .iter()
        .enumerate()
        .filter_map(|(i, scope)| (*scope == gap).then_some(i));
    let Some(gap_position) = gap_positions.next() else {
        return false;
    };
    if gap_positions.next().is_some() {
        return false;
    }
    let mut binder_positions = chain
        .iter()
        .enumerate()
        .filter_map(|(i, scope)| (scope == binder).then_some(i));
    let Some(binder_position) = binder_positions.next() else {
        return false;
    };
    binder_positions.next().is_none() && binder_position <= gap_position
}

use std::rc::Rc;

use brokk_bifrost_core::analyzer::usages::resolution_session::ResolutionSession;
use rusqlite::types::Value;

use rusqlite::Connection;
use rusqlite::OptionalExtension;
use rusqlite::Row;
use rusqlite::params_from_iter;

use crate::CancellationToken;
use crate::analyzer::resolution::fact_source::TypedFactInventoryEvidence;

use crate::analyzer::Language;

use brokk_bifrost_core::analyzer::structural::resolution::DeclaredVisibility;

use crate::analyzer::resolution::BindingFragmentId;
use crate::analyzer::resolution::BindingNodeId;
use crate::analyzer::resolution::DeferredMemberOwnerLookupName;
use crate::analyzer::resolution::LoweredBindingProjection;
use crate::analyzer::resolution::LoweredCallApplicabilityObligation;
use crate::analyzer::resolution::LoweredCallableSignatureProperty;
use crate::analyzer::resolution::LoweredConstructionRequirementProperty;
use crate::analyzer::resolution::LoweredDeclarationTypeProperty;
use crate::analyzer::resolution::LoweredDeclarationVisibilityProperty;
use crate::analyzer::resolution::LoweredDeclaredTypeArgument;
use crate::analyzer::resolution::LoweredDeferredMemberOwner;
use crate::analyzer::resolution::LoweredDefinitionPropertyGap;
use crate::analyzer::resolution::LoweredGenericFormal;
use crate::analyzer::resolution::LoweredGenericFormalDefault;
use crate::analyzer::resolution::LoweredGenericTypeAliasParameter;
use crate::analyzer::resolution::LoweredIntrinsicSeed;
use crate::analyzer::resolution::LoweredIntrinsicTypeDescriptor;
use crate::analyzer::resolution::LoweredMemberOwnerProperty;
use crate::analyzer::resolution::LoweredMemberScopeProperty;
use crate::analyzer::resolution::LoweredRustDeclarationAuthority;
use crate::analyzer::resolution::LoweredRustReferenceContext;
use crate::analyzer::resolution::LoweredSupertypeProperty;
use crate::analyzer::resolution::LoweredTypeArgument;
use crate::analyzer::resolution::LoweredTypeComponent;
use crate::analyzer::resolution::LoweredTypeTransfer;
use crate::analyzer::resolution::LoweredTypedFrontier;
use crate::analyzer::resolution::LoweredUnderlyingType;
use crate::analyzer::resolution::MAX_TYPED_FACT_ROWS_PER_PAGE;
use crate::analyzer::resolution::NamedArgumentLabel;
use crate::analyzer::resolution::NamedArgumentLabelRead;
use crate::analyzer::resolution::PolledCompletionAccumulator;
use crate::analyzer::resolution::QualifiedRouteSlotLookup;
use crate::analyzer::resolution::ResolutionCompletion;
use crate::analyzer::resolution::ResolutionIncompleteReason;
use crate::analyzer::resolution::RustImplementedTraits;
use crate::analyzer::resolution::SelectedGapReasonProvenance;
use crate::analyzer::resolution::SelectedNodeProvenance;
use crate::analyzer::resolution::SelectedQualifiedRoute;
use crate::analyzer::resolution::SelectedResolutionMountOrdinal;
use crate::analyzer::resolution::SelectedSemanticProvenance;
use crate::analyzer::resolution::SelectedTypeFrontierCompletion;
use crate::analyzer::resolution::SelectedTypedFactSource;
use crate::analyzer::resolution::SelectedTypedRow;
use crate::analyzer::resolution::SemanticId;
use crate::analyzer::resolution::SharedNameInterner;
use crate::analyzer::resolution::TypedFactPageVisitor;
use crate::analyzer::resolution::TypedFactReadOutcome;
use crate::analyzer::resolution::TypedFactRequest;
use crate::analyzer::resolution::language_identity_domain;
use crate::analyzer::resolution::language_type_qualifiers_search_companion_members;
use crate::analyzer::resolution::{CompanionTypeRelation, JvmAliasProperty};
use crate::analyzer::resolution::{LoweredBinaryOperation, LoweredTypeProduction};

use super::resolution::TypedFactRelation;
use super::resolution::json_array;
use super::resolution::json_pair_array;
use super::resolution::mount_ordinal;
use super::resolution::nonnegative_i64;
use super::resolution::read_resolution_statement;
use super::resolution::require_selected_mount_record;

use super::resolution_authority::SelectedResolutionAuthority;

use super::resolution_prepare::rust_authority;

use super::resolution_prepare::typed_rows;
use super::resolution_prepare::typed_rows::TypedRowContext;

use super::resolution_selection::SelectedResolutionMountInventory;
use super::resolution_selection::SelectedResolutionMountRecord;
use super::resolution_selection::SelectedResolutionReadStamp;

use super::Result as StoreResult;
use super::StoreError;

pub use brokk_bifrost_resolution::operation::jvm::JvmHierarchyCandidateRows;

/// Indexed impl Target read shared by execution and planner pins.
pub(in crate::analyzer::store) const RUST_RECEIVER_IMPL_TARGETS_SQL: &str = "SELECT DISTINCT target_mount.mount_ordinal, target.semantic_key
FROM temp.selected_resolution_mounts AS owner_mount
CROSS JOIN resolution_rust_declaration_authorities AS owner
 ON owner.blob_id=owner_mount.blob_id AND owner.semantic_key=?2
CROSS JOIN temp.selected_rust_unit_members AS owner_member
 ON owner_member.blob_id=owner.blob_id
AND owner_member.rel_path=owner_mount.persisted_relative_path
 AND owner_member.workspace_id=owner_mount.workspace_id
 AND owner_member.generation=owner_mount.generation AND owner_member.revision=owner_mount.revision
CROSS JOIN selected_rust_unit_summaries AS owner_unit
 ON owner_unit.summary_id=owner_member.summary_id
CROSS JOIN rust_resolution_unit_summary_exports_surface AS export
 INDEXED BY rust_resolution_unit_summary_exports_surface_declaration
 ON export.summary_id=owner_unit.summary_id
AND export.declaration_member_ordinal=owner_member.member_ordinal
AND export.declaration_site_surface_ordinal=(SELECT surface_ordinal FROM temp.surface_dense WHERE blob_id=owner.blob_id AND id_space=0 AND dense_id=owner.source_site)
AND export.namespace='type' AND export.origin='declaration'
CROSS JOIN rust_resolution_unit_summary_trait_endpoints_surface AS subject
 INDEXED BY rust_resolution_unit_summary_trait_endpoints_surface_target
 ON subject.target_unit_key=owner_unit.unit_key
AND subject.target_module_path=export.module_path
AND subject.target_identity_id=export.identity_id
AND subject.endpoint_role='subject' AND subject.endpoint_state='resolved'
CROSS JOIN selected_rust_unit_summaries AS impl_unit
 ON impl_unit.summary_id=subject.summary_id
CROSS JOIN rust_resolution_unit_summary_trait_endpoints_surface AS trait
 ON trait.summary_id=subject.summary_id AND trait.member_ordinal=subject.member_ordinal
AND trait.owner_module_path=subject.owner_module_path
AND trait.relation_surface_ordinal=subject.relation_surface_ordinal AND trait.endpoint_role='trait'
CROSS JOIN temp.selected_rust_unit_members AS impl_member
 ON impl_member.summary_id=subject.summary_id AND impl_member.member_ordinal=subject.member_ordinal
CROSS JOIN temp.selected_resolution_mounts AS target_mount
 ON target_mount.blob_id=impl_member.blob_id
AND target_mount.persisted_relative_path=impl_member.rel_path
AND target_mount.storage_language='rust'
-- Rust-only derived-from blob until #11183 M3 converts Rust child rows
CROSS JOIN source_rust_item_body_children AS child
 ON child.blob_id=impl_member.blob_id AND child.owner_declaration_id=(SELECT dense_id FROM temp.surface_dense WHERE blob_id=impl_member.blob_id AND id_space=2 AND surface_ordinal=subject.impl_declaration_surface_ordinal)
CROSS JOIN resolution_rust_declaration_authorities AS target
 ON target.blob_id=child.blob_id AND target.declaration=child.declaration_id
CROSS JOIN resolution_deferred_member_owners AS member
 ON member.blob_id=target.blob_id AND member.definition=target.semantic_key
CROSS JOIN resolution_identities AS lookup ON lookup.id=member.lookup AND lookup.spelling='Target'
WHERE owner_mount.mount_ordinal=?1 AND child.syntax_kind='type_item' AND trait.endpoint_state='unresolved'";

pub(in crate::analyzer::store) const INVOCATION_ROLES_FOR_REFERENCES_SQL: &str = "SELECT role.site, role.role FROM json_each(?2) request \
     CROSS JOIN main.resolution_semantic_sites site ON site.blob_id=?1 \
         AND site.semantic_role='reference' AND site.semantic_key=request.value \
     CROSS JOIN main.resolution_invocation_roles role ON role.blob_id=site.blob_id \
         AND role.site=site.source_site";

// JSON request arrays have no corpus statistics. CROSS JOIN keeps the small
// request outermost even when SQLite estimates the corpus as cheaper (#5658).
pub(super) const GENERIC_PARAMETER_DECLARATIONS_SQL: &str = r#"
    SELECT json_extract(request.value, '$[0]'), json_extract(request.value, '$[1]')
    FROM json_each(?1) AS request
    CROSS JOIN temp.selected_resolution_mounts AS mount ON mount.mount_ordinal=json_extract(request.value, '$[0]')
    CROSS JOIN main.resolution_fragment_interiors AS interior
      ON interior.blob_id=mount.blob_id AND interior.lang=mount.storage_language
     AND interior.semantic_language=mount.semantic_language
     AND interior.producer_epoch=mount.producer_epoch AND interior.interior_digest=mount.interior_digest
     AND interior.publication_state='complete'
    CROSS JOIN main.resolution_semantic_sites AS semantic
      ON semantic.blob_id=interior.blob_id AND semantic.semantic_role='definition'
     AND semantic.semantic_key=json_extract(request.value, '$[1]') AND semantic.namespace='type'
    CROSS JOIN main.source_native_declaration_bridges AS bridge
      ON bridge.blob_id=semantic.blob_id AND bridge.source_site=semantic.source_site
    CROSS JOIN main.source_declarations AS declaration
      ON declaration.blob_id=bridge.blob_id AND declaration.declaration_id=bridge.declaration_id
    WHERE declaration.lexical_kind='parameter'
"#;

// Enumerate the selected scope before probing any corpus publication.
pub(super) const QUALIFIED_ROUTE_MOUNTS_SQL: &str = r#"SELECT m.mount_ordinal
               FROM temp.selected_resolution_scope_mounts AS scope
               CROSS JOIN temp.selected_resolution_mounts AS m
 ON m.mount_ordinal = scope.mount_ordinal
               CROSS JOIN main.resolution_fragment_interiors AS interior
 ON interior.blob_id = m.blob_id
AND interior.lang = m.storage_language
AND interior.semantic_language = m.semantic_language
AND interior.producer_epoch = m.producer_epoch
AND interior.interior_digest = m.interior_digest
AND interior.publication_state = 'complete'
               WHERE EXISTS (
 SELECT 1 FROM main.resolution_typed_fact_lookups AS route
 WHERE route.blob_id = m.blob_id AND route.relation = ?1
               )
               ORDER BY m.mount_ordinal"#;

/// The one tier 1 family every typed read's membership comes from: which
/// blobs hold a fact of a named relation under an interned identity.
///
/// There is no name-mention default and no name-mention relation. Asking which
/// blobs *spell* a name returns most of the workspace for an ordinary member
/// name and is the wrong question for a typed read; the relation this family
/// is keyed on is the right one, and a read that has no relation has no
/// membership.
const TYPED_FACT_LOOKUP_FAMILY: &str = "resolution_typed_fact_lookups";

const PAGE_ROWS: usize = MAX_TYPED_FACT_ROWS_PER_PAGE;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum ExternalProviderFamily {
    Jvm,
    Other(Language),
    Unknown,
}

impl ExternalProviderFamily {
    pub(super) fn from_language(language: Language) -> Self {
        match language {
            Language::Java | Language::Kotlin | Language::Scala => Self::Jvm,
            _ => Self::Other(language),
        }
    }
}

// An ID shared by different families has no safe inventory adapter.
pub(super) fn insert_external_provider_family(
    families: &mut HashMap<String, Option<ExternalProviderFamily>>,
    provider: String,
    family: ExternalProviderFamily,
) {
    families
        .entry(provider)
        .and_modify(|old| {
            if *old != Some(family) {
                *old = None;
            }
        })
        .or_insert(Some(family));
}

#[cfg(test)]
#[test]
fn conflicting_external_provider_families_refuse_inventory() {
    let mut families = HashMap::new();
    insert_external_provider_family(
        &mut families,
        "shared".to_owned(),
        ExternalProviderFamily::Jvm,
    );
    insert_external_provider_family(
        &mut families,
        "shared".to_owned(),
        ExternalProviderFamily::Other(Language::Python),
    );
    assert_eq!(families.get("shared"), Some(&None));
}

#[doc(hidden)]
pub const FRONTIER_SOURCE_READY_SQL: &str =
    "SELECT 1 FROM main.source_fact_readiness WHERE blob_id=?1 AND available=1";

pub(super) trait GoDefinitionContextBinder {
    fn world_package_members(
        &self,
        package_id: i64,
        cancellation: &CancellationToken,
    ) -> Option<Vec<SemanticId>>;
    fn active_package(&self) -> Option<(i64, Option<&'static str>)>;
    fn active_world(
        &self,
    ) -> Option<(
        i64,
        crate::analyzer::resolution::go_external_authority::GoBuildWorld,
    )>;
    fn selected_placement(
        &self,
        ordinal: SelectedResolutionMountOrdinal,
        cancellation: &CancellationToken,
    ) -> std::result::Result<
        Option<crate::analyzer::resolution::go_external_authority::GoWorldPlacement>,
        super::resolution_operation::go_world::GoReadError,
    >;
    fn declaring_package(
        &self,
        ordinal: SelectedResolutionMountOrdinal,
        cancellation: &CancellationToken,
    ) -> std::result::Result<
        crate::analyzer::resolution::go_external_authority::GoDeclaringPackage,
        super::resolution_operation::go_world::GoReadError,
    >;
    fn production_placement(
        &self,
        context_id: i64,
        ordinal: SelectedResolutionMountOrdinal,
        cancellation: &CancellationToken,
    ) -> std::result::Result<
        (
            crate::analyzer::resolution::go_external_authority::GoDeclaringPackage,
            Option<crate::analyzer::resolution::go_external_authority::GoWorldPlacement>,
        ),
        super::resolution_operation::go_world::GoReadError,
    >;

    fn bind_context(
        &self,
        ordinal: SelectedResolutionMountOrdinal,
        path: &str,
        candidates: &[SemanticId],
        cancellation: &CancellationToken,
    ) -> std::result::Result<
        Option<super::GoContextIdentity>,
        super::resolution_operation::go_world::GoReadError,
    >;
}

/// Borrowed operation authority for implicit inputs. The memo checks the
/// authority on every read, including hits, before returning derived inputs.
#[doc(hidden)]
pub trait SelectedImplicitInputProvider {
    fn environment(&self) -> i64;
    fn declared_version(&self) -> Option<(u16, u16)>;
    fn validate_current_use(
        &self,
        language: Language,
        cancellation: &CancellationToken,
    ) -> StoreResult<()>;

    fn workspace_module_may_shadow(
        &self,
        _name: &str,
        _cancellation: &CancellationToken,
    ) -> StoreResult<bool> {
        Ok(true)
    }

    fn implicit_generic_factory_preserved(
        &self,
        _factory: Option<SemanticId>,
        _cancellation: &CancellationToken,
    ) -> StoreResult<bool> {
        Ok(false)
    }

    fn read_inputs(
        &self,
        language: Language,
        owner: SemanticId,
        cancellation: &CancellationToken,
    ) -> StoreResult<Option<crate::analyzer::resolution::ImplicitBaseInputs>>;
}

/// Operation-local typed reader over one retained selected inventory.
#[doc(hidden)]
pub struct SelectedResolutionTypedSource<'selection, 'store> {
    base_authority: Option<[u8; 32]>,
    selection: &'selection SelectedResolutionMountInventory<'store>,
    source_project_root: Option<&'selection std::path::Path>,
    binding_cache: Option<&'selection super::cache_budget::StoreCacheBudget>,
    base_guard_bindings: std::cell::RefCell<
        HashMap<
            i64,
            brokk_bifrost_core::retention_budget::BudgetedValue<
                super::python_binding_rows::PythonBindingRows,
            >,
        >,
    >,
    // Selected mutation inputs, bounded by the held operation's work callback.
    base_guard_mutations: std::cell::RefCell<HashMap<Vec<String>, Option<Vec<SemanticId>>>>,
    implicit_environment: Option<i64>,
    implicit_language_version: Option<(u16, u16)>,
    // Memo authority: keyed by class owner only. Lifetime is this typed source,
    // which with_python_forward_inputs builds once per invocation; the source
    // fixes selection, environment, version, context identities, external
    // models and providers, and model authority (each builder asserts the memo
    // is empty). Authority is the implicit-base-inputs read through this
    // selection. Never persisted; None results and results carrying an
    // execution stop are not retained. Do not move this onto
    // ReadySelectedResolution.
    implicit_inputs: ImplicitInputsMemo,
    implicit_input_provider: Option<&'selection dyn SelectedImplicitInputProvider>,
    authority: Rc<SelectedResolutionAuthority<'selection>>,
    context_identities: crate::analyzer::resolution::SelectedContextIdentities,
    external_providers: Vec<String>,
    external_inventory_generation: Option<super::jvm_external_publication::PublicationClock>,
    external_inventory_refusal: Option<crate::analyzer::semantic_model::FamilyOpen>,
    external_signature_memo_proof:
        std::cell::Cell<Option<super::jvm_external_publication::JvmInventoryMemoProof>>,
    external_provider_families: HashMap<String, ExternalProviderFamily>,
    model_authority: Option<
        std::sync::Arc<dyn super::resolution_operation::SelectedModelAuthority + Send + Sync>,
    >,
    external_models:
        Option<std::sync::Arc<crate::analyzer::semantic_model::ResolvedActiveSemanticModels>>,
    receiver_proof_services: Option<super::resolution_operation::ReceiverProofBridge<'selection>>,
    nominal_kind_provider: Option<&'selection dyn SelectedNominalKindProvider>,
    go_context_binder: Option<&'selection dyn GoDefinitionContextBinder>,
    type_heads: Option<&'selection dyn super::language_support::SelectedTypeHeadSource>,
    binary_operation_type_provider:
        Option<&'selection dyn super::language_support::BinaryOperationTypeProvider>,
    go_owner_proofs: std::cell::RefCell<go_members::OwnerProofMemo>,
    external_signatures: std::cell::RefCell<external_owners::ExternalSignatureMemo>,
    // Dropped with this operation. Completed scalar owner-index reads are cached
    // under a bounded admission cap; cancellation produces no cached value.
    intrinsic_owner_indexed:
        std::cell::RefCell<super::selected_read_memo::ExactReadMemo<(String, String), bool>>,
    // One classifier per opted-in storage language, not per mount or definition.
    namespace_classifiers: Vec<(
        String,
        Box<dyn super::language_support::NamespaceDefinitionClassifier>,
    )>,
    selected_read: Option<super::selected_read::SelectedRead<'selection>>,
}

#[derive(Default)]
struct ImplicitInputsMemo(
    std::cell::RefCell<
        std::collections::HashMap<SemanticId, crate::analyzer::resolution::ImplicitBaseInputs>,
    >,
);

impl ImplicitInputsMemo {
    fn read(
        &self,
        owner: SemanticId,
        cancellation: &CancellationToken,
        cold: impl FnOnce() -> StoreResult<Option<crate::analyzer::resolution::ImplicitBaseInputs>>,
    ) -> StoreResult<Option<crate::analyzer::resolution::ImplicitBaseInputs>> {
        if cancellation.is_cancelled() {
            return Ok(None);
        }
        if let Some(inputs) = self.0.borrow().get(&owner) {
            return Ok(Some(inputs.clone()));
        }
        let result = cold()?;
        if let Some(inputs) = &result {
            let stopped = match &inputs.completion {
                crate::analyzer::resolution::ResolutionCompletion::Complete => false,
                crate::analyzer::resolution::ResolutionCompletion::Incomplete(reasons) => {
                    reasons.iter().any(|reason| reason.is_execution_stop())
                }
            };
            if !stopped && !cancellation.is_cancelled() {
                self.0.borrow_mut().insert(owner, inputs.clone());
            }
        }
        Ok(result)
    }
}

#[cfg(test)]
mod implicit_inputs_memo_tests {
    use super::*;
    use crate::analyzer::resolution::{
        ClassCreationKind, ImplicitBaseAuthority, ImplicitBaseInputs, ResolutionCompletion,
        ResolutionIncompleteReason,
    };
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#9575: implicit input memo hits bypassed selected mutation authority"
    )]
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
    )]
    fn implicit_input_hits_validate_the_selected_provider() {
        use crate::analyzer::store::AnalyzerStore;
        use crate::analyzer::store::resolution_selection::{
            SelectedResolutionLanguage, SelectedResolutionMountInventoryOutcome,
            tests::qualifier_completion_gap_fixture_in_language,
        };
        use std::cell::Cell;

        struct Provider {
            reads: Cell<usize>,
            validations: Cell<usize>,
            stale: Cell<bool>,
        }
        impl SelectedImplicitInputProvider for Provider {
            fn environment(&self) -> i64 {
                9575
            }
            fn declared_version(&self) -> Option<(u16, u16)> {
                None
            }
            fn validate_current_use(
                &self,
                _: Language,
                cancellation: &CancellationToken,
            ) -> StoreResult<()> {
                self.validations.set(self.validations.get() + 1);
                if cancellation.is_cancelled() {
                    return Err(StoreError::cancelled("cancelled implicit provider"));
                }
                if self.stale.get() {
                    return Err(StoreError::stale_resolution("changed implicit provider"));
                }
                Ok(())
            }
            fn read_inputs(
                &self,
                _: Language,
                owner: SemanticId,
                _: &CancellationToken,
            ) -> StoreResult<Option<ImplicitBaseInputs>> {
                self.reads.set(self.reads.get() + 1);
                Ok(Some(ImplicitBaseInputs {
                    base_preservation: None,
                    written_inventory_complete: true,
                    written_base_count: 0,
                    creation: ClassCreationKind::Ordinary,
                    root_object: None,
                    authority: ImplicitBaseAuthority::Intrinsic { descriptor: owner },
                    completion: ResolutionCompletion::Complete,
                    decorators: ResolutionCompletion::Complete,
                }))
            }
        }
        let (store, workspace, snapshots) = qualifier_completion_gap_fixture_in_language(
            AnalyzerStore::open_ephemeral().unwrap(),
            Language::Python,
        );
        let cancellation = CancellationToken::new();
        let languages = [SelectedResolutionLanguage::new("python", Language::Python)];
        let SelectedResolutionMountInventoryOutcome::Ready(selection) = store
            .open_selected_resolution_mount_inventory(
                &workspace,
                &snapshots,
                &languages,
                &[],
                &cancellation,
            )
            .unwrap()
        else {
            panic!("published Python fixture must select");
        };
        let ordinal = selection.connection().query_row("SELECT mount_ordinal FROM temp.selected_resolution_mounts WHERE storage_language='python'", [], |row| row.get::<_,u32>(0)).unwrap();
        let mount = super::super::resolution_operation::SelectedMountTable::new(&selection)
            .mount_by_ordinal(SelectedResolutionMountOrdinal::new(ordinal))
            .unwrap();
        let owner = crate::analyzer::resolution::mounted_site_semantic(
            mount.fragment(),
            brokk_bifrost_core::analyzer::resolution_facts::ResolutionSiteId::new(0),
        );
        let provider = Provider {
            reads: Cell::new(0),
            validations: Cell::new(0),
            stale: Cell::new(false),
        };
        let typed = SelectedResolutionTypedSource::new_on_demand(&selection)
            .with_implicit_environment(9575, None)
            .with_implicit_input_provider(&provider);
        let first = typed.implicit_base_inputs(owner, &cancellation).unwrap();
        assert!(
            first.is_some(),
            "selected owner must reach the actual implicit memo"
        );
        let validated = provider.validations.get();
        assert_eq!(
            typed.implicit_base_inputs(owner, &cancellation).unwrap(),
            first
        );
        assert_eq!(provider.reads.get(), 1, "warm path must use the memo");
        assert!(
            provider.validations.get() > validated,
            "warm path must still validate authority"
        );
        provider.stale.set(true);
        assert!(
            typed
                .implicit_base_inputs(owner, &cancellation)
                .unwrap_err()
                .is_stale_resolution()
        );
        assert_eq!(provider.reads.get(), 1);
        let missing = SelectedResolutionTypedSource::new_on_demand(&selection)
            .with_implicit_environment(9575, None);
        assert!(missing.implicit_base_inputs(owner, &cancellation).is_err());
    }

    #[test]
    fn one_hook_read_per_owner_replays_content_and_retries_stops() {
        let memo = ImplicitInputsMemo::default();
        let cancellation = CancellationToken::new();
        let reads = AtomicUsize::new(0);
        let owners = [
            SemanticId::for_test("implicit-a"),
            SemanticId::for_test("implicit-b"),
            SemanticId::for_test("implicit-c"),
        ];
        for (index, owner) in owners.into_iter().enumerate() {
            let decorators = if index == 1 {
                ResolutionCompletion::incomplete([ResolutionIncompleteReason::UnsupportedSemantic(
                    SemanticId::for_test("python_class_decorator_unproven"),
                )])
            } else {
                ResolutionCompletion::Complete
            };
            let expected = ImplicitBaseInputs {
                base_preservation: None,
                written_inventory_complete: true,
                written_base_count: 0,
                creation: ClassCreationKind::Ordinary,
                root_object: None,
                authority: ImplicitBaseAuthority::Intrinsic { descriptor: owner },
                completion: ResolutionCompletion::Complete,
                decorators,
            };
            let cold = memo
                .read(owner, &cancellation, || {
                    reads.fetch_add(1, Ordering::Relaxed);
                    Ok(Some(expected.clone()))
                })
                .unwrap();
            let warm = memo
                .read(owner, &cancellation, || {
                    panic!("memo hit must not call the hook")
                })
                .unwrap();
            assert_eq!(cold, warm);
            assert_eq!(warm, Some(expected));
        }
        assert_eq!(reads.load(Ordering::Relaxed), 3);

        let stopped_owner = SemanticId::for_test("implicit-stopped");
        let stopped = ImplicitBaseInputs {
            base_preservation: None,
            written_inventory_complete: false,
            written_base_count: 0,
            creation: ClassCreationKind::Unknown,
            root_object: None,
            authority: ImplicitBaseAuthority::Intrinsic {
                descriptor: stopped_owner,
            },
            completion: ResolutionCompletion::incomplete([
                ResolutionIncompleteReason::TimeBudgetExceeded(stopped_owner),
            ]),
            decorators: ResolutionCompletion::Complete,
        };
        memo.read(stopped_owner, &cancellation, || {
            reads.fetch_add(1, Ordering::Relaxed);
            Ok(Some(stopped.clone()))
        })
        .unwrap();
        memo.read(stopped_owner, &cancellation, || {
            reads.fetch_add(1, Ordering::Relaxed);
            Ok(Some(stopped))
        })
        .unwrap();
        assert_eq!(reads.load(Ordering::Relaxed), 5);

        let missing_owner = SemanticId::for_test("implicit-stopped-none");
        for _ in 0..2 {
            assert_eq!(
                memo.read(missing_owner, &cancellation, || {
                    reads.fetch_add(1, Ordering::Relaxed);
                    Ok(None)
                })
                .unwrap(),
                None
            );
        }
        assert_eq!(reads.load(Ordering::Relaxed), 7);
        cancellation.cancel();
        assert_eq!(
            memo.read(owners[0], &cancellation, || panic!(
                "cancelled hit must not read"
            ))
            .unwrap(),
            None
        );
    }
}

/// A name-index nomination. The owning site is intentionally absent: the
/// selected Go facts in this blob must confirm it before an answer is made.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GoLookupCandidate {
    pub blob_id: i64,
    pub mount: SelectedResolutionMountOrdinal,
    pub identity_id: i64,
}

impl TypedRowEvidence for GoLookupCandidate {}

/// One name's negative-read key. The selection fingerprint covers every
/// selected mount's content, so adding, removing or changing a blob rotates it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct GoLookupReadKey {
    pub relation: TypedFactRelation,
    pub name: SemanticId,
    pub identity_id: Option<i64>,
    pub selection_fingerprint: [u8; 32],
}

pub(super) trait SelectedNominalKindProvider {
    fn refuse_reuse(&self) {}
    fn records_class_like_staticness(&self, _language: Language) -> bool {
        false
    }
    fn class_like_metadata(
        &self,
        _definitions: &[SemanticId],
        cancellation: &CancellationToken,
    ) -> StoreResult<
        Option<Vec<crate::analyzer::resolution::fact_source::SelectedDeclarationClassLikeMetadata>>,
    > {
        Ok((!cancellation.is_cancelled()).then(Vec::new))
    }
    fn method_attributes(
        &self,
        definitions: &[SemanticId],
        cancellation: &CancellationToken,
    ) -> StoreResult<
        Option<
            Vec<(
                SemanticId,
                crate::analyzer::resolution::SelectedDeclarationMethodAttributes,
            )>,
        >,
    > {
        Ok((!cancellation.is_cancelled()).then(|| {
            definitions
                .iter()
                .copied()
                .map(|definition| {
                    (
                        definition,
                        crate::analyzer::resolution::SelectedDeclarationMethodAttributes::default(),
                    )
                })
                .collect()
        }))
    }
    fn target_kinds(
        &self,
        definitions: &[SemanticId],
        cancellation: &CancellationToken,
    ) -> StoreResult<
        Option<
            Vec<(
                SemanticId,
                crate::analyzer::resolution::NominalParentTargetKind,
            )>,
        >,
    >;
}

/// Sparse declaration-owned source evidence in one exact selected context.
/// Missing modifier evidence is distinct from a proven non-partial declaration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SelectedDeclarationSourceFacts {
    pub definition: SemanticId,
    pub partial: Option<bool>,
    pub root_candidate: Option<(SemanticId, SemanticId)>,
}

/// The unexpanded-macro obligations that one own crate-inventory evidence document names.
pub(super) fn own_inventory_macro_gaps(
    conn: &Connection,
    detail: &str,
    semantic: SemanticId,
) -> StoreResult<Vec<super::resolution_operation::SelectedRustMacroExpansionGap>> {
    use super::resolution_operation::SelectedRustMacroExpansionGap;
    let mut statement = conn.prepare_cached(
        "SELECT evidence.value ->> '$.reason', evidence.value -> '$.macro',
                mount.persisted_relative_path, head.start_byte, head.end_byte,
                (SELECT properties.visibility
                 FROM source_rust_item_macro_expansions AS expansion
                 CROSS JOIN source_rust_module_scopes AS scope
                   ON scope.blob_id=expansion.blob_id
                 CROSS JOIN source_rust_module_declarations AS module
                   ON module.blob_id=scope.blob_id AND module.declaration_id=scope.declaration_id
                 CROSS JOIN source_declarations AS declaration
                   ON declaration.blob_id=module.blob_id AND declaration.declaration_id=module.declaration_id
                 CROSS JOIN source_rust_declaration_properties AS properties
                   ON properties.blob_id=module.blob_id AND properties.declaration_id=module.declaration_id
                 WHERE expansion.blob_id=evidence.value ->> '$.member_blob'
                   AND scope.ordinal<>0
                   AND expansion.invocation_occurrence_id=evidence.value ->> '$.invocation_occurrence'
                   AND declaration.start_byte<=expansion.invocation_start_byte
                   AND expansion.invocation_end_byte<=declaration.end_byte
                 ORDER BY declaration.end_byte-declaration.start_byte
                 LIMIT 1)
         FROM json_each(?1, '$.evidence') AS evidence
         LEFT JOIN source_rust_macro_invocations AS head
           ON head.blob_id = evidence.value ->> '$.member_blob'
          AND head.occurrence_id = evidence.value ->> '$.invocation_occurrence'
         LEFT JOIN temp.selected_resolution_mounts AS mount
           ON mount.blob_id = head.blob_id AND mount.storage_language = 'rust'",
    )?;
    let rows = statement.query_map([detail], |row| {
        Ok((
            row.get::<_, Option<String>>(0)?,
            row.get::<_, Option<String>>(1)?,
            row.get::<_, Option<String>>(2)?,
            row.get::<_, Option<usize>>(3)?,
            row.get::<_, Option<usize>>(4)?,
            row.get::<_, Option<String>>(5)?,
        ))
    })?;
    let mut gaps = Vec::new();
    for row in rows {
        let (reason, name, path, start, end, visibility) = row?;
        if reason.as_deref() != Some("UnsupportedMacroGeneratedModule") {
            return Ok(Vec::new());
        }
        let macro_name = super::rust_macro_invocations::inventory_macro_name(
            name.map(|text| serde_json::from_str(&text))
                .transpose()
                .map_err(|error| StoreError::corrupt(error.to_string()))?
                .as_ref(),
        )?;
        // Prepared overlays can publish evidence before invocation facts are
        // persisted. Missing coordinates retain an unanchored obligation;
        // they are not an integrity failure or evidence of model coverage.
        let anchor = match (path, start, end) {
            (Some(relative_path), Some(start_byte), Some(end_byte)) => {
                Some(super::resolution_operation::SelectedRustMacroAnchor {
                    relative_path,
                    start_byte,
                    end_byte,
                })
            }
            _ => None,
        };
        gaps.push(SelectedRustMacroExpansionGap {
            semantic,
            anchor,
            macro_name,
            private_module_route: visibility.is_some_and(|visibility| visibility != "public"),
        });
    }
    Ok(gaps)
}

impl<'selection, 'store> SelectedResolutionTypedSource<'selection, 'store> {
    #[doc(hidden)]
    pub fn new_on_demand(selection: &'selection SelectedResolutionMountInventory<'store>) -> Self {
        Self::with_authority(
            selection,
            Rc::new(SelectedResolutionAuthority::from_selection(selection)),
        )
    }

    pub(super) fn with_authority(
        selection: &'selection SelectedResolutionMountInventory<'store>,
        authority: Rc<SelectedResolutionAuthority<'selection>>,
    ) -> Self {
        Self {
            base_authority: None,
            selection,
            source_project_root: None,
            binding_cache: None,
            base_guard_bindings: Default::default(),
            base_guard_mutations: Default::default(),
            implicit_environment: None,
            implicit_language_version: None,
            implicit_inputs: Default::default(),
            implicit_input_provider: None,
            authority,
            context_identities: crate::analyzer::resolution::SelectedContextIdentities::new(),
            external_providers: Vec::new(),
            external_inventory_generation: Default::default(),
            external_inventory_refusal: None,
            external_signature_memo_proof: Default::default(),
            external_provider_families: HashMap::from([(
                "jvm-intrinsic".to_owned(),
                ExternalProviderFamily::Jvm,
            )]),
            model_authority: None,
            external_models: None,
            receiver_proof_services: None,
            nominal_kind_provider: None,
            go_context_binder: None,
            type_heads: None,
            binary_operation_type_provider: None,
            go_owner_proofs: Default::default(),
            external_signatures: Default::default(),
            intrinsic_owner_indexed: Default::default(),
            namespace_classifiers: selection
                .namespace_definition_providers()
                .iter()
                .map(|(language, _, provider)| (language.clone(), provider()))
                .collect(),
            selected_read: None,
        }
    }

    pub(super) fn with_completed_root_authority(mut self) -> Self {
        let mut hash = brokk_bifrost_core::analyzer::canonical_hash::CanonicalHasher::new(
            b"bifrost-typed-source-base-v1",
        );
        let authority = self.selection.seed_read_authority();
        hash.field("request", &authority.request.to_be_bytes());
        hash.field("routing", &self.selection.routing_digest());
        for provider in &self.external_providers {
            hash.field("provider", provider.as_bytes());
        }
        for (language, _) in &self.namespace_classifiers {
            hash.field("namespace-classifier", language.as_bytes());
        }
        let mut families = self.external_provider_families.iter().collect::<Vec<_>>();
        families.sort_unstable_by_key(|(name, _)| *name);
        for (name, family) in families {
            hash.field("family", name.as_bytes());
            hash.field("kind", format!("{family:?}").as_bytes());
        }
        hash.field(
            "refusal",
            format!("{:?}", self.external_inventory_refusal).as_bytes(),
        );
        self.base_authority = Some(hash.finish());
        self
    }

    pub(super) fn with_selected_read(
        mut self,
        selected_read: Option<super::selected_read::SelectedRead<'selection>>,
    ) -> Self {
        self.base_authority = None;
        self.selected_read = selected_read;
        self
    }

    pub(super) fn with_binding_cache(
        mut self,
        cache: &'selection super::cache_budget::StoreCacheBudget,
    ) -> Self {
        assert!(self.binding_cache.is_none());
        self.base_authority = None;
        self.binding_cache = Some(cache);
        self
    }

    /// A dormant caller supplies its exact selected environment publication.
    pub(super) fn with_implicit_environment(
        mut self,
        environment: i64,
        declared_version: Option<(u16, u16)>,
    ) -> Self {
        assert!(
            self.implicit_inputs.0.borrow().is_empty(),
            "implicit inputs cannot outlive an environment change"
        );
        assert!(
            self.implicit_input_provider.is_none(),
            "implicit input authority is fixed"
        );
        self.base_authority = None;
        self.implicit_environment = Some(environment);
        self.implicit_language_version = declared_version;
        self
    }

    pub(super) fn with_implicit_input_provider(
        mut self,
        provider: &'selection dyn SelectedImplicitInputProvider,
    ) -> Self {
        assert!(self.implicit_inputs.0.borrow().is_empty());
        assert!(
            self.implicit_input_provider.is_none(),
            "implicit input authority cannot be replaced"
        );
        assert_eq!(self.implicit_environment, Some(provider.environment()));
        assert_eq!(self.implicit_language_version, provider.declared_version());
        self.base_authority = None;
        self.implicit_input_provider = Some(provider);
        self
    }

    fn intrinsic_entry(
        &self,
        identity: SemanticId,
    ) -> Option<crate::analyzer::resolution::universe::UniverseEntry> {
        let digest = self
            .selection
            .shared_names()
            .digest_for_id(identity.shared_name_id()?)?;
        crate::analyzer::resolution::universe::entry_for_digest(digest)
    }

    pub(super) fn with_source_project_root(mut self, root: &'selection std::path::Path) -> Self {
        self.base_authority = None;
        self.source_project_root = Some(root);
        self
    }

    pub(super) fn with_receiver_proof_services(
        mut self,
        services: Option<&'selection dyn super::resolution_operation::SelectedAnalyzerServices>,
    ) -> Self {
        self.base_authority = None;
        self.receiver_proof_services =
            services.map(super::resolution_operation::ReceiverProofBridge);
        self
    }

    pub(super) fn with_nominal_kind_provider(
        mut self,
        provider: &'selection dyn SelectedNominalKindProvider,
    ) -> Self {
        self.base_authority = None;
        self.nominal_kind_provider = Some(provider);
        self
    }

    pub(super) fn with_external_models(
        mut self,
        models: Option<
            std::sync::Arc<crate::analyzer::semantic_model::ResolvedActiveSemanticModels>,
        >,
    ) -> Self {
        assert!(
            self.implicit_inputs.0.borrow().is_empty(),
            "implicit inputs cannot outlive an external-model change"
        );
        self.base_authority = None;
        self.external_models = models;
        self
    }

    pub(super) fn with_model_authority(
        mut self,
        authority: Option<
            std::sync::Arc<dyn super::resolution_operation::SelectedModelAuthority + Send + Sync>,
        >,
    ) -> Self {
        assert!(
            self.implicit_inputs.0.borrow().is_empty(),
            "implicit inputs cannot outlive a model-authority change"
        );
        self.base_authority = None;
        self.model_authority = authority;
        self
    }

    /// Construct query-local external owner coordinates for cross-crate tests.
    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn with_external_owner_test_inventory(
        self,
        providers: Vec<String>,
        owners: &[crate::analyzer::resolution::ExternalOwnerIdentity],
    ) -> (Self, Vec<SemanticId>) {
        let identities = crate::analyzer::resolution::SelectedContextIdentities::new();
        let definitions = owners
            .iter()
            .map(|owner| identities.external_owner_semantic(owner, &self.selection.shared_names()))
            .collect();
        (
            self.with_context_identities(identities)
                .with_external_providers(providers),
            definitions,
        )
    }

    pub(super) fn with_external_providers(mut self, providers: Vec<String>) -> Self {
        assert!(
            self.implicit_inputs.0.borrow().is_empty(),
            "implicit inputs cannot outlive an external-provider change"
        );
        self.base_authority = None;
        self.external_providers = providers;
        for provider in &self.external_providers {
            self.external_provider_families
                .insert(provider.clone(), ExternalProviderFamily::Jvm);
        }
        self
    }

    #[cfg(test)]
    pub(super) fn with_external_inventory_generation(
        self,
        store: &super::AnalyzerStore,
        generation: Option<i64>,
    ) -> Self {
        self.with_external_inventory_clock(
            generation.map(|generation| store.jvm_inventory_publication_clock(generation)),
        )
    }

    pub(super) fn with_external_inventory_clock(
        mut self,
        clock: Option<super::jvm_external_publication::PublicationClock>,
    ) -> Self {
        self.base_authority = None;
        self.external_inventory_generation = clock;
        self
    }

    pub(super) fn with_external_inventory_refusal(
        mut self,
        refusal: Option<crate::analyzer::semantic_model::FamilyOpen>,
    ) -> Self {
        self.base_authority = None;
        self.external_inventory_refusal = refusal;
        self
    }

    pub(super) fn with_external_provider_families(
        mut self,
        families: HashMap<String, ExternalProviderFamily>,
    ) -> Self {
        self.base_authority = None;
        self.external_provider_families = families;
        self
    }

    pub(in crate::analyzer::store) fn is_jvm_external_provider(&self, provider: &str) -> bool {
        self.external_provider_families.get(provider) == Some(&ExternalProviderFamily::Jvm)
    }

    pub(super) fn with_type_heads(
        mut self,
        heads: &'selection dyn super::language_support::SelectedTypeHeadSource,
        provider: Option<&'selection dyn super::language_support::BinaryOperationTypeProvider>,
    ) -> Self {
        self.base_authority = None;
        self.type_heads = Some(heads);
        self.binary_operation_type_provider = provider;
        self
    }
    pub(super) fn with_go_context_binder(
        mut self,
        binder: &'selection dyn GoDefinitionContextBinder,
    ) -> Self {
        self.base_authority = None;
        self.go_context_binder = Some(binder);
        self
    }

    pub(super) fn with_context_identities(
        mut self,
        identities: crate::analyzer::resolution::SelectedContextIdentities,
    ) -> Self {
        assert!(
            self.implicit_inputs.0.borrow().is_empty(),
            "implicit inputs cannot outlive a context-identity change"
        );
        self.base_authority = None;
        self.context_identities = identities;
        self
    }

    /// Read a positioned named-argument label from its exact selected source
    /// site. The call row supplies the callee reference that the resolution
    /// engine must select before the label can name a parameter.
    fn read_named_argument_label_for_reference(
        &self,
        reference: SemanticId,
        cancellation: &CancellationToken,
    ) -> StoreResult<NamedArgumentLabelRead> {
        if cancellation.is_cancelled() || !self.validate_selected_interiors(cancellation)? {
            return Ok(NamedArgumentLabelRead::Cancelled);
        }
        assert!(
            reference.shared_name_id().is_none(),
            "positioned named-argument labels have fragment-local reference identities"
        );
        let Some(coordinates) = self.semantic_coordinates(
            &[reference],
            TypedFactRelation::CallApplicabilityCalleeReference,
            cancellation,
        )?
        else {
            return Ok(NamedArgumentLabelRead::Cancelled);
        };
        if cancellation.is_cancelled() {
            return Ok(NamedArgumentLabelRead::Cancelled);
        }
        let Some(coordinate) = coordinates.first().copied() else {
            return Ok(NamedArgumentLabelRead::Missing);
        };
        assert_eq!(
            coordinates.len(),
            1,
            "a positioned label belongs to one mount"
        );
        assert_eq!(coordinate.space, RequestKeySpace::Local);
        let mount = self.mount(coordinate.mount)?;
        let reference_site = coordinate.keys[0];
        let Some(found) = self.read_statement(cancellation, |conn| {
            let mut statement = conn.prepare_cached(
                "SELECT call_site, label FROM main.resolution_named_argument_labels \
                 WHERE blob_id=?1 AND reference_site=?2",
            )?;
            let row = statement
                .query_row([mount.blob_id(), reference_site], |row| {
                    Ok((row.get::<_, i64>(0)?, row.get::<_, String>(1)?))
                })
                .optional()?;
            Ok(Some(row))
        })?
        else {
            return Ok(NamedArgumentLabelRead::Cancelled);
        };
        let Some((call_site, spelling)) = found else {
            return Ok(NamedArgumentLabelRead::Missing);
        };
        let call_site = u32::try_from(call_site).map_err(|_| {
            invalid_fact(format!("named-argument call site is invalid: {call_site}"))
        })?;
        let call_site =
            brokk_bifrost_core::analyzer::resolution_facts::ResolutionSiteId::new(call_site);
        let call_identity =
            crate::analyzer::resolution::call_semantic_identity(call_site).fragment_local_digest();
        let Some(callee_sites) = self.read_statement(cancellation, |conn| {
            let mut statement = conn.prepare_cached(
                "SELECT obligation.callee_reference \
                 FROM main.resolution_semantic_catalog AS call_identity \
                 JOIN main.resolution_call_obligations AS obligation \
                   ON obligation.blob_id=call_identity.blob_id \
                  AND obligation.call=call_identity.local_key \
                 WHERE call_identity.blob_id=?1 \
                   AND likelihood(call_identity.identity_digest=?2,0.000001) \
                 ORDER BY obligation.callee_reference LIMIT 2",
            )?;
            let mut rows =
                statement.query(rusqlite::params![mount.blob_id(), call_identity.as_slice()])?;
            let mut sites = Vec::new();
            while let Some(row) = rows.next()? {
                if cancellation.is_cancelled() {
                    return Ok(None);
                }
                let site = nonnegative_i64(row, 0, "named-argument callee site")?;
                sites.push(u32::try_from(site).map_err(|_| {
                    invalid_fact(format!("named-argument callee site is invalid: {site}"))
                })?);
            }
            Ok(Some(sites))
        })?
        else {
            return Ok(NamedArgumentLabelRead::Cancelled);
        };
        if callee_sites.len() > 1 {
            return Err(invalid_fact(format!(
                "named-argument call site has multiple callee references: {call_site:?}"
            )));
        }
        let callee_reference = callee_sites.first().copied().map(|site| {
            crate::analyzer::resolution::mounted_site_semantic(
                mount.fragment_id(),
                brokk_bifrost_core::analyzer::resolution_facts::ResolutionSiteId::new(site),
            )
        });
        Ok(NamedArgumentLabelRead::Found(NamedArgumentLabel {
            call: crate::analyzer::resolution::mounted_site_semantic(
                mount.fragment_id(),
                call_site,
            ),
            callee_reference,
            spelling,
        }))
    }

    /// Resolve a label only within the exact selected callable's parameter
    /// rows. Multiple matches are not guessed; the caller reports the label
    /// as incomplete.
    fn read_callable_parameter_for_label(
        &self,
        callable: SemanticId,
        label: &str,
        cancellation: &CancellationToken,
    ) -> StoreResult<Option<SemanticId>> {
        if cancellation.is_cancelled() || !self.validate_selected_interiors(cancellation)? {
            return Ok(None);
        }
        assert!(
            callable.shared_name_id().is_none(),
            "a selected callable declaration has a fragment-local identity"
        );
        let Some(coordinates) = self.semantic_coordinates(
            &[callable],
            TypedFactRelation::CallableSignatureDefinition,
            cancellation,
        )?
        else {
            return Ok(None);
        };
        if cancellation.is_cancelled() {
            return Ok(None);
        }
        let mut matches = Vec::new();
        for coordinate in coordinates {
            if cancellation.is_cancelled() {
                return Ok(None);
            }
            assert_eq!(coordinate.request_ordinal, 0);
            assert_eq!(coordinate.space, RequestKeySpace::Local);
            let mount = self.mount(coordinate.mount)?;
            let callable_site = coordinate.keys[0];
            let Some(mut parameter_sites) = self.read_statement(cancellation, |conn| {
                let mut statement = conn.prepare_cached(
                    "SELECT parameter_site FROM main.resolution_callable_parameter_semantics \
                     WHERE blob_id=?1 AND callable_site=?2 AND label=?3 \
                     ORDER BY list_ordinal, ordinal LIMIT 2",
                )?;
                let mut rows =
                    statement.query(rusqlite::params![mount.blob_id(), callable_site, label])?;
                let mut sites = Vec::new();
                while let Some(row) = rows.next()? {
                    if cancellation.is_cancelled() {
                        return Ok(None);
                    }
                    let site = nonnegative_i64(row, 0, "callable parameter site")?;
                    sites.push(u32::try_from(site).map_err(|_| {
                        invalid_fact(format!("callable parameter site is invalid: {site}"))
                    })?);
                }
                Ok(Some(sites))
            })?
            else {
                return Ok(None);
            };
            matches.extend(parameter_sites.drain(..).map(|site| {
                crate::analyzer::resolution::mounted_site_semantic(
                    mount.fragment_id(),
                    brokk_bifrost_core::analyzer::resolution_facts::ResolutionSiteId::new(site),
                )
            }));
            if matches.len() > 1 {
                return Ok(None);
            }
        }
        Ok((matches.len() == 1).then_some(matches[0]))
    }

    /// The mounts whose authority can answer a request of this relation keyed
    /// on these semantics.
    ///
    /// `relation` is the question, not a mode: each read asks a different one
    /// of the same `(blob_id, identity_id)` shape, and answering any of them
    /// from "which blobs mention this name" opens every blob in the workspace
    /// that spells the name.
    fn interior_mounts_for_semantics(
        &self,
        semantics: &[SemanticId],
        relation: TypedFactRelation,
        cancellation: &CancellationToken,
    ) -> StoreResult<Option<Vec<SelectedResolutionMountOrdinal>>> {
        let Some(coordinates) = self.semantic_coordinates(semantics, relation, cancellation)?
        else {
            return Ok(None);
        };
        Ok(Some(
            coordinates
                .into_iter()
                .map(|coordinate| coordinate.mount)
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect(),
        ))
    }

    /// The mounts that hold any qualified route at all, inside the request's
    /// scope.
    ///
    /// The route inventory has no lookup to key on: an endpoint with an open
    /// tail and no fixed first symbol has to look at every route there is.
    /// What it does not have to do is open every blob. The route-lookup
    /// relation read with no identity predicate is exactly the question
    /// "which blobs hold a route", and it is exact because a route lookup is
    /// always a shared name recipe, which the writer asserts, so a blob with a
    /// route always has a row. `(blob_id, relation)` is a primary-key prefix.
    ///
    /// This is one of the two reads that can name a blob other than the one
    /// owning the requested identity, so it is one of the two that the request
    /// scope has to bound: with no identity predicate at all it would
    /// otherwise return every selected mount holding a route, dependents
    /// included, and a forward request in crate A can bind in nothing but A's
    /// dependency closure.
    fn interior_mounts_holding_a_qualified_route(
        &self,
        cancellation: &CancellationToken,
    ) -> StoreResult<Option<Vec<SelectedResolutionMountOrdinal>>> {
        self.read_statement(cancellation, |conn| {
            let mut statement = conn.prepare_cached(QUALIFIED_ROUTE_MOUNTS_SQL)?;
            let mut rows = statement.query([TypedFactRelation::QualifiedRouteLookup.code()])?;
            let mut mounts = Vec::new();
            while let Some(row) = rows.next()? {
                if cancellation.is_cancelled() {
                    return Ok(None);
                }
                mounts.push(mount_ordinal(row, 0, "qualified route inventory mount")?);
            }
            Ok(Some(mounts))
        })
    }

    /// Read only an exact selected declaration's sparse source families.
    /// None is cancellation/unavailable selection, never a proved empty inventory.
    pub fn declaration_source_facts(
        &self,
        definition: SemanticId,
        cancellation: &CancellationToken,
    ) -> StoreResult<Option<SelectedDeclarationSourceFacts>> {
        if cancellation.is_cancelled() || !self.validate_selected_interiors(cancellation)? {
            return Ok(None);
        }
        let (Some(ordinal), Some(key)) = (definition.ordinal(), definition.local_key()) else {
            return Ok(None);
        };
        if ordinal as usize >= self.selection.persisted_mount_count() {
            return Ok(None);
        }
        let mount = self.mount(SelectedResolutionMountOrdinal::new(ordinal))?;
        self.read_statement(cancellation, |connection| {
            let partial = connection.query_row(
                "SELECT partial FROM resolution_declaration_modifiers WHERE blob_id=?1 AND definition=?2",
                rusqlite::params![mount.blob_id(), key], |row| row.get::<_, bool>(0),
            ).optional()?;
            let root_candidate = connection.query_row(
                "SELECT reference,frontier FROM resolution_implicit_root_candidates WHERE blob_id=?1 AND definition=?2",
                rusqlite::params![mount.blob_id(), key], |row| Ok((row.get::<_, u32>(0)?,row.get::<_, u32>(1)?)),
            ).optional()?.map(|(reference,frontier)| (SemanticId::local(ordinal,reference),SemanticId::local(ordinal,frontier)));
            Ok(Some(SelectedDeclarationSourceFacts { definition, partial, root_candidate }))
        })
    }

    /// Read metadata for the requested persisted mount.
    fn mount(
        &self,
        ordinal: SelectedResolutionMountOrdinal,
    ) -> StoreResult<std::sync::Arc<SelectedResolutionMountRecord>> {
        require_selected_mount_record(
            self.selection.persisted_mount_record(ordinal)?,
            ordinal,
            "typed",
        )
    }

    /// Reverse membership selects every selected mount with relation-43
    /// membership, including dependents outside the forward dependency scope.
    /// Callers supply all queued shared type names for one language together.
    pub fn jvm_supertype_candidate_mounts(
        &self,
        names: &[SemanticId],
        cancellation: &CancellationToken,
        session: &ResolutionSession,
    ) -> StoreResult<Option<Vec<SelectedResolutionMountOrdinal>>> {
        assert!(names.iter().all(|name| name.shared_name_id().is_some()));
        if !self.validate_selected_interiors(cancellation)? {
            return Ok(None);
        }
        let Some(coordinates) = self.semantic_coordinates_in_session(
            names,
            TypedFactRelation::SupertypeNameLookup,
            cancellation,
            Some(session),
        )?
        else {
            return Ok(None);
        };
        let mut mounts = coordinates
            .into_iter()
            .map(|coordinate| coordinate.mount)
            .collect::<Vec<_>>();
        mounts.sort_unstable();
        mounts.dedup();
        Ok(Some(mounts))
    }

    /// Hydrate one nominated round using structured terminal identities and
    /// blob-local named import selectors. Complete selected interiors certify
    /// selector absence as well as presence. A reference without a readable
    /// terminal stays conservative and is resolved by the hierarchy operation.
    /// No source text is inspected and no candidate point reads are added.
    pub fn jvm_candidate_hierarchy_rows(
        &self,
        mounts: &[SelectedResolutionMountOrdinal],
        producer_language: Language,
        names: &[String],
        cancellation: &CancellationToken,
        session: &ResolutionSession,
    ) -> StoreResult<Option<JvmHierarchyCandidateRows>> {
        let storage_language = producer_language.config_label();
        assert_ne!(producer_language, Language::None);
        if mounts.is_empty() {
            return Ok(Some(JvmHierarchyCandidateRows {
                parents: Vec::new(),
                aliases: Vec::new(),
            }));
        }
        let mounts = json_array(mounts.iter().map(|mount| mount.get()));
        self.read_statement(cancellation, |connection| {
            let mut statement = connection.prepare_cached(
                "WITH RECURSIVE spellings(blob_id, name) AS (
                   SELECT m.blob_id, n.value FROM json_each(?1) requested
                   JOIN temp.selected_resolution_mounts m ON m.mount_ordinal=requested.value
                   CROSS JOIN json_each(?5) n
                   UNION
                   SELECT s.blob_id, s.local_name FROM spellings known
                   JOIN main.resolution_import_selectors s
                     ON s.blob_id=known.blob_id AND s.source_name=known.name
                   WHERE ?2 IN ('scala', 'kotlin') AND s.kind='named' AND s.local_name IS NOT NULL
                 ), candidates AS (
                 SELECT m.mount_ordinal, parent.definition, parent.reference,
                        parent.frontier, parent.kind, parent.parent_ordinal
                 FROM json_each(?1) AS requested
                 CROSS JOIN temp.selected_resolution_mounts AS m
                   ON m.mount_ordinal=requested.value
                 CROSS JOIN main.resolution_supertypes AS parent
                   INDEXED BY resolution_supertypes_reference
                   ON parent.blob_id=m.blob_id
                 WHERE m.storage_language=?2
                 UNION ALL
                 SELECT m.mount_ordinal, declaration.definition, projection.reference,
                        transfer.source_slot, -1, 0
                 FROM json_each(?1) AS requested
                 CROSS JOIN temp.selected_resolution_mounts AS m
                   ON m.mount_ordinal=requested.value
                 CROSS JOIN main.resolution_declaration_types AS declaration
                   ON declaration.blob_id=m.blob_id
                 CROSS JOIN main.resolution_type_transfers AS transfer
                   INDEXED BY resolution_type_transfers_target
                   ON transfer.blob_id=m.blob_id AND transfer.target_slot=declaration.slot
                  AND transfer.kind=?3
                 CROSS JOIN main.resolution_binding_projections AS projection
                   INDEXED BY resolution_binding_projections_output
                   ON projection.blob_id=m.blob_id AND projection.output_slot=transfer.source_slot
                 WHERE m.storage_language=?2)
                 SELECT candidate.* FROM candidates candidate
                 JOIN temp.selected_resolution_mounts m ON m.mount_ordinal=candidate.mount_ordinal
                 WHERE (NOT EXISTS (
                   SELECT 1 FROM main.resolution_paths p
                   WHERE p.blob_id=m.blob_id AND p.start_node=candidate.reference
                     AND p.end_lead_identity IS NOT NULL
                 ) AND NOT EXISTS (
                   SELECT 1 FROM main.resolution_reference_lookup_identities p
                   WHERE p.blob_id=m.blob_id AND p.semantic_key=candidate.reference
                 ) AND NOT EXISTS (
                   SELECT 1 FROM main.resolution_paths p
                   JOIN main.resolution_root_route_segments route
                     ON route.blob_id=p.blob_id AND route.path_key=p.path
                   WHERE p.blob_id=m.blob_id AND p.start_node=candidate.reference
                     AND route.terminal_spelling IS NOT NULL
                 )) OR EXISTS (
                   SELECT 1 FROM main.resolution_paths p
                   JOIN main.resolution_identities i ON i.id=p.end_lead_identity
                   JOIN spellings known ON known.blob_id=m.blob_id AND known.name=i.spelling
                   WHERE p.blob_id=m.blob_id AND p.start_node=candidate.reference
                 ) OR EXISTS (
                   SELECT 1 FROM main.resolution_reference_lookup_identities p
                   JOIN main.resolution_identities i ON i.id=p.identity_id
                   JOIN spellings known ON known.blob_id=m.blob_id AND known.name=i.spelling
                   WHERE p.blob_id=m.blob_id AND p.semantic_key=candidate.reference
                 ) OR EXISTS (
                   SELECT 1 FROM main.resolution_paths p
                   JOIN main.resolution_root_route_segments route
                     ON route.blob_id=p.blob_id AND route.path_key=p.path
                   JOIN spellings known
                     ON known.blob_id=m.blob_id AND known.name=route.terminal_spelling
                   WHERE p.blob_id=m.blob_id AND p.start_node=candidate.reference
                 ) LIMIT ?4",
            )?;
            let alias_kind = brokk_bifrost_core::analyzer::resolution_facts::ALL_RESOLUTION_TYPE_TRANSFER_KINDS.iter()
                .position(|kind| *kind == brokk_bifrost_core::analyzer::resolution_facts::ResolutionTypeTransferKind::TypeAlias)
                .expect("the transfer vocabulary contains aliases") as i64;
            let mut rows = statement.query(rusqlite::params![mounts, storage_language, alias_kind, i64::try_from(session.scope_lookahead_limit()).unwrap_or(i64::MAX), serde_json::to_string(names).expect("hierarchy names serialize")])?;
            let mut parents = Vec::new();
            let mut aliases = Vec::new();
            while let Some(row) = rows.next()? {
                if cancellation.is_cancelled() {
                    return Ok(None);
                }
                if !session.scope_step() { return Ok(None); }
                let mount = mount_ordinal(row, 0, "candidate supertype mount")?;
                let semantic = |column| -> StoreResult<SemanticId> {
                    let key =
                        u32::try_from(nonnegative_i64(row, column, "candidate supertype key")?)
                            .map_err(|_| invalid_fact("candidate supertype key exceeds u32"))?;
                    Ok(SemanticId::local(mount.get(), key))
                };
                if row.get::<_, i64>(4)? == -1 {
                    aliases.push((semantic(1)?, semantic(2)?));
                    continue;
                }
                parents.push(LoweredSupertypeProperty::from_source(
                    typed_rows::decode_supertype_fields(
                        semantic(1)?,
                        semantic(2)?,
                        semantic(3)?,
                        row.get(4)?,
                        row.get(5)?,
                    )?, producer_language,
                ));
            }
            Ok(Some(JvmHierarchyCandidateRows { parents, aliases }))
        })
    }

    pub(super) fn rust_macro_invocations(
        &self,
        question: &crate::analyzer::read_ledger::LookupQuestion,
        cancellation: &CancellationToken,
    ) -> StoreResult<Option<super::rust_macro_invocations::RustMacroInvocationsAnswer>> {
        if !self.validate_selected_interiors(cancellation)? {
            return Ok(None);
        }
        self.read_statement(cancellation, |conn| {
            super::rust_macro_invocations::read(conn, question).map(Some)
        })
    }

    pub(super) fn own_rust_inventory_macro_gaps(
        &self,
        detail: &str,
        semantic: SemanticId,
        cancellation: &CancellationToken,
    ) -> StoreResult<Option<Vec<super::resolution_operation::SelectedRustMacroExpansionGap>>> {
        if !self.validate_selected_interiors(cancellation)? {
            return Ok(None);
        }
        self.read_statement(cancellation, |conn| {
            own_inventory_macro_gaps(conn, detail, semantic).map(Some)
        })
    }

    #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
    fn read_statement<T>(
        &self,
        cancellation: &CancellationToken,
        job: impl FnOnce(&Connection) -> StoreResult<Option<T>>,
    ) -> StoreResult<Option<T>> {
        read_resolution_statement(self.selection.connection(), cancellation, job)
    }

    fn empty_outcome(&self, cancellation: &CancellationToken) -> StoreResult<TypedFactReadOutcome> {
        if cancellation.is_cancelled() || !self.validate_selected_interiors(cancellation)? {
            return Ok(TypedFactReadOutcome::cancelled(
                ResolutionCompletion::Complete,
            ));
        }
        Ok(if cancellation.is_cancelled() {
            TypedFactReadOutcome::cancelled(ResolutionCompletion::Complete)
        } else {
            TypedFactReadOutcome::exhausted(ResolutionCompletion::Complete).with_inventory_evidence(
                TypedFactInventoryEvidence::Established(ResolutionCompletion::Complete),
            )
        })
    }

    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn validate_selected_interiors_for_test(
        &self,
        cancellation: &CancellationToken,
    ) -> StoreResult<bool> {
        self.validate_selected_interiors(cancellation)
    }

    fn validate_selected_interiors(&self, cancellation: &CancellationToken) -> StoreResult<bool> {
        let Some(stamp) = self.read_statement(cancellation, |_conn| {
            Ok(Some(self.selection.interior_validation_stamp()?))
        })?
        else {
            return Ok(false);
        };
        let certificate = &self.selection.retained().interior_certificates.typed;
        if stamp.is_some() && certificate.get() == stamp {
            return Ok(!cancellation.is_cancelled());
        }
        let expected = self.selection.persisted_mount_count();
        // One aggregate read, as the lexical source's sentinel does: a loop that
        // decoded each mount record would make every typed read cost one
        // statement per workspace file.
        let Some((mounted, with_interior)) = self.read_statement(cancellation, |conn| {
            let mut statement = conn.prepare_cached(
                r#"SELECT COUNT(*), COUNT(interior.blob_id)
                   FROM temp.selected_resolution_mounts AS m
                   LEFT JOIN main.resolution_fragment_interiors AS interior
                     ON interior.blob_id = m.blob_id
                    AND interior.lang = m.storage_language
                    AND interior.semantic_language = m.semantic_language
                    AND interior.producer_epoch = m.producer_epoch
                    AND interior.interior_digest = m.interior_digest
                    AND interior.publication_state = 'complete'
                    AND EXISTS (
                      SELECT 1 FROM main.source_fact_readiness AS visibility
                      WHERE visibility.blob_id = m.blob_id AND visibility.available = 1
                    )"#,
            )?;
            let counts = statement
                .query_row([], |row| Ok((row.get::<_, i64>(0)?, row.get::<_, i64>(1)?)))?;
            Ok(Some(counts))
        })?
        else {
            return Ok(false);
        };
        if with_interior != mounted {
            return Err(invalid_fact(format!(
                "{} of {mounted} selected typed mounts lost their exact complete interior",
                mounted - with_interior
            )));
        }
        let mounted = usize::try_from(mounted).expect("selected mount count fits usize");
        if mounted != expected {
            return Err(invalid_fact(format!(
                "selected typed sentinel expected {expected} mounts, decoded {mounted}"
            )));
        }
        if cancellation.is_cancelled() {
            return Ok(false);
        }
        // Keep the pre-scan stamp: a concurrent commit during validation must
        // cause the next boundary to rescan, not inherit a newer valid stamp.
        certificate.set(stamp);
        Ok(true)
    }

    /// `relation` is what a workspace-shared request resolves its mounts
    /// through: the rows of the one tier 1 family under an interned identity
    /// and that relation. Which relation is the question being asked, not a
    /// mode: see [`TypedFactRelation`].
    fn semantic_coordinates(
        &self,
        identities: &[SemanticId],
        relation: TypedFactRelation,
        cancellation: &CancellationToken,
    ) -> StoreResult<Option<Vec<RequestCoordinate>>> {
        self.semantic_coordinates_in_session(identities, relation, cancellation, None)
    }

    #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
    fn semantic_coordinates_in_session(
        &self,
        identities: &[SemanticId],
        relation: TypedFactRelation,
        cancellation: &CancellationToken,
        session: Option<&ResolutionSession>,
    ) -> StoreResult<Option<Vec<RequestCoordinate>>> {
        if identities.is_empty() {
            return Ok(Some(Vec::new()));
        }
        let mut direct = Vec::new();
        let mut shared = Vec::new();
        let names = self
            .selection
            .shared_name_table()
            .interner(self.selection.connection());
        for (request_ordinal, &identity) in identities.iter().enumerate() {
            if cancellation.is_cancelled() {
                return Ok(None);
            }
            if matches!(
                relation,
                TypedFactRelation::QualifiedRouteGapReason
                    | TypedFactRelation::CallApplicabilityGapReason
                    | TypedFactRelation::GapReasonProvenanceReason
                    | TypedFactRelation::DefinitionPropertyGapReason
            ) {
                // Completion reasons can name shared semantics (for example,
                // an unproven external member binding). They have no persisted
                // gap provenance or obligations in any of these relations.
                if identity.shared_name_id().is_some() {
                    continue;
                }
                // A gap reason has no catalog row, so no digest can classify
                // it: its key range does. An ordinary reason needs its blob
                // key here; a stage reason keeps its full runtime id and is
                // answered by the stage SQL.
                if let Some((mount, key)) = self.authority.ordinary_gap_reason(identity)? {
                    direct.push(RequestCoordinate::new(
                        request_ordinal,
                        mount,
                        i64::from(key),
                    ));
                }
                continue;
            }
            let provenance = if let Some(name) = identity.shared_name_id() {
                Some(SelectedSemanticProvenance::Shared(
                    crate::analyzer::resolution::ResolutionSemanticIdentity::shared(name),
                ))
            } else {
                let Some(provenance) = self
                    .authority
                    .semantic_catalog_provenance(identity, cancellation)?
                else {
                    return Ok(None);
                };
                provenance
            };
            match provenance {
                Some(SelectedSemanticProvenance::FragmentLocal(local)) => {
                    direct.push(RequestCoordinate::new(
                        request_ordinal,
                        local.mount().ordinal(),
                        local.local_key().get(),
                    ));
                }
                // Only the ordinary arm needs blob keys. The stage arm keeps
                // the original full runtime ID and queries its SQL authority.
                Some(SelectedSemanticProvenance::Stage(_)) => {}
                Some(SelectedSemanticProvenance::Shared(name)) => {
                    let Some(name) = name.shared_name() else {
                        panic!("a shared semantic provenance carries a shared name")
                    };
                    if let Some(stored) = names.to_persisted(name) {
                        shared.push((request_ordinal, stored));
                    }
                }
                None => {}
            }
        }
        if !shared.is_empty() {
            assert!(
                !matches!(
                    relation,
                    TypedFactRelation::RustReferenceContext
                        | TypedFactRelation::RustDeclarationAuthority
                ),
                "{relation:?} has no membership writer in prepare_typed_fact_lookups, \
                 so a shared key for it would name no mount and answer nothing silently"
            );
            let Some(rows) = self.read_statement(cancellation, |conn| {
                read_shared_membership_batches(conn, relation, &shared, cancellation, session)
            })?
            else {
                return Ok(None);
            };
            #[cfg(any(test, feature = "test-support"))]
            shared_request_probe::observe(
                relation,
                shared.len(),
                rows.iter()
                    .map(|coordinate| coordinate.mount)
                    .collect::<BTreeSet<_>>()
                    .len(),
            );
            direct.extend(rows);
        }
        direct.sort_unstable();
        direct.dedup();
        Ok(Some(direct))
    }

    fn node_coordinates(
        &self,
        identities: &[BindingNodeId],
        cancellation: &CancellationToken,
    ) -> StoreResult<Option<Vec<RequestCoordinate>>> {
        let mut coordinates = Vec::with_capacity(identities.len());
        for (request_ordinal, &identity) in identities.iter().enumerate() {
            if cancellation.is_cancelled() {
                return Ok(None);
            }
            let Some(provenance) = self
                .authority
                .node_catalog_provenance(identity, cancellation)?
            else {
                return Ok(None);
            };
            if provenance.is_none()
                && !(self
                    .selection
                    .stage_family_is_globally_empty(super::resolution_stage::StageFamily::Nodes)?
                    && self.selection.stage_family_is_globally_empty(
                        super::resolution_stage::StageFamily::NodeCoordinates,
                    )?)
            {
                let Some(registered) = self.read_statement(cancellation, |connection| {
                    Ok(Some(connection.prepare_cached(
                        "SELECT EXISTS(SELECT 1 FROM temp.selected_resolution_stage_nodes WHERE node=?1) \
                         OR EXISTS(SELECT 1 FROM temp.selected_resolution_stage_node_coordinates WHERE runtime_key=?1)",
                    )?.query_row([super::resolution_stage::codec::encode_node(identity)], |row| row.get::<_, bool>(0))?))
                })? else {
                    return Ok(None);
                };
                if registered {
                    // Authority is request-wide; the stage result query applies
                    // the current scope. Catalog-only nodes remain valid too.
                    continue;
                }
            }
            match provenance {
                Some(SelectedNodeProvenance::FragmentLocal(local)) => {
                    coordinates.push(RequestCoordinate::new(
                        request_ordinal,
                        local.mount().ordinal(),
                        local.local_key().get(),
                    ))
                }
                Some(
                    SelectedNodeProvenance::Stage(_) | SelectedNodeProvenance::ModelDefinition(_),
                ) => {}
                Some(SelectedNodeProvenance::UniversalRoot) => {
                    return Err(invalid_fact(
                        "universal root is not a persisted typed node request",
                    ));
                }
                Some(SelectedNodeProvenance::ContextBoundary) => {
                    return Err(invalid_fact(
                        "Java placement boundary is not a persisted typed node request",
                    ));
                }
                None => {
                    return Err(invalid_fact(format!(
                        "typed request node {identity} has no selected identity provenance"
                    )));
                }
            }
        }
        coordinates.sort_unstable();
        coordinates.dedup();
        Ok(Some(coordinates))
    }
}

/// Which identity space a resolved request key lives in.
///
/// A typed column holds one space and only one (the draft's section 1), and
/// the two spaces number independently: a blob-local catalog position 7 and
/// `resolution_identities.id` 7 are different things. A reader that bound a
/// shared id against a local column would match an unrelated row, so the space
/// travels with the key and each statement takes the keys of its own column's
/// space.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum RequestKeySpace {
    /// A blob's own catalog position.
    Local,
    /// A `resolution_identities.id`.
    Shared,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct RequestCoordinate {
    request_ordinal: usize,
    mount: SelectedResolutionMountOrdinal,
    space: RequestKeySpace,
    keys: [i64; 2],
}

impl RequestCoordinate {
    const fn new(request_ordinal: usize, mount: SelectedResolutionMountOrdinal, key: i64) -> Self {
        Self {
            request_ordinal,
            mount,
            space: RequestKeySpace::Local,
            keys: [key, -1],
        }
    }

    const fn shared(
        request_ordinal: usize,
        mount: SelectedResolutionMountOrdinal,
        identity: i64,
    ) -> Self {
        Self {
            request_ordinal,
            mount,
            space: RequestKeySpace::Shared,
            keys: [identity, -1],
        }
    }
}

/// The mounts a workspace-shared typed request names, for `requests`
/// `(request_ordinal, identity_id)` pairs bound in that order.
///
/// Tier 1 keeps the shared slice of the term catalog as `(blob_id,
/// identity_id)` relations, so a shared request names its mounts without
/// opening any blob. Every join is inner: the statement returns one row per
/// mount that the relation actually names, not one row per request per
/// selected mount. A selected mount that lost its exact complete interior
/// drops out here and is reported by `validate_selected_interiors`, which
/// asserts that condition over the whole selection on its own.
///
/// This is the one read that can first put a blob other than the requested
/// identity's owner into a batch, so it is where the request scope belongs:
/// the membership predicate is `(relation, identity_id)` and nothing else, and
/// without the scope join it names every selected blob that holds the relation
/// under that name, dependents of the staged crate included. A reference in
/// crate A can bind only inside A's dependency closure, so those mounts cannot
/// contribute a forward answer and only cost unnecessary authority reads.
/// Relation 43 is reverse discovery and deliberately omits that scope join:
/// the dependents are precisely the mounts that can contain children.
///
/// The mount is found by its blob. Without `INDEXED BY` the planner reached
/// it through the unique `(storage_language, persisted_relative_path)` index
/// with only the language bound, walking every Rust mount for every
/// membership row: on tract (1,027 mounts, 309 rows for the callable `name`)
/// that was about 96 ms a read, 522 reads and 50 s of one usage scan (#3761),
/// against about 1.5 ms through the blob index. `ANALYZE` with the bounded
/// analysis limit the store uses keeps the slow plan, so the plan is fixed
/// here rather than left to statistics.
/// Read shared membership coordinates across JSON batches bounded by `conn`'s
/// `SQLITE_LIMIT_LENGTH`.
///
/// `shared` must be in strictly ascending `request_ordinal` order (which
/// `semantic_coordinates_in_session` guarantees from `enumerate()`). Because
/// [`shared_membership_sql`] orders by `(request_ordinal, mount_ordinal)`,
/// every row of an earlier batch strictly precedes every row of a later batch,
/// and reading `session.scope_lookahead_limit()` before each batch enforces
/// the same global limit as a single statement.
fn read_shared_membership_batches(
    conn: &Connection,
    relation: TypedFactRelation,
    shared: &[(usize, crate::analyzer::resolution::SharedNameId)],
    cancellation: &CancellationToken,
    session: Option<&ResolutionSession>,
) -> StoreResult<Option<Vec<RequestCoordinate>>> {
    debug_assert!(
        shared.windows(2).all(|pair| pair[0].0 < pair[1].0),
        "shared membership requests must be ordered by strictly ascending request_ordinal"
    );
    let mut sql = shared_membership_sql(relation);
    if session.is_some() {
        sql.push_str(" LIMIT ?2");
    }
    let mut statement = conn.prepare_cached(&sql)?;
    let mut decoded = Vec::new();
    let completed = super::for_each_json_array_batch(
        conn,
        TYPED_FACT_LOOKUP_FAMILY,
        "shared_membership_sql",
        shared.iter().map(|(ordinal, name)| {
            (
                i64::try_from(*ordinal).expect("request ordinal fits i64"),
                i64::from(name.get()),
            )
        }),
        |batch| {
            if cancellation.is_cancelled() {
                return Ok(false);
            }
            let mut rows = if let Some(session) = session {
                let limit = i64::try_from(session.scope_lookahead_limit()).unwrap_or(i64::MAX);
                statement.query(rusqlite::params![batch, limit])?
            } else {
                statement.query([batch])?
            };
            while let Some(row) = rows.next()? {
                if cancellation.is_cancelled() {
                    return Ok(false);
                }
                if !ResolutionSession::scope_step_with_optional_session(session) {
                    return Ok(false);
                }
                decoded.push(RequestCoordinate::shared(
                    usize_from_nonnegative(row, 0, "shared request ordinal")?,
                    mount_ordinal(row, 1, "shared semantic mount")?,
                    nonnegative_i64(row, 2, "shared semantic key")?,
                ));
            }
            Ok(true)
        },
    )?;
    Ok(completed.then_some(decoded))
}

pub(super) fn shared_membership_sql(relation: TypedFactRelation) -> String {
    // Supertype-name membership is reverse discovery: a dependent mount can
    // contain a child even when it is outside the root's dependency closure.
    let scope = if matches!(
        relation,
        TypedFactRelation::SupertypeNameLookup
            | TypedFactRelation::AliasTargetLookup
            | TypedFactRelation::UnderlyingTypeNameLookup
    ) {
        ""
    } else {
        "CROSS JOIN temp.selected_resolution_scope_mounts AS scope
             ON scope.mount_ordinal = m.mount_ordinal"
    };
    format!(
        r#"SELECT r.value ->> 0, m.mount_ordinal, membership.identity_id
           FROM json_each(?1) AS r
           CROSS JOIN main.{TYPED_FACT_LOOKUP_FAMILY} AS membership
             ON membership.relation = {relation}
            AND membership.identity_id = r.value ->> 1
           CROSS JOIN temp.selected_resolution_mounts AS m
                INDEXED BY selected_resolution_mounts_blob_ordinal
             ON m.blob_id = membership.blob_id
           {scope}
           CROSS JOIN main.resolution_fragment_interiors AS interior
             ON interior.blob_id = m.blob_id
            AND interior.lang = m.storage_language
            AND interior.semantic_language = m.semantic_language
            AND interior.producer_epoch = m.producer_epoch
            AND interior.interior_digest = m.interior_digest
            AND interior.publication_state = 'complete'
           ORDER BY r.value ->> 0, m.mount_ordinal"#,
        relation = relation.code(),
    )
}

fn invalid_fact(message: impl Into<String>) -> StoreError {
    StoreError::new(message)
}

fn usize_from_nonnegative(row: &Row<'_>, index: usize, label: &str) -> StoreResult<usize> {
    usize::try_from(nonnegative_i64(row, index, label)?)
        .map_err(|_| invalid_fact(format!("{label} does not fit usize")))
}

/// Compose one typed read's membership from the generic family.
///
/// The relation is a required argument. There is no default: a read with no
/// relation has no way to name the blobs that hold its facts, and the
/// name-mention relation that used to stand in for one opened every blob in
/// the workspace that spells the requested name.
/// Test-only accounting for what a workspace-shared typed request resolved to.
///
/// A pin that has to prove a read was *entered* with a shared identity and
/// then opened nothing cannot see either fact from outside the operation: the
/// mount set is consumed inside it, and a read that opens nothing looks
/// exactly like a read that never ran. This records both, per relation, in a
/// fixed-size array of counters on the operation's own thread -- the thread
/// that owns the retained connection `semantic_coordinates` reads through.
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub mod shared_request_probe {
    use std::cell::Cell;

    use super::TypedFactRelation;

    thread_local! {
        static REQUESTS: [Cell<usize>; TypedFactRelation::COUNT] =
            const { [const { Cell::new(0) }; TypedFactRelation::COUNT] };
        static MOUNTS: [Cell<usize>; TypedFactRelation::COUNT] =
            const { [const { Cell::new(0) }; TypedFactRelation::COUNT] };
    }

    #[doc(hidden)]
    pub fn reset() {
        REQUESTS.with(|counters| counters.iter().for_each(|counter| counter.set(0)));
        MOUNTS.with(|counters| counters.iter().for_each(|counter| counter.set(0)));
    }

    pub(super) fn observe(relation: TypedFactRelation, requests: usize, mounts: usize) {
        let index = counter_index(relation);
        REQUESTS.with(|counters| counters[index].set(counters[index].get() + requests));
        MOUNTS.with(|counters| counters[index].set(counters[index].get() + mounts));
    }

    /// Every relation that answered a shared request since the last [`reset`],
    /// with its request and mount counts. A pin prints this when it needs to
    /// say which reads a request actually entered.
    #[doc(hidden)]
    pub fn observed_all() -> Vec<(&'static str, usize, usize)> {
        TypedFactRelation::ALL
            .iter()
            .map(|relation| {
                let (requests, mounts) = observed(*relation);
                (relation.label(), requests, mounts)
            })
            .filter(|(_, requests, _)| *requests > 0)
            .collect()
    }

    /// The shared requests this relation answered, and the distinct mounts
    /// they resolved to, since the last [`reset`].
    #[doc(hidden)]
    pub fn observed(relation: TypedFactRelation) -> (usize, usize) {
        let index = counter_index(relation);
        (
            REQUESTS.with(|counters| counters[index].get()),
            MOUNTS.with(|counters| counters[index].get()),
        )
    }

    fn counter_index(relation: TypedFactRelation) -> usize {
        usize::try_from(relation.code()).expect("a relation code is nonnegative")
    }
}

enum RustFragmentCoordinate {
    FragmentLocal((SelectedResolutionMountOrdinal, i64)),
    Cancelled,
    Unplaced,
}

fn rust_fragment_coordinate(
    authority: &SelectedResolutionAuthority<'_>,
    semantic: SemanticId,
    cancellation: &CancellationToken,
) -> StoreResult<RustFragmentCoordinate> {
    let Some(provenance) = authority.semantic_catalog_provenance(semantic, cancellation)? else {
        return Ok(RustFragmentCoordinate::Cancelled);
    };
    let Some(SelectedSemanticProvenance::FragmentLocal(local)) = provenance else {
        return Ok(RustFragmentCoordinate::Unplaced);
    };
    Ok(RustFragmentCoordinate::FragmentLocal((
        local.mount().ordinal(),
        local.local_key().get(),
    )))
}

impl SelectedResolutionTypedSource<'_, '_> {
    fn intrinsic_owner_is_indexed(
        &self,
        connection: &rusqlite::Connection,
        provider_id: &str,
        owner_fqn: &str,
    ) -> StoreResult<bool> {
        let key = (provider_id.to_owned(), owner_fqn.to_owned());
        if let Some(&indexed) = self.intrinsic_owner_indexed.borrow().get(&key) {
            return Ok(indexed);
        }
        let indexed = connection.query_row(
            super::resolution_operation::nominal_rules::jvm_external_owner_relations()
                .owner_indexed,
            rusqlite::params![provider_id, owner_fqn],
            |row| row.get::<_, bool>(0),
        )?;
        self.intrinsic_owner_indexed
            .borrow_mut()
            .insert_bounded(key, indexed);
        Ok(indexed)
    }
}

const PYTHON_GUARD_DYNAMIC_WRITES_SQL: &str = "WITH candidates AS (
 SELECT op.blob_id,op.receiver_reference FROM json_each(?1) requested
 CROSS JOIN python_member_operation_names names INDEXED BY python_member_operation_names_spelling ON names.spelling=requested.value
 CROSS JOIN python_member_operations op ON op.id=names.operation AND op.name_kind=0 AND op.effect IN (1,2)
 UNION ALL
 SELECT op.blob_id,op.receiver_reference FROM json_each(?2) requested
 CROSS JOIN python_member_operation_names names INDEXED BY python_member_operation_names_spelling ON names.spelling=requested.value
 CROSS JOIN python_member_operations op ON op.id=names.operation AND op.name_kind=1 AND op.effect IN (1,2)
 UNION ALL
 SELECT op.blob_id,op.receiver_reference FROM python_member_operations op INDEXED BY python_member_operations_any_writes
 WHERE op.name_kind=2 AND op.effect IN (1,2))
 SELECT mounts.mount_ordinal,receiver.semantic_key FROM candidates op
 CROSS JOIN temp.selected_resolution_mounts mounts ON mounts.blob_id=op.blob_id AND mounts.storage_language='python'
 LEFT JOIN resolution_semantic_sites receiver ON receiver.blob_id=op.blob_id AND receiver.source_site=op.receiver_reference AND receiver.semantic_role='reference' ";

impl SelectedResolutionTypedSource<'_, '_> {
    #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
    fn base_guard_mutation_receivers(
        &self,
        members: &[&str],
        cancellation: &CancellationToken,
        work: &mut dyn FnMut() -> bool,
    ) -> StoreResult<Option<Vec<SemanticId>>> {
        let key = members
            .iter()
            .map(|name| (*name).to_owned())
            .collect::<Vec<_>>();
        if let Some(receivers) = self.base_guard_mutations.borrow().get(&key) {
            return Ok(receivers.clone());
        }
        let conn = self.selection.connection();
        let names = serde_json::to_string(members).expect("member names serialize");
        use brokk_bifrost_core::analyzer::resolution_facts::{
            ALL_BINDING_PROJECTION_KINDS, BindingProjectionKind,
        };
        let result_projection = super::resolution_prepare::resolution_rows::code(
            ALL_BINDING_PROJECTION_KINDS,
            BindingProjectionKind::TargetCallableResultType,
        );
        let direct = "SELECT mounts.mount_ordinal,coalesce(direct.reference,incoming.reference)
            FROM json_each(?1) requested
            JOIN resolution_identities name ON name.spelling=requested.value
            JOIN resolution_reference_lookup_identities lookup ON lookup.identity_id=name.id
            JOIN resolution_semantic_sites target ON target.blob_id=lookup.blob_id AND target.semantic_key=lookup.semantic_key AND target.semantic_role='reference'
            CROSS JOIN python_member_sites writes ON writes.blob_id=target.blob_id AND writes.site=target.source_site AND writes.write_receiver IS NOT NULL
            JOIN temp.selected_resolution_mounts mounts ON mounts.blob_id=writes.blob_id AND mounts.storage_language='python'
            LEFT JOIN resolution_qualified_routes qualified ON qualified.blob_id=target.blob_id AND qualified.reference=target.semantic_key
            LEFT JOIN resolution_binding_projections direct ON direct.blob_id=qualified.blob_id AND direct.output_slot=qualified.qualifier_slot AND direct.kind<>?2
            LEFT JOIN resolution_type_transfers transfer ON transfer.blob_id=qualified.blob_id AND transfer.target_slot=qualified.qualifier_slot
            LEFT JOIN resolution_binding_projections incoming ON incoming.blob_id=transfer.blob_id AND incoming.output_slot=transfer.source_slot AND incoming.kind<>?2";
        let prefixes = members
            .iter()
            .flat_map(|name| {
                name.char_indices()
                    .skip(1)
                    .map(|(end, _)| &name[..end])
                    .chain(std::iter::once(*name))
            })
            .collect::<std::collections::BTreeSet<_>>();
        let prefixes = serde_json::to_string(&prefixes).expect("member prefixes serialize");
        let mut receivers = Vec::new();
        for (query, parameters) in [
            (
                direct,
                vec![
                    Value::Text(names.clone()),
                    Value::Integer(result_projection),
                ],
            ),
            (
                PYTHON_GUARD_DYNAMIC_WRITES_SQL,
                vec![Value::Text(names.clone()), Value::Text(prefixes)],
            ),
        ] {
            let mut statement = conn.prepare_cached(query)?;
            let rows = statement.query_map(params_from_iter(parameters), |row| {
                Ok((row.get::<_, u32>(0)?, row.get::<_, Option<u32>>(1)?))
            })?;
            for row in rows {
                if cancellation.is_cancelled() || !work() {
                    return Ok(None);
                }
                let (ordinal, reference) = row?;
                let Some(reference) = reference else {
                    self.base_guard_mutations.borrow_mut().insert(key, None);
                    return Ok(None);
                };
                receivers.push(SemanticId::local(ordinal, reference));
            }
        }
        receivers.sort_unstable();
        receivers.dedup();
        self.base_guard_mutations
            .borrow_mut()
            .insert(key, Some(receivers.clone()));
        Ok(Some(receivers))
    }
}

impl SelectedTypedFactSource for SelectedResolutionTypedSource<'_, '_> {
    fn typed_selection_authority(&self) -> Option<[u8; 32]> {
        let mut hash = brokk_bifrost_core::analyzer::canonical_hash::CanonicalHasher::new(
            b"bifrost-typed-source-authority-v1",
        );
        hash.field("base", &self.base_authority?);
        let authority = self.selection.seed_read_authority();
        hash.field("request", &authority.request.to_be_bytes());
        hash.field("epoch", &authority.content_epoch.to_be_bytes());
        hash.field("scope", &authority.scope);
        // Unreplayable provider and model consultations block completed-root retention.
        // This authority covers the replayable selection inputs.
        if let Some(authority) = &self.model_authority {
            hash.field("models", authority.active_model_set_hash().as_bytes());
        }
        hash.field(
            "external-models",
            &[u8::from(self.external_models.is_some())],
        );
        if let Some(clock) = &self.external_inventory_generation {
            let snapshot = clock.snapshot();
            hash.field(
                "jvm-captured",
                &snapshot.captured_generation().to_be_bytes(),
            );
            hash.field("jvm-generation", &snapshot.generation().to_be_bytes());
        }
        if let Some(binder) = self.go_context_binder
            && let Some((package, role)) = binder.active_package()
        {
            hash.field("go-package", &package.to_be_bytes());
            hash.field("go-role", role.unwrap_or("").as_bytes());
        }
        if let Some(environment) = self.implicit_environment {
            hash.field("implicit-environment", &environment.to_be_bytes());
        }
        if let Some((major, minor)) = self.implicit_language_version {
            hash.field("implicit-major", &major.to_be_bytes());
            hash.field("implicit-minor", &minor.to_be_bytes());
        }
        Some(hash.finish())
    }

    #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
    fn base_preservation_reference_complete(
        &self,
        reference: SemanticId,
        cancellation: &CancellationToken,
        work: &mut dyn FnMut() -> bool,
    ) -> StoreResult<bool> {
        if cancellation.is_cancelled() {
            return Ok(false);
        }
        let (Some(ordinal), Some(key)) = (reference.ordinal(), reference.local_key()) else {
            return Ok(true);
        };
        let mount = self.mount(SelectedResolutionMountOrdinal::new(ordinal))?;
        if mount.semantic_language() != Language::Python {
            return Ok(true);
        }
        let conn = self.selection.connection();
        let uncertain:bool=conn.prepare_cached("SELECT EXISTS(SELECT 1 FROM resolution_gaps gap JOIN resolution_node_catalog scope ON scope.blob_id=gap.blob_id AND scope.local_key=gap.subject WHERE gap.blob_id=?1 AND gap.covers=5 AND gap.lookup=0 AND scope.source_scope=0)
            OR EXISTS(SELECT 1 FROM resolution_reference_lookup_identities lookup JOIN resolution_identities name ON name.id=lookup.identity_id JOIN resolution_binding_slots slot ON slot.blob_id=lookup.blob_id AND slot.name=name.spelling AND slot.scope=0 JOIN resolution_binding_events event ON event.blob_id=slot.blob_id AND event.slot=slot.slot WHERE lookup.blob_id=?1 AND lookup.semantic_key=?2 AND event.execution_scope<>0)")?.query_row(rusqlite::params![mount.blob_id(),key],|row|row.get(0))?;
        if uncertain || cancellation.is_cancelled() {
            return Ok(false);
        }
        let cell_write: bool = conn.prepare_cached("SELECT EXISTS(SELECT 1 FROM python_member_sites writes
            JOIN resolution_semantic_sites semantic ON semantic.blob_id=writes.blob_id AND semantic.source_site=writes.site AND semantic.semantic_role='reference'
            JOIN resolution_reference_lookup_identities lookup ON lookup.blob_id=semantic.blob_id AND lookup.semantic_key=semantic.semantic_key
            JOIN resolution_identities name ON name.id=lookup.identity_id WHERE writes.blob_id=?1 AND writes.write_receiver IS NOT NULL AND name.spelling='cell_contents')")?
            .query_row([mount.blob_id()], |row| row.get(0))?;
        if !cell_write {
            return Ok(true);
        }
        let reference: Option<(u32, String, usize)> = conn.prepare_cached("SELECT semantic.source_site,name.spelling,site.start_byte FROM resolution_semantic_sites semantic
            JOIN resolution_sites resolution ON resolution.blob_id=semantic.blob_id AND resolution.site=semantic.semantic_key
            JOIN resolution_reference_lookup_identities lookup ON lookup.blob_id=semantic.blob_id AND lookup.semantic_key=semantic.semantic_key
            JOIN resolution_identities name ON name.id=lookup.identity_id
            JOIN python_member_sites site ON site.blob_id=semantic.blob_id AND site.site=semantic.source_site
            WHERE semantic.blob_id=?1 AND semantic.semantic_key=?2 AND semantic.semantic_role='reference' AND resolution.prefix=-1")?
            .query_row(rusqlite::params![mount.blob_id(),key], |row| Ok((row.get(0)?,row.get(1)?,row.get(2)?))).optional()?;
        let Some((reference, name, point)) = reference else {
            return Ok(true);
        };
        let Some(cache) = self.binding_cache else {
            return Ok(false);
        };
        let mut bindings = self.base_guard_bindings.borrow_mut();
        let rows = match bindings.entry(mount.blob_id()) {
            std::collections::hash_map::Entry::Occupied(entry) => entry.into_mut(),
            std::collections::hash_map::Entry::Vacant(entry) => {
                let Some(rows) = super::python_binding_rows::PythonBindingRows::load(
                    conn,
                    cache,
                    mount.blob_id(),
                    Some(mount.blob_oid()),
                    cancellation,
                )?
                else {
                    return Ok(false);
                };
                entry.insert(rows)
            }
        };
        use super::resolution_operation::python_lexical::{
            self, PythonBindingProfile, PythonBindingProofs,
        };
        use brokk_bifrost_core::analyzer::resolution_facts::{
            ResolutionScopeId, find_scope_in_chain,
        };
        let Some(state) = python_lexical::lexical_selection(
            rows,
            reference,
            &name,
            PythonBindingProfile::Runtime,
            PythonBindingProofs::default(),
        ) else {
            return Ok(false);
        };
        let stopped = std::cell::Cell::new(false);
        let scope = find_scope_in_chain(
            Some(ResolutionScopeId::new(state.start_scope)),
            |scope| {
                if stopped.get() {
                    return None;
                }
                python_lexical::lexical_parent(&state, rows, scope.get())
                    .map(ResolutionScopeId::new)
            },
            |scope| {
                if !work() {
                    stopped.set(true);
                    return false;
                }
                python_lexical::lexical_slot(&state, rows, scope.get()).is_some()
            },
        );
        if stopped.get() || cancellation.is_cancelled() {
            return Ok(false);
        }
        if scope.is_none_or(|scope| scope.get() == 0) {
            return Ok(true);
        }
        let outer: Option<(usize, usize)> = conn.prepare_cached("SELECT declaration.start_byte,declaration.end_byte FROM resolution_member_scope_properties properties
            JOIN resolution_semantic_sites semantic ON semantic.blob_id=properties.blob_id AND semantic.semantic_key=properties.definition_semantic_key AND semantic.semantic_role='definition'
            JOIN source_native_declaration_bridges bridge ON bridge.blob_id=semantic.blob_id AND bridge.source_site=semantic.source_site
            JOIN source_declarations declaration ON declaration.blob_id=bridge.blob_id AND declaration.declaration_id=bridge.declaration_id
            WHERE properties.blob_id=?1 AND properties.scope_kind='executable' AND declaration.start_byte<=?2 AND declaration.end_byte>?2
            ORDER BY declaration.start_byte LIMIT 1")?
            .query_row(rusqlite::params![mount.blob_id(),point], |row| Ok((row.get(0)?,row.get(1)?))).optional()?;
        let Some((start, end)) = outer else {
            return Ok(true);
        };
        // Deliberately coarse within the owning function; cross-function closure reflection is not modeled, as with master.
        let blocked: bool = conn.prepare_cached("SELECT EXISTS(SELECT 1 FROM python_member_sites writes
            JOIN resolution_semantic_sites semantic ON semantic.blob_id=writes.blob_id AND semantic.source_site=writes.site AND semantic.semantic_role='reference'
            JOIN resolution_reference_lookup_identities lookup ON lookup.blob_id=semantic.blob_id AND lookup.semantic_key=semantic.semantic_key
            JOIN resolution_identities name ON name.id=lookup.identity_id
            WHERE writes.blob_id=?1 AND writes.write_receiver IS NOT NULL AND name.spelling='cell_contents' AND writes.start_byte>=?2 AND writes.end_byte<=?3)")?
            .query_row(rusqlite::params![mount.blob_id(),start,end], |row| row.get(0))?;
        Ok(!blocked && !cancellation.is_cancelled())
    }
    #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
    fn base_preservation_members(
        &self,
        owner: SemanticId,
        members: &[&str],
        cancellation: &CancellationToken,
        work: &mut dyn FnMut() -> bool,
    ) -> StoreResult<Option<crate::analyzer::resolution::BasePreservationMembers>> {
        use crate::analyzer::resolution::BasePreservationMembers;
        if cancellation.is_cancelled() {
            return Ok(None);
        }
        let mutations = self.base_guard_mutation_receivers(members, cancellation, work)?;
        // The lexical spelling type is not the original terminal after a
        // builtin-module write. Resolve these receivers in the held driver.
        let terminal_mutations =
            self.base_guard_mutation_receivers(&["type"], cancellation, work)?;
        if let Some(model) = self.model_declaration(owner, cancellation)? {
            return Ok(Some(BasePreservationMembers {
                mutation_receivers: mutations.clone().unwrap_or_default(),
                terminal_mutation_receivers: terminal_mutations,
                complete: mutations.is_some()
                    && model.declaration.values_complete
                    && model.members_state
                        == crate::analyzer::semantic_model::ModelMembersState::Exact,
                names: model
                    .members
                    .into_iter()
                    .filter(|member| members.contains(&member.declaration.name.as_str()))
                    .map(|member| member.declaration.name)
                    .collect(),
            }));
        }
        let (Some(ordinal), Some(key)) = (owner.ordinal(), owner.local_key()) else {
            return Ok(None);
        };
        let mount = self.mount(SelectedResolutionMountOrdinal::new(ordinal))?;
        if mount.semantic_language() != Language::Python {
            return Ok(None);
        }
        let conn = self.selection.connection();
        let scope:Option<(u32,bool)>=conn.prepare_cached("SELECT nodes.source_scope,class.bases_complete FROM resolution_member_scope_properties properties
             JOIN resolution_node_catalog nodes ON nodes.blob_id=properties.blob_id AND nodes.local_key=properties.scope_head_node_key
             JOIN resolution_semantic_sites definition ON definition.blob_id=properties.blob_id AND definition.semantic_key=properties.definition_semantic_key AND definition.semantic_role='definition'
             JOIN python_member_classes class ON class.blob_id=definition.blob_id AND class.class=definition.source_site
             WHERE properties.blob_id=?1 AND properties.definition_semantic_key=?2 AND properties.scope_kind='type_body'")?.query_row(
            rusqlite::params![mount.blob_id(),key],|row|Ok((row.get(0)?,row.get(1)?))).optional()?;
        let Some((scope, complete)) = scope else {
            return Ok(None);
        };
        let mut statement = conn.prepare_cached(
            "SELECT name FROM resolution_binding_slots WHERE blob_id=?1 AND scope=?2 AND name IN (SELECT value FROM json_each(?3)) ORDER BY slot",
        )?;
        let mut names = Vec::new();
        for row in statement.query_map(
            rusqlite::params![
                mount.blob_id(),
                scope,
                serde_json::to_string(members).expect("member names serialize")
            ],
            |row| row.get(0),
        )? {
            if cancellation.is_cancelled() {
                return Ok(None);
            }
            names.push(row?);
        }
        let gap:bool=conn.prepare_cached("SELECT EXISTS(SELECT 1 FROM resolution_gaps gap JOIN resolution_node_catalog node ON node.blob_id=gap.blob_id AND node.local_key=gap.subject WHERE gap.blob_id=?1 AND node.source_scope=?2 AND gap.covers=5)")?.query_row(rusqlite::params![mount.blob_id(),scope],|row|row.get(0))?;
        Ok(Some(BasePreservationMembers {
            names,
            mutation_receivers: mutations.clone().unwrap_or_default(),
            terminal_mutation_receivers: terminal_mutations,
            complete: complete && !gap && mutations.is_some(),
        }))
    }
    fn base_preservation_terminal_owner(
        &self,
        owner: SemanticId,
        terminal: &str,
        cancellation: &CancellationToken,
    ) -> StoreResult<bool> {
        if cancellation.is_cancelled() {
            return Ok(false);
        }
        Ok(self
            .intrinsic_entry(owner)
            .is_some_and(|entry| entry.identity_spelling == terminal)
            || self
                .model_declaration(owner, cancellation)?
                .is_some_and(|model| {
                    model.declaration.kind
                        == crate::analyzer::semantic_model::SemanticModelSymbolKind::Class
                        && model.declaration.qualified_name == terminal
                }))
    }
    #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
    fn base_preservation_terminal_reference(
        &self,
        reference: SemanticId,
        terminal: &str,
        cancellation: &CancellationToken,
    ) -> StoreResult<bool> {
        // A terminal spelling requires an exhaustive, unshadowed stored binding.
        if terminal != "builtins.type" || cancellation.is_cancelled() {
            return Ok(false);
        }
        let (Some(ordinal), Some(key)) = (reference.ordinal(), reference.local_key()) else {
            return Ok(false);
        };
        let mount = self.mount(SelectedResolutionMountOrdinal::new(ordinal))?;
        if mount.semantic_language() != Language::Python {
            return Ok(false);
        }
        let conn = self.selection.connection();
        let name:Option<String>=conn.prepare_cached("SELECT name.spelling FROM resolution_reference_lookup_identities lookup JOIN resolution_identities name ON name.id=lookup.identity_id JOIN resolution_sites site ON site.blob_id=lookup.blob_id AND site.site=lookup.semantic_key WHERE lookup.blob_id=?1 AND lookup.semantic_key=?2 AND site.prefix=-1")?.query_row(rusqlite::params![mount.blob_id(),key],|row|row.get(0)).optional()?;
        if name.as_deref() != Some("type") {
            return Ok(false);
        }
        let Some(cache) = self.binding_cache else {
            return Ok(false);
        };
        let mut bindings = self.base_guard_bindings.borrow_mut();
        let rows = match bindings.entry(mount.blob_id()) {
            std::collections::hash_map::Entry::Occupied(entry) => entry.into_mut(),
            std::collections::hash_map::Entry::Vacant(entry) => {
                let Some(rows) = super::python_binding_rows::PythonBindingRows::load(
                    conn,
                    cache,
                    mount.blob_id(),
                    Some(mount.blob_oid()),
                    cancellation,
                )?
                else {
                    return Ok(false);
                };
                entry.insert(rows)
            }
        };
        Ok(rows.builtin_type_unshadowed && !cancellation.is_cancelled())
    }

    #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
    fn class_alias_source(
        &self,
        definition: SemanticId,
        cancellation: &CancellationToken,
    ) -> StoreResult<Option<SemanticId>> {
        let (Some(ordinal), Some(key)) = (definition.ordinal(), definition.local_key()) else {
            return Ok(None);
        };
        if cancellation.is_cancelled() {
            return Ok(None);
        }
        let mount = self.mount(SelectedResolutionMountOrdinal::new(ordinal))?;
        if mount.semantic_language() != Language::Python {
            return Ok(None);
        }
        let blob = mount.blob_id();
        let connection = self.selection.connection();
        let Some(authored) = connection
            .prepare_cached(
                "SELECT source_site FROM resolution_semantic_sites
                 WHERE blob_id=?1 AND semantic_key=?2 AND semantic_role='definition'",
            )?
            .query_row(rusqlite::params![blob, key], |row| row.get::<_, u32>(0))
            .optional()?
        else {
            return Ok(None);
        };
        let Some(source_site) =
            super::python_binding_rows::assignment_alias_source_site(connection, blob, authored)?
        else {
            return Ok(None);
        };
        Ok(connection
            .prepare_cached(
                "SELECT semantic_key FROM resolution_semantic_sites
                 WHERE blob_id=?1 AND source_site=?2 AND semantic_role='reference'",
            )?
            .query_row(rusqlite::params![blob, source_site], |row| {
                row.get::<_, u32>(0)
            })
            .optional()?
            .map(|reference| SemanticId::local(ordinal, reference)))
    }
    fn selected_blob_for_fragment(
        &self,
        fragment: BindingFragmentId,
        cancellation: &CancellationToken,
    ) -> StoreResult<Option<Option<i64>>> {
        if cancellation.is_cancelled() {
            return Ok(None);
        }
        let ordinal = SelectedResolutionMountOrdinal::new(fragment.ordinal());
        if self.selection.persisted_mount_record(ordinal)?.is_none() {
            return Ok(Some(None));
        }
        Ok(Some(Some(self.mount(ordinal)?.blob_id())))
    }
    fn selected_blob_gap_reason_provenance(
        &self,
        blob: i64,
        fragment: BindingFragmentId,
        reasons: &[SemanticId],
        cancellation: &CancellationToken,
    ) -> StoreResult<Option<Vec<SelectedGapReasonProvenance>>> {
        if !self.validate_selected_interiors(cancellation)? {
            return Ok(None);
        }
        let ordinal = SelectedResolutionMountOrdinal::new(fragment.ordinal());
        if self.mount(ordinal)?.blob_id() != blob {
            return Ok(Some(Vec::new()));
        }
        let mut keys = Vec::new();
        for &reason in reasons {
            if cancellation.is_cancelled() {
                return Ok(None);
            }
            if reason.shared_name_id().is_some() {
                continue;
            }
            if let Some((reason_mount, key)) = self.authority.ordinary_gap_reason(reason)?
                && reason_mount == ordinal
            {
                keys.push(i64::from(key));
            }
        }
        if keys.is_empty() {
            return Ok(Some(Vec::new()));
        }
        let key_array = json_array(keys);
        self.read_statement(cancellation, |conn| {
            let mut statement = conn.prepare_cached(typed_rows::GAP_REASON_PROVENANCE_SQL)?;
            let rows = statement.query_map(rusqlite::params![blob, key_array], |row| {
                Ok((
                    row.get::<_, u32>(0)?,
                    row.get::<_, u32>(1)?,
                    row.get::<_, i64>(2)?,
                ))
            })?;
            let mut result = Vec::new();
            for row in rows {
                let (key, site, origin) = row?;
                result.push(SelectedGapReasonProvenance::new(
                    fragment,
                    SemanticId::local(fragment.ordinal(), key),
                    brokk_bifrost_core::analyzer::resolution_facts::ResolutionSiteId::new(site),
                    super::resolution_prepare::resolution_rows::gap_origin_from_code(origin)?,
                ));
            }
            Ok(Some(result))
        })
    }
    fn jvm_external_owner_is_indexed(
        &self,
        owner: &crate::analyzer::resolution::ExternalOwnerIdentity,
    ) -> StoreResult<bool> {
        self.external_owner_type_is_indexed(owner)
    }
    fn binary_operation_type_provider(
        &self,
    ) -> Option<&dyn super::language_support::BinaryOperationTypeProvider> {
        self.binary_operation_type_provider
    }
    fn selected_type_heads(&self) -> Option<&dyn super::language_support::SelectedTypeHeadSource> {
        self.type_heads
    }
    fn selected_model_language(
        &self,
        token: SemanticId,
        cancellation: &CancellationToken,
    ) -> StoreResult<Option<Language>> {
        Ok(self
            .model_declaration(token, cancellation)?
            .and_then(|owner| (owner.declaration.language == "python").then_some(Language::Python)))
    }
    fn selected_model_projection(
        &self,
        token: SemanticId,
        kind: brokk_bifrost_core::analyzer::resolution_facts::BindingProjectionKind,
        receivers: &[crate::analyzer::resolution::ResolutionSlotValue],
        cancellation: &CancellationToken,
    ) -> StoreResult<
        Option<(
            Vec<crate::analyzer::resolution::ResolutionSlotValue>,
            ResolutionCompletion,
        )>,
    > {
        self.project_model_value(token, kind, receivers, cancellation)
    }

    fn selected_access_reference(
        &self,
        reference: SemanticId,
        cancellation: &CancellationToken,
    ) -> StoreResult<Option<crate::analyzer::resolution::fact_source::SelectedAccessReference>>
    {
        self.read_access_reference(reference, cancellation)
    }

    fn selected_access_declaration(
        &self,
        definition: SemanticId,
        cancellation: &CancellationToken,
    ) -> StoreResult<Option<crate::analyzer::resolution::fact_source::SelectedAccessDeclaration>>
    {
        self.read_access_declaration(definition, cancellation)
    }

    fn receiver_proof_services(
        &self,
    ) -> Option<&dyn crate::analyzer::resolution::receiver_proof_services::ReceiverProofServices>
    {
        self.receiver_proof_services
            .as_ref()
            .map(|services| services as &dyn crate::analyzer::resolution::receiver_proof_services::ReceiverProofServices)
    }

    fn selected_receiver_proof_question(
        &self,
        application: SemanticId,
        transfer: Option<(SemanticId, SemanticId)>,
        cancellation: &CancellationToken,
    ) -> StoreResult<Option<crate::analyzer::semantic::read_ledger::SelectedReceiverProofQuestion>>
    {
        self.receiver_proof_question(application, transfer, cancellation)
    }

    fn selected_base_receiver_context_question(
        &self,
        reference: SemanticId,
        cancellation: &CancellationToken,
    ) -> StoreResult<Option<crate::analyzer::semantic::read_ledger::SelectedReceiverProofQuestion>>
    {
        self.base_receiver_context_question(reference, cancellation)
    }

    fn conditional_type_productions(
        &self,
        slots: &[SemanticId],
        cancellation: &CancellationToken,
    ) -> StoreResult<Vec<crate::analyzer::resolution::fact_source::ConditionalTypeProduction>> {
        if !self.validate_selected_interiors(cancellation)? {
            return Ok(Vec::new());
        }
        super::resolution_operation::rust_macro_types::productions(
            self.selection,
            self.type_heads,
            slots,
            cancellation,
        )
    }

    fn closure_binder_contexts(
        &self,
        binders: &[SemanticId],
        cancellation: &CancellationToken,
    ) -> StoreResult<Vec<crate::analyzer::resolution::fact_source::ClosureBinderContext>> {
        if !self.validate_selected_interiors(cancellation)? {
            return Ok(Vec::new());
        }
        super::resolution_operation::rust_closure_literals::binder_contexts(
            self.selection,
            binders,
            cancellation,
        )
    }

    fn formal_function_shapes(
        &self,
        owners: &[SemanticId],
        cancellation: &CancellationToken,
    ) -> StoreResult<Vec<crate::analyzer::resolution::fact_source::FormalFunctionShape>> {
        if !self.validate_selected_interiors(cancellation)? {
            return Ok(Vec::new());
        }
        super::resolution_operation::rust_function_shapes::shapes(
            self.selection,
            owners,
            cancellation,
        )
    }

    fn supports_conditional_type_seeds(&self) -> bool {
        self.selection.has_conditional_type_seeds()
    }

    fn conditional_type_seeds(
        &self,
        slots: &[SemanticId],
        reader: &dyn crate::analyzer::resolution::fact_source::ConditionalOwnerApplicationReader,
        cancellation: &CancellationToken,
    ) -> StoreResult<Vec<crate::analyzer::resolution::ConditionalTypeSeedRead>> {
        if !self.selection.has_conditional_type_seeds() {
            return Ok(Vec::new());
        }
        if !self.validate_selected_interiors(cancellation)? {
            return Ok(Vec::new());
        }
        // The selected model authority names the declaration behind a token a
        // hook read from a settled reference answer (#22038).
        struct SelectedModels<'s, 'a, 'b>(&'s SelectedResolutionTypedSource<'a, 'b>);
        impl crate::analyzer::resolution::fact_source::ConditionalModelDeclarations
            for SelectedModels<'_, '_, '_>
        {
            fn model_symbol(
                &self,
                token: SemanticId,
                cancellation: &CancellationToken,
            ) -> StoreResult<Option<crate::analyzer::resolution::fact_source::ConditionalModelSymbol>>
            {
                use crate::analyzer::semantic_model::SemanticModelSymbolKind as Kind;
                Ok(self.0.model_declaration(token, cancellation)?.map(|owner| {
                    let declaration = &owner.declaration;
                    crate::analyzer::resolution::fact_source::ConditionalModelSymbol {
                        qualified_name: declaration.qualified_name.clone(),
                        class: declaration.kind == Kind::Class,
                        function: matches!(declaration.kind, Kind::Function | Kind::Method),
                        ambiguous: declaration.composed_identity().ambiguous,
                    }
                }))
            }
        }
        let models = SelectedModels(self);
        let mut seeds = Vec::new();
        for &slot in slots {
            if cancellation.is_cancelled() {
                return Ok(Vec::new());
            }
            let Some(ordinal) = slot.ordinal() else {
                continue;
            };
            if ordinal as usize >= self.selection.persisted_mount_count() {
                continue;
            }
            let mount = self.mount(SelectedResolutionMountOrdinal::new(ordinal))?;
            let language = mount.semantic_language();
            if let Some(support) = super::store_language_support(language) {
                let context = crate::analyzer::resolution::ConditionalTypeSeedContext::new(
                    &self.context_identities,
                )
                .with_reader(reader)
                .with_models(&models);
                let outcome = support.selected_conditional_type_seed(
                    self.selection,
                    slot,
                    &context,
                    cancellation,
                )?;
                #[cfg(any(test, feature = "test-support"))]
                crate::analyzer::resolution::fact_resolution::receiver_proof_tests::with_receiver_proof_test_decorator(|decorator| {
                    decorator.conditional_seed_evaluated(mount.persisted_relative_path(), &outcome);
                });
                if !matches!(
                    outcome,
                    crate::analyzer::resolution::ConditionalTypeSeedRead::NotProvided
                ) {
                    seeds.push(outcome);
                }
            }
        }
        Ok(seeds)
    }

    fn deferred_base_receiver_intent(
        &self,
        slot: SemanticId,
        reader: &dyn crate::analyzer::resolution::fact_source::DeferredBaseReceiverIntentReader,
        cancellation: &CancellationToken,
    ) -> StoreResult<crate::analyzer::resolution::fact_source::DeferredBaseReceiverIntentRead> {
        use crate::analyzer::resolution::fact_source::DeferredBaseReceiverIntentRead;
        let Some(ordinal) = slot.ordinal() else {
            return Ok(DeferredBaseReceiverIntentRead::NotProvided);
        };
        if ordinal as usize >= self.selection.persisted_mount_count() {
            return Ok(DeferredBaseReceiverIntentRead::NotProvided);
        }
        let mount = self.mount(SelectedResolutionMountOrdinal::new(ordinal))?;
        match super::store_language_support(mount.semantic_language()) {
            Some(support) => {
                support.selected_deferred_base_receiver_intent(slot, reader, cancellation)
            }
            None => Ok(DeferredBaseReceiverIntentRead::NotProvided),
        }
    }

    fn qualified_member_registrations(
        &self,
    ) -> &'static [crate::analyzer::resolution::fact_source::QualifiedMemberRegistration] {
        if self.selection.has_registered_member_semantics() {
            super::language_support::qualified_member_registrations()
        } else {
            &[]
        }
    }

    fn implicit_appended_base(
        &self,
        owner: SemanticId,
        written_targets: &[SemanticId],
        cancellation: &CancellationToken,
    ) -> StoreResult<Option<crate::analyzer::resolution::ImplicitAppendedBase>> {
        let Some(ordinal) = owner.ordinal() else {
            return Ok(None);
        };
        let mount = self.mount(SelectedResolutionMountOrdinal::new(ordinal))?;
        if mount.semantic_language() != Language::Python {
            return Ok(None);
        }
        let provider = self
            .implicit_input_provider
            .ok_or_else(|| StoreError::new("implicit input read authority is unavailable"))?;
        provider.validate_current_use(Language::Python, cancellation)?;
        let mut generic = false;
        let outcome = self.visit_generic_formal_pages_for_owners(
            TypedFactRequest::new(&[owner]),
            cancellation,
            &mut TypedFactPageVisitor::new(&mut |page| {
                generic |= !page.is_empty();
                Ok(true)
            }),
        )?;
        if !outcome.is_exhausted() || outcome.evidence() != &ResolutionCompletion::Complete {
            return Ok(Some(crate::analyzer::resolution::ImplicitAppendedBase {
                target: None,
                suppressing_target: None,
                written_objects: crate::analyzer::resolution::ImplicitWrittenBaseObjects::Unproven,
                factory_unmodified: None,
                completion: outcome
                    .evidence()
                    .combine(&ResolutionCompletion::incomplete([
                        ResolutionIncompleteReason::UnsupportedSemantic(owner),
                    ])),
            }));
        }
        if !generic {
            return Ok(None);
        }
        let completion = if provider.workspace_module_may_shadow("typing", cancellation)? {
            ResolutionCompletion::incomplete([ResolutionIncompleteReason::UnsupportedSemantic(
                owner,
            )])
        } else {
            ResolutionCompletion::Complete
        };
        let factory = self.implicit_model_class("typing._GenericAlias", cancellation)?;
        let factory_unmodified =
            provider.implicit_generic_factory_preserved(factory, cancellation)?;
        let written_objects =
            self.implicit_generic_written_objects(written_targets, cancellation)?;
        let (target, suppressing_target) = if factory_unmodified
            && written_objects == crate::analyzer::resolution::ImplicitWrittenBaseObjects::Proven
        {
            (
                self.implicit_model_class("typing.Generic", cancellation)?,
                self.implicit_model_class("typing.Protocol", cancellation)?,
            )
        } else {
            (None, None)
        };
        provider.validate_current_use(Language::Python, cancellation)?;
        Ok(Some(crate::analyzer::resolution::ImplicitAppendedBase {
            target,
            suppressing_target,
            written_objects,
            factory_unmodified: Some(factory_unmodified),
            completion,
        }))
    }

    fn classify_rust_unseeded_reference(
        &self,
        reference: SemanticId,
        cancellation: &CancellationToken,
    ) -> StoreResult<Option<crate::analyzer::resolution::model::RustUnseededReferenceClassification>>
    {
        if cancellation.is_cancelled() {
            return Ok(Some(
                crate::analyzer::resolution::model::RustUnseededReferenceClassification::Unclassified,
            ));
        }
        let Some(selected_read) = &self.selected_read else {
            return Ok(None);
        };
        selected_read
            .classify_rust_unseeded_reference(
                reference,
                super::rust_unit_summaries::rust_unit_summary_derivation_identity(),
            )
            .map(Some)
    }

    fn implicit_base_inputs(
        &self,
        owner: SemanticId,
        cancellation: &CancellationToken,
    ) -> StoreResult<Option<crate::analyzer::resolution::ImplicitBaseInputs>> {
        if let Some(inputs) = self.model_implicit_inputs(owner, cancellation)? {
            return Ok(Some(inputs));
        }
        let Some(_environment) = self.implicit_environment else {
            return Ok(None);
        };
        if !self.validate_selected_interiors(cancellation)? {
            return Ok(None);
        }
        let language = if let Some(ordinal) = owner.ordinal() {
            self.mount(SelectedResolutionMountOrdinal::new(ordinal))?
                .semantic_language()
        } else if let Some(entry) = self.intrinsic_entry(owner) {
            entry.language
        } else {
            return Ok(None);
        };
        let provider = self
            .implicit_input_provider
            .ok_or_else(|| StoreError::new("implicit input read authority is unavailable"))?;
        provider.validate_current_use(language, cancellation)?;
        let answer = self.implicit_inputs.read(owner, cancellation, || {
            provider.read_inputs(language, owner, cancellation)
        });
        provider.validate_current_use(language, cancellation)?;
        answer
    }

    fn intrinsic_member_inventory(
        &self,
        owner: SemanticId,
        cancellation: &CancellationToken,
    ) -> StoreResult<Option<crate::analyzer::resolution::universe::IntrinsicMemberInventory>> {
        if self.implicit_environment.is_none() || cancellation.is_cancelled() {
            return Ok(None);
        }
        let Some(entry) = self.intrinsic_entry(owner) else {
            return Ok(None);
        };
        // A foreign intrinsic owner cannot borrow this language's versioned
        // authority. JVM owners retain their selected declaration check.
        if !crate::analyzer::resolution::universe::requires_selected_scope(entry.language) {
            return Ok(None);
        }
        Ok(
            crate::analyzer::resolution::universe::closed_intrinsic_member_inventory(
                entry.identity_spelling,
                self.implicit_language_version,
            ),
        )
    }

    fn jvm_intrinsic_owner_is_unshadowed(
        &self,
        owner_fqn: &str,
        cancellation: &CancellationToken,
    ) -> StoreResult<bool> {
        if cancellation.is_cancelled() {
            return Ok(false);
        }
        let unshadowed = self.read_statement(cancellation, |connection| {
            let unshadowed = super::resolution_operation::selected_jvm_declaration_owner(
                super::resolution_operation::nominal_rules::jvm_external_owner_relations(),
                connection,
                self.model_authority.as_deref(),
                &self.external_providers,
                owner_fqn,
                self.external_inventory_generation()?,
            )?
            .is_none();
            let unindexed =
                if brokk_bifrost_jvm::intrinsics::source_language_root_member_inventory(owner_fqn)
                    .is_some()
                {
                    !self.intrinsic_owner_is_indexed(connection, "jvm-intrinsic", owner_fqn)?
                } else {
                    true
                };
            Ok(Some(unshadowed && unindexed))
        })?;
        Ok(unshadowed.unwrap_or(false))
    }

    fn selected_jvm_declaration_owner(
        &self,
        owner_fqn: &str,
        cancellation: &CancellationToken,
    ) -> StoreResult<Option<Option<crate::analyzer::resolution::ExternalOwnerIdentity>>> {
        if cancellation.is_cancelled() {
            return Ok(None);
        }
        Ok(self
            .read_statement(cancellation, |connection| {
                super::resolution_operation::selected_jvm_declaration_owner(
                    super::resolution_operation::nominal_rules::jvm_external_owner_relations(),
                    connection,
                    self.model_authority.as_deref(),
                    &self.external_providers,
                    owner_fqn,
                    self.external_inventory_generation()?,
                )
                .map(Some)
            })?
            .flatten())
    }

    fn generated_item_binding_scope(
        &self,
        reference: SemanticId,
        cancellation: &CancellationToken,
    ) -> StoreResult<brokk_bifrost_core::analyzer::language_knowledge::GeneratedItemBindingScope>
    {
        use brokk_bifrost_core::analyzer::language_knowledge::GeneratedItemBindingScope;
        if cancellation.is_cancelled() {
            return Ok(GeneratedItemBindingScope::NoGenerator);
        }
        let Some(ordinal) = reference.ordinal() else {
            return Ok(GeneratedItemBindingScope::NoGenerator);
        };
        Ok(crate::analyzer::semantic::languages::language_knowledge(
            self.mount(SelectedResolutionMountOrdinal::new(ordinal))?
                .semantic_language(),
        )
        .map_or(GeneratedItemBindingScope::NoGenerator, |support| {
            support.generated_item_binding_scope()
        }))
    }

    fn generated_item_dischargeable_reasons(
        &self,
        reference: SemanticId,
        reasons: &[SemanticId],
        targets: &[SemanticId],
        cancellation: &CancellationToken,
    ) -> StoreResult<Option<BTreeSet<SemanticId>>> {
        use brokk_bifrost_core::analyzer::language_knowledge::GeneratedItemBindingScope;
        if cancellation.is_cancelled() {
            return Ok(None);
        }
        if self.generated_item_binding_scope(reference, cancellation)?
            == GeneratedItemBindingScope::NoGenerator
        {
            return Ok(Some(BTreeSet::new()));
        }
        let mut discharged = BTreeSet::new();
        let Some(reference_key) = reference.local_key() else {
            return Ok(Some(discharged));
        };
        let mut reasons_by_mount = HashMap::<u32, Vec<(SemanticId, u32)>>::default();
        // Callers pass only lexical gap reasons: additive (named) reasons are
        // discharged by the caller before this read, and gap provenance never
        // carries a shared name. A shared reason has no local key, so it
        // cannot take the staged branch below and reaches
        // `ordinary_gap_reason`, which asserts it is not shared.
        for &reason in reasons {
            // A staged interior's scope heads and binder paths are not in the
            // ordinary typed source, so its scope relation is not readable
            // here. Keep the established discharge for staged reasons rather
            // than making every staged expansion incomplete. This is a known
            // rare fail-open for block-level generated items inside staged
            // interiors; see #16767.
            if reason
                .local_key()
                .is_some_and(|key| !super::resolution_stage::allocation::is_ordinary_key(key))
            {
                discharged.insert(reason);
                continue;
            }
            // A reason this source cannot place (no selected mount) keeps its
            // doubt.
            let Some((mount, key)) = self.authority.ordinary_gap_reason(reason)? else {
                continue;
            };
            // A lexical reason is opened by the reference's own lookup, so its
            // gap scope is in the reference's fragment. A reason of another
            // fragment has no comparable scope and keeps its doubt.
            if reference.ordinal() != Some(mount.get()) {
                continue;
            }
            // A staged reference has no ordinary lexical paths to place its
            // scope. Preserve the established discharge for ordinary reasons
            // until #16767 adds staged positive placement. This inherits its
            // known rare fail-open for a staged reference in an inner scope.
            if !super::resolution_stage::allocation::is_ordinary_key(reference_key) {
                discharged.insert(reason);
                continue;
            }
            reasons_by_mount
                .entry(mount.get())
                .or_default()
                .push((reason, key));
        }
        if !targets.is_empty() {
            for (ordinal, reason_rows) in reasons_by_mount {
                if cancellation.is_cancelled() {
                    return Ok(None);
                }
                let mount = self.mount(SelectedResolutionMountOrdinal::new(ordinal))?;
                let reason_keys = reason_rows.iter().map(|(_, key)| *key).collect::<Vec<_>>();
                let target_keys = targets
                    .iter()
                    .map(|target| {
                        if target.ordinal() == Some(ordinal) {
                            target.local_key().map(i64::from).unwrap_or(-1)
                        } else {
                            -1
                        }
                    })
                    .collect::<Vec<_>>();
                let read = self
                    .authority
                    .read_authority(&mount, cancellation, |connection| {
                        // Keep the established discharge for rooted or
                        // route-only non-first path segments. A terminal with
                        // a prefix reference inherits its qualifier's doubt
                        // in the evaluator (#17471); longer paths still lose
                        // it at their intermediate segments.
                        if connection.query_row(
                            typed_rows::GENERATED_ITEM_QUALIFIED_SEGMENT_SQL,
                            rusqlite::params![mount.blob_id(), reference_key],
                            |row| row.get::<_, bool>(0),
                        )? {
                            return Ok(reason_keys.iter().copied().collect());
                        }
                        let mut heads = HashMap::<u32, Vec<i64>>::default();
                        let mut statement =
                            connection.prepare_cached(typed_rows::GENERATED_ITEM_GAP_SCOPES_SQL)?;
                        let rows = statement.query_map(
                            rusqlite::params![
                                mount.blob_id(),
                                serde_json::to_string(&reason_keys).expect("reason keys serialize")
                            ],
                            |row| Ok((row.get::<_, u32>(0)?, row.get::<_, i64>(1)?)),
                        )?;
                        for row in rows {
                            let (reason, head) = row?;
                            heads.entry(reason).or_default().push(head);
                        }
                        let mut nodes =
                            HashMap::<i64, (Option<i64>, BTreeSet<i64>, bool)>::default();
                        let mut fallback_nodes = HashMap::<i64, i64>::default();
                        use crate::analyzer::resolution::LoweringGapOrigin;
                        use brokk_bifrost_core::analyzer::resolution_facts::ResolutionGapKind;
                        use brokk_bifrost_core::analyzer::structural::resolution::{
                            ALL_RESOLUTION_COMPLETION_REASON_KINDS, ResolutionCompletionReasonKind,
                        };
                        let unsupported = super::resolution_prepare::resolution_rows::code(
                            ALL_RESOLUTION_COMPLETION_REASON_KINDS,
                            ResolutionCompletionReasonKind::UnsupportedSemantic,
                        );
                        let fallback_origins = [
                            ResolutionGapKind::UnexpandedItemMacro,
                            ResolutionGapKind::UnsupportedHierarchyTraversal,
                            ResolutionGapKind::UnsupportedPlacementBoundary,
                        ]
                        .map(|kind| {
                            super::resolution_prepare::resolution_rows::gap_origin_code(
                                LoweringGapOrigin::Extracted(kind),
                            )
                        });

                        let mut statement =
                            connection.prepare_cached(typed_rows::GENERATED_ITEM_ANCESTRY_SQL)?;
                        let rows = statement.query_map(
                            rusqlite::params![
                                mount.blob_id(),
                                reference_key,
                                unsupported,
                                serde_json::to_string(&fallback_origins)
                                    .expect("fallback origins serialize")
                            ],
                            |row| {
                                Ok((
                                    row.get::<_, i64>(0)?,
                                    row.get::<_, Option<i64>>(1)?,
                                    row.get::<_, Option<i64>>(2)?,
                                    row.get::<_, bool>(3)?,
                                    row.get::<_, Option<i64>>(4)?,
                                    row.get::<_, bool>(5)?,
                                ))
                            },
                        )?;
                        for row in rows {
                            let (node, scope, next, seed, catalog, fallback) = row?;
                            if catalog.is_none() {
                                return Ok(BTreeSet::new());
                            }
                            let entry = nodes
                                .entry(node)
                                .or_insert_with(|| (scope, BTreeSet::new(), seed));
                            if entry.0 != scope {
                                return Ok(BTreeSet::new());
                            }
                            if let Some(next) = next {
                                if fallback {
                                    if fallback_nodes
                                        .insert(next, node)
                                        .is_some_and(|previous| previous != node)
                                    {
                                        return Ok(BTreeSet::new());
                                    }
                                } else {
                                    entry.1.insert(next);
                                }
                            }
                            entry.2 |= seed;
                        }
                        let seeds = nodes
                            .iter()
                            .filter_map(|(&node, data)| data.2.then_some(node))
                            .collect::<Vec<_>>();
                        if seeds.len() != 1 {
                            return Ok(BTreeSet::new());
                        }
                        let mut current = seeds[0];
                        let mut chain = Vec::new();
                        let mut seen = BTreeSet::new();
                        while let Some((scope, next, _)) = nodes.get(&current) {
                            if !seen.insert(current) || next.len() > 1 {
                                return Ok(BTreeSet::new());
                            }
                            chain.push((current, *scope));
                            let Some(&following) = next.iter().next() else {
                                break;
                            };
                            current = following;
                        }
                        let scope_at = |node: i64| -> Option<i64> {
                            let node = fallback_nodes.get(&node).copied().unwrap_or(node);
                            let position = chain.iter().position(|(key, _)| *key == node)?;
                            chain[position..].iter().find_map(|(_, scope)| *scope)
                        };
                        let scopes = chain
                            .iter()
                            .filter_map(|(_, scope)| *scope)
                            .collect::<Vec<_>>();
                        let mut declarations = Vec::<(usize, i64)>::new();
                        let mut imports = Vec::<(i64, bool)>::new();
                        let mut statement = connection
                            .prepare_cached(typed_rows::GENERATED_ITEM_ENCLOSING_BINDING_SQL)?;
                        let rows = statement.query_map(
                            rusqlite::params![
                                mount.blob_id(),
                                reference_key,
                                serde_json::to_string(&target_keys).expect("target keys serialize")
                            ],
                            |row| {
                                Ok((
                                    row.get::<_, u8>(0)?,
                                    row.get::<_, Option<usize>>(1)?,
                                    row.get::<_, i64>(2)?,
                                    row.get::<_, bool>(3)?,
                                ))
                            },
                        )?;
                        for row in rows {
                            let (kind, target, node, glob) = row?;
                            if !seen.contains(&node) && !fallback_nodes.contains_key(&node) {
                                continue;
                            }
                            let Some(scope) = scope_at(node) else {
                                return Ok(BTreeSet::new());
                            };
                            if kind == 0 {
                                if let Some(target) = target {
                                    declarations.push((target, scope));
                                }
                            } else {
                                imports.push((scope, glob));
                            }
                        }
                        let mut result = BTreeSet::<u32>::new();
                        for (&reason, gap_heads) in &heads {
                            let [gap_head] = gap_heads.as_slice() else {
                                continue;
                            };
                            let Some(gap) = scope_at(*gap_head) else {
                                continue;
                            };
                            let mut keep = false;
                            for index in 0..targets.len() {
                                let declaration_scopes = declarations
                                    .iter()
                                    .filter_map(|&(i, scope)| (i == index).then_some(scope))
                                    .collect::<BTreeSet<_>>();
                                if !declaration_scopes.is_empty() {
                                    let binders =
                                        declaration_scopes.into_iter().collect::<Vec<_>>();
                                    if !generated_item_scope_proof(&scopes, &binders, gap) {
                                        keep = true;
                                        break;
                                    }
                                    continue;
                                }
                                // Imports are candidate paths, not proof that a
                                // glob exports this target. An enclosing candidate
                                // therefore still matters behind a nested glob.
                                let Some(gap_position) =
                                    scopes.iter().position(|scope| *scope == gap)
                                else {
                                    keep = true;
                                    break;
                                };
                                if !generated_item_scope_proof(&scopes, &[gap], gap)
                                    || imports.iter().any(|(scope, _)| {
                                        !generated_item_scope_proof(&scopes, &[*scope], *scope)
                                    })
                                {
                                    keep = true;
                                    break;
                                }
                                if imports.iter().any(|(scope, glob)| *scope == gap && !glob) {
                                    continue;
                                }
                                if imports.iter().any(|(scope, _)| {
                                    scopes
                                        .iter()
                                        .position(|candidate| candidate == scope)
                                        .is_none_or(|position| position >= gap_position)
                                }) {
                                    keep = true;
                                    break;
                                }
                                if !imports.iter().any(|(_, glob)| !glob) {
                                    keep = true;
                                    break;
                                }
                            }
                            if !keep {
                                result.insert(reason);
                            }
                        }
                        Ok(result)
                    })?;
                let Some(read) = read else { return Ok(None) };
                for (reason, key) in reason_rows {
                    if read.contains(&key) {
                        discharged.insert(reason);
                    }
                }
            }
        }
        Ok(Some(discharged))
    }

    fn named_argument_label_for_reference(
        &self,
        reference: SemanticId,
        cancellation: &CancellationToken,
    ) -> StoreResult<NamedArgumentLabelRead> {
        self.read_named_argument_label_for_reference(reference, cancellation)
    }

    fn callable_parameter_for_label(
        &self,
        callable: SemanticId,
        label: &str,
        cancellation: &CancellationToken,
    ) -> StoreResult<Option<SemanticId>> {
        self.read_callable_parameter_for_label(callable, label, cancellation)
    }

    #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
    fn lookup_namespace(
        &self,
        lookup: SemanticId,
        cancellation: &CancellationToken,
    ) -> StoreResult<Option<brokk_bifrost_core::analyzer::resolution_facts::ResolutionNamespace>>
    {
        let names = self
            .selection
            .shared_name_table()
            .interner(self.selection.connection());
        let Some(name) = lookup
            .shared_name_id()
            .and_then(|name| names.to_persisted(name))
        else {
            return Ok(None);
        };
        let result = self.read_statement(cancellation, |_conn| {
            Ok(
                super::resolution_prepare::resolution_rows::read_stored_lookup_recipes(
                    self.selection,
                    &[i64::from(name.get())],
                    cancellation,
                )?
                .map(|recipes| {
                    recipes
                        .get(&i64::from(name.get()))
                        .map(|recipe| recipe.namespace())
                }),
            )
        })?;
        Ok(result.flatten())
    }

    fn selection_has_java_semantics(&self) -> bool {
        self.selection.has_java_semantics()
    }

    fn selection_has_jvm_semantics(&self) -> bool {
        self.selection.has_jvm_semantics()
    }

    fn external_argument_proof_reasons(
        &self,
        definitions: &[SemanticId],
        receiver_reasons: &[SemanticId],
        cancellation: &CancellationToken,
    ) -> StoreResult<Option<Vec<SemanticId>>> {
        SelectedResolutionTypedSource::external_argument_proof_reasons(
            self,
            definitions,
            receiver_reasons,
            cancellation,
        )
    }

    fn external_receiver_argument_reasons(
        &self,
        definitions: &[SemanticId],
        reasons: &[SemanticId],
        cancellation: &CancellationToken,
    ) -> StoreResult<Option<Vec<SemanticId>>> {
        SelectedResolutionTypedSource::external_receiver_argument_reasons(
            self,
            definitions,
            reasons,
            cancellation,
        )
    }

    fn external_callable_result_type_identities(
        &self,
        definitions: &[SemanticId],
        cancellation: &CancellationToken,
    ) -> StoreResult<Option<Vec<(SemanticId, SemanticId)>>> {
        SelectedResolutionTypedSource::external_callable_result_type_identities(
            self,
            definitions,
            cancellation,
        )
    }

    fn fragment_call_target_precedence(
        &self,
        fragment: BindingFragmentId,
        namespace: brokk_bifrost_core::analyzer::resolution_facts::ResolutionNamespace,
        ordinal: u32,
    ) -> StoreResult<u32> {
        let language = self.fragment_language(fragment)?;
        Ok(
            crate::analyzer::semantic::languages::language_knowledge(language)
                .and_then(|support| support.call_target_lookup_routes())
                .and_then(|routes| routes.iter().find(|(_, candidate)| *candidate == namespace))
                .map_or(ordinal, |(rank, _)| *rank),
        )
    }

    fn fragment_language(&self, fragment: BindingFragmentId) -> StoreResult<Language> {
        let Some(ordinal) = self.selection.mount_ordinal_for_fragment(fragment) else {
            return Ok(Language::None);
        };
        Ok(self
            .selection
            .mount_record_by_ordinal(ordinal)?
            .semantic_language())
    }

    fn fragment_type_qualifiers_search_companion_members(
        &self,
        fragment: BindingFragmentId,
    ) -> StoreResult<bool> {
        let Some(ordinal) = self.selection.mount_ordinal_for_fragment(fragment) else {
            return Ok(false);
        };
        let record = self.selection.mount_record_by_ordinal(ordinal)?;
        Ok(language_type_qualifiers_search_companion_members(
            record.semantic_language(),
        ))
    }

    fn intrinsic_reverse_index_uses_shared_type_names(&self) -> bool {
        true
    }

    fn qualify_selection_path(
        &self,
        reference: SemanticId,
        path: &mut crate::analyzer::resolution::PartialPath,
        cancellation: &CancellationToken,
    ) -> StoreResult<Option<bool>> {
        super::resolution_operation::rust_crate_access::qualify_import_path(
            self.selection,
            reference,
            path,
            cancellation,
        )
    }

    fn rust_crate_access(
        &self,
        crate_key: [u8; 32],
        base_blobs: &[(BindingFragmentId, i64)],
        reference: Option<&SelectedTypedRow<LoweredRustReferenceContext>>,
        definition: Option<&SelectedTypedRow<LoweredRustDeclarationAuthority>>,
    ) -> StoreResult<Option<crate::analyzer::resolution::DeclarationAccessDecision>> {
        super::resolution_operation::rust_crate_access::access(
            self.selection,
            crate_key,
            base_blobs,
            reference,
            definition,
        )
    }

    /// The crate-set visibility decision for one `pub(crate)` route.
    ///
    /// This reads the tier-1 crate rows, not the resolution interior, so it
    /// belongs on the selected typed source whatever the interior serves. The
    /// trait default answers `None`, which is "no decision" and silently
    /// admits a private route, so this override is not optional.
    fn rust_crate_set_access(
        &self,
        crate_key: [u8; 32],
        base_blobs: &[(BindingFragmentId, i64)],
        reference: Option<&SelectedTypedRow<LoweredRustReferenceContext>>,
        definition: Option<&SelectedTypedRow<LoweredRustDeclarationAuthority>>,
    ) -> StoreResult<Option<crate::analyzer::resolution::DeclarationAccessDecision>> {
        super::resolution_operation::rust_crate_access::set_access(
            self.selection,
            crate_key,
            base_blobs,
            reference,
            definition,
        )
    }

    /// Only an ordinary selected declaration can name persisted impl rows.
    /// Resolved trait endpoints name workspace declarations, so they cannot
    /// establish the standard-library Deref identity and are excluded here.
    #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
    fn rust_receiver_impl_targets(
        &self,
        owner: SemanticId,
        cancellation: &CancellationToken,
    ) -> StoreResult<Vec<SemanticId>> {
        let (ordinal, key) = match rust_fragment_coordinate(&self.authority, owner, cancellation)? {
            RustFragmentCoordinate::FragmentLocal(coordinate) => coordinate,
            RustFragmentCoordinate::Cancelled | RustFragmentCoordinate::Unplaced => {
                return Ok(Vec::new());
            }
        };
        // One indexed statement for the common empty case. The target lookup is
        // an identifier value selected through the impl's structured children.

        let coordinates = self
            .selection
            .connection()
            .prepare_cached(RUST_RECEIVER_IMPL_TARGETS_SQL)?
            .query_map(rusqlite::params![ordinal.get(), key], |row| {
                Ok((row.get::<_, u32>(0)?, row.get::<_, u32>(1)?))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        let mut result = Vec::with_capacity(coordinates.len());
        for (ordinal, key) in coordinates {
            if cancellation.is_cancelled() {
                return Ok(Vec::new());
            }
            let mount = self
                .selection
                .mount_record_by_ordinal(SelectedResolutionMountOrdinal::new(ordinal))?;
            result.push(crate::analyzer::resolution::mounted_site_semantic(
                mount.fragment_id(),
                brokk_bifrost_core::analyzer::resolution_facts::ResolutionSiteId::new(key),
            ));
        }
        Ok(result)
    }

    /// Asked of the tier-1 crate rows, like the two access decisions above,
    /// so it belongs on the selected typed source whatever the interior
    /// serves. Only ordinary provenance has persisted crate rows: an owner or
    /// a reference that is staged content is `Unplaced`, never an empty set.
    fn rust_implemented_traits_nameable_at(
        &self,
        owner: SemanticId,
        reference: SemanticId,
        cancellation: &CancellationToken,
    ) -> StoreResult<RustImplementedTraits> {
        // A type identity that belongs to no file is an intrinsic or a shared
        // name: nothing in the workspace declares it, so no crate row binds it.
        if owner.ordinal().is_none() {
            return Ok(RustImplementedTraits::Traits(Vec::new()));
        }
        let reference_mount = SelectedResolutionMountOrdinal::new(
            reference
                .ordinal()
                .expect("a qualified member reference is written in a selected file"),
        );
        if self
            .selection
            .mount_record_by_ordinal(reference_mount)?
            .semantic_language()
            != Language::Rust
        {
            return Ok(RustImplementedTraits::Traits(Vec::new()));
        }
        let owner = match rust_fragment_coordinate(&self.authority, owner, cancellation)? {
            RustFragmentCoordinate::FragmentLocal(coordinate) => coordinate,
            RustFragmentCoordinate::Cancelled => return Ok(RustImplementedTraits::Cancelled),
            RustFragmentCoordinate::Unplaced => return Ok(RustImplementedTraits::Unplaced),
        };
        let reference = match rust_fragment_coordinate(&self.authority, reference, cancellation)? {
            RustFragmentCoordinate::FragmentLocal(coordinate) => coordinate,
            RustFragmentCoordinate::Cancelled => return Ok(RustImplementedTraits::Cancelled),
            RustFragmentCoordinate::Unplaced => return Ok(RustImplementedTraits::Unplaced),
        };
        super::resolution_operation::rust_crate_rows::implemented_traits_nameable_at(
            self.selection,
            owner,
            reference,
            cancellation,
        )
    }

    fn rust_builtin_derive_member(
        &self,
        owner: SemanticId,
        lookup: SemanticId,
        cancellation: &CancellationToken,
    ) -> StoreResult<crate::analyzer::resolution::RustBuiltinDeriveMember> {
        use crate::analyzer::resolution::RustBuiltinDeriveMember;
        // An intrinsic or shared type identity has no source declaration.
        if owner.ordinal().is_none() {
            return Ok(RustBuiltinDeriveMember::NotDerived);
        }
        let owner = match rust_fragment_coordinate(&self.authority, owner, cancellation)? {
            RustFragmentCoordinate::FragmentLocal(coordinate) => coordinate,
            RustFragmentCoordinate::Cancelled => return Ok(RustBuiltinDeriveMember::Cancelled),
            RustFragmentCoordinate::Unplaced => return Ok(RustBuiltinDeriveMember::Unproven),
        };
        if self
            .selection
            .mount_record_by_ordinal(owner.0)?
            .semantic_language()
            != Language::Rust
        {
            return Ok(RustBuiltinDeriveMember::NotDerived);
        }
        super::resolution_operation::rust_crate_rows::builtin_derive_member(
            self.selection,
            owner,
            lookup,
            cancellation,
        )
    }

    /// Whether the reference can name this specific Rust trait, independent of its implementor.
    fn rust_trait_nameable_at(
        &self,
        owner: SemanticId,
        reference: SemanticId,
        cancellation: &CancellationToken,
    ) -> StoreResult<RustImplementedTraits> {
        // A type identity that belongs to no file is an intrinsic or a shared
        // name: nothing in the workspace declares it, so no crate row binds it.
        if owner.ordinal().is_none() {
            return Ok(RustImplementedTraits::Traits(Vec::new()));
        }
        let reference_mount = SelectedResolutionMountOrdinal::new(
            reference
                .ordinal()
                .expect("a qualified member reference is written in a selected file"),
        );
        if self
            .selection
            .mount_record_by_ordinal(reference_mount)?
            .semantic_language()
            != Language::Rust
        {
            return Ok(RustImplementedTraits::Traits(Vec::new()));
        }
        let owner = match rust_fragment_coordinate(&self.authority, owner, cancellation)? {
            RustFragmentCoordinate::FragmentLocal(coordinate) => coordinate,
            RustFragmentCoordinate::Cancelled => return Ok(RustImplementedTraits::Cancelled),
            RustFragmentCoordinate::Unplaced => return Ok(RustImplementedTraits::Unplaced),
        };
        let reference = match rust_fragment_coordinate(&self.authority, reference, cancellation)? {
            RustFragmentCoordinate::FragmentLocal(coordinate) => coordinate,
            RustFragmentCoordinate::Cancelled => return Ok(RustImplementedTraits::Cancelled),
            RustFragmentCoordinate::Unplaced => return Ok(RustImplementedTraits::Unplaced),
        };
        super::resolution_operation::rust_crate_rows::trait_nameable_at(
            self.selection,
            owner,
            reference,
            cancellation,
        )
    }

    /// Asked of the tier-1 crate rows like the question above. A member that
    /// is staged content or belongs to no file has no persisted impl row, so
    /// its header is resolved instead.
    fn rust_impl_item_traits(
        &self,
        member: SemanticId,
        cancellation: &CancellationToken,
    ) -> StoreResult<RustImplementedTraits> {
        let Some(ordinal) = member.ordinal() else {
            return Ok(RustImplementedTraits::Unplaced);
        };
        if self
            .selection
            .mount_record_by_ordinal(SelectedResolutionMountOrdinal::new(ordinal))?
            .semantic_language()
            != Language::Rust
        {
            return Ok(RustImplementedTraits::Traits(Vec::new()));
        }
        let coordinate = match rust_fragment_coordinate(&self.authority, member, cancellation)? {
            RustFragmentCoordinate::FragmentLocal(coordinate) => coordinate,
            RustFragmentCoordinate::Cancelled => return Ok(RustImplementedTraits::Cancelled),
            RustFragmentCoordinate::Unplaced => return Ok(RustImplementedTraits::Unplaced),
        };
        super::resolution_operation::rust_crate_rows::impl_item_traits(
            self.selection,
            coordinate,
            cancellation,
        )
    }

    fn java_access_endpoints(
        &self,
        semantics: &[SemanticId],
        cancellation: &CancellationToken,
    ) -> StoreResult<Option<Vec<crate::analyzer::resolution::JavaAccessEndpoint>>> {
        java_access::read(self, semantics, cancellation)
    }

    fn jvm_access_endpoints(
        &self,
        semantics: &[SemanticId],
        cancellation: &CancellationToken,
    ) -> StoreResult<Option<Vec<crate::analyzer::resolution::JvmAccessEndpoint>>> {
        java_access::read_jvm(self, semantics, cancellation)
    }

    #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
    fn go_callable_lookups(
        &self,
        lookups: &[(BindingFragmentId, SemanticId)],
        cancellation: &CancellationToken,
    ) -> StoreResult<Option<Vec<(SemanticId, SemanticId)>>> {
        use super::resolution_lexical::{
            SelectedLookupRecipeReadOutcome, SelectedLookupRecipeRequest,
            SelectedResolutionLexicalSource,
        };

        use brokk_bifrost_core::analyzer::resolution_facts::ResolutionNamespace;
        let lexical = SelectedResolutionLexicalSource::with_authority(
            self.selection,
            Rc::clone(&self.authority),
        );
        let requests = lookups
            .iter()
            .map(|&(fragment, semantic)| SelectedLookupRecipeRequest { fragment, semantic })
            .collect::<Vec<_>>();
        let SelectedLookupRecipeReadOutcome::Ready(recipes) =
            lexical.lookup_semantic_recipes(&requests, cancellation, None)?
        else {
            return Ok(None);
        };
        let names = self
            .selection
            .shared_name_table()
            .interner(self.selection.connection());
        let mut result = Vec::new();
        for ((_, lookup), recipe) in lookups.iter().zip(recipes.iter()) {
            if cancellation.is_cancelled() {
                return Ok(None);
            }
            let Some(recipe) = recipe else {
                continue;
            };
            if recipe.identity_domain() == language_identity_domain(Language::Go)
                && matches!(
                    recipe.namespace(),
                    ResolutionNamespace::Value | ResolutionNamespace::Callable
                )
            {
                let callable = crate::analyzer::resolution::ResolutionLookupSemanticRecipe::new(
                    Language::Go,
                    ResolutionNamespace::Callable,
                    recipe.spelling(),
                )
                .semantic(&names);
                result.push((*lookup, callable));
            }
        }
        Ok(Some(result))
    }

    fn invocation_roles_for_references(
        &self,
        references: &[SemanticId],
        cancellation: &CancellationToken,
    ) -> StoreResult<Option<Vec<crate::analyzer::resolution::SelectedInvocationRole>>> {
        use crate::analyzer::resolution::{SelectedInvocationRole, mounted_site_semantic};
        use brokk_bifrost_core::analyzer::resolution_facts::ResolutionInvocationRole;
        let mut coordinates = Vec::new();
        for (ordinal, &reference) in references.iter().enumerate() {
            if cancellation.is_cancelled() {
                return Ok(None);
            }
            let Some(provenance) = self
                .authority
                .semantic_catalog_provenance(reference, cancellation)?
            else {
                return Ok(None);
            };
            if let Some(SelectedSemanticProvenance::FragmentLocal(local)) = provenance {
                coordinates.push(RequestCoordinate::new(
                    ordinal,
                    local.mount().ordinal(),
                    local.local_key().get(),
                ));
            }
        }
        let mut result = Vec::new();
        for (ordinal, keys) in group_keys(coordinates.into_iter()) {
            let mount = self.mount(ordinal)?;
            let key_array = json_array(keys);
            let Some(rows) = self.read_statement(cancellation, |conn| {
                let mut statement = conn.prepare_cached(INVOCATION_ROLES_FOR_REFERENCES_SQL)?;
                let mut rows = statement.query(rusqlite::params![mount.blob_id(), key_array])?;
                let mut result = Vec::new();
                while let Some(row) = rows.next()? {
                    if cancellation.is_cancelled() {
                        return Ok(None);
                    }
                    let label: String = row.get(1)?;
                    let role = match label.as_str() {
                        "unapply" => ResolutionInvocationRole::Unapply,
                        "unapply_seq" => ResolutionInvocationRole::UnapplySeq,
                        "direct" => ResolutionInvocationRole::Direct,
                        "apply" => ResolutionInvocationRole::Apply,
                        _ => {
                            return Err(StoreError::new(format!(
                                "unknown invocation role {label:?}"
                            )));
                        }
                    };
                    result.push(SelectedInvocationRole {
                        reference: mounted_site_semantic(
                            mount.fragment_id(),
                            brokk_bifrost_core::analyzer::resolution_facts::ResolutionSiteId::new(
                                row.get(0)?,
                            ),
                        ),
                        language: mount.semantic_language(),
                        role,
                    });
                }
                Ok(Some(result))
            })?
            else {
                return Ok(None);
            };
            result.extend(rows);
        }
        Ok(Some(result))
    }

    fn lookups_outside_implicit_root(
        &self,
        lookups: &[(BindingFragmentId, SemanticId)],
        cancellation: &CancellationToken,
    ) -> StoreResult<Option<Vec<SemanticId>>> {
        use super::resolution_lexical::{
            SelectedLookupRecipeReadOutcome, SelectedLookupRecipeRequest,
            SelectedResolutionLexicalSource,
        };

        use crate::analyzer::resolution::{
            MAX_SOURCE_ROWS_PER_BATCH, language_has_jvm_semantics, language_identity_domain,
            language_implicit_root_member_names,
        };

        let lexical = SelectedResolutionLexicalSource::with_authority(
            self.selection,
            Rc::clone(&self.authority),
        );
        let mut result = Vec::new();
        for chunk in lookups.chunks(MAX_SOURCE_ROWS_PER_BATCH) {
            let requests = chunk
                .iter()
                .map(|&(fragment, semantic)| SelectedLookupRecipeRequest { fragment, semantic })
                .collect::<Vec<_>>();
            let SelectedLookupRecipeReadOutcome::Ready(recipes) =
                lexical.lookup_semantic_recipes(&requests, cancellation, None)?
            else {
                return Ok(None);
            };
            for ((_, lookup), recipe) in chunk.iter().zip(recipes.iter()) {
                let Some(recipe) = recipe else {
                    continue;
                };
                // Java, Kotlin and Scala share one lookup identity domain, so
                // the recipe names the domain, not the source language. The
                // lookup is outside the implicit root only when no language of
                // its domain has an implicit-root member of that spelling.
                let mut languages = Language::ALL.into_iter().filter(|&language| {
                    language_identity_domain(language) == recipe.identity_domain()
                });
                let spelling = recipe.spelling();
                if languages.clone().any(language_has_jvm_semantics)
                    && languages.all(|language| {
                        !language_implicit_root_member_names(language).contains(&spelling)
                    })
                {
                    result.push(*lookup);
                }
            }
        }
        Ok((!cancellation.is_cancelled()).then_some(result))
    }

    fn generic_parameter_declarations(
        &self,
        definitions: &[SemanticId],
        cancellation: &CancellationToken,
    ) -> StoreResult<Option<Vec<SemanticId>>> {
        // A type-namespace lexical parameter is a generic parameter. Read the
        // existing native bridge instead of making impls synthetic type owners.
        let mut found = Vec::new();
        for chunk in
            definitions.chunks(crate::analyzer::resolution::MAX_TYPED_FACT_REQUESTS_PER_BATCH)
        {
            let mut coordinates = std::collections::BTreeMap::new();
            for &definition in chunk {
                let Some(provenance) = self
                    .authority
                    .semantic_catalog_provenance(definition, cancellation)?
                else {
                    return Ok(None);
                };
                if let Some(SelectedSemanticProvenance::FragmentLocal(local)) = provenance {
                    coordinates.insert(
                        (local.mount().ordinal(), local.local_key().get()),
                        definition,
                    );
                }
            }
            if coordinates.is_empty() {
                continue;
            }
            let requests = json_pair_array(
                coordinates
                    .keys()
                    .map(|(mount, key)| (i64::from(mount.get()), *key)),
            );
            let Some(rows) = self.read_statement(cancellation, |connection| {
                let mut statement =
                    connection.prepare_cached(GENERIC_PARAMETER_DECLARATIONS_SQL)?;
                let mut rows = statement.query([&requests])?;
                let mut result = Vec::new();
                while let Some(row) = rows.next()? {
                    if cancellation.is_cancelled() {
                        return Ok(None);
                    }
                    result.push(
                        coordinates[&(
                            SelectedResolutionMountOrdinal::new(row.get(0)?),
                            row.get::<_, i64>(1)?,
                        )],
                    );
                }
                Ok(Some(result))
            })?
            else {
                return Ok(None);
            };
            found.extend(rows);
        }
        Ok((!cancellation.is_cancelled()).then_some(found))
    }

    fn deferred_participation_uses_receiver(&self, language: Language) -> bool {
        language == Language::Rust
    }

    fn deferred_member_participation(
        &self,
        definitions: &[SemanticId],
        receivers: Option<&[crate::analyzer::resolution::fact_source::DeferredMemberReceiverType]>,
        cancellation: &CancellationToken,
    ) -> StoreResult<Option<Vec<bool>>> {
        let Some(roles) = go_members::source_participation(self, definitions, cancellation)? else {
            return Ok(None);
        };
        let Some(rust) = rust_members::participation(self, definitions, receivers, cancellation)?
        else {
            return Ok(None);
        };
        assert_eq!(roles.len(), rust.len());
        Ok(Some(
            roles
                .into_iter()
                .zip(rust)
                .map(|(role, rust)| role.as_deref() != Some("ignored") && rust)
                .collect(),
        ))
    }

    fn go_package_member_sources(
        &self,
        definitions: &[SemanticId],
        cancellation: &CancellationToken,
    ) -> StoreResult<Option<Vec<Option<Vec<SemanticId>>>>> {
        go_members::package_member_sources(self, definitions, cancellation)
    }

    fn go_declaring_packages(
        &self,
        definitions: &[SemanticId],
        cancellation: &CancellationToken,
    ) -> StoreResult<
        Option<Vec<crate::analyzer::resolution::go_external_authority::GoDeclaringPackage>>,
    > {
        go_members::declaring_packages(self, definitions, cancellation)
    }

    fn go_source_placement_proofs(
        &self,
        sources: &[SemanticId],
        cancellation: &CancellationToken,
    ) -> StoreResult<Option<Vec<bool>>> {
        Ok(
            go_members::source_participation(self, sources, cancellation)?
                .map(|roles| roles.into_iter().map(|role| role.is_some()).collect()),
        )
    }

    fn deferred_member_owner_proofs(
        &self,
        owners: &[SemanticId],
        candidates: &[(SemanticId, SemanticId)],
        cancellation: &CancellationToken,
    ) -> StoreResult<Option<Vec<crate::analyzer::resolution::DeferredMemberOwnerProof>>> {
        go_members::owner_proofs(self, owners, candidates, cancellation)
    }

    fn unindexed_model_callable_result(
        &self,
        frontier: &crate::analyzer::resolution::UnindexedExternalFrontier,
        cancellation: &CancellationToken,
        session: Option<
            &brokk_bifrost_core::analyzer::usages::resolution_session::ResolutionSession,
        >,
    ) -> StoreResult<
        Option<Option<crate::analyzer::resolution::fact_source::ModelCallableResultDeclaration>>,
    > {
        self.read_unindexed_model_callable_result(frontier, cancellation, session)
    }

    fn model_member_callable_result(
        &self,
        member: &crate::analyzer::semantic_model::overlay::ModelSymbolRef,
        owner_language: crate::analyzer::resolution::ExternalOwnerLanguage,
        cancellation: &CancellationToken,
    ) -> StoreResult<
        Option<Option<crate::analyzer::resolution::fact_source::ModelCallableResultDeclaration>>,
    > {
        self.read_model_member_callable_result(member, owner_language, cancellation)
    }

    fn go_model_owner_declarations(
        &self,
        definition: SemanticId,
        owner: &crate::analyzer::resolution::ExternalOwnerIdentity,
        cancellation: &CancellationToken,
    ) -> StoreResult<
        Option<Option<crate::analyzer::resolution::fact_source::GoModelOwnerDeclarations>>,
    > {
        self.read_go_model_owner_declarations(definition, owner, cancellation)
    }

    fn go_member_declarations(
        &self,
        definitions: &[SemanticId],
        cancellation: &CancellationToken,
    ) -> StoreResult<Option<Vec<crate::analyzer::resolution::GoMemberDeclaration>>> {
        go_members::read(self, definitions, cancellation)
    }

    fn hierarchy_terminal_nodes(
        &self,
        gaps: &[SelectedGapReasonProvenance],
        cancellation: &CancellationToken,
    ) -> StoreResult<Option<Vec<(SemanticId, BindingNodeId)>>> {
        assert!(gaps.len() <= crate::analyzer::resolution::MAX_TYPED_FACT_REQUESTS_PER_BATCH);
        let lexical = super::resolution_lexical::SelectedResolutionLexicalSource::with_authority(
            self.selection,
            Rc::clone(&self.authority),
        );
        let mut rows = Vec::new();
        for gap in gaps {
            if cancellation.is_cancelled() {
                return Ok(None);
            }
            if gap.origin() != crate::analyzer::resolution::LoweringGapOrigin::Extracted(
                brokk_bifrost_core::analyzer::resolution_facts::ResolutionGapKind::UnsupportedHierarchyTraversal,
            ) { continue; }
            let Some(node) = lexical.node_for_identity(
                gap.fragment(),
                crate::analyzer::resolution::hierarchy_terminal_node_identity(gap.source_site()),
                cancellation,
            )?
            else {
                return Ok(None);
            };
            if let Some(node) = node {
                rows.push((gap.reason(), node));
            }
        }
        Ok((!cancellation.is_cancelled()).then_some(rows))
    }

    fn admitted_owner_language(&self, owner: SemanticId) -> Option<Language> {
        owner.ordinal().and_then(|ordinal| {
            self.selection
                .requested_mount_rows()
                .known_record(SelectedResolutionMountOrdinal::new(ordinal))
                .map(|record| record.semantic_language())
        })
    }

    fn implicit_root_rules_for_language(
        &self,
        language: Language,
    ) -> Option<&'static brokk_bifrost_core::analyzer::capabilities::ImplicitInterfaceMembers> {
        super::store_language_support(language)
            .and_then(|support| support.selected_implicit_root_rules())
    }

    fn selected_implicit_root_input(
        &self,
        owner: SemanticId,
        cancellation: &CancellationToken,
    ) -> StoreResult<Option<crate::analyzer::resolution::SelectedImplicitRootInput>> {
        use crate::analyzer::resolution::{
            NominalParentTargetKind as Kind, SelectedImplicitRootInput as Input,
            SelectedSourceImplicitRoot,
        };
        if cancellation.is_cancelled() {
            return Ok(None);
        }
        let Some(language) = self.admitted_owner_language(owner) else {
            return Ok(Some(Input::NotProvided));
        };
        if self.implicit_root_rules_for_language(language).is_none() {
            return Ok(Some(Input::NotProvided));
        }
        let open = || {
            if let Some(provider) = self.nominal_kind_provider {
                provider.refuse_reuse();
            }
            Input::Open(ResolutionCompletion::incomplete([
                ResolutionIncompleteReason::UnsupportedSemantic(owner),
            ]))
        };
        // External/staged owners have no source candidate invariant.
        let Some(ordinal) = owner.ordinal() else {
            return Ok(Some(open()));
        };
        if ordinal as usize >= self.selection.persisted_mount_count() {
            return Ok(Some(open()));
        }
        let Some(kinds) = self.nominal_parent_target_kinds(&[owner], cancellation)? else {
            return Ok(None);
        };
        let kind = kinds
            .iter()
            .find(|(definition, _)| *definition == owner)
            .map_or(Kind::Missing, |(_, kind)| *kind);
        match kind {
            Kind::Class | Kind::Interface | Kind::Struct | Kind::Enum => {}
            Kind::NonBase | Kind::Missing | Kind::Ambiguous | Kind::Incomplete => {
                return Ok(Some(open()));
            }
        }
        let Some(facts) = self.declaration_source_facts(owner, cancellation)? else {
            return Ok((!cancellation.is_cancelled()).then(open));
        };
        let Some((reference, frontier)) = facts.root_candidate else {
            debug_assert!(
                false,
                "supported selected source owner lacks its implicit root candidate: {owner:?} {kind:?}"
            );
            return Ok(Some(open()));
        };
        // Kind/identity above is unique. A declaration-owned partial flag
        // leaves unseen written parents open, independently of the root binding.
        let context_completion = match facts.partial {
            Some(false) => ResolutionCompletion::Complete,
            None => return Ok(Some(open())),
            Some(true) => {
                let record = self
                    .selection
                    .requested_mount_rows()
                    .known_record(SelectedResolutionMountOrdinal::new(ordinal))
                    .expect("admitted source owner retains its selected header");
                let local = owner
                    .local_key()
                    .expect("selected source owner has a local identity");
                let mut hash = brokk_bifrost_core::analyzer::canonical_hash::CanonicalHasher::new(
                    b"bifrost-partial-owner-written-parents:v1",
                );
                hash.field("source", &record.interior_digest);
                hash.field("definition", &local.to_le_bytes());
                let reason = self.context_identities.named_unaudited_semantic(
                    hash.finish(),
                    brokk_bifrost_store_api::resolution::FrozenLabel::PartialTypeWrittenParentsOpen,
                    &format!(
                        "{}: declaration {} is partial; other parts may supply written parents",
                        record.persisted_relative_path, local
                    ),
                );
                ResolutionCompletion::incomplete([ResolutionIncompleteReason::UnsupportedSemantic(
                    reason,
                )])
            }
        };
        Ok(Some(Input::Source(SelectedSourceImplicitRoot {
            context_completion,
            language,
            owner_kind: kind,
            reference,
            frontier,
        })))
    }

    fn declaration_class_like_metadata(
        &self,
        definitions: &[SemanticId],
        cancellation: &CancellationToken,
    ) -> StoreResult<
        Option<Vec<crate::analyzer::resolution::fact_source::SelectedDeclarationClassLikeMetadata>>,
    > {
        match self.nominal_kind_provider {
            Some(provider) => provider.class_like_metadata(definitions, cancellation),
            None => Ok((!cancellation.is_cancelled()).then(Vec::new)),
        }
    }

    fn records_class_like_staticness(&self, language: Language) -> bool {
        self.nominal_kind_provider
            .is_some_and(|provider| provider.records_class_like_staticness(language))
    }

    fn declaration_method_attributes(
        &self,
        definitions: &[SemanticId],
        cancellation: &CancellationToken,
    ) -> StoreResult<
        Option<
            Vec<(
                SemanticId,
                crate::analyzer::resolution::SelectedDeclarationMethodAttributes,
            )>,
        >,
    > {
        match self.nominal_kind_provider {
            Some(provider) => provider.method_attributes(definitions, cancellation),
            None => Ok((!cancellation.is_cancelled()).then(|| definitions.iter().copied()
                .map(|definition| (definition, crate::analyzer::resolution::SelectedDeclarationMethodAttributes::default()))
                .collect())),
        }
    }

    fn requires_selected_nominal_parent_kind(&self, language: Language) -> bool {
        super::store_language_support(language)
            .is_some_and(|support| support.requires_selected_nominal_parent_kind())
    }

    fn nominal_parent_target_kinds(
        &self,
        definitions: &[SemanticId],
        cancellation: &CancellationToken,
    ) -> StoreResult<
        Option<
            Vec<(
                SemanticId,
                crate::analyzer::resolution::NominalParentTargetKind,
            )>,
        >,
    > {
        match self.nominal_kind_provider {
            Some(provider) => provider.target_kinds(definitions, cancellation),
            None => Ok((!cancellation.is_cancelled()).then(|| {
                definitions
                    .iter()
                    .copied()
                    .map(|definition| {
                        (
                            definition,
                            crate::analyzer::resolution::NominalParentTargetKind::Missing,
                        )
                    })
                    .collect()
            })),
        }
    }

    fn java_inheritance_declarations(
        &self,
        definitions: &[SemanticId],
        cancellation: &CancellationToken,
    ) -> StoreResult<Option<Vec<crate::analyzer::resolution::JavaInheritanceDeclaration>>> {
        let Some(mut declarations) = java_inheritance::read(self, definitions, cancellation)?
        else {
            return Ok(None);
        };
        let Some(external) = self.external_inheritance_declarations(definitions, cancellation)?
        else {
            return Ok(None);
        };
        declarations.extend(external);
        Ok(Some(declarations))
    }

    fn rust_supertrait_owners(
        &self,
        owners: &[SemanticId],
        cancellation: &CancellationToken,
    ) -> StoreResult<Option<Vec<SemanticId>>> {
        let mut selected_owners = Vec::new();
        for &owner in owners {
            if cancellation.is_cancelled() {
                return Ok(None);
            }
            let Some(ordinal) = owner.ordinal() else {
                continue;
            };
            if self
                .selection
                .mount_record_by_ordinal(SelectedResolutionMountOrdinal::new(ordinal))?
                .semantic_language()
                == Language::Rust
            {
                selected_owners.push(owner);
            }
        }
        Ok(Some(selected_owners))
    }

    /// Only a persisted Rust type import supplies an external type identity.
    /// Staged or non-Rust boundaries stay incomplete without an opaque value.
    fn rust_external_type_identities(
        &self,
        boundary: SemanticId,
        cancellation: &CancellationToken,
    ) -> StoreResult<Option<Vec<SemanticId>>> {
        let Some(ordinal) = boundary.ordinal() else {
            return Ok(Some(Vec::new()));
        };
        if self
            .selection
            .mount_record_by_ordinal(SelectedResolutionMountOrdinal::new(ordinal))?
            .semantic_language()
            != Language::Rust
        {
            return Ok(Some(Vec::new()));
        }
        let Some(provenance) = self
            .authority
            .semantic_catalog_provenance(boundary, cancellation)?
        else {
            return Ok(None);
        };
        let Some(SelectedSemanticProvenance::FragmentLocal(local)) = provenance else {
            return Ok(Some(Vec::new()));
        };
        super::resolution_operation::rust_crate_rows::external_type_identities(
            self.selection,
            (local.mount().ordinal(), local.local_key().get()),
            cancellation,
        )
    }

    fn rust_external_type_import_path(
        &self,
        boundary: SemanticId,
        cancellation: &CancellationToken,
    ) -> StoreResult<Option<Vec<String>>> {
        let Some(ordinal) = boundary.ordinal() else {
            return Ok(Some(Vec::new()));
        };
        if self
            .selection
            .mount_record_by_ordinal(SelectedResolutionMountOrdinal::new(ordinal))?
            .semantic_language()
            != Language::Rust
        {
            return Ok(Some(Vec::new()));
        }
        let Some(provenance) = self
            .authority
            .semantic_catalog_provenance(boundary, cancellation)?
        else {
            return Ok(None);
        };
        let Some(SelectedSemanticProvenance::FragmentLocal(local)) = provenance else {
            return Ok(Some(Vec::new()));
        };
        super::resolution_operation::rust_crate_rows::external_type_import_path(
            self.selection,
            (local.mount().ordinal(), local.local_key().get()),
            cancellation,
        )
    }

    fn namespace_definitions(
        &self,
        definitions: &[SemanticId],
        cancellation: &CancellationToken,
    ) -> StoreResult<Vec<SemanticId>> {
        // Most languages do not opt in. In particular, JVM/Rust-only
        // selections without a provider do not read a mount for classification.
        if self.namespace_classifiers.is_empty() {
            return Ok(Vec::new());
        }
        let mut batches = vec![Vec::new(); self.namespace_classifiers.len()];
        for &definition in definitions {
            if cancellation.is_cancelled() {
                return Ok(Vec::new());
            }
            let Some(ordinal) = definition.ordinal() else {
                continue;
            };
            let mount = self.selection.mount_record_by_ordinal(
                crate::analyzer::resolution::SelectedResolutionMountOrdinal::new(ordinal),
            )?;
            if let Some(index) = self
                .namespace_classifiers
                .iter()
                .position(|(language, _)| language == mount.storage_language())
            {
                batches[index].push(definition);
            }
        }
        let mut namespaces = Vec::new();
        for ((_, classifier), batch) in self.namespace_classifiers.iter().zip(batches) {
            if !batch.is_empty() {
                namespaces.extend(classifier.definitions(self.selection, &batch, cancellation)?);
            }
        }
        Ok(namespaces)
    }

    fn module_definitions(
        &self,
        definitions: &[SemanticId],
        cancellation: &CancellationToken,
    ) -> StoreResult<Vec<SemanticId>> {
        let mut modules = Vec::new();
        for provider in self.selection.module_definition_providers() {
            modules.extend(provider(self, definitions, cancellation)?);
        }
        Ok(modules)
    }

    /// One statement over the source module rows for the whole batch. A
    /// definition without a mount-local key (staged content, a shared name)
    /// has no persisted module row, and answers as not a module.
    fn rust_module_definitions(
        &self,
        definitions: &[SemanticId],
        cancellation: &CancellationToken,
    ) -> StoreResult<Vec<SemanticId>> {
        if cancellation.is_cancelled() {
            return Ok(Vec::new());
        }
        let keyed = definitions
            .iter()
            .filter_map(|&definition| {
                Some((
                    definition,
                    SelectedResolutionMountOrdinal::new(definition.ordinal()?),
                    i64::from(definition.local_key()?),
                ))
            })
            .collect::<Vec<_>>();
        super::resolution_operation::rust_crate_rows::module_definitions(self.selection, &keyed)
    }

    fn visit_selected_fragment_pages(
        &self,
        cancellation: &CancellationToken,
        visitor: &mut TypedFactPageVisitor<'_, BindingFragmentId>,
    ) -> StoreResult<TypedFactReadOutcome> {
        if !self.validate_selected_interiors(cancellation)? {
            return Ok(TypedFactReadOutcome::cancelled(
                ResolutionCompletion::Complete,
            ));
        }
        let outcome = crate::analyzer::resolution::visit_mapped_typed_pages(
            self.selection.mounts()?,
            PAGE_ROWS,
            cancellation,
            |mount| mount.fragment_id(),
            visitor,
        )?;
        Ok(
            if outcome.is_exhausted() && !self.validate_selected_interiors(cancellation)? {
                TypedFactReadOutcome::cancelled(ResolutionCompletion::Complete)
            } else {
                outcome
            },
        )
    }

    fn read_selected_reverse_inventory_completion(
        &self,
        cancellation: &CancellationToken,
    ) -> StoreResult<TypedFactReadOutcome> {
        self.empty_outcome(cancellation)
    }

    fn visit_rust_reference_context_pages(
        &self,
        references: TypedFactRequest<'_, SemanticId>,
        cancellation: &CancellationToken,
        visitor: &mut TypedFactPageVisitor<'_, SelectedTypedRow<LoweredRustReferenceContext>>,
    ) -> StoreResult<TypedFactReadOutcome> {
        visit_combined_typed_rows(
            cancellation,
            visitor,
            |visitor| {
                let Some(mounts) = self.local_keys_by_mount(
                    references.as_slice(),
                    TypedFactRelation::RustReferenceContext,
                    cancellation,
                )?
                else {
                    return cancelled();
                };
                self.visit_typed_rows(
                    &mounts,
                    rust_authority::REFERENCES_SQL,
                    cancellation,
                    visitor,
                    decode_rust_reference_context,
                )
            },
            |visitor| {
                super::resolution_stage::rust_context::visit_rust_reference_context_pages(
                    self.selection,
                    references,
                    cancellation,
                    visitor,
                )
            },
        )
    }

    fn visit_rust_declaration_authority_pages(
        &self,
        definitions: TypedFactRequest<'_, SemanticId>,
        cancellation: &CancellationToken,
        visitor: &mut TypedFactPageVisitor<'_, SelectedTypedRow<LoweredRustDeclarationAuthority>>,
    ) -> StoreResult<TypedFactReadOutcome> {
        let Some(mounts) = self.local_keys_by_mount(
            definitions.as_slice(),
            TypedFactRelation::RustDeclarationAuthority,
            cancellation,
        )?
        else {
            return cancelled();
        };
        self.visit_typed_rows(
            &mounts,
            rust_authority::DECLARATIONS_SQL,
            cancellation,
            visitor,
            decode_rust_declaration_authority,
        )
    }

    fn visit_typed_frontier_pages(
        &self,
        slots: TypedFactRequest<'_, SemanticId>,
        cancellation: &CancellationToken,
        visitor: &mut TypedFactPageVisitor<'_, SelectedTypedRow<LoweredTypedFrontier>>,
    ) -> StoreResult<TypedFactReadOutcome> {
        let source = self.visit_local_and_staged_typed_rows(
            cancellation,
            visitor,
            |source, cancellation| {
                source.local_keys_by_mount(
                    slots.as_slice(),
                    TypedFactRelation::TypedFrontierSlot,
                    cancellation,
                )
            },
            typed_rows::TYPE_FRONTIERS_BY_SLOT_SQL,
            |context, row| {
                Ok(SelectedTypedRow::new(
                    context.fragment,
                    typed_rows::decode_type_frontier(
                        context,
                        row.get(0)?,
                        row.get(1)?,
                        row.get(2)?,
                    )?,
                ))
            },
            |visitor| {
                super::resolution_stage::typed::visit_typed_frontier_pages(
                    self.selection,
                    slots,
                    cancellation,
                    visitor,
                )
            },
        )?;
        if !source.is_exhausted() {
            return Ok(source);
        }
        self.visit_external_type_frontiers(slots.as_slice(), cancellation, visitor)
    }

    fn visit_type_identity_observation_pages_for_references(
        &self,
        references: TypedFactRequest<'_, SemanticId>,
        cancellation: &CancellationToken,
        visitor: &mut TypedFactPageVisitor<'_, SelectedTypedRow<LoweredTypedFrontier>>,
    ) -> StoreResult<TypedFactReadOutcome> {
        self.visit_local_and_staged_typed_rows(
            cancellation, visitor, |source, cancellation| source.local_keys_by_mount(
                references.as_slice(), TypedFactRelation::TypeIdentityObservationReference, cancellation,
            ), typed_rows::TYPE_FRONTIERS_BY_REFERENCE_SQL, |context, row| {
                Ok(SelectedTypedRow::new(context.fragment, typed_rows::decode_type_frontier(context, row.get(0)?, row.get(1)?, row.get(2)?)?))
            }, |visitor| super::resolution_stage::typed::visit_type_identity_observation_pages_for_references(
                self.selection, references, cancellation, visitor,
            ),
        )
    }

    fn visit_type_frontier_completion_pages(
        &self,
        frontiers: TypedFactRequest<'_, SemanticId>,
        cancellation: &CancellationToken,
        visitor: &mut TypedFactPageVisitor<'_, SelectedTypeFrontierCompletion>,
    ) -> StoreResult<TypedFactReadOutcome> {
        // Ordinary frontier slots are local catalog coordinates. Shared keys
        // belong to the stage arm and must not expand discarded memberships.
        let ordinary = frontiers
            .as_slice()
            .iter()
            .copied()
            .filter(|semantic| semantic.shared_name_id().is_none())
            .collect::<Vec<_>>();
        let Some(mounts) = self.local_keys_by_mount(
            &ordinary,
            TypedFactRelation::TypeFrontierCompletionFrontier,
            cancellation,
        )?
        else {
            return cancelled();
        };
        // Catalog provenance checks the exact publication before looking up a
        // local key, so a lost requested publication cannot disappear as an
        // absent coordinate. Check each resulting host's source visibility too.
        for (host, _) in &mounts {
            let mount = self.mount(*host)?;
            if self
                .authority
                .ensure_authority(&mount, cancellation)?
                .is_none()
            {
                return cancelled();
            }
            let Some(ready) = self.read_statement(cancellation, |connection| {
                Ok(Some(
                    connection
                        .prepare_cached(FRONTIER_SOURCE_READY_SQL)?
                        .exists([mount.blob_id()])?,
                ))
            })?
            else {
                return cancelled();
            };
            if !ready {
                return Err(StoreError::stale_resolution(
                    "requested frontier source facts are unavailable",
                ));
            }
        }
        let mut main_requests = Vec::new();
        let mut hosts = Vec::new();
        for (host, keys) in mounts {
            let base =
                super::resolution_stage::codec::encode_semantic(SemanticId::local(host.get(), 0));
            hosts.push(host.get());
            for key in keys {
                main_requests.push(serde_json::json!([host.get(), key, base]));
            }
        }
        // The frontier read drops the reasons the stage closed, and a
        // derive-helper gap closes only once its declaration is decided.
        if !self
            .selection
            .decide_derive_helpers_of_mounts(hosts, cancellation)?
        {
            return cancelled();
        }
        let main_requests =
            serde_json::to_string(&main_requests).expect("frontier main request JSON");
        super::resolution_stage::frontier_completion::visit_frontier_completion(
            self.selection,
            &main_requests,
            frontiers,
            cancellation,
            visitor,
        )
    }

    fn visit_type_transfer_pages_from_sources(
        &self,
        source_slots: TypedFactRequest<'_, SemanticId>,
        cancellation: &CancellationToken,
        visitor: &mut TypedFactPageVisitor<'_, SelectedTypedRow<LoweredTypeTransfer>>,
    ) -> StoreResult<TypedFactReadOutcome> {
        self.visit_local_and_staged_typed_rows(
            cancellation,
            visitor,
            |source, cancellation| {
                source.local_keys_by_mount(
                    source_slots.as_slice(),
                    TypedFactRelation::TypeTransferSourceSlot,
                    cancellation,
                )
            },
            typed_rows::TYPE_TRANSFERS_BY_SOURCE_SQL,
            decode_transfer,
            |visitor| {
                super::resolution_stage::typed::visit_type_transfer_pages_from_sources(
                    self.selection,
                    source_slots,
                    cancellation,
                    visitor,
                )
            },
        )
    }

    fn visit_type_transfer_pages_to_targets(
        &self,
        target_slots: TypedFactRequest<'_, SemanticId>,
        cancellation: &CancellationToken,
        visitor: &mut TypedFactPageVisitor<'_, SelectedTypedRow<LoweredTypeTransfer>>,
    ) -> StoreResult<TypedFactReadOutcome> {
        self.visit_local_and_staged_typed_rows(
            cancellation,
            visitor,
            |source, cancellation| {
                source.local_keys_by_mount(
                    target_slots.as_slice(),
                    TypedFactRelation::TypeTransferTargetSlot,
                    cancellation,
                )
            },
            typed_rows::TYPE_TRANSFERS_BY_TARGET_SQL,
            decode_transfer,
            |visitor| {
                super::resolution_stage::typed::visit_type_transfer_pages_to_targets(
                    self.selection,
                    target_slots,
                    cancellation,
                    visitor,
                )
            },
        )
    }

    fn visit_type_production_pages_for_outputs(
        &self,
        outputs: TypedFactRequest<'_, SemanticId>,
        cancellation: &CancellationToken,
        visitor: &mut TypedFactPageVisitor<'_, SelectedTypedRow<LoweredTypeProduction>>,
    ) -> StoreResult<TypedFactReadOutcome> {
        let Some(mounts) = self.local_keys_by_mount(
            outputs.as_slice(),
            TypedFactRelation::TypeProductionOutput,
            cancellation,
        )?
        else {
            return cancelled();
        };
        visit_combined_typed_rows(
            cancellation,
            visitor,
            |visitor| {
                self.visit_typed_rows(&mounts, typed_rows::TYPE_PRODUCTIONS_BY_OUTPUT_SQL, cancellation, visitor, |context, row| {
                let constructor: i64 = row.get(1)?;
                let length: Option<String> = row.get(2)?;
                // The `resolution_type_productions` compound CHECK: only
                // constructors 3 and 4 persist, and exactly constructor 4
                // carries a length token.
                if constructor != 3 && constructor != 4 {
                    return Err(StoreError::corrupt(format!(
                        "stored type production constructor {constructor} is outside its persisted vocabulary"
                    )));
                }
                if (constructor == 4) != length.is_some() {
                    return Err(StoreError::corrupt(format!(
                        "stored type production constructor {constructor} disagrees with length token presence"
                    )));
                }
                Ok(SelectedTypedRow::new(context.fragment, LoweredTypeProduction {
                    output: context.semantic(row.get(0)?),
                    element: context.semantic(row.get(3)?),
                    constructor: super::resolution_prepare::resolution_rows::from_code(brokk_bifrost_core::analyzer::resolution_facts::ALL_RESOLUTION_TYPE_CONSTRUCTOR_KINDS, constructor, "type production constructor")?,
                    length,
                }))
            })
            },
            |visitor| {
                super::resolution_stage::typed::visit_type_production_pages_for_outputs(
                    self.selection,
                    outputs,
                    cancellation,
                    visitor,
                )
            },
        )
    }

    fn visit_binary_operation_pages_for_outputs(
        &self,
        outputs: TypedFactRequest<'_, SemanticId>,
        cancellation: &CancellationToken,
        visitor: &mut TypedFactPageVisitor<'_, SelectedTypedRow<LoweredBinaryOperation>>,
    ) -> StoreResult<TypedFactReadOutcome> {
        let Some(mounts) = self.local_keys_by_mount(
            outputs.as_slice(),
            TypedFactRelation::BinaryOperationOutput,
            cancellation,
        )?
        else {
            return cancelled();
        };
        visit_combined_typed_rows(
            cancellation,
            visitor,
            |visitor| {
                self.visit_typed_rows(&mounts, typed_rows::BINARY_OPERATIONS_BY_OUTPUT_SQL, cancellation, visitor, |context, row| {
                Ok(SelectedTypedRow::new(context.fragment, LoweredBinaryOperation {
                    output: context.semantic(row.get(0)?),
                    left: context.semantic(row.get(1)?),
                    right: context.semantic(row.get(2)?),
                    operator: super::resolution_prepare::resolution_rows::from_code(brokk_bifrost_core::analyzer::resolution_facts::ALL_RESOLUTION_BINARY_OPERATORS, row.get(3)?, "binary operator")?,
                }))
            })
            },
            |visitor| {
                super::resolution_stage::typed::visit_binary_operation_pages_for_outputs(
                    self.selection,
                    outputs,
                    cancellation,
                    visitor,
                )
            },
        )
    }

    fn visit_type_component_pages_for_containers(
        &self,
        containers: TypedFactRequest<'_, SemanticId>,
        cancellation: &CancellationToken,
        visitor: &mut TypedFactPageVisitor<'_, SelectedTypedRow<LoweredTypeComponent>>,
    ) -> StoreResult<TypedFactReadOutcome> {
        let Some(mounts) = self.local_keys_by_mount(
            containers.as_slice(),
            TypedFactRelation::TypeComponentContainer,
            cancellation,
        )?
        else {
            return cancelled();
        };
        let source = visit_combined_typed_rows(
            cancellation,
            visitor,
            |visitor| {
                self.visit_typed_rows(
                    &mounts,
                    typed_rows::TYPE_COMPONENTS_BY_CONTAINER_SQL,
                    cancellation,
                    visitor,
                    |context, row| {
                        Ok(SelectedTypedRow::new(
                            context.fragment,
                            typed_rows::decode_type_component(
                                context,
                                row.get(0)?,
                                row.get(1)?,
                                row.get(2)?,
                                row.get(3)?,
                            )?,
                        ))
                    },
                )
            },
            |visitor| {
                super::resolution_stage::typed::visit_type_component_pages_for_containers(
                    self.selection,
                    containers,
                    cancellation,
                    visitor,
                )
            },
        )?;
        if !source.is_exhausted() {
            return Ok(source);
        }
        self.visit_external_type_components(containers.as_slice(), cancellation, visitor)
    }

    fn visit_declared_type_argument_pages_for_owners(
        &self,
        owners: TypedFactRequest<'_, SemanticId>,
        cancellation: &CancellationToken,
        visitor: &mut TypedFactPageVisitor<'_, SelectedTypedRow<LoweredDeclaredTypeArgument>>,
    ) -> StoreResult<TypedFactReadOutcome> {
        let Some(mounts) = self.local_keys_by_mount(
            owners.as_slice(),
            TypedFactRelation::DeclaredTypeArgumentOwner,
            cancellation,
        )?
        else {
            return cancelled();
        };
        visit_combined_typed_rows(
            cancellation,
            visitor,
            |visitor| {
                self.visit_typed_rows(
                    &mounts,
                    typed_rows::DECLARED_TYPE_ARGUMENTS_BY_OWNER_SQL,
                    cancellation,
                    visitor,
                    |context, row| {
                        Ok(SelectedTypedRow::new(
                            context.fragment,
                            LoweredDeclaredTypeArgument::new(
                                context.semantic(row.get(0)?),
                                u32::try_from(row.get::<_, i64>(1)?)
                                    .expect("declared type argument ordinal fits u32"),
                                context.semantic(row.get(2)?),
                            ),
                        ))
                    },
                )
            },
            |visitor| {
                super::resolution_stage::typed::visit_declared_type_argument_pages_for_owners(
                    self.selection,
                    owners,
                    cancellation,
                    visitor,
                )
            },
        )
    }

    fn visit_type_argument_pages_for_applications(
        &self,
        applications: TypedFactRequest<'_, SemanticId>,
        cancellation: &CancellationToken,
        visitor: &mut TypedFactPageVisitor<'_, SelectedTypedRow<LoweredTypeArgument>>,
    ) -> StoreResult<TypedFactReadOutcome> {
        let Some(mounts) = self.local_keys_by_mount(
            applications.as_slice(),
            TypedFactRelation::TypeArgumentApplication,
            cancellation,
        )?
        else {
            return cancelled();
        };
        visit_combined_typed_rows(
            cancellation,
            visitor,
            |visitor| {
                self.visit_typed_rows(
                    &mounts,
                    typed_rows::TYPE_ARGUMENTS_BY_APPLICATION_SQL,
                    cancellation,
                    visitor,
                    |context, row| {
                        Ok(SelectedTypedRow::new(
                            context.fragment,
                            typed_rows::decode_type_argument(
                                context,
                                row.get(0)?,
                                row.get(1)?,
                                row.get(2)?,
                                row.get(3)?,
                                row.get(4)?,
                                row.get(5)?,
                            )?,
                        ))
                    },
                )
            },
            |visitor| {
                super::resolution_stage::typed::visit_type_argument_pages_for_applications(
                    self.selection,
                    applications,
                    cancellation,
                    visitor,
                )
            },
        )
    }

    fn visit_generic_type_alias_parameter_pages_for_definitions(
        &self,
        definitions: TypedFactRequest<'_, SemanticId>,
        cancellation: &CancellationToken,
        visitor: &mut TypedFactPageVisitor<'_, SelectedTypedRow<LoweredGenericTypeAliasParameter>>,
    ) -> StoreResult<TypedFactReadOutcome> {
        let Some(mounts) = self.local_keys_by_mount(
            definitions.as_slice(),
            TypedFactRelation::GenericTypeAliasDefinition,
            cancellation,
        )?
        else {
            return cancelled();
        };
        visit_combined_typed_rows(
            cancellation,
            visitor,
            |visitor| {
                self.visit_typed_rows(
                    &mounts,
                    typed_rows::GENERIC_TYPE_ALIAS_PARAMETERS_BY_ALIAS_SQL,
                    cancellation,
                    visitor,
                    |context, row| {
                        Ok(SelectedTypedRow::new(
                            context.fragment,
                            typed_rows::decode_generic_type_alias_parameter(
                                context,
                                row.get(0)?,
                                row.get(1)?,
                                row.get(2)?,
                                row.get(3)?,
                                row.get(4)?,
                                row.get(5)?,
                                row.get(6)?,
                            )?,
                        ))
                    },
                )
            },
            |visitor| {
                super::resolution_stage::typed::visit_generic_type_alias_parameter_pages_for_definitions(
                    self.selection,
                    definitions,
                    cancellation,
                    visitor,
                )
            },
        )
    }

    fn visit_generic_formal_pages_for_owners(
        &self,
        owners: TypedFactRequest<'_, SemanticId>,
        cancellation: &CancellationToken,
        visitor: &mut TypedFactPageVisitor<'_, SelectedTypedRow<LoweredGenericFormal>>,
    ) -> StoreResult<TypedFactReadOutcome> {
        let Some(mounts) = self.local_keys_by_mount(
            owners.as_slice(),
            TypedFactRelation::GenericFormalOwner,
            cancellation,
        )?
        else {
            return cancelled();
        };
        visit_combined_typed_rows(
            cancellation,
            visitor,
            |visitor| {
                self.visit_typed_rows(
                    &mounts,
                    typed_rows::GENERIC_FORMALS_BY_OWNER_SQL,
                    cancellation,
                    visitor,
                    |context, row| {
                        Ok(SelectedTypedRow::new(
                            context.fragment,
                            LoweredGenericFormal::new(
                                context.semantic(row.get(0)?),
                                u32::try_from(row.get::<_, i64>(1)?)
                                    .expect("stored generic formal ordinal fits u32"),
                                context.semantic(row.get(2)?),
                            ),
                        ))
                    },
                )
            },
            |visitor| {
                visit_combined_typed_rows(
                    cancellation,
                    visitor,
                    |visitor| {
                        super::resolution_stage::typed::visit_generic_formal_pages_for_owners(
                            self.selection,
                            owners,
                            cancellation,
                            visitor,
                        )
                    },
                    |visitor| {
                        self.visit_external_generic_formals(
                            owners.as_slice(),
                            cancellation,
                            visitor,
                        )
                    },
                )
            },
        )
    }

    fn visit_generic_formal_default_pages_for_owners(
        &self,
        owners: TypedFactRequest<'_, SemanticId>,
        cancellation: &CancellationToken,
        visitor: &mut TypedFactPageVisitor<'_, SelectedTypedRow<LoweredGenericFormalDefault>>,
    ) -> StoreResult<TypedFactReadOutcome> {
        let Some(mounts) = self.local_keys_by_mount(
            owners.as_slice(),
            TypedFactRelation::GenericFormalDefaultOwner,
            cancellation,
        )?
        else {
            return cancelled();
        };
        visit_combined_typed_rows(
            cancellation,
            visitor,
            |visitor| {
                self.visit_typed_rows(
                    &mounts,
                    typed_rows::GENERIC_FORMAL_DEFAULTS_BY_OWNER_SQL,
                    cancellation,
                    visitor,
                    |context, row| {
                        Ok(SelectedTypedRow::new(
                            context.fragment,
                            LoweredGenericFormalDefault::new(
                                context.semantic(row.get(0)?),
                                u32::try_from(row.get::<_, i64>(1)?)
                                    .expect("stored generic formal ordinal fits u32"),
                                context.semantic(row.get(2)?),
                            ),
                        ))
                    },
                )
            },
            |visitor| {
                super::resolution_stage::typed::visit_generic_formal_default_pages_for_owners(
                    self.selection,
                    owners,
                    cancellation,
                    visitor,
                )
            },
        )
    }
    fn visit_underlying_type_pages_for_definitions(
        &self,
        definitions: TypedFactRequest<'_, SemanticId>,
        cancellation: &CancellationToken,
        visitor: &mut TypedFactPageVisitor<'_, SelectedTypedRow<LoweredUnderlyingType>>,
    ) -> StoreResult<TypedFactReadOutcome> {
        let Some(mounts) = self.local_keys_by_mount(
            definitions.as_slice(),
            TypedFactRelation::UnderlyingTypeDefinition,
            cancellation,
        )?
        else {
            return cancelled();
        };
        visit_combined_typed_rows(
            cancellation,
            visitor,
            |visitor| {
                self.visit_typed_rows(
                    &mounts,
                    typed_rows::UNDERLYING_TYPES_BY_DEFINITION_SQL,
                    cancellation,
                    visitor,
                    |context, row| {
                        Ok(SelectedTypedRow::new(
                            context.fragment,
                            typed_rows::decode_underlying_type(context, row.get(0)?, row.get(1)?),
                        ))
                    },
                )
            },
            |visitor| {
                super::resolution_stage::typed::visit_underlying_type_pages_for_definitions(
                    self.selection,
                    definitions,
                    cancellation,
                    visitor,
                )
            },
        )
    }

    fn visit_intrinsic_seed_pages_for_slots(
        &self,
        slots: TypedFactRequest<'_, SemanticId>,
        cancellation: &CancellationToken,
        visitor: &mut TypedFactPageVisitor<'_, SelectedTypedRow<LoweredIntrinsicSeed>>,
    ) -> StoreResult<TypedFactReadOutcome> {
        let source = self.visit_local_and_staged_typed_rows(
            cancellation,
            visitor,
            |source, cancellation| {
                source.local_keys_by_mount(
                    slots.as_slice(),
                    TypedFactRelation::IntrinsicSeedSlot,
                    cancellation,
                )
            },
            typed_rows::INTRINSIC_SEEDS_BY_SLOT_SQL,
            decode_intrinsic_seed,
            |visitor| {
                super::resolution_stage::typed::visit_intrinsic_seed_pages_for_slots(
                    self.selection,
                    slots,
                    cancellation,
                    visitor,
                )
            },
        )?;
        if !source.is_exhausted() {
            return Ok(source);
        }
        self.visit_external_type_seeds(slots.as_slice(), cancellation, visitor)
    }

    fn visit_intrinsic_seed_pages_for_type_identities(
        &self,
        type_identities: TypedFactRequest<'_, SemanticId>,
        cancellation: &CancellationToken,
        visitor: &mut TypedFactPageVisitor<'_, SelectedTypedRow<LoweredIntrinsicSeed>>,
    ) -> StoreResult<TypedFactReadOutcome> {
        visit_combined_typed_rows(
            cancellation,
            visitor,
            |visitor| {
                // Membership is the discriminating relation here, not an overshoot.
                // An intrinsic type identity enters a blob's identity catalog only
                // where lowering builds an intrinsic seed for it
                // (`typed_fact_lowering.rs`, the one construction site), so the blobs
                // that mention such an identity are exactly the blobs that seed it.
                let Some(mounts) = self.shared_keys_by_mount(
                    type_identities.as_slice(),
                    TypedFactRelation::IntrinsicSeedTypeIdentity,
                    cancellation,
                )?
                else {
                    return cancelled();
                };
                self.visit_typed_rows(
                    &mounts,
                    typed_rows::INTRINSIC_SEEDS_BY_IDENTITY_SQL,
                    cancellation,
                    visitor,
                    decode_intrinsic_seed,
                )
            },
            |visitor| {
                super::resolution_stage::typed::visit_intrinsic_seed_pages_for_type_identities(
                    self.selection,
                    type_identities,
                    cancellation,
                    visitor,
                )
            },
        )
    }

    fn visit_intrinsic_type_descriptor_pages_for_type_identities(
        &self,
        type_identities: TypedFactRequest<'_, SemanticId>,
        cancellation: &CancellationToken,
        visitor: &mut TypedFactPageVisitor<'_, SelectedTypedRow<LoweredIntrinsicTypeDescriptor>>,
    ) -> StoreResult<TypedFactReadOutcome> {
        let source = self.visit_local_and_staged_typed_rows(
            cancellation,
            visitor,
            |source, cancellation| {
                source.shared_keys_by_mount(
                    type_identities.as_slice(),
                    TypedFactRelation::IntrinsicSeedTypeIdentity,
                    cancellation,
                )
            },
            typed_rows::INTRINSIC_TYPE_DESCRIPTORS_BY_IDENTITY_SQL,
            decode_intrinsic_type_descriptor,
            |visitor| {
                super::resolution_stage::typed::visit_intrinsic_type_descriptor_pages_for_type_identities(
                    self.selection,
                    type_identities,
                    cancellation,
                    visitor,
                )
            },
        )?;
        if !source.is_exhausted() {
            return Ok(source);
        }
        self.visit_external_type_descriptors(type_identities.as_slice(), cancellation, visitor)
    }

    fn visit_binding_projection_pages_for_references(
        &self,
        references: TypedFactRequest<'_, SemanticId>,
        cancellation: &CancellationToken,
        visitor: &mut TypedFactPageVisitor<'_, SelectedTypedRow<LoweredBindingProjection>>,
    ) -> StoreResult<TypedFactReadOutcome> {
        self.visit_local_and_staged_typed_rows(
            cancellation,
            visitor,
            |source, cancellation| {
                source.local_keys_by_mount(
                    references.as_slice(),
                    TypedFactRelation::BindingProjectionReference,
                    cancellation,
                )
            },
            typed_rows::BINDING_PROJECTIONS_BY_REFERENCE_SQL,
            decode_binding_projection,
            |visitor| {
                super::resolution_stage::typed::visit_binding_projection_pages_for_references(
                    self.selection,
                    references,
                    cancellation,
                    visitor,
                )
            },
        )
    }

    fn visit_binding_projection_pages_for_outputs(
        &self,
        output_slots: TypedFactRequest<'_, SemanticId>,
        cancellation: &CancellationToken,
        visitor: &mut TypedFactPageVisitor<'_, SelectedTypedRow<LoweredBindingProjection>>,
    ) -> StoreResult<TypedFactReadOutcome> {
        self.visit_local_and_staged_typed_rows(
            cancellation,
            visitor,
            |source, cancellation| {
                source.local_keys_by_mount(
                    output_slots.as_slice(),
                    TypedFactRelation::BindingProjectionOutputSlot,
                    cancellation,
                )
            },
            typed_rows::BINDING_PROJECTIONS_BY_OUTPUT_SQL,
            decode_binding_projection,
            |visitor| {
                super::resolution_stage::typed::visit_binding_projection_pages_for_outputs(
                    self.selection,
                    output_slots,
                    cancellation,
                    visitor,
                )
            },
        )
    }

    fn visit_qualified_route_pages_for_references(
        &self,
        references: TypedFactRequest<'_, SemanticId>,
        cancellation: &CancellationToken,
        visitor: &mut TypedFactPageVisitor<'_, SelectedQualifiedRoute>,
    ) -> StoreResult<TypedFactReadOutcome> {
        self.visit_local_and_staged_typed_rows(
            cancellation,
            visitor,
            |source, cancellation| {
                source.local_keys_by_mount(
                    references.as_slice(),
                    TypedFactRelation::QualifiedRouteReference,
                    cancellation,
                )
            },
            typed_rows::QUALIFIED_ROUTES_BY_REFERENCE_SQL,
            decode_qualified_route,
            |visitor| {
                super::resolution_stage::typed::visit_qualified_route_pages_for_references(
                    self.selection,
                    references,
                    cancellation,
                    visitor,
                )
            },
        )
    }

    /// Select exact qualifier slots paired with either the source lookup or
    /// the typed member lookup.
    ///
    /// The pair is the key, not the lookup alone: the interior indexes a route
    /// under `(qualifier_slot, lookup)` and lane CM's rule is that a rows
    /// reader reproduces the in-memory index's exact key. The mounts come from
    /// the lookup relation, because a blob answers only when it holds a route
    /// under the requested lookup and a qualifier slot cannot add a blob that
    /// relation omits; inside a blob, only a pair whose qualifier slot is that
    /// blob's own can match, which is what grouping the slot coordinates does.
    #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
    fn visit_qualified_route_pages_for_slot_lookups(
        &self,
        requests: TypedFactRequest<'_, QualifiedRouteSlotLookup>,
        cancellation: &CancellationToken,
        visitor: &mut TypedFactPageVisitor<'_, SelectedQualifiedRoute>,
    ) -> StoreResult<TypedFactReadOutcome> {
        visit_combined_typed_rows(
            cancellation,
            visitor,
            |visitor| {
                let slots = requests
                    .as_slice()
                    .iter()
                    .map(|request| request.qualifier_slot())
                    .collect::<Vec<_>>();
                let lookups = requests
                    .as_slice()
                    .iter()
                    .map(|request| request.lookup())
                    .collect::<Vec<_>>();
                let Some(slot_coordinates) = self.semantic_coordinates(
                    &slots,
                    TypedFactRelation::QualifiedRouteQualifierSlot,
                    cancellation,
                )?
                else {
                    return cancelled();
                };
                let Some(route_mounts) = self.interior_mounts_for_semantics(
                    &lookups,
                    TypedFactRelation::QualifiedRouteLookup,
                    cancellation,
                )?
                else {
                    return cancelled();
                };
                let names = self
                    .selection
                    .shared_name_table()
                    .interner(self.selection.connection());
                let mut evidence = PolledCompletionAccumulator::new(cancellation);
                for ordinal in route_mounts {
                    let mount = &*self.mount(ordinal)?;
                    let pairs = slot_coordinates
                        .iter()
                        .filter(|coordinate| {
                            coordinate.mount == ordinal
                                && coordinate.space == RequestKeySpace::Local
                        })
                        .filter_map(|coordinate| {
                            lookups[coordinate.request_ordinal]
                                .shared_name_id()
                                .and_then(|name| names.to_persisted(name))
                                .map(|lookup| (coordinate.keys[0], i64::from(lookup.get())))
                        })
                        .collect::<Vec<_>>();
                    if pairs.is_empty() {
                        continue;
                    }
                    let pair_array = json_pair_array(pairs.into_iter());
                    let Some(rows) = self.decode_page(
                        mount,
                        typed_rows::QUALIFIED_ROUTES_BY_SLOT_LOOKUP_SQL,
                        &[&mount.blob_id() as &dyn rusqlite::ToSql, &pair_array],
                        cancellation,
                        &decode_qualified_route,
                        &mut evidence,
                    )?
                    else {
                        return Ok(TypedFactReadOutcome::cancelled(
                            evidence.finish_semantic().0,
                        ));
                    };
                    match Self::page_out(&rows, cancellation, visitor)? {
                        PageOutcome::Exhausted => {}
                        PageOutcome::Stopped => {
                            let (completion, cancelled) = evidence.finish_semantic();
                            return Ok(if cancelled {
                                TypedFactReadOutcome::cancelled(completion)
                            } else {
                                TypedFactReadOutcome::stopped(completion)
                            });
                        }
                        PageOutcome::Cancelled => {
                            return Ok(TypedFactReadOutcome::cancelled(
                                evidence.finish_semantic().0,
                            ));
                        }
                    }
                }
                Ok(if cancellation.is_cancelled() {
                    TypedFactReadOutcome::cancelled(evidence.finish_semantic().0)
                } else {
                    TypedFactReadOutcome::exhausted(ResolutionCompletion::Complete)
                        .with_inventory_evidence(TypedFactInventoryEvidence::Established(
                            ResolutionCompletion::Complete,
                        ))
                })
            },
            |visitor| {
                super::resolution_stage::typed::visit_qualified_route_pages_for_slot_lookups(
                    self.selection,
                    requests,
                    cancellation,
                    visitor,
                )
            },
        )
    }

    fn visit_qualified_route_pages_for_qualifier_slots(
        &self,
        qualifier_slots: TypedFactRequest<'_, SemanticId>,
        cancellation: &CancellationToken,
        visitor: &mut TypedFactPageVisitor<'_, SelectedQualifiedRoute>,
    ) -> StoreResult<TypedFactReadOutcome> {
        self.visit_local_and_staged_typed_rows(
            cancellation,
            visitor,
            |source, cancellation| {
                source.local_keys_by_mount(
                    qualifier_slots.as_slice(),
                    TypedFactRelation::QualifiedRouteQualifierSlot,
                    cancellation,
                )
            },
            typed_rows::QUALIFIED_ROUTES_BY_QUALIFIER_SLOT_SQL,
            decode_qualified_route,
            |visitor| {
                super::resolution_stage::typed::visit_qualified_route_pages_for_qualifier_slots(
                    self.selection,
                    qualifier_slots,
                    cancellation,
                    visitor,
                )
            },
        )
    }

    fn visit_qualified_route_pages_for_lookups(
        &self,
        lookups: TypedFactRequest<'_, SemanticId>,
        cancellation: &CancellationToken,
        visitor: &mut TypedFactPageVisitor<'_, SelectedQualifiedRoute>,
    ) -> StoreResult<TypedFactReadOutcome> {
        visit_combined_typed_rows(
            cancellation,
            visitor,
            |visitor| {
                let Some(mounts) = self.shared_keys_by_mount(
                    lookups.as_slice(),
                    TypedFactRelation::QualifiedRouteLookup,
                    cancellation,
                )?
                else {
                    return cancelled();
                };
                // A route answers under its member lookup and, when they differ,
                // under its source lookup. The statement tests both inside the blob's
                // own route prefix rather than through two indexes: this question has
                // no measured caller, and an index exists only for a statement that is
                // reached (owner decision, 2026-09-19).
                self.visit_typed_rows(
                    &mounts,
                    typed_rows::QUALIFIED_ROUTES_BY_LOOKUP_SQL,
                    cancellation,
                    visitor,
                    decode_qualified_route,
                )
            },
            |visitor| {
                super::resolution_stage::typed::visit_qualified_route_pages_for_lookups(
                    self.selection,
                    lookups,
                    cancellation,
                    visitor,
                )
            },
        )
    }

    fn visit_qualified_route_pages_for_gap_reasons(
        &self,
        reasons: TypedFactRequest<'_, SemanticId>,
        cancellation: &CancellationToken,
        visitor: &mut TypedFactPageVisitor<'_, SelectedQualifiedRoute>,
    ) -> StoreResult<TypedFactReadOutcome> {
        self.visit_local_and_staged_typed_rows(
            cancellation,
            visitor,
            |source, cancellation| {
                source.local_keys_by_mount(
                    reasons.as_slice(),
                    TypedFactRelation::QualifiedRouteGapReason,
                    cancellation,
                )
            },
            typed_rows::QUALIFIED_ROUTES_BY_GAP_REASON_SQL,
            decode_qualified_route,
            |visitor| {
                super::resolution_stage::typed::visit_qualified_route_pages_for_gap_reasons(
                    self.selection,
                    reasons,
                    cancellation,
                    visitor,
                )
            },
        )
    }

    fn visit_qualified_route_inventory_pages(
        &self,
        cancellation: &CancellationToken,
        visitor: &mut TypedFactPageVisitor<'_, SelectedQualifiedRoute>,
    ) -> StoreResult<TypedFactReadOutcome> {
        visit_combined_typed_rows(
            cancellation,
            visitor,
            |visitor| {
                let Some(mounts) = self.interior_mounts_holding_a_qualified_route(cancellation)?
                else {
                    return cancelled();
                };
                self.visit_typed_rows_in_mounts(
                    &mounts,
                    typed_rows::QUALIFIED_ROUTES_INVENTORY_SQL,
                    cancellation,
                    visitor,
                    decode_qualified_route,
                )
            },
            |visitor| {
                super::resolution_stage::typed::visit_qualified_route_inventory_pages(
                    self.selection,
                    cancellation,
                    visitor,
                )
            },
        )
    }

    fn visit_declaration_modifier_pages_for_definitions(
        &self,
        definitions: TypedFactRequest<'_, SemanticId>,
        cancellation: &CancellationToken,
        visitor: &mut TypedFactPageVisitor<
            '_,
            SelectedTypedRow<crate::analyzer::resolution::fact_source::SelectedDeclarationModifier>,
        >,
    ) -> StoreResult<TypedFactReadOutcome> {
        self.visit_declaration_modifiers(definitions, cancellation, visitor)
    }

    fn visit_declaration_type_pages_for_definitions(
        &self,
        definitions: TypedFactRequest<'_, SemanticId>,
        cancellation: &CancellationToken,
        visitor: &mut TypedFactPageVisitor<'_, SelectedTypedRow<LoweredDeclarationTypeProperty>>,
    ) -> StoreResult<TypedFactReadOutcome> {
        let source = self.visit_local_and_staged_typed_rows(
            cancellation,
            visitor,
            |source, cancellation| {
                source.local_keys_by_mount(
                    definitions.as_slice(),
                    TypedFactRelation::DeclarationTypeDefinition,
                    cancellation,
                )
            },
            typed_rows::DECLARATION_TYPES_BY_DEFINITION_SQL,
            decode_declaration_type,
            |visitor| {
                super::resolution_stage::typed::visit_declaration_type_pages_for_definitions(
                    self.selection,
                    definitions,
                    cancellation,
                    visitor,
                )
            },
        )?;
        if !source.is_exhausted() {
            return Ok(source);
        }
        Ok(source.followed_by(self.visit_external_declaration_types(
            definitions.as_slice(),
            cancellation,
            visitor,
        )?))
    }

    fn visit_declaration_type_pages_for_slots(
        &self,
        slots: TypedFactRequest<'_, SemanticId>,
        cancellation: &CancellationToken,
        visitor: &mut TypedFactPageVisitor<'_, SelectedTypedRow<LoweredDeclarationTypeProperty>>,
    ) -> StoreResult<TypedFactReadOutcome> {
        let source = self.visit_local_and_staged_typed_rows(
            cancellation,
            visitor,
            |source, cancellation| {
                source.local_keys_by_mount(
                    slots.as_slice(),
                    TypedFactRelation::DeclarationTypeSlot,
                    cancellation,
                )
            },
            typed_rows::DECLARATION_TYPES_BY_SLOT_SQL,
            decode_declaration_type,
            |visitor| {
                super::resolution_stage::typed::visit_declaration_type_pages_for_slots(
                    self.selection,
                    slots,
                    cancellation,
                    visitor,
                )
            },
        )?;
        if !source.is_exhausted() {
            return Ok(source);
        }
        Ok(
            source.followed_by(self.visit_external_declaration_types_for_slots(
                slots.as_slice(),
                cancellation,
                visitor,
            )?),
        )
    }

    /// Question 45 keeps the view it already has over the source declaration
    /// properties (draft section 6), so this reader adds no table.
    fn visit_declaration_visibility_pages_for_definitions(
        &self,
        definitions: TypedFactRequest<'_, SemanticId>,
        cancellation: &CancellationToken,
        visitor: &mut TypedFactPageVisitor<
            '_,
            SelectedTypedRow<LoweredDeclarationVisibilityProperty>,
        >,
    ) -> StoreResult<TypedFactReadOutcome> {
        visit_combined_typed_rows(
            cancellation,
            visitor,
            |visitor| {
                let Some(mounts) = self.local_keys_by_mount(
                    definitions.as_slice(),
                    TypedFactRelation::DeclarationVisibilityDefinition,
                    cancellation,
                )?
                else {
                    return cancelled();
                };
                self.visit_typed_rows(
                    &mounts,
                    typed_rows::DECLARATION_VISIBILITIES_BY_DEFINITION_SQL,
                    cancellation,
                    visitor,
                    decode_declaration_visibility,
                )
            },
            |visitor| {
                super::resolution_stage::typed::visit_declaration_visibility_pages_for_definitions(
                    self.selection,
                    definitions,
                    cancellation,
                    visitor,
                )
            },
        )
    }

    fn visit_member_scope_pages_for_definitions(
        &self,
        definitions: TypedFactRequest<'_, SemanticId>,
        cancellation: &CancellationToken,
        visitor: &mut TypedFactPageVisitor<'_, SelectedTypedRow<LoweredMemberScopeProperty>>,
    ) -> StoreResult<TypedFactReadOutcome> {
        let source = self.visit_local_and_staged_typed_rows(
            cancellation,
            visitor,
            |source, cancellation| {
                source.local_keys_by_mount(
                    definitions.as_slice(),
                    TypedFactRelation::MemberScopeDefinition,
                    cancellation,
                )
            },
            typed_rows::MEMBER_SCOPES_BY_DEFINITION_SQL,
            decode_member_scope,
            |visitor| {
                super::resolution_stage::typed::visit_member_scope_pages_for_definitions(
                    self.selection,
                    definitions,
                    cancellation,
                    visitor,
                )
            },
        )?;
        if !source.is_exhausted() {
            return Ok(source);
        }
        let external =
            self.visit_external_member_scopes(definitions.as_slice(), cancellation, visitor)?;
        Ok(source.followed_by(external))
    }

    fn visit_jvm_alias_pages_for_definitions(
        &self,
        definitions: TypedFactRequest<'_, SemanticId>,
        cancellation: &CancellationToken,
        visitor: &mut TypedFactPageVisitor<'_, SelectedTypedRow<JvmAliasProperty>>,
    ) -> StoreResult<TypedFactReadOutcome> {
        let Some(mounts) = self.local_keys_by_mount(
            definitions.as_slice(),
            TypedFactRelation::DeclarationVisibilityDefinition,
            cancellation,
        )?
        else {
            return cancelled();
        };
        // These are existing blob-local alias rows. No staged or external
        // alias definitions are manufactured for an authored source request.
        self.visit_typed_rows(
            &mounts,
            typed_rows::JVM_ALIASES_BY_DEFINITION_SQL,
            cancellation,
            visitor,
            |context, row| {
                use brokk_bifrost_core::analyzer::resolution_facts::{
                    ResolutionJvmAliasKind, ResolutionJvmAliasStatus,
                };
                let kind: String = row.get(3)?;
                let status: String = row.get(4)?;
                let owners: String = row.get(5)?;
                Ok(SelectedTypedRow::new(
                    context.fragment,
                    JvmAliasProperty {
                        definition: context.semantic(row.get(0)?),
                        alias: row.get(1)?,
                        member_name: row.get(2)?,
                        kind: ResolutionJvmAliasKind::from_label(&kind).ok_or_else(|| {
                            invalid_fact(format!("invalid JVM alias kind {kind:?}"))
                        })?,
                        status: ResolutionJvmAliasStatus::from_label(&status).ok_or_else(|| {
                            invalid_fact(format!("invalid JVM alias status {status:?}"))
                        })?,
                        owner_segments: serde_json::from_str(&owners).map_err(|error| {
                            invalid_fact(format!("invalid JVM alias owner segments: {error}"))
                        })?,
                    },
                ))
            },
        )
    }

    fn visit_companion_relation_pages_for_enclosing_types(
        &self,
        enclosing_types: TypedFactRequest<'_, SemanticId>,
        cancellation: &CancellationToken,
        visitor: &mut TypedFactPageVisitor<'_, SelectedTypedRow<CompanionTypeRelation>>,
    ) -> StoreResult<TypedFactReadOutcome> {
        self.visit_local_and_staged_typed_rows(
            cancellation,
            visitor,
            |source, cancellation| {
                source.local_keys_by_mount(
                    enclosing_types.as_slice(),
                    TypedFactRelation::MemberScopeDefinition,
                    cancellation,
                )
            },
            typed_rows::COMPANION_RELATIONS_BY_ENCLOSING_TYPE_SQL,
            decode_companion_relation,
            |visitor| {
                let _ = visitor;
                Ok(if cancellation.is_cancelled() {
                    TypedFactReadOutcome::cancelled(ResolutionCompletion::Complete)
                } else {
                    TypedFactReadOutcome::exhausted(ResolutionCompletion::Complete)
                })
            },
        )
    }

    fn visit_member_scope_pages_for_heads(
        &self,
        heads: TypedFactRequest<'_, BindingNodeId>,
        cancellation: &CancellationToken,
        visitor: &mut TypedFactPageVisitor<'_, SelectedTypedRow<LoweredMemberScopeProperty>>,
    ) -> StoreResult<TypedFactReadOutcome> {
        self.visit_local_and_staged_typed_rows(
            cancellation,
            visitor,
            |source, cancellation| source.node_keys_by_mount(heads.as_slice(), cancellation),
            typed_rows::MEMBER_SCOPES_BY_HEAD_SQL,
            decode_member_scope,
            |visitor| {
                super::resolution_stage::typed::visit_member_scope_pages_for_heads(
                    self.selection,
                    heads,
                    cancellation,
                    visitor,
                )
            },
        )
    }

    fn visit_member_owner_pages_for_definitions(
        &self,
        definitions: TypedFactRequest<'_, SemanticId>,
        cancellation: &CancellationToken,
        visitor: &mut TypedFactPageVisitor<'_, SelectedTypedRow<LoweredMemberOwnerProperty>>,
    ) -> StoreResult<TypedFactReadOutcome> {
        let source = self.visit_local_and_staged_typed_rows(
            cancellation,
            visitor,
            |source, cancellation| {
                source.local_keys_by_mount(
                    definitions.as_slice(),
                    TypedFactRelation::MemberOwnerDefinition,
                    cancellation,
                )
            },
            typed_rows::MEMBER_OWNERS_BY_DEFINITION_SQL,
            decode_member_owner,
            |visitor| {
                super::resolution_stage::typed::visit_member_owner_pages_for_definitions(
                    self.selection,
                    definitions,
                    cancellation,
                    visitor,
                )
            },
        )?;
        if !source.is_exhausted() {
            return Ok(source);
        }
        let external = self.visit_external_member_owners_for_definitions(
            definitions.as_slice(),
            cancellation,
            visitor,
        )?;
        Ok(source.followed_by(external))
    }

    fn visit_member_owner_pages_for_owners(
        &self,
        owner_definitions: TypedFactRequest<'_, SemanticId>,
        cancellation: &CancellationToken,
        visitor: &mut TypedFactPageVisitor<'_, SelectedTypedRow<LoweredMemberOwnerProperty>>,
    ) -> StoreResult<TypedFactReadOutcome> {
        let source = self.visit_local_and_staged_typed_rows(
            cancellation,
            visitor,
            |source, cancellation| {
                source.local_keys_by_mount(
                    owner_definitions.as_slice(),
                    TypedFactRelation::MemberOwnerOwnerDefinition,
                    cancellation,
                )
            },
            typed_rows::MEMBER_OWNERS_BY_OWNER_SQL,
            decode_member_owner,
            |visitor| {
                super::resolution_stage::typed::visit_member_owner_pages_for_owners(
                    self.selection,
                    owner_definitions,
                    cancellation,
                    visitor,
                )
            },
        )?;
        if !source.is_exhausted() {
            return Ok(source);
        }
        let external =
            self.visit_external_member_owners(owner_definitions.as_slice(), cancellation, visitor)?;
        Ok(source.followed_by(external))
    }

    fn visit_deferred_member_owner_pages_for_definitions(
        &self,
        definitions: TypedFactRequest<'_, SemanticId>,
        cancellation: &CancellationToken,
        visitor: &mut TypedFactPageVisitor<'_, SelectedTypedRow<LoweredDeferredMemberOwner>>,
    ) -> StoreResult<TypedFactReadOutcome> {
        self.visit_local_and_staged_typed_rows(
            cancellation,
            visitor,
            |source, cancellation| {
                source.local_keys_by_mount(
                    definitions.as_slice(),
                    TypedFactRelation::DeferredMemberOwnerDefinition,
                    cancellation,
                )
            },
            typed_rows::DEFERRED_MEMBER_OWNERS_BY_DEFINITION_SQL,
            decode_deferred_member_owner,
            |visitor| {
                super::resolution_stage::typed::visit_deferred_member_owner_pages_for_definitions(
                    self.selection,
                    definitions,
                    cancellation,
                    visitor,
                )
            },
        )
    }

    fn visit_deferred_member_owner_pages_for_lookup_names(
        &self,
        lookups: TypedFactRequest<'_, DeferredMemberOwnerLookupName>,
        cancellation: &CancellationToken,
        visitor: &mut TypedFactPageVisitor<'_, SelectedTypedRow<LoweredDeferredMemberOwner>>,
    ) -> StoreResult<TypedFactReadOutcome> {
        self.visit_local_and_staged_typed_rows(
            cancellation,
            visitor,
            |source, cancellation| {
                let semantics = lookups
                    .as_slice()
                    .iter()
                    .map(|lookup| lookup.lookup())
                    .collect::<Vec<_>>();
                source.shared_keys_by_mount(
                    &semantics,
                    TypedFactRelation::DeferredMemberOwnerLookup,
                    cancellation,
                )
            },
            typed_rows::DEFERRED_MEMBER_OWNERS_BY_LOOKUP_SQL,
            decode_deferred_member_owner,
            |visitor| {
                super::resolution_stage::typed::visit_deferred_member_owner_pages_for_lookup_names(
                    self.selection,
                    lookups,
                    cancellation,
                    visitor,
                )
            },
        )
    }

    fn visit_construction_requirement_pages_for_definitions(
        &self,
        definitions: TypedFactRequest<'_, SemanticId>,
        cancellation: &CancellationToken,
        visitor: &mut TypedFactPageVisitor<
            '_,
            SelectedTypedRow<LoweredConstructionRequirementProperty>,
        >,
    ) -> StoreResult<TypedFactReadOutcome> {
        self.visit_local_and_staged_typed_rows(
            cancellation, visitor, |source, cancellation| source.local_keys_by_mount(
                definitions.as_slice(), TypedFactRelation::ConstructionRequirementDefinition, cancellation,
            ), typed_rows::CONSTRUCTION_REQUIREMENTS_BY_DEFINITION_SQL, |context, row| {
                Ok(SelectedTypedRow::new(context.fragment, typed_rows::decode_construction_requirement(context, row.get(0)?, row.get(1)?, row.get(2)?)?))
            }, |visitor| super::resolution_stage::typed::visit_construction_requirement_pages_for_definitions(
                self.selection, definitions, cancellation, visitor,
            ),
        )
    }

    fn visit_supertype_pages_for_definitions(
        &self,
        definitions: TypedFactRequest<'_, SemanticId>,
        cancellation: &CancellationToken,
        visitor: &mut TypedFactPageVisitor<'_, SelectedTypedRow<LoweredSupertypeProperty>>,
    ) -> StoreResult<TypedFactReadOutcome> {
        let source = self.visit_local_and_staged_typed_rows(
            cancellation,
            visitor,
            |source, cancellation| {
                source.local_keys_by_mount(
                    definitions.as_slice(),
                    TypedFactRelation::SupertypeDefinition,
                    cancellation,
                )
            },
            typed_rows::SUPERTYPES_BY_DEFINITION_SQL,
            decode_supertype,
            |visitor| {
                super::resolution_stage::typed::visit_supertype_pages_for_definitions(
                    self.selection,
                    definitions,
                    cancellation,
                    visitor,
                )
            },
        )?;
        if !source.is_exhausted() {
            return Ok(source);
        }
        let model = self.visit_model_supertypes(definitions.as_slice(), cancellation, visitor)?;
        if !model.is_exhausted() {
            return Ok(source.followed_by(model));
        }
        let external =
            self.visit_external_supertypes(definitions.as_slice(), cancellation, visitor)?;
        Ok(source.followed_by(model).followed_by(external))
    }

    fn visit_supertype_pages_for_references(
        &self,
        references: TypedFactRequest<'_, SemanticId>,
        cancellation: &CancellationToken,
        visitor: &mut TypedFactPageVisitor<'_, SelectedTypedRow<LoweredSupertypeProperty>>,
    ) -> StoreResult<TypedFactReadOutcome> {
        self.visit_local_and_staged_typed_rows(
            cancellation,
            visitor,
            |source, cancellation| {
                source.local_keys_by_mount(
                    references.as_slice(),
                    TypedFactRelation::SupertypeReference,
                    cancellation,
                )
            },
            typed_rows::SUPERTYPES_BY_REFERENCE_SQL,
            decode_supertype,
            |visitor| {
                super::resolution_stage::typed::visit_supertype_pages_for_references(
                    self.selection,
                    references,
                    cancellation,
                    visitor,
                )
            },
        )
    }

    fn visit_supertype_pages_for_frontiers(
        &self,
        frontiers: TypedFactRequest<'_, SemanticId>,
        cancellation: &CancellationToken,
        visitor: &mut TypedFactPageVisitor<'_, SelectedTypedRow<LoweredSupertypeProperty>>,
    ) -> StoreResult<TypedFactReadOutcome> {
        self.visit_local_and_staged_typed_rows(
            cancellation,
            visitor,
            |source, cancellation| {
                source.local_keys_by_mount(
                    frontiers.as_slice(),
                    TypedFactRelation::SupertypeFrontier,
                    cancellation,
                )
            },
            typed_rows::SUPERTYPES_BY_FRONTIER_SQL,
            decode_supertype,
            |visitor| {
                super::resolution_stage::typed::visit_supertype_pages_for_frontiers(
                    self.selection,
                    frontiers,
                    cancellation,
                    visitor,
                )
            },
        )
    }

    fn visit_definition_property_gap_pages_for_definitions(
        &self,
        definitions: TypedFactRequest<'_, SemanticId>,
        cancellation: &CancellationToken,
        visitor: &mut TypedFactPageVisitor<'_, SelectedTypedRow<LoweredDefinitionPropertyGap>>,
    ) -> StoreResult<TypedFactReadOutcome> {
        self.visit_open_property_gaps(cancellation, visitor, |visitor| {
            self.visit_local_and_staged_typed_rows(
            cancellation,
            visitor,
            |source, cancellation| {
                source.local_keys_by_mount(
                    definitions.as_slice(),
                    TypedFactRelation::DefinitionPropertyGapDefinition,
                    cancellation,
                )
            },
            typed_rows::DEFINITION_PROPERTY_GAPS_BY_DEFINITION_SQL,
            |context, row| {
                Ok(SelectedTypedRow::new(
                    context.fragment,
                    typed_rows::decode_definition_property_gap(
                        context,
                        row.get(0)?,
                        row.get(1)?,
                        row.get(2)?,
                        row.get(3)?,
                        row.get(4)?,
                    )?,
                ))
            },
            |visitor| {
                super::resolution_stage::typed::visit_definition_property_gap_pages_for_definitions(
                    self.selection,
                    definitions,
                    cancellation,
                    visitor,
                )
            },
        )
        })
    }

    fn visit_definition_property_gap_pages_for_reasons(
        &self,
        reasons: TypedFactRequest<'_, SemanticId>,
        cancellation: &CancellationToken,
        visitor: &mut TypedFactPageVisitor<'_, SelectedTypedRow<LoweredDefinitionPropertyGap>>,
    ) -> StoreResult<TypedFactReadOutcome> {
        self.visit_open_property_gaps(cancellation, visitor, |visitor| {
            visit_combined_typed_rows(
                cancellation,
                visitor,
                |visitor| {
                    let Some(mounts) = self.local_keys_by_mount(
                        reasons.as_slice(),
                        TypedFactRelation::DefinitionPropertyGapReason,
                        cancellation,
                    )?
                    else {
                        return cancelled();
                    };
                    self.visit_typed_rows(
                        &mounts,
                        typed_rows::DEFINITION_PROPERTY_GAPS_BY_REASON_SQL,
                        cancellation,
                        visitor,
                        |context, row| {
                            Ok(SelectedTypedRow::new(
                                context.fragment,
                                typed_rows::decode_definition_property_gap(
                                    context,
                                    row.get(0)?,
                                    row.get(1)?,
                                    row.get(2)?,
                                    row.get(3)?,
                                    row.get(4)?,
                                )?,
                            ))
                        },
                    )
                },
                |visitor| {
                    super::resolution_stage::typed::visit_definition_property_gap_pages_for_reasons(
                        self.selection,
                        reasons,
                        cancellation,
                        visitor,
                    )
                },
            )
        })
    }

    fn visit_call_applicability_pages_for_callee_references(
        &self,
        callee_references: TypedFactRequest<'_, SemanticId>,
        cancellation: &CancellationToken,
        visitor: &mut TypedFactPageVisitor<
            '_,
            SelectedTypedRow<LoweredCallApplicabilityObligation>,
        >,
    ) -> StoreResult<TypedFactReadOutcome> {
        self.visit_local_and_staged_typed_rows(
            cancellation, visitor, |source, cancellation| source.local_keys_by_mount(
                callee_references.as_slice(), TypedFactRelation::CallApplicabilityCalleeReference, cancellation,
            ), typed_rows::CALL_OBLIGATIONS_BY_CALLEE_SQL, decode_call_obligation, |visitor| super::resolution_stage::typed::visit_call_applicability_pages_for_callee_references(
                self.selection, callee_references, cancellation, visitor,
            ),
        )
    }

    fn visit_call_applicability_pages_for_gap_reasons(
        &self,
        reasons: TypedFactRequest<'_, SemanticId>,
        cancellation: &CancellationToken,
        visitor: &mut TypedFactPageVisitor<
            '_,
            SelectedTypedRow<LoweredCallApplicabilityObligation>,
        >,
    ) -> StoreResult<TypedFactReadOutcome> {
        self.visit_local_and_staged_typed_rows(
            cancellation,
            visitor,
            |source, cancellation| {
                source.local_keys_by_mount(
                    reasons.as_slice(),
                    TypedFactRelation::CallApplicabilityGapReason,
                    cancellation,
                )
            },
            typed_rows::CALL_OBLIGATIONS_BY_REASON_SQL,
            decode_call_obligation,
            |visitor| {
                super::resolution_stage::typed::visit_call_applicability_pages_for_gap_reasons(
                    self.selection,
                    reasons,
                    cancellation,
                    visitor,
                )
            },
        )
    }

    fn visit_callable_signature_pages_for_definitions(
        &self,
        definitions: TypedFactRequest<'_, SemanticId>,
        cancellation: &CancellationToken,
        visitor: &mut TypedFactPageVisitor<'_, SelectedTypedRow<LoweredCallableSignatureProperty>>,
    ) -> StoreResult<TypedFactReadOutcome> {
        let source = self.visit_local_and_staged_typed_rows(
            cancellation,
            visitor,
            |source, cancellation| {
                source.local_keys_by_mount(
                    definitions.as_slice(),
                    TypedFactRelation::CallableSignatureDefinition,
                    cancellation,
                )
            },
            typed_rows::CALLABLE_SIGNATURES_BY_DEFINITION_SQL,
            |context, row| {
                let body: String = super::stored_json_column(row, 1)?;
                Ok(SelectedTypedRow::new(
                    context.fragment,
                    typed_rows::decode_callable_signature(context, row.get(0)?, &body)?,
                ))
            },
            |visitor| {
                super::resolution_stage::typed::visit_callable_signature_pages_for_definitions(
                    self.selection,
                    definitions,
                    cancellation,
                    visitor,
                )
            },
        )?;
        if !source.is_exhausted() {
            return Ok(source);
        }
        self.visit_external_callable_signatures(definitions.as_slice(), cancellation, visitor)
    }

    fn visit_gap_reason_provenance_pages_for_reasons(
        &self,
        reasons: TypedFactRequest<'_, SemanticId>,
        cancellation: &CancellationToken,
        visitor: &mut TypedFactPageVisitor<'_, SelectedGapReasonProvenance>,
    ) -> StoreResult<TypedFactReadOutcome> {
        visit_combined_typed_rows(
            cancellation,
            visitor,
            |visitor| {
                let Some(mounts) = self.local_keys_by_mount(
                    reasons.as_slice(),
                    TypedFactRelation::GapReasonProvenanceReason,
                    cancellation,
                )?
                else {
                    return cancelled();
                };
                self.visit_typed_rows(
                    &mounts,
                    typed_rows::GAP_REASON_PROVENANCE_SQL,
                    cancellation,
                    visitor,
                    |context, row| {
                        Ok(SelectedGapReasonProvenance::new(
                            context.fragment,
                            context.semantic(row.get(0)?),
                            brokk_bifrost_core::analyzer::resolution_facts::ResolutionSiteId::new(
                                row.get(1)?,
                            ),
                            super::resolution_prepare::resolution_rows::gap_origin_from_code(
                                row.get(2)?,
                            )?,
                        ))
                    },
                )
            },
            |visitor| {
                super::resolution_stage::typed::visit_gap_reason_provenance_pages_for_reasons(
                    self.selection,
                    reasons,
                    cancellation,
                    visitor,
                )
            },
        )
    }

    #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
    fn visit_rust_reason_owners(
        &self,
        reasons: TypedFactRequest<'_, SemanticId>,
        cancellation: &CancellationToken,
        visitor: &mut TypedFactPageVisitor<'_, (SemanticId, SemanticId)>,
    ) -> StoreResult<TypedFactReadOutcome> {
        let Some(mounts) = self.local_keys_by_mount(
            reasons.as_slice(),
            TypedFactRelation::GapReasonProvenanceReason,
            cancellation,
        )?
        else {
            return cancelled();
        };
        let sql = super::resolution_operation::rust_crate_access::REASON_OWNERS_SQL;
        for (ordinal, keys) in mounts {
            let mount = &*self.mount(ordinal)?;
            let blob_id = mount.blob_id();
            let misses = {
                let memo = self.selection.authority_request_memo().borrow();
                keys.iter()
                    .copied()
                    .filter(|key| !memo.rust_reason_owners.contains_key(&(blob_id, *key)))
                    .collect::<Vec<_>>()
            };
            #[cfg(all(any(test, feature = "test-support"), debug_assertions))]
            let had_hits = misses.len() < keys.len();
            if !misses.is_empty() {
                let missing_mounts = [(ordinal, misses)];
                let mut rows = Vec::<(i64, i64)>::new();
                let outcome = self.visit_typed_rows(
                    &missing_mounts,
                    sql,
                    cancellation,
                    &mut TypedFactPageVisitor::new(&mut |page| {
                        rows.extend_from_slice(page);
                        Ok(true)
                    }),
                    |_, row| Ok((row.get(0)?, row.get(1)?)),
                )?;
                if outcome.is_cancelled() || cancellation.is_cancelled() {
                    return cancelled();
                }
                assert!(outcome.is_exhausted(), "the collecting visitor never stops");
                let mut memo = self.selection.authority_request_memo().borrow_mut();
                for key in &missing_mounts[0].1 {
                    memo.rust_reason_owners.insert((blob_id, *key), None);
                }
                for (reason, owner) in rows {
                    let previous = memo
                        .rust_reason_owners
                        .insert((blob_id, reason), Some(owner));
                    assert_eq!(previous, Some(None), "a reason has one declaration owner");
                }
            }
            let mut raw_rows = {
                let memo = self.selection.authority_request_memo().borrow();
                keys.iter()
                    .filter_map(|key| {
                        memo.rust_reason_owners[&(blob_id, *key)].map(|owner| (*key, owner))
                    })
                    .collect::<Vec<_>>()
            };
            raw_rows.sort_unstable();
            // Test builds verify reuse against the publication, including negative
            // hits. Production never issues this extra read.
            #[cfg(all(any(test, feature = "test-support"), debug_assertions))]
            if had_hits {
                let mut fresh_rows = Vec::<(i64, i64)>::new();
                let outcome = self.visit_typed_rows(
                    &[(ordinal, keys)],
                    sql,
                    cancellation,
                    &mut TypedFactPageVisitor::new(&mut |page| {
                        fresh_rows.extend_from_slice(page);
                        Ok(true)
                    }),
                    |_, row| Ok((row.get(0)?, row.get(1)?)),
                )?;
                if outcome.is_cancelled() || cancellation.is_cancelled() {
                    return cancelled();
                }
                debug_assert_eq!(raw_rows, fresh_rows);
            }
            let names = self
                .selection
                .shared_name_table()
                .interner(self.selection.connection());
            let context = TypedRowContext {
                fragment: mount.fragment_id(),
                ordinal: ordinal.get(),
                language: mount.semantic_language(),
                names: &names,
            };
            let rows = raw_rows
                .into_iter()
                .map(|(reason, owner)| (context.semantic(reason), context.semantic(owner)))
                .collect::<Vec<_>>();
            match Self::page_out(&rows, cancellation, visitor)? {
                PageOutcome::Exhausted => {}
                PageOutcome::Stopped => {
                    return Ok(TypedFactReadOutcome::stopped(
                        ResolutionCompletion::Complete,
                    ));
                }
                PageOutcome::Cancelled => return cancelled(),
            }
        }
        Ok(if cancellation.is_cancelled() {
            TypedFactReadOutcome::cancelled(ResolutionCompletion::Complete)
        } else {
            TypedFactReadOutcome::exhausted(ResolutionCompletion::Complete)
        })
    }
}

fn decode_rust_reference_context(
    context: TypedRowContext,
    row: &Row<'_>,
) -> StoreResult<SelectedTypedRow<LoweredRustReferenceContext>> {
    use brokk_bifrost_core::analyzer::resolution_facts::ResolutionSiteId;
    use brokk_bifrost_core::analyzer::source_facts::{SourceDeclarationId, SourceOccurrenceId};
    Ok(SelectedTypedRow::new(
        context.fragment,
        LoweredRustReferenceContext::new(
            context.semantic(row.get(0)?),
            ResolutionSiteId::new(row.get(1)?),
            SourceOccurrenceId::new(row.get(2)?),
            SourceOccurrenceId::new(row.get(3)?),
            row.get::<_, Option<u32>>(4)?.map(SourceDeclarationId::new),
        )
        .with_cfg_condition(rust_authority::decode_cfg(&row.get::<_, String>(5)?)?),
    ))
}

fn decode_rust_declaration_authority(
    context: TypedRowContext,
    row: &Row<'_>,
) -> StoreResult<SelectedTypedRow<LoweredRustDeclarationAuthority>> {
    use brokk_bifrost_core::analyzer::resolution_facts::ResolutionSiteId;
    use brokk_bifrost_core::analyzer::source_facts::{SourceDeclarationId, SourceOccurrenceId};
    Ok(SelectedTypedRow::new(
        context.fragment,
        LoweredRustDeclarationAuthority::new(
            context.semantic(row.get(0)?),
            ResolutionSiteId::new(row.get(1)?),
            SourceDeclarationId::new(row.get(2)?),
            row.get::<_, Option<String>>(3)?
                .map(|body| rust_authority::decode_visibility(&body))
                .transpose()?,
            SourceOccurrenceId::new(row.get(4)?),
            row.get::<_, Option<u32>>(5)?.map(SourceDeclarationId::new),
        )
        .with_cfg_condition(rust_authority::decode_cfg(&row.get::<_, String>(6)?)?)
        .with_activation_reason(
            row.get::<_, Option<i64>>(7)?
                .map(|key| context.semantic(key)),
        ),
    ))
}

#[doc(hidden)]
pub fn cancelled() -> StoreResult<TypedFactReadOutcome> {
    Ok(TypedFactReadOutcome::cancelled(
        ResolutionCompletion::Complete,
    ))
}

fn decode_transfer(
    context: TypedRowContext,
    row: &Row<'_>,
) -> StoreResult<SelectedTypedRow<LoweredTypeTransfer>> {
    let completion: Option<String> = super::stored_json_column(row, 8)?;
    Ok(SelectedTypedRow::new(
        context.fragment,
        typed_rows::decode_type_transfer(
            context,
            row.get(0)?,
            row.get(1)?,
            row.get(2)?,
            row.get(3)?,
            row.get(4)?,
            row.get(5)?,
            row.get(6)?,
            row.get(7)?,
            completion.as_deref(),
        )?,
    ))
}

fn decode_intrinsic_seed(
    context: TypedRowContext,
    row: &Row<'_>,
) -> StoreResult<SelectedTypedRow<LoweredIntrinsicSeed>> {
    let spelling: String = row.get(2)?;
    let possible_values: String = super::stored_json_column(row, 3)?;
    let completion: Option<String> = super::stored_json_column(row, 4)?;
    Ok(SelectedTypedRow::new(
        context.fragment,
        typed_rows::decode_intrinsic_seed(
            context,
            row.get(0)?,
            row.get(1)?,
            &spelling,
            &possible_values,
            completion.as_deref(),
        )?,
    ))
}

fn decode_intrinsic_type_descriptor(
    context: TypedRowContext,
    row: &Row<'_>,
) -> StoreResult<SelectedTypedRow<LoweredIntrinsicTypeDescriptor>> {
    let spelling: String = row.get(2)?;
    Ok(SelectedTypedRow::new(
        context.fragment,
        typed_rows::decode_intrinsic_type_descriptor(context, row.get(0)?, row.get(1)?, &spelling)?,
    ))
}

fn decode_binding_projection(
    context: TypedRowContext,
    row: &Row<'_>,
) -> StoreResult<SelectedTypedRow<LoweredBindingProjection>> {
    Ok(SelectedTypedRow::new(
        context.fragment,
        typed_rows::decode_binding_projection(context, row.get(0)?, row.get(1)?, row.get(2)?)?,
    ))
}

/// A qualified route carries its reference's lexical node.
///
/// The row does not store it: a site, its semantic and its node carry one
/// number (`local_identity.rs`, `finish`), and a route's reference is a
/// reference site, so the node is the reference key at the same mount. The
/// writer asserts the same equality where it encodes an observation.
fn decode_qualified_route(
    context: TypedRowContext,
    row: &Row<'_>,
) -> StoreResult<SelectedQualifiedRoute> {
    let reference: i64 = row.get(0)?;
    Ok(SelectedQualifiedRoute::new(
        context.fragment,
        context.node(reference),
        typed_rows::decode_qualified_route(
            context,
            reference,
            row.get(1)?,
            row.get(2)?,
            row.get(3)?,
            row.get(4)?,
            row.get(5)?,
            row.get(6)?,
            row.get(7)?,
            row.get(8)?,
            row.get(9)?,
        )?,
    )
    .with_language(context.language))
}

fn decode_declaration_type(
    context: TypedRowContext,
    row: &Row<'_>,
) -> StoreResult<SelectedTypedRow<LoweredDeclarationTypeProperty>> {
    Ok(SelectedTypedRow::new(
        context.fragment,
        typed_rows::decode_declaration_type(context, row.get(0)?, row.get(1)?, row.get(2)?)?,
    ))
}

fn decode_declaration_visibility(
    context: TypedRowContext,
    row: &Row<'_>,
) -> StoreResult<SelectedTypedRow<LoweredDeclarationVisibilityProperty>> {
    let label: String = row.get(1)?;
    use brokk_bifrost_core::analyzer::source_facts::DeclarationAccessBoundary;
    // Mirror the `source_declaration_access_boundaries` compound CHECK: a
    // package boundary carries a non-empty region and no template declaration;
    // a template boundary carries a template declaration and no region.
    let boundary = match row.get::<_, Option<i64>>(2)? {
        None => None,
        Some(0) => {
            let template: Option<i64> = row.get(4)?;
            if template.is_some() {
                return Err(StoreError::corrupt(format!(
                    "stored package access boundary carries a template declaration: {template:?}"
                )));
            }
            let region: Option<String> = row.get(3)?;
            let Some(region) = region else {
                return Err(StoreError::corrupt(
                    "stored package access boundary has no package region",
                ));
            };
            if region.is_empty() {
                return Err(StoreError::corrupt(
                    "stored package access boundary has an empty package region",
                ));
            }
            Some(DeclarationAccessBoundary::Package(region))
        }
        Some(1) => {
            let region: Option<String> = row.get(3)?;
            if region.is_some() {
                return Err(StoreError::corrupt(format!(
                    "stored template access boundary carries a package region: {region:?}"
                )));
            }
            let template: Option<i64> = row.get(4)?;
            let Some(template) = template else {
                return Err(StoreError::corrupt(
                    "stored template access boundary has no template declaration",
                ));
            };
            Some(DeclarationAccessBoundary::Template(
                context.semantic(template),
            ))
        }
        kind => {
            return Err(invalid_fact(format!(
                "stored access boundary kind {kind:?} is outside its vocabulary"
            )));
        }
    };
    Ok(SelectedTypedRow::new(
        context.fragment,
        LoweredDeclarationVisibilityProperty::new(
            context.semantic(row.get(0)?),
            DeclaredVisibility::from_label(&label).ok_or_else(|| {
                invalid_fact(format!(
                    "stored declaration visibility {label:?} is outside its vocabulary"
                ))
            })?,
        )
        .with_boundary(boundary),
    ))
}

fn decode_member_scope(
    context: TypedRowContext,
    row: &Row<'_>,
) -> StoreResult<SelectedTypedRow<LoweredMemberScopeProperty>> {
    let definition = context.semantic(row.get(0)?);
    let member_types = typed_rows::decode_member_types(definition, row.get(2)?, row.get(3)?)?;
    Ok(SelectedTypedRow::new(
        context.fragment,
        LoweredMemberScopeProperty::new(definition, context.node(row.get(1)?))
            .with_member_types(member_types),
    ))
}

fn decode_companion_relation(
    context: TypedRowContext,
    row: &Row<'_>,
) -> StoreResult<SelectedTypedRow<CompanionTypeRelation>> {
    Ok(SelectedTypedRow::new(
        context.fragment,
        CompanionTypeRelation::new(context.semantic(row.get(0)?), context.semantic(row.get(1)?)),
    ))
}

fn decode_member_owner(
    context: TypedRowContext,
    row: &Row<'_>,
) -> StoreResult<SelectedTypedRow<LoweredMemberOwnerProperty>> {
    let member_name: String = row.get(3)?;
    let kind: String = row.get(4)?;
    let access: String = row.get(5)?;
    let compatibility: String = row.get(6)?;
    Ok(SelectedTypedRow::new(
        context.fragment,
        typed_rows::decode_member_owner_fields(
            context.semantic(row.get(0)?),
            context.semantic(row.get(1)?),
            context.node(row.get(2)?),
            &member_name,
            &kind,
            &access,
            &compatibility,
        )?,
    ))
}

fn decode_deferred_member_owner(
    context: TypedRowContext,
    row: &Row<'_>,
) -> StoreResult<SelectedTypedRow<LoweredDeferredMemberOwner>> {
    let body: String = super::stored_json_column(row, 2)?;
    Ok(SelectedTypedRow::new(
        context.fragment,
        typed_rows::decode_deferred_member_owner(context, row.get(0)?, row.get(1)?, &body)?,
    ))
}

pub(super) fn decode_supertype(
    context: TypedRowContext,
    row: &Row<'_>,
) -> StoreResult<SelectedTypedRow<LoweredSupertypeProperty>> {
    use super::resolution_prepare::typed_rows::TypedBodyDecoder;
    let frontier = context.checked_semantic(row.get(2)?)?;
    let encoded: String = super::stored_json_column(row, 5)?;
    let arguments: Vec<i64> = serde_json::from_str(&encoded)
        .map_err(|error| StoreError::corrupt(format!("supertype arguments: {error}")))?;
    let arguments = arguments
        .into_iter()
        .enumerate()
        .map(|(position, argument)| {
            Ok(LoweredDeclaredTypeArgument::new(
                frontier,
                u32::try_from(position)
                    .map_err(|_| StoreError::corrupt("too many supertype arguments"))?,
                context.checked_semantic(argument)?,
            ))
        })
        .collect::<StoreResult<Vec<_>>>()?;
    let property = LoweredSupertypeProperty::from_source(
        typed_rows::decode_supertype(
            context,
            row.get(0)?,
            row.get(1)?,
            row.get(2)?,
            row.get(3)?,
            row.get(4)?,
        )?,
        context.language,
    )
    .with_source_arguments(&arguments);
    Ok(SelectedTypedRow::new(context.fragment, property))
}

fn decode_call_obligation(
    context: TypedRowContext,
    row: &Row<'_>,
) -> StoreResult<SelectedTypedRow<LoweredCallApplicabilityObligation>> {
    let arguments: String = super::stored_json_column(row, 6)?;
    let rules: String = super::stored_json_column(row, 7)?;
    let completion: Option<String> = super::stored_json_column(row, 8)?;
    let type_arguments: String = super::stored_json_column(row, 9)?;
    Ok(SelectedTypedRow::new(
        context.fragment,
        typed_rows::decode_call_obligation(
            context,
            row.get(0)?,
            row.get(1)?,
            row.get(2)?,
            row.get(3)?,
            row.get(4)?,
            row.get(5)?,
            &arguments,
            &type_arguments,
            &rules,
            completion.as_deref(),
        )?,
    ))
}

// ---------------------------------------------------------------------------
// Milestone 6 port block 4 (lane TF): every typed question below is answered
// from rows, one statement per blob per call.
// ---------------------------------------------------------------------------

/// One mount's share of a keyed typed read: the keys the request resolved to
/// inside that blob, in request order, deduplicated.
type MountKeys = (SelectedResolutionMountOrdinal, Vec<i64>);

impl<'selection, 'store> SelectedResolutionTypedSource<'selection, 'store> {
    /// Nominate blobs containing an embedded Go type with a shared name.
    /// Each returned row is charged by the typed page visitor.
    pub fn visit_go_embedded_type_candidate_pages(
        &self,
        names: &[SemanticId],
        cancellation: &CancellationToken,
        session: &ResolutionSession,
        visitor: &mut TypedFactPageVisitor<'_, GoLookupCandidate>,
    ) -> StoreResult<TypedFactReadOutcome> {
        self.visit_go_lookup_candidate_pages(
            names,
            TypedFactRelation::EmbeddedTypeLookup,
            cancellation,
            Some(session),
            visitor,
        )
    }

    /// Nominate blobs declaring aliases with this spelled target terminal.
    pub fn visit_go_alias_target_candidate_pages(
        &self,
        names: &[SemanticId],
        cancellation: &CancellationToken,
        session: &ResolutionSession,
        visitor: &mut TypedFactPageVisitor<'_, GoLookupCandidate>,
    ) -> StoreResult<TypedFactReadOutcome> {
        self.visit_go_lookup_candidate_pages(
            names,
            TypedFactRelation::AliasTargetLookup,
            cancellation,
            Some(session),
            visitor,
        )
    }

    /// Nominate selected blobs naming a defined type's underlying type.
    pub fn visit_go_underlying_type_name_candidate_pages(
        &self,
        names: &[SemanticId],
        cancellation: &CancellationToken,
        session: &ResolutionSession,
        visitor: &mut TypedFactPageVisitor<'_, GoLookupCandidate>,
    ) -> StoreResult<TypedFactReadOutcome> {
        self.visit_go_lookup_candidate_pages(
            names,
            TypedFactRelation::UnderlyingTypeNameLookup,
            cancellation,
            Some(session),
            visitor,
        )
    }

    /// Nominate blobs containing an interface method with a shared name.
    pub fn visit_go_interface_method_candidate_pages(
        &self,
        names: &[SemanticId],
        cancellation: &CancellationToken,
        visitor: &mut TypedFactPageVisitor<'_, GoLookupCandidate>,
    ) -> StoreResult<TypedFactReadOutcome> {
        self.visit_go_lookup_candidate_pages(
            names,
            TypedFactRelation::InterfaceMethodLookup,
            cancellation,
            None,
            visitor,
        )
    }

    fn visit_go_lookup_candidate_pages(
        &self,
        names: &[SemanticId],
        relation: TypedFactRelation,
        cancellation: &CancellationToken,
        session: Option<&ResolutionSession>,
        visitor: &mut TypedFactPageVisitor<'_, GoLookupCandidate>,
    ) -> StoreResult<TypedFactReadOutcome> {
        assert!(names.iter().all(|name| name.shared_name_id().is_some()));
        if cancellation.is_cancelled() || session.is_some_and(ResolutionSession::is_stopped) {
            return cancelled();
        }
        let Some(coordinates) =
            self.semantic_coordinates_in_session(names, relation, cancellation, session)?
        else {
            return cancelled();
        };
        for chunk in coordinates.chunks(visitor.maximum_rows()) {
            let mut page = Vec::with_capacity(chunk.len());
            for coordinate in chunk {
                if cancellation.is_cancelled() {
                    return Ok(TypedFactReadOutcome::cancelled(
                        ResolutionCompletion::Complete,
                    ));
                }
                debug_assert_eq!(coordinate.space, RequestKeySpace::Shared);
                let mount = self.mount(coordinate.mount)?;
                page.push(GoLookupCandidate {
                    blob_id: mount.blob_id(),
                    mount: coordinate.mount,
                    identity_id: coordinate.keys[0],
                });
            }
            match Self::page_out(&page, cancellation, visitor)? {
                PageOutcome::Exhausted => {}
                PageOutcome::Stopped => {
                    return Ok(TypedFactReadOutcome::stopped(
                        ResolutionCompletion::Complete,
                    ));
                }
                PageOutcome::Cancelled => {
                    return Ok(TypedFactReadOutcome::cancelled(
                        ResolutionCompletion::Complete,
                    ));
                }
            }
        }
        Ok(if cancellation.is_cancelled() {
            TypedFactReadOutcome::cancelled(ResolutionCompletion::Complete)
        } else {
            TypedFactReadOutcome::exhausted(ResolutionCompletion::Complete)
        })
    }

    /// Produce one read key per name, including names with no matching row.
    #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
    pub fn go_lookup_read_keys(
        &self,
        names: &[SemanticId],
        relation: TypedFactRelation,
        cancellation: &CancellationToken,
    ) -> StoreResult<Option<Vec<GoLookupReadKey>>> {
        assert!(matches!(
            relation,
            TypedFactRelation::EmbeddedTypeLookup
                | TypedFactRelation::InterfaceMethodLookup
                | TypedFactRelation::AliasTargetLookup
                | TypedFactRelation::UnderlyingTypeNameLookup
        ));
        let names_table = self
            .selection
            .shared_name_table()
            .interner(self.selection.connection());
        let identities = names.iter().copied().map(|name| {
            let shared = name
                .shared_name_id()
                .expect("Go lookup name must be shared");
            (
                name,
                names_table
                    .to_persisted(shared)
                    .map(|stored| i64::from(stored.get())),
            )
        });
        if cancellation.is_cancelled() {
            return Ok(None);
        }
        let fingerprint = self.selection.fingerprint();
        Ok(Some(
            identities
                .map(|(name, identity_id)| GoLookupReadKey {
                    relation,
                    name,
                    identity_id,
                    selection_fingerprint: fingerprint,
                })
                .collect(),
        ))
    }

    /// Group one request's resolved coordinates by the blob that answers them.
    ///
    /// `semantic_coordinates` is unchanged: it is what turns a runtime
    /// identity into `(mount, key)` for a blob-local semantic and into
    /// `(mount, resolution_identities.id)` for a shared name through the one
    /// tier 1 membership family. What changes here is only what the key is
    /// then used for.
    fn local_keys_by_mount(
        &self,
        semantics: &[SemanticId],
        relation: TypedFactRelation,
        cancellation: &CancellationToken,
    ) -> StoreResult<Option<Vec<MountKeys>>> {
        self.keys_by_mount(semantics, relation, RequestKeySpace::Local, cancellation)
    }

    fn shared_keys_by_mount(
        &self,
        semantics: &[SemanticId],
        relation: TypedFactRelation,
        cancellation: &CancellationToken,
    ) -> StoreResult<Option<Vec<MountKeys>>> {
        self.keys_by_mount(semantics, relation, RequestKeySpace::Shared, cancellation)
    }

    fn keys_by_mount(
        &self,
        semantics: &[SemanticId],
        relation: TypedFactRelation,
        space: RequestKeySpace,
        cancellation: &CancellationToken,
    ) -> StoreResult<Option<Vec<MountKeys>>> {
        let Some(coordinates) = self.semantic_coordinates(semantics, relation, cancellation)?
        else {
            return Ok(None);
        };
        Ok(Some(group_keys(
            coordinates
                .into_iter()
                .filter(|coordinate| coordinate.space == space),
        )))
    }

    fn node_keys_by_mount(
        &self,
        nodes: &[BindingNodeId],
        cancellation: &CancellationToken,
    ) -> StoreResult<Option<Vec<MountKeys>>> {
        let Some(coordinates) = self.node_coordinates(nodes, cancellation)? else {
            return Ok(None);
        };
        Ok(Some(group_keys(coordinates.into_iter())))
    }

    /// A selected source proof can close a gap used by a member property as
    /// well as by lexical or type-frontier completion. Keep the same proof on
    /// both keyed property reads, including staged rows.
    fn visit_open_property_gaps(
        &self,
        cancellation: &CancellationToken,
        visitor: &mut TypedFactPageVisitor<'_, SelectedTypedRow<LoweredDefinitionPropertyGap>>,
        read: impl FnOnce(
            &mut TypedFactPageVisitor<'_, SelectedTypedRow<LoweredDefinitionPropertyGap>>,
        ) -> StoreResult<TypedFactReadOutcome>,
    ) -> StoreResult<TypedFactReadOutcome> {
        let maximum_rows = visitor.maximum_rows();
        let mut cancelled = false;
        let outcome = read(&mut TypedFactPageVisitor::with_maximum_rows(
            &mut |page: &[SelectedTypedRow<LoweredDefinitionPropertyGap>]| {
                let completions = page
                    .iter()
                    .map(|gap| {
                        ResolutionCompletion::incomplete([
                            ResolutionIncompleteReason::UnsupportedSemantic(
                                gap.row().reason_semantic(),
                            ),
                        ])
                    })
                    .collect::<Vec<_>>();
                let Some(closed) = super::resolution_stage::lexical_readers::close_completions(
                    self.selection,
                    &completions,
                    cancellation,
                )?
                else {
                    cancelled = true;
                    return Ok(false);
                };
                let open = page
                    .iter()
                    .zip(closed)
                    .filter(|(_, completion)| *completion != ResolutionCompletion::Complete)
                    .map(|(gap, _)| gap.clone())
                    .collect::<Vec<_>>();
                if open.is_empty() {
                    Ok(true)
                } else {
                    visitor.visit_page(&open)
                }
            },
            maximum_rows,
        ))?;
        if cancelled {
            Ok(TypedFactReadOutcome::cancelled(outcome.evidence().clone()))
        } else {
            Ok(outcome)
        }
    }

    /// Visit one request's selected local rows and matching staged rows.
    fn visit_local_and_staged_typed_rows<T: TypedRowEvidence + Clone>(
        &self,
        cancellation: &CancellationToken,
        visitor: &mut TypedFactPageVisitor<'_, T>,
        local_mounts: impl FnOnce(&Self, &CancellationToken) -> StoreResult<Option<Vec<MountKeys>>>,
        sql: &str,
        decode: impl Fn(TypedRowContext, &Row<'_>) -> StoreResult<T>,
        stage: impl FnOnce(&mut TypedFactPageVisitor<'_, T>) -> StoreResult<TypedFactReadOutcome>,
    ) -> StoreResult<TypedFactReadOutcome> {
        visit_combined_typed_rows(
            cancellation,
            visitor,
            |visitor| {
                let Some(mounts) = local_mounts(self, cancellation)? else {
                    return cancelled();
                };
                self.visit_typed_rows(&mounts, sql, cancellation, visitor, decode)
            },
            stage,
        )
    }

    /// Read one typed question from rows: one statement per blob, its keys
    /// delivered as one JSON array, its rows decoded by one function and paged
    /// out in the order the statement produced them.
    fn visit_typed_rows<T: TypedRowEvidence>(
        &self,
        mounts: &[MountKeys],
        sql: &str,
        cancellation: &CancellationToken,
        visitor: &mut TypedFactPageVisitor<'_, T>,
        decode: impl Fn(TypedRowContext, &Row<'_>) -> StoreResult<T>,
    ) -> StoreResult<TypedFactReadOutcome> {
        let mut evidence = PolledCompletionAccumulator::new(cancellation);
        for (ordinal, keys) in mounts {
            let mount = &*self.mount(*ordinal)?;
            let key_array = json_array(keys.iter().copied());
            let Some(rows) = self.decode_page(
                mount,
                sql,
                &[&mount.blob_id() as &dyn rusqlite::ToSql, &key_array],
                cancellation,
                &decode,
                &mut evidence,
            )?
            else {
                return Ok(TypedFactReadOutcome::cancelled(
                    evidence.finish_semantic().0,
                ));
            };
            match Self::page_out(&rows, cancellation, visitor)? {
                PageOutcome::Exhausted => {}
                PageOutcome::Stopped => {
                    let (completion, cancelled) = evidence.finish_semantic();
                    return Ok(if cancelled {
                        TypedFactReadOutcome::cancelled(completion)
                    } else {
                        TypedFactReadOutcome::stopped(completion)
                    });
                }
                PageOutcome::Cancelled => {
                    return Ok(TypedFactReadOutcome::cancelled(
                        evidence.finish_semantic().0,
                    ));
                }
            }
        }
        Ok(if cancellation.is_cancelled() {
            TypedFactReadOutcome::cancelled(evidence.finish_semantic().0)
        } else {
            TypedFactReadOutcome::exhausted(ResolutionCompletion::Complete).with_inventory_evidence(
                TypedFactInventoryEvidence::Established(ResolutionCompletion::Complete),
            )
        })
    }

    /// The same read with no key predicate: one statement per blob of a mount
    /// set the caller established.
    fn visit_typed_rows_in_mounts<T: TypedRowEvidence>(
        &self,
        mounts: &[SelectedResolutionMountOrdinal],
        sql: &str,
        cancellation: &CancellationToken,
        visitor: &mut TypedFactPageVisitor<'_, T>,
        decode: impl Fn(TypedRowContext, &Row<'_>) -> StoreResult<T>,
    ) -> StoreResult<TypedFactReadOutcome> {
        let mut evidence = PolledCompletionAccumulator::new(cancellation);
        for ordinal in mounts {
            let mount = &*self.mount(*ordinal)?;
            let Some(rows) = self.decode_page(
                mount,
                sql,
                &[&mount.blob_id() as &dyn rusqlite::ToSql],
                cancellation,
                &decode,
                &mut evidence,
            )?
            else {
                return Ok(TypedFactReadOutcome::cancelled(
                    evidence.finish_semantic().0,
                ));
            };
            match Self::page_out(&rows, cancellation, visitor)? {
                PageOutcome::Exhausted => {}
                PageOutcome::Stopped => {
                    let (completion, cancelled) = evidence.finish_semantic();
                    return Ok(if cancelled {
                        TypedFactReadOutcome::cancelled(completion)
                    } else {
                        TypedFactReadOutcome::stopped(completion)
                    });
                }
                PageOutcome::Cancelled => {
                    return Ok(TypedFactReadOutcome::cancelled(
                        evidence.finish_semantic().0,
                    ));
                }
            }
        }
        Ok(if cancellation.is_cancelled() {
            TypedFactReadOutcome::cancelled(evidence.finish_semantic().0)
        } else {
            TypedFactReadOutcome::exhausted(ResolutionCompletion::Complete).with_inventory_evidence(
                TypedFactInventoryEvidence::Established(ResolutionCompletion::Complete),
            )
        })
    }

    /// One blob's rows for one statement, decoded.
    ///
    /// The whole answer for one blob lives for one call, which is the
    /// query-lifetime shape milestone 6 allows; nothing here outlives the
    /// request.
    #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
    fn decode_page<T: TypedRowEvidence>(
        &self,
        mount: &SelectedResolutionMountRecord,
        sql: &str,
        parameters: &[&dyn rusqlite::ToSql],
        cancellation: &CancellationToken,
        decode: &impl Fn(TypedRowContext, &Row<'_>) -> StoreResult<T>,
        evidence: &mut PolledCompletionAccumulator<'_>,
    ) -> StoreResult<Option<Vec<T>>> {
        let names = self
            .selection
            .shared_name_table()
            .interner(self.selection.connection());
        let context = TypedRowContext {
            fragment: mount.fragment_id(),
            ordinal: mount.ordinal().get(),
            language: mount.semantic_language(),
            names: &names,
        };
        self.read_statement(cancellation, |conn| {
            let mut statement = conn.prepare_cached(sql)?;
            let mut rows = statement.query(parameters)?;
            decode_typed_page(context, &mut rows, cancellation, decode, evidence)
        })
    }

    pub(in crate::analyzer::store) fn page_out<T>(
        rows: &[T],
        cancellation: &CancellationToken,
        visitor: &mut TypedFactPageVisitor<'_, T>,
    ) -> StoreResult<PageOutcome> {
        for page in rows.chunks(visitor.maximum_rows()) {
            if cancellation.is_cancelled() {
                return Ok(PageOutcome::Cancelled);
            }
            let keep_going = visitor.visit_page(page)?;
            if cancellation.is_cancelled() {
                return Ok(PageOutcome::Cancelled);
            }
            if !keep_going {
                return Ok(PageOutcome::Stopped);
            }
        }
        Ok(if cancellation.is_cancelled() {
            PageOutcome::Cancelled
        } else {
            PageOutcome::Exhausted
        })
    }
}

pub(in crate::analyzer::store) enum PageOutcome {
    Exhausted,
    Stopped,
    Cancelled,
}

/// Coordinates to one list of keys per mount, in mount order, each list in
/// request order and free of repeats.
fn group_keys(coordinates: impl Iterator<Item = RequestCoordinate>) -> Vec<MountKeys> {
    let mut grouped: Vec<MountKeys> = Vec::new();
    for coordinate in coordinates {
        match grouped
            .iter_mut()
            .find(|(ordinal, _)| *ordinal == coordinate.mount)
        {
            Some((_, keys)) => {
                if !keys.contains(&coordinate.keys[0]) {
                    keys.push(coordinate.keys[0]);
                }
            }
            None => grouped.push((coordinate.mount, vec![coordinate.keys[0]])),
        }
    }
    grouped
}

/// Merge ordinary and staged rows for one selected request.
///
/// On exhaustion, legacy evidence combines the two SOURCE-arm outcomes. Row
/// semantics remain on the returned rows: a source-complete inventory does
/// not make a transfer rule, intrinsic value, applicability obligation, or
/// callable signature semantically complete. A consumer deriving a binding
/// or value must retain the completion of each row it consumes. A qualified
/// route's coarse gap is a provisional member-binding obligation; only the
/// qualified evaluator's qualifier, owner/member inventory and exact lookup
/// proof can discharge it. Inspecting structural fields such as qualifier
/// coordinates, namespace or topology does not itself resolve that member.
///
/// Stopped and cancelled outcomes retain decoded-prefix row AND source
/// evidence, including decoded rows not delivered to the outer visitor.
/// Cancellation wins over callback stop. Independent inventory authority is
/// transported separately; neither an empty row set nor legacy Complete
/// manufactures Established(Complete) authority.
///
/// Preserve row order and multiplicity across both arms. The buffer is dropped
/// when this request finishes, before the next query.
fn visit_combined_typed_rows<T: TypedRowEvidence + Clone>(
    cancellation: &CancellationToken,
    visitor: &mut TypedFactPageVisitor<'_, T>,
    ordinary: impl FnOnce(&mut TypedFactPageVisitor<'_, T>) -> StoreResult<TypedFactReadOutcome>,
    stage: impl FnOnce(&mut TypedFactPageVisitor<'_, T>) -> StoreResult<TypedFactReadOutcome>,
) -> StoreResult<TypedFactReadOutcome> {
    let mut answer = Vec::new();
    let mut evidence = PolledCompletionAccumulator::new(cancellation);
    let ordinary = collect_typed_arm(&mut answer, &mut evidence, ordinary)?;
    if ordinary.is_cancelled() || cancellation.is_cancelled() {
        return Ok(TypedFactReadOutcome::cancelled(
            evidence.finish_semantic().0,
        ));
    }
    let stage = collect_typed_arm(&mut answer, &mut evidence, stage)?;
    if stage.is_cancelled() || cancellation.is_cancelled() {
        return Ok(TypedFactReadOutcome::cancelled(
            evidence.finish_semantic().0,
        ));
    }
    let inventory = ordinary
        .inventory_evidence()
        .combine(stage.inventory_evidence());
    let terminal = SelectedResolutionTypedSource::page_out(&answer, cancellation, visitor)?;
    let (completion, cancelled) = evidence.finish_semantic();
    Ok(if cancelled || matches!(terminal, PageOutcome::Cancelled) {
        TypedFactReadOutcome::cancelled(completion)
    } else {
        match terminal {
            PageOutcome::Exhausted => {
                // Row semantics remain on delivered rows. Retain only arm-source
                // completion here, so exhausted complete inventories keep the
                // normal session's existing row-observation work.
                TypedFactReadOutcome::exhausted(ordinary.evidence().combine(stage.evidence()))
                    .with_inventory_evidence(inventory)
            }
            PageOutcome::Stopped => TypedFactReadOutcome::stopped(completion),
            PageOutcome::Cancelled => unreachable!("handled cancelled terminal"),
        }
    })
}

fn collect_typed_arm<T: TypedRowEvidence + Clone>(
    answer: &mut Vec<T>,
    evidence: &mut PolledCompletionAccumulator<'_>,
    read: impl FnOnce(&mut TypedFactPageVisitor<'_, T>) -> StoreResult<TypedFactReadOutcome>,
) -> StoreResult<TypedFactReadOutcome> {
    let outcome = read(&mut TypedFactPageVisitor::new(&mut |page| {
        for row in page {
            row.include_evidence(evidence);
        }
        answer.extend_from_slice(page);
        Ok(true)
    }))?;
    // A cancelled decoder may have observed rows it could not hand to our
    // collector. Its terminal evidence retains that decoded prefix.
    evidence.include(outcome.evidence());
    assert!(
        outcome.is_exhausted() || outcome.is_cancelled(),
        "the collecting visitor never stops an arm"
    );
    Ok(outcome)
}

// Eager decoding makes every decoded row source-known, even if a caller stops
// on an earlier page. Keep that evidence across blobs until the read terminates.
#[doc(hidden)]
pub trait TypedRowEvidence {
    fn include_evidence(&self, _evidence: &mut PolledCompletionAccumulator<'_>) {}
}

macro_rules! no_typed_row_evidence {
    ($($row:ty),+ $(,)?) => { $(impl TypedRowEvidence for SelectedTypedRow<$row> {})+ };
}

no_typed_row_evidence!(
    LoweredRustReferenceContext,
    LoweredRustDeclarationAuthority,
    LoweredTypedFrontier,
    LoweredIntrinsicTypeDescriptor,
    LoweredBindingProjection,
    LoweredDeclarationTypeProperty,
    LoweredDeclarationVisibilityProperty,
    LoweredMemberScopeProperty,
    CompanionTypeRelation,
    JvmAliasProperty,
    LoweredMemberOwnerProperty,
    LoweredDeferredMemberOwner,
    LoweredConstructionRequirementProperty,
    LoweredSupertypeProperty,
);

impl TypedRowEvidence for SelectedTypedRow<LoweredTypeTransfer> {
    fn include_evidence(&self, evidence: &mut PolledCompletionAccumulator<'_>) {
        evidence.include(self.row().rule().completion());
    }
}

impl TypedRowEvidence for SelectedTypedRow<LoweredTypeComponent> {}
impl TypedRowEvidence for SelectedTypedRow<LoweredTypeProduction> {}
impl TypedRowEvidence for SelectedTypedRow<LoweredBinaryOperation> {}
impl TypedRowEvidence for SelectedTypedRow<LoweredTypeArgument> {}
impl TypedRowEvidence for SelectedTypedRow<LoweredGenericTypeAliasParameter> {}
impl TypedRowEvidence for SelectedTypedRow<LoweredGenericFormal> {}

impl TypedRowEvidence for SelectedTypedRow<LoweredDeclaredTypeArgument> {}

impl TypedRowEvidence for SelectedTypedRow<LoweredUnderlyingType> {}

impl TypedRowEvidence for SelectedTypedRow<LoweredIntrinsicSeed> {
    fn include_evidence(&self, evidence: &mut PolledCompletionAccumulator<'_>) {
        evidence.include(self.row().frontier().completion());
    }
}

impl TypedRowEvidence for SelectedGapReasonProvenance {}
impl TypedRowEvidence for (SemanticId, SemanticId) {}
impl TypedRowEvidence for (i64, i64) {}

impl TypedRowEvidence for SelectedTypeFrontierCompletion {
    fn include_evidence(&self, evidence: &mut PolledCompletionAccumulator<'_>) {
        evidence.include(self.completion());
    }
}

impl TypedRowEvidence for SelectedQualifiedRoute {
    fn include_evidence(&self, evidence: &mut PolledCompletionAccumulator<'_>) {
        evidence.include_reason(ResolutionIncompleteReason::UnsupportedSemantic(
            self.row().coarse_gap_reason(),
        ));
    }
}

impl TypedRowEvidence for SelectedTypedRow<LoweredDefinitionPropertyGap> {
    fn include_evidence(&self, evidence: &mut PolledCompletionAccumulator<'_>) {
        evidence.include_reason(ResolutionIncompleteReason::UnsupportedSemantic(
            self.row().reason_semantic(),
        ));
    }
}

impl TypedRowEvidence for SelectedTypedRow<LoweredCallApplicabilityObligation> {
    fn include_evidence(&self, evidence: &mut PolledCompletionAccumulator<'_>) {
        evidence.include(self.row().completion());
    }
}

impl TypedRowEvidence for SelectedTypedRow<LoweredCallableSignatureProperty> {
    fn include_evidence(&self, evidence: &mut PolledCompletionAccumulator<'_>) {
        evidence.include(self.row().completion());
    }
}

fn decode_typed_page<T: TypedRowEvidence>(
    context: TypedRowContext,
    rows: &mut rusqlite::Rows<'_>,
    cancellation: &CancellationToken,
    decode: &impl Fn(TypedRowContext, &Row<'_>) -> StoreResult<T>,
    evidence: &mut PolledCompletionAccumulator<'_>,
) -> StoreResult<Option<Vec<T>>> {
    let mut decoded = Vec::new();
    while let Some(row) = rows.next()? {
        if cancellation.is_cancelled() {
            return Ok(None);
        }
        let row = decode(context, row)?;
        row.include_evidence(evidence);
        decoded.push(row);
    }
    Ok(Some(decoded))
}

impl TypedRowEvidence for SelectedTypedRow<LoweredGenericFormalDefault> {}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub mod row_evidence_tests {
    use super::*;

    #[cfg(test)]
    use crate::analyzer::Language;

    #[cfg(test)]
    use crate::analyzer::resolution::LoweredTypedFragment;

    #[cfg(test)]
    use crate::analyzer::resolution::PreloadedFactResolutionService;

    use crate::analyzer::resolution::ResolutionSlotValue;
    use crate::analyzer::resolution::ResolutionTypeRef;
    use crate::analyzer::resolution::SharedNameId;
    use crate::analyzer::resolution::TypedFrontierState;

    use brokk_bifrost_core::analyzer::resolution_facts::IntrinsicTypeKind;
    #[cfg(test)]
    use brokk_bifrost_core::analyzer::resolution_facts::ResolutionTypeSlotRole;

    #[doc(hidden)]
    pub fn seed(context: TypedRowContext, slot: u32) -> SelectedTypedRow<LoweredIntrinsicSeed> {
        SelectedTypedRow::new(
            context.fragment,
            LoweredIntrinsicSeed::new(
                IntrinsicTypeKind::Primitive,
                "int",
                TypedFrontierState::new(
                    context.semantic(i64::from(slot)),
                    [ResolutionSlotValue::runtime(
                        ResolutionTypeRef::new(
                            SemanticId::shared_name(SharedNameId::interned(1)),
                            0,
                        ),
                        false,
                    )],
                    ResolutionCompletion::incomplete([
                        ResolutionIncompleteReason::UnsupportedSemantic(
                            context.semantic(i64::from(slot + 100)),
                        ),
                    ]),
                ),
            ),
        )
    }

    // Hard-won: #11378 exhausted source unions erased an incomplete arm.
    #[cfg(test)]
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#11378: exhausted typed-row union dropped source-arm incompleteness"
    )]
    fn exhausted_typed_union_preserves_incomplete_source_arm() {
        let cancellation = CancellationToken::new();
        let failure =
            ResolutionCompletion::incomplete([ResolutionIncompleteReason::UnsupportedSemantic(
                SemanticId::shared_name(SharedNameId::interned(1)),
            )]);
        for incomplete_first in [false, true] {
            let first = if incomplete_first {
                failure.clone()
            } else {
                ResolutionCompletion::Complete
            };
            let second = if incomplete_first {
                ResolutionCompletion::Complete
            } else {
                failure.clone()
            };
            let result = visit_combined_typed_rows::<
                SelectedTypedRow<LoweredDeclarationTypeProperty>,
            >(
                &cancellation,
                &mut TypedFactPageVisitor::new(&mut |_| Ok(true)),
                |_| {
                    Ok(TypedFactReadOutcome::exhausted(first.clone())
                        .with_inventory_evidence(TypedFactInventoryEvidence::Established(first)))
                },
                |_| {
                    Ok(TypedFactReadOutcome::exhausted(second.clone())
                        .with_inventory_evidence(TypedFactInventoryEvidence::Established(second)))
                },
            )
            .unwrap();
            assert!(result.is_exhausted());
            assert_eq!(result.evidence(), &failure);
            assert_eq!(
                result.inventory_evidence(),
                &TypedFactInventoryEvidence::Established(failure.clone())
            );
        }

        // A row-only gap is still delivered, without adding another copy of
        // its reasons to an exhausted source's legacy completion.
        let context = TypedRowContext {
            fragment: BindingFragmentId::for_test(b"source-versus-row-evidence"),
            ordinal: 0,
            language: Language::Java,
            names: crate::analyzer::resolution::test_shared_names(),
        };
        let row = seed(context, 1);
        let mut delivered = Vec::new();
        let outcome = visit_combined_typed_rows(
            &cancellation,
            &mut TypedFactPageVisitor::new(&mut |page| {
                delivered.extend_from_slice(page);
                Ok(true)
            }),
            |visitor| {
                assert!(visitor.visit_page(std::slice::from_ref(&row))?);
                Ok(
                    TypedFactReadOutcome::exhausted(ResolutionCompletion::Complete)
                        .with_inventory_evidence(TypedFactInventoryEvidence::Established(
                            ResolutionCompletion::Complete,
                        )),
                )
            },
            |_| {
                Ok(
                    TypedFactReadOutcome::exhausted(ResolutionCompletion::Complete)
                        .with_inventory_evidence(TypedFactInventoryEvidence::Established(
                            ResolutionCompletion::Complete,
                        )),
                )
            },
        )
        .unwrap();
        assert_eq!(delivered, [row]);
        assert_ne!(
            delivered[0].row().frontier().completion(),
            &ResolutionCompletion::Complete
        );
        assert_eq!(outcome.evidence(), &ResolutionCompletion::Complete);
        assert_eq!(
            outcome.inventory_evidence(),
            &TypedFactInventoryEvidence::Established(ResolutionCompletion::Complete)
        );
    }

    #[cfg(test)]
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#12917: exhausted unions promoted row-local gaps into source completion"
    )]
    fn exhausted_combined_rows_preserve_row_evidence_and_terminals() {
        use crate::analyzer::resolution::TypedFactReadTerminal;
        let context = TypedRowContext {
            fragment: BindingFragmentId::for_test(b"combined-row-evidence"),
            ordinal: 0,
            language: Language::Java,
            names: crate::analyzer::resolution::test_shared_names(),
        };
        let ordinary = seed(context, 1);
        let staged = seed(context, 2);
        let row_evidence = ordinary
            .row()
            .frontier()
            .completion()
            .combine(staged.row().frontier().completion());
        let mut mismatches = Vec::new();
        for (keep_going, cancel, terminal) in [
            (true, false, TypedFactReadTerminal::Exhausted),
            (false, false, TypedFactReadTerminal::Stopped),
            (false, true, TypedFactReadTerminal::Cancelled),
        ] {
            for source_incomplete in [false, true] {
                let source_evidence = if source_incomplete {
                    ResolutionCompletion::incomplete([
                        ResolutionIncompleteReason::UnsupportedSemantic(context.semantic(200)),
                    ])
                } else {
                    ResolutionCompletion::Complete
                };
                let expected = match terminal {
                    TypedFactReadTerminal::Exhausted => source_evidence.clone(),
                    TypedFactReadTerminal::Stopped | TypedFactReadTerminal::Cancelled => {
                        row_evidence.combine(&source_evidence)
                    }
                };
                let cancellation = CancellationToken::new();
                let mut observed = Vec::new();
                let actual = visit_combined_typed_rows(
                    &cancellation,
                    &mut TypedFactPageVisitor::new(&mut |page| {
                        observed.extend_from_slice(page);
                        if cancel {
                            cancellation.cancel();
                        }
                        Ok(keep_going)
                    }),
                    |visitor| {
                        assert!(visitor.visit_page(std::slice::from_ref(&ordinary))?);
                        Ok(TypedFactReadOutcome::exhausted(
                            ResolutionCompletion::Complete,
                        ))
                    },
                    |visitor| {
                        assert!(visitor.visit_page(std::slice::from_ref(&staged))?);
                        Ok(TypedFactReadOutcome::exhausted(source_evidence.clone()))
                    },
                )
                .unwrap();
                assert_eq!(observed, [ordinary.clone(), staged.clone()]);
                // The exhausted source can be complete while both delivered rows
                // retain their semantic gaps. Consumers must observe those rows.
                assert_eq!(
                    observed[0]
                        .row()
                        .frontier()
                        .completion()
                        .combine(observed[1].row().frontier().completion()),
                    row_evidence,
                );
                assert_eq!(actual.terminal(), terminal);
                if actual.evidence() != &expected {
                    mismatches.push((terminal, source_incomplete, actual, expected));
                }
            }
        }
        assert!(
            mismatches.is_empty(),
            "incorrect combined source or prefix evidence: {mismatches:#?}"
        );
    }

    #[cfg(test)]
    #[test]
    fn row_decode_and_preloaded_stop_preserve_the_same_observed_evidence() {
        let context = TypedRowContext {
            fragment: BindingFragmentId::for_test(b"row-evidence"),
            ordinal: 0,
            language: crate::analyzer::Language::Java,
            names: crate::analyzer::resolution::test_shared_names(),
        };
        let seed = seed(context, 1);
        let lowered = LoweredTypedFragment::new(
            context.fragment,
            Language::Java,
            vec![LoweredTypedFrontier::new(
                context.semantic(1),
                ResolutionTypeSlotRole::ExpressionValue,
            )],
            vec![],
            vec![seed.row().clone()],
            vec![],
            vec![],
            vec![],
            vec![],
            vec![],
            vec![],
            vec![],
            vec![],
            vec![],
            vec![],
            vec![],
            vec![],
        );
        let empty = crate::analyzer::resolution::lower_for_test(
            context.fragment,
            Language::Java,
            &brokk_bifrost_core::analyzer::resolution_facts::FileResolutionFacts::default(),
        );
        let service = PreloadedFactResolutionService::from_lowered_fragments(
            [empty.lexical().clone()],
            [lowered],
        );
        // Cancellation wins even when the callback also returns false.
        for (keep_going, cancel) in [(true, false), (false, false), (true, true), (false, true)] {
            let cancellation = CancellationToken::new();
            let mut expected_rows = Vec::new();
            let expected = service
                .visit_intrinsic_seed_pages_for_slots(
                    TypedFactRequest::new(&[context.semantic(1)]),
                    &cancellation,
                    &mut TypedFactPageVisitor::with_maximum_rows(
                        &mut |page| {
                            expected_rows.extend_from_slice(page);
                            if cancel {
                                cancellation.cancel();
                            }
                            Ok(keep_going)
                        },
                        1,
                    ),
                )
                .unwrap();
            let cancellation = CancellationToken::new();
            let mut evidence = PolledCompletionAccumulator::new(&cancellation);
            let conn = Connection::open_in_memory().unwrap();
            let mut statement = conn.prepare("SELECT 1").unwrap();
            let rows = decode_typed_page(
                context,
                &mut statement.query([]).unwrap(),
                &cancellation,
                &|_, _| Ok(seed.clone()),
                &mut evidence,
            )
            .unwrap()
            .unwrap();
            let mut actual_rows = Vec::new();
            let terminal = SelectedResolutionTypedSource::page_out(
                &rows,
                &cancellation,
                &mut TypedFactPageVisitor::with_maximum_rows(
                    &mut |page| {
                        actual_rows.extend_from_slice(page);
                        if cancel {
                            cancellation.cancel();
                        }
                        Ok(keep_going)
                    },
                    1,
                ),
            )
            .unwrap();
            let (completion, _) = evidence.finish_semantic();
            let actual = match terminal {
                PageOutcome::Exhausted => {
                    TypedFactReadOutcome::exhausted(ResolutionCompletion::Complete)
                }
                PageOutcome::Stopped => TypedFactReadOutcome::stopped(completion),
                PageOutcome::Cancelled => TypedFactReadOutcome::cancelled(completion),
            };
            assert_eq!(actual_rows, expected_rows);
            assert_eq!(actual.terminal(), expected.terminal());
            assert_eq!(actual.evidence(), expected.evidence());
        }
    }
}

#[cfg(test)]
mod guard_mutation_plan_tests {
    use super::PYTHON_GUARD_DYNAMIC_WRITES_SQL;
    use crate::analyzer::store::AnalyzerStore;
    use crate::analyzer::store::planner_statistics::pinned_plans::prepare_pin_context;
    use brokk_bifrost_core::cache_gc::PlannerStatisticsState;

    #[test]
    fn any_write_discovery_seeks_sparse_index() {
        let store = AnalyzerStore::open_ephemeral().unwrap();
        store.conn.execute_fixture(|conn| {
            prepare_pin_context(conn);
            conn.execute_batch("PRAGMA foreign_keys=OFF;
                INSERT INTO temp.selected_resolution_mounts(mount_ordinal,blob_id,storage_language) VALUES(1,1,'python');
                INSERT INTO python_member_operations(blob_id,site,name_site,form,effect,name_kind) VALUES(1,1,1,1,1,2);").unwrap();
            for state in PlannerStatisticsState::BOTH {
                state.install(conn);
                let mut statement = conn.prepare(&format!("EXPLAIN QUERY PLAN {PYTHON_GUARD_DYNAMIC_WRITES_SQL}")).unwrap();
                let plan = statement.query_map(rusqlite::params!["[\"__new__\"]", "[\"_\",\"__\",\"__n\",\"__ne\",\"__new\",\"__new_\",\"__new__\"]"], |row| row.get::<_,String>(3)).unwrap().collect::<rusqlite::Result<Vec<_>>>().unwrap();
                assert!(plan.iter().any(|step| step.contains("SEARCH op USING INDEX python_member_operations_any_writes")), "{state}: {plan:?}");
                assert!(!plan.iter().any(|step| step.starts_with("SCAN mounts") || step.contains("AUTOMATIC")), "{state}: {plan:?}");
                let indexed = conn.prepare(PYTHON_GUARD_DYNAMIC_WRITES_SQL).unwrap().query_map(rusqlite::params!["[]", "[]"], |row| Ok((row.get::<_,i64>(0)?,row.get::<_,Option<i64>>(1)?))).unwrap().collect::<rusqlite::Result<Vec<_>>>().unwrap();
                // Removing only the access-path hint gives the same relational query
                // on an older schema without the index.
                conn.execute_batch("DROP INDEX python_member_operations_any_writes;").unwrap();
                let unhinted = PYTHON_GUARD_DYNAMIC_WRITES_SQL.replace("INDEXED BY python_member_operations_any_writes", "");
                let unindexed = conn.prepare(&unhinted).unwrap().query_map(rusqlite::params!["[]", "[]"], |row| Ok((row.get::<_,i64>(0)?,row.get::<_,Option<i64>>(1)?))).unwrap().collect::<rusqlite::Result<Vec<_>>>().unwrap();
                assert_eq!(indexed,unindexed);
                brokk_bifrost_core::cache_db::test_install_schema_objects(conn, &["python_member_operations_any_writes"]);
            }
        });
    }

    #[test]
    fn shared_membership_batches_preserve_global_order_and_limit_across_chunks() {
        use super::{
            RequestCoordinate, SelectedResolutionMountOrdinal, TypedFactRelation,
            read_shared_membership_batches, shared_membership_sql,
        };
        use crate::CancellationToken;
        use crate::analyzer::resolution::SharedNameId;
        use brokk_bifrost_core::analyzer::usages::receiver_analysis::ReceiverAnalysisBudget;
        use brokk_bifrost_core::analyzer::usages::resolution_session::ResolutionSession;
        use rusqlite::StatementStatus;

        let store = AnalyzerStore::open_ephemeral().unwrap();
        store.conn.execute_fixture(|conn| {
            prepare_pin_context(conn);
            conn.execute_batch("PRAGMA foreign_keys=OFF;").unwrap();
            let digest = [0xab_u8; 32];
            for (blob_id, mount_ord) in [(1_i64, 1_u32), (2, 2), (3, 3), (4, 10), (5, 20)] {
                conn.execute(
                    "INSERT INTO temp.selected_resolution_mounts(
                       mount_ordinal, blob_id, storage_language, semantic_language,
                       producer_epoch, interior_digest, persisted_relative_path
                     ) VALUES(?1, ?2, 'java', 'java', 'ep', ?3, ?4)",
                    rusqlite::params![
                        mount_ord,
                        blob_id,
                        digest.as_slice(),
                        format!("src/M{mount_ord}.java"),
                    ],
                )
                .unwrap();
                conn.execute(
                    "INSERT INTO temp.selected_resolution_scope_mounts(mount_ordinal) VALUES(?1)",
                    [mount_ord],
                )
                .unwrap();
                conn.execute(
                    "INSERT INTO main.resolution_fragment_interiors(
                       blob_id, lang, semantic_language, producer_epoch, interior_digest,
                       expected_semantic_site_count, logical_rows, payload_bytes,
                       publication_state
                     ) VALUES(?1, 'java', 'java', 'ep', ?2, 0, 1, 0, 'complete')",
                    rusqlite::params![blob_id, digest.as_slice()],
                )
                .unwrap();
            }
            let relation = TypedFactRelation::DeferredMemberOwnerLookup;
            // Assign higher mount ordinals to ordinal 0 (chunk 1) and lower
            // mount ordinals to later ordinals (chunk 2+) so mount ordinals
            // interleave across chunks while global order stays (ordinal, mount).
            // Insert enough requests so a 256-byte SQLITE_LIMIT_LENGTH (well
            // above the 32-byte digest and json_each vtab DDL) splits into
            // multiple chunks.
            for (blob_id, identity_id) in [
                (4_i64, 100_i64), // ord 0 -> mount 10
                (5, 100),         // ord 0 -> mount 20
                (1, 200),         // ord 2 -> mount 1
                (2, 200),         // ord 2 -> mount 2
                (3, 300),         // ord 10 -> mount 3
                (4, 300),         // ord 10 -> mount 10
                (1, 400),         // ord 40 (chunk 2+) -> mount 1
                (2, 400),         // ord 40 (chunk 2+) -> mount 2
                (3, 500),         // ord 41 (chunk 2+) -> mount 3
                (5, 500),         // ord 41 (chunk 2+) -> mount 20
            ] {
                conn.execute(
                    "INSERT INTO main.resolution_typed_fact_lookups(blob_id, relation, identity_id)
                     VALUES(?1, ?2, ?3)",
                    rusqlite::params![blob_id, relation.code(), identity_id],
                )
                .unwrap();
            }

            // Include ordinals 0, 2, 10 (numeric 2 < 10 vs lexicographic "10" < "2"),
            // unmatched padding ordinals 11..40 so the serialized JSON array exceeds
            // 256 bytes, and matched ordinals 40..=41 in chunk 2+.
            let mut shared = vec![
                (0_usize, SharedNameId::interned(100)),
                (2, SharedNameId::interned(200)),
                (10, SharedNameId::interned(300)),
            ];
            for ordinal in 11..40 {
                shared.push((ordinal, SharedNameId::interned(9_000 + ordinal as i64)));
            }
            shared.push((40, SharedNameId::interned(400)));
            shared.push((41, SharedNameId::interned(500)));

            let expected = vec![
                RequestCoordinate::shared(0, SelectedResolutionMountOrdinal::new(10), 100),
                RequestCoordinate::shared(0, SelectedResolutionMountOrdinal::new(20), 100),
                RequestCoordinate::shared(2, SelectedResolutionMountOrdinal::new(1), 200),
                RequestCoordinate::shared(2, SelectedResolutionMountOrdinal::new(2), 200),
                RequestCoordinate::shared(10, SelectedResolutionMountOrdinal::new(3), 300),
                RequestCoordinate::shared(10, SelectedResolutionMountOrdinal::new(10), 300),
                RequestCoordinate::shared(40, SelectedResolutionMountOrdinal::new(1), 400),
                RequestCoordinate::shared(40, SelectedResolutionMountOrdinal::new(2), 400),
                RequestCoordinate::shared(41, SelectedResolutionMountOrdinal::new(3), 500),
                RequestCoordinate::shared(41, SelectedResolutionMountOrdinal::new(20), 500),
            ];
            let cancellation = CancellationToken::new();

            // Run the production reader under default (1 chunk) and lowered
            // SQLITE_LIMIT_LENGTH (256 bytes -> >= 2 chunks, safely above
            // 32-byte blobs and json_each vtab DDL) and assert exact equality.
            let default_limit = conn
                .limit(rusqlite::limits::Limit::SQLITE_LIMIT_LENGTH)
                .unwrap();
            let unbounded_sql = shared_membership_sql(relation);
            for (limit_bytes, expect_multi_chunk) in [(default_limit, false), (256, true)] {
                conn.set_limit(rusqlite::limits::Limit::SQLITE_LIMIT_LENGTH, limit_bytes)
                    .unwrap();

                // Unbounded read preserves exact global (request_ordinal, mount_ordinal) order.
                let runs_before = conn
                    .prepare_cached(&unbounded_sql)
                    .unwrap()
                    .get_status(StatementStatus::Run);
                let unbounded = read_shared_membership_batches(
                    conn,
                    relation,
                    &shared,
                    &cancellation,
                    None,
                )
                .unwrap()
                .expect("unbounded read completes");
                let runs_after = conn
                    .prepare_cached(&unbounded_sql)
                    .unwrap()
                    .get_status(StatementStatus::Run);
                assert_eq!(unbounded, expected, "limit_bytes={limit_bytes}");
                if expect_multi_chunk {
                    assert!(
                        runs_after - runs_before > 1,
                        "lowered limit must execute multiple SQL chunks: runs={}",
                        runs_after - runs_before
                    );
                }

                // Exact-fit global budget succeeds with all 10 rows.
                let exact_session = ResolutionSession::bounded_with_total_work(
                    ReceiverAnalysisBudget::default(),
                    expected.len(),
                    Some(&cancellation),
                );
                let exact = read_shared_membership_batches(
                    conn,
                    relation,
                    &shared,
                    &cancellation,
                    Some(&exact_session),
                )
                .unwrap()
                .expect("exact-fit global limit completes");
                assert_eq!(exact, expected, "limit_bytes={limit_bytes}");
                assert_eq!(
                    exact_session.scope_lookahead_limit(),
                    1,
                    "all 10 scope steps charged: limit_bytes={limit_bytes}"
                );

                // Global limit at 0, at the chunk-1/chunk-2 seam (6), or inside chunk 2 (7, 8, 9)
                // stops the session identically to the single-statement query.
                for budget_cap in [0_usize, 6, 7, 8, 9] {
                    let capped_session = ResolutionSession::bounded_with_total_work(
                        ReceiverAnalysisBudget::default(),
                        budget_cap,
                        Some(&cancellation),
                    );
                    let outcome = read_shared_membership_batches(
                        conn,
                        relation,
                        &shared,
                        &cancellation,
                        Some(&capped_session),
                    )
                    .unwrap();
                    assert!(
                        outcome.is_none(),
                        "budget_cap={budget_cap} < 10 must stop across chunks (limit_bytes={limit_bytes})"
                    );
                    assert!(
                        capped_session.is_stopped(),
                        "budget_cap={budget_cap} must mark session stopped (limit_bytes={limit_bytes})"
                    );
                }
            }
            conn.set_limit(rusqlite::limits::Limit::SQLITE_LIMIT_LENGTH, default_limit)
                .unwrap();
        });
    }
}
