//! Query-borrowed engine services used by selected resolution.
//!
//! The traits and records here hold no connection. The store implements
//! [`SelectedAnalyzerServices`] for its callers and re-exports every name at the
//! path its consumers already use.

pub use super::rust::SelectedMacroFrontierReads;
use super::selected_read::{SelectedDependency, SelectedReadRecorder};
use crate::active_models::ResolvedActiveSemanticModels;
use crate::resolution::ExternalOwnerIdentity;
use brokk_bifrost_core::analyzer::{CodeUnit, Language, ProjectFile};
use brokk_bifrost_semantic_model::analyzer::semantic_model::TypeRef;
use brokk_bifrost_semantic_model::analyzer::semantic_model::overlay::{
    ModelOwnerAnswer, ModelProviderSelection, ModelRefMapping, ModelRefMappingGap, ModelSymbolRef,
    ModelTypeOwnerAnswer, SemanticModelOverlayBuildError, SemanticModelSymbol,
};
use brokk_bifrost_store_api::error::{Result, StoreError};
use brokk_bifrost_store_api::registry_vocabulary::ModeledExternalPackageIdentity;
use brokk_bifrost_store_api::snapshot::WorkspaceSnapshotId;
use std::sync::Arc;

/// Language-owned syntax context generation. The scheduler invokes this only
/// after a consumer has suspended; implementations must not reenter selected
/// native point resolution or its evaluator.
pub trait SelectedLanguageCallContextProducer: Send + Sync {
    fn produce(
        &self,
        file: &ProjectFile,
        source_oid: brokk_bifrost_store_api::Oid,
        site: crate::resolution::FactReferenceSiteMetadata,
        inventory: &dyn crate::inventory::SelectedMountInventory,
        cancellation: &brokk_bifrost_core::CancellationToken,
    ) -> Result<Option<crate::resolution::selected_type_reads::SelectedLanguageCallContext>>;
}

/// Per-operation producer; completed derivations provide cross-worker reuse.
#[derive(Clone)]
pub struct SelectedLanguageCallContextCapability<'a> {
    pub producer: Arc<dyn SelectedLanguageCallContextProducer + 'a>,
    pub recorder: Arc<dyn SelectedAnalyzerServices + 'a>,
    pub certifier: Arc<dyn SelectedAnalyzerServices + 'a>,
}

impl<'a> SelectedLanguageCallContextCapability<'a> {
    pub fn new(
        producer: Arc<dyn SelectedLanguageCallContextProducer + 'a>,
        recorder: Arc<dyn SelectedAnalyzerServices + 'a>,
        certifier: Arc<dyn SelectedAnalyzerServices + 'a>,
    ) -> Self {
        Self {
            producer,
            recorder,
            certifier,
        }
    }
}

/// Frozen Rust Deref-only model input. It is not read until the hook consumes it.
#[derive(Clone)]
pub enum RustDerefModelSnapshot {
    Active {
        authority: Arc<dyn SelectedModelAuthority + Send + Sync>,
        digest: brokk_bifrost_semantic::analyzer::semantic::ids::StableDigest,
    },
    Absent(brokk_bifrost_semantic::analyzer::semantic::ids::StableDigest),
    Unavailable,
}

#[derive(Clone)]
pub struct RustDerefModelCapability<'a> {
    pub snapshot: RustDerefModelSnapshot,
    pub recorder: Arc<dyn SelectedAnalyzerServices + 'a>,
}

/// Query-local import proof consumed only by the language's existing authority.
#[derive(Debug)]
pub struct SelectedExternalBindingRequest<'a> {
    pub file: &'a ProjectFile,
    pub language: Language,
    pub snapshot: &'a WorkspaceSnapshotId,
    pub selected: &'a super::python::PythonSelectedExternalImport,
    pub path: &'a [String],
}

#[derive(Debug)]
pub enum SelectedExternalBindingRead {
    Admitted(Box<SemanticModelSymbol>),
    Refused { code: &'static str, detail: String },
    Cancelled,
}

/// Selected JVM source identity. Unknown project or role cannot exclude a gap.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SelectedJvmSourceSet {
    pub context: i64,
    pub project: Option<i64>,
    pub role: Option<SelectedJvmSourceRole>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SelectedJvmSourceRole {
    Main,
    Test,
}

#[derive(Debug, Clone)]
pub enum SelectedJvmAcquisitionRead {
    Complete,
    Gaps(Vec<brokk_bifrost_semantic_model::analyzer::semantic_model::dependency::JvmDependencyGap>),
    Open(brokk_bifrost_semantic_model::analyzer::semantic_model::runtime::FamilyOpen),
    Stop,
}
impl SelectedExternalBindingRead {
    pub fn unavailable() -> Self {
        Self::Refused {
            code: "selected_external_binding_unavailable",
            detail: "the selected language has no external binding authority".into(),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ConfigurationCertificate {
    Certified,
    Uncertified,
}

/// Exact selected input behind a deterministic canonical parser span. This
/// certificate covers the whole file, not a digest of the returned span.
#[derive(Debug)]
pub struct SelectedSourceFileCertificate<'a> {
    pub file: &'a ProjectFile,
    pub oid: brokk_bifrost_store_api::Oid,
    pub parse_variant: brokk_bifrost_core::gitblob::ParseVariant,
    pub producer_epoch: &'a str,
}

/// Required recording operation behind a language-owned membership capability.
pub trait SelectedSourceMembershipRecord {
    fn record_membership(&self, language: Language, rel_path: &str, selected: bool) -> Result<()>;
}

/// Issued only with both a language's replay owner and an admitted recorder.
/// Generic selected-read recording alone does not certify membership.
#[derive(Clone, Copy)]
pub struct SelectedSourceMembershipRecording<'a> {
    language: Language,
    recorder: SelectedReadRecorder<'a>,
    recording: &'a dyn SelectedSourceMembershipRecord,
}
impl<'a> SelectedSourceMembershipRecording<'a> {
    pub fn new(
        language: Language,
        recorder: SelectedReadRecorder<'a>,
        recording: &'a dyn SelectedSourceMembershipRecord,
    ) -> Self {
        Self {
            language,
            recorder,
            recording,
        }
    }
    pub fn language(&self) -> Language {
        self.language
    }
    pub fn validate(
        &self,
        language: Language,
        recorder: Option<SelectedReadRecorder<'_>>,
    ) -> Result<()> {
        if self.language != language
            || !recorder.is_some_and(|recorder| recorder.same_owner(self.recorder))
        {
            return Err(StoreError::new(
                "selected source membership capability does not match language and recorder",
            ));
        }
        Ok(())
    }
    pub fn record(&self, rel_path: &str, selected: bool) -> Result<()> {
        self.recording
            .record_membership(self.language, rel_path, selected)
    }
}

/// The semantic-model view captured by an outer analyzer or model authority for
/// Rust unseeded-root classification (#13601).
#[derive(Clone, Debug)]
pub enum SelectedClassificationModels {
    /// `has_overlay` describes the publication that supplied these models.
    /// An unknown shape cannot authorize a reusable model read.
    Active(Arc<ResolvedActiveSemanticModels>, Option<bool>),
    /// Explicit absence of any active model set, optionally carrying the outer
    /// analyzer's host-bound no-model digest when a nested language analyzer
    /// does not share the outer analyzer's host activation context.
    Absent(Option<brokk_bifrost_semantic::analyzer::semantic::ids::StableDigest>),
}

/// A selected external provider list could not be established for this execution.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExternalInventoryStop {
    NotPrepared,
}

pub trait SelectedAnalyzerServices:
    brokk_bifrost_core::analyzer::memo_attribution::ReadReuseRefusal
{
    /// Retain a separate File dependency outside declaration-candidate capture
    /// replacement. False refuses authority and retained read reuse.
    fn certify_selected_source_file(&self, _expected: &SelectedSourceFileCertificate<'_>) -> bool {
        self.refuse_read_reuse();
        false
    }

    fn selected_read_recorder(&self) -> Option<SelectedReadRecorder<'_>>;
    /// A generic recorder does not imply language-owned membership support.
    fn selected_source_membership_recording(
        &self,
        _language: Language,
    ) -> Option<SelectedSourceMembershipRecording<'_>> {
        None
    }

    /// Presence-only selection requires a language-owned recording/replay
    /// capability. Unrecorded services cannot certify this query's answer.
    fn record_selected_source_membership(
        &self,
        language: Language,
        rel_path: &str,
        selected: bool,
    ) -> Result<()> {
        let recording = self
            .selected_source_membership_recording(language)
            .ok_or_else(|| StoreError::new("selected source membership unsupported"))?;
        recording.validate(language, self.selected_read_recorder())?;
        recording.record(rel_path, selected)
    }

    fn record_selected_dependency(&self, dependency: &SelectedDependency) -> Result<()>;

    /// Report completion after the selected read has routed its reuse refusal.
    fn selected_read_failed(&self, _error: &StoreError, _cancelled: bool) {}

    /// The recorded-read route for selected typed sources. Demand the existing
    /// registered derivation on this exact inventory; its engine records the
    /// canonical Lookup identity and replays captured reads on memo hits.
    /// A service unable to certify it must refuse retained receipt reuse.
    fn record_selected_derivation(
        &self,
        _inventory: &dyn crate::inventory::SelectedMountInventory,
        _kind: brokk_bifrost_semantic::analyzer::semantic::derivation::DerivationKindId,
        _question: &brokk_bifrost_semantic::analyzer::semantic::derivation::DerivationQuestion,
    ) {
        self.refuse_read_reuse();
    }

    fn certify_selected_configuration(
        &self,
        _language: Language,
        _snapshot: &WorkspaceSnapshotId,
        _input_identity: &[u8; 32],
        _connection: &dyn brokk_bifrost_core::analyzer::pinned_reads::PinnedSelectionReads,
    ) -> ConfigurationCertificate {
        ConfigurationCertificate::Uncertified
    }

    fn admit_selected_external_binding(
        &self,
        _request: &SelectedExternalBindingRequest<'_>,
        _cancellation: &brokk_bifrost_core::CancellationToken,
    ) -> SelectedExternalBindingRead {
        SelectedExternalBindingRead::unavailable()
    }

    /// Record the complete canonical selected metadata answer without opening
    /// another reader. None is a proven absent declaration, not empty metadata.
    fn record_selected_signature_metadata(
        &self,
        _declaration: &CodeUnit,
        _metadata: Option<&[brokk_bifrost_core::analyzer::model::SignatureMetadata]>,
    ) {
        self.refuse_read_reuse();
    }

    fn record_declaration_placement_read(
        &self,
        _key: brokk_bifrost_semantic::analyzer::semantic::read_ledger::ReadKey,
    ) {
        self.refuse_read_reuse();
    }

    /// Record one canonical source observation through the ordinary ledger.
    fn record_selected_receiver_proof(
        &self,
        _question: &brokk_bifrost_semantic::analyzer::semantic::read_ledger::SelectedReceiverProofQuestion,
        _answer: &brokk_bifrost_semantic::analyzer::semantic::read_ledger::SelectedReceiverProofAnswer,
    ) {
        self.refuse_read_reuse();
    }

    fn capture_selected_receiver_proof(
        &self,
        read: &mut dyn FnMut() -> Result<()>,
    ) -> (
        Result<()>,
        Option<std::sync::Arc<dyn std::any::Any + Send + Sync>>,
    ) {
        self.refuse_read_reuse();
        (read(), None)
    }

    fn replay_selected_receiver_proof(
        &self,
        _receipt: &(dyn std::any::Any + Send + Sync),
    ) -> Option<std::sync::Arc<dyn std::any::Any + Send + Sync>> {
        self.refuse_read_reuse();
        None
    }

    fn declarations_named(&self, file: &ProjectFile, name: &str) -> Vec<CodeUnit>;
    fn verified_declaration(&self, expected: &CodeUnit) -> Option<CodeUnit>;
    /// Inventory providers visible to this operation. `models` is the
    /// operation's own model authority set: it gates request-owned providers,
    /// so the services never consult their analyzer snapshot for it.
    fn external_inventory_providers(
        &self,
        models: &ResolvedActiveSemanticModels,
    ) -> std::result::Result<Vec<String>, ExternalInventoryStop>;
    /// Read selected acquisition coverage. Missing authority never proves an
    /// empty gap set.
    fn jvm_acquisition(
        &self,
        _models: Option<&ResolvedActiveSemanticModels>,
        _source: SelectedJvmSourceSet,
        cancellation: &brokk_bifrost_core::CancellationToken,
    ) -> SelectedJvmAcquisitionRead {
        self.refuse_read_reuse();
        if cancellation.is_cancelled() {
            SelectedJvmAcquisitionRead::Stop
        } else {
            SelectedJvmAcquisitionRead::Open(
                brokk_bifrost_semantic_model::analyzer::semantic_model::runtime::FamilyOpen::jvm(
                    "JVM acquisition authority unavailable",
                ),
            )
        }
    }
    fn active_models(&self) -> Option<Arc<ResolvedActiveSemanticModels>>;
    fn model_authority(&self) -> Option<Arc<dyn SelectedModelAuthority + Send + Sync>>;
    fn record_model_family_open(
        &self,
        _open: brokk_bifrost_semantic_model::analyzer::semantic_model::runtime::FamilyOpen,
    ) {
    }
    /// The selected operation read this source file. A consumer that cannot
    /// name the file must record an unattributed read instead, never reuse.
    fn record_source_read(&self, _file: &ProjectFile) {}
    fn record_model_authority_read(&self, _hash: &str, _has_overlay: bool) {}
    /// Attribute the frozen model publication observed when the operation opened.
    fn record_rust_deref_model_snapshot(
        &self,
        _digest: brokk_bifrost_semantic::analyzer::semantic::ids::StableDigest,
    ) {
        self.refuse_read_reuse();
    }
    /// The selected operation branched on the absence of any active model set.
    /// Services with read attribution record the host-bound no-model digest
    /// (using `digest` when supplied by an outer analyzer, or the service's own
    /// no-model digest) so activating a pack later invalidates cached consumers
    /// (#13601).
    fn record_absent_model_authority_read(
        &self,
        _digest: Option<brokk_bifrost_semantic::analyzer::semantic::ids::StableDigest>,
    ) {
    }
    /// Record the canonical selected inventory answer in this operation's
    /// enclosing read frame. A service without attribution cannot authorize it.
    fn record_selected_rust_inventory(
        &self,
        _kind: brokk_bifrost_semantic::analyzer::semantic::read_ledger::LookupKind,
        _question: brokk_bifrost_semantic::analyzer::semantic::read_ledger::LookupQuestion,
        _digest: brokk_bifrost_semantic::analyzer::semantic::ids::StableDigest,
    ) -> bool {
        self.refuse_read_reuse();
        false
    }
    fn record_rust_macro_invocations(
        &self,
        _question: brokk_bifrost_semantic::analyzer::semantic::read_ledger::LookupQuestion,
        _digest: brokk_bifrost_semantic::analyzer::semantic::ids::StableDigest,
    ) {
    }
}

#[derive(Debug)]
pub enum ModelRuntimeBases {
    Agreed(Vec<TypeRef>),
    Unproven,
    Cancelled,
}

pub trait SelectedModelAuthority {
    /// Narrow Rust Deref catalog reads. None means unavailable or ambiguous.
    fn rust_deref_type_named(&self, _name: &str) -> Option<Arc<SemanticModelSymbol>> {
        None
    }
    fn rust_deref_type_id(&self, _id: &str) -> Option<Arc<SemanticModelSymbol>> {
        None
    }
    fn rust_deref_members(&self, _owner_id: &str) -> Option<Vec<Arc<SemanticModelSymbol>>> {
        None
    }
    /// The agreed ordered Python runtime bases for a selected class owner.
    fn python_runtime_bases(
        &self,
        _qualified_name: &str,
        _symbol_id: &str,
        _cancellation: &brokk_bifrost_core::CancellationToken,
    ) -> ModelRuntimeBases {
        ModelRuntimeBases::Unproven
    }

    /// Active-set declarations matching the caller's fixed simple-name vocabulary.
    fn model_declared_types_named(
        &self,
        language: &str,
        names: &[&str],
    ) -> std::result::Result<
        std::sync::Arc<std::collections::HashSet<(String, String)>>,
        SemanticModelOverlayBuildError,
    >;

    /// The activated set from which this authority was composed.
    fn active_models(&self) -> Option<Arc<ResolvedActiveSemanticModels>>;

    /// Selected composed alias groups for an owner name or declaration ID.
    fn model_selected_groups(
        &self,
        language: &str,
        reference: &TypeRef,
        selection: &ModelProviderSelection,
        cancellation: &brokk_bifrost_core::CancellationToken,
    ) -> std::result::Result<Vec<Vec<SemanticModelSymbol>>, SemanticModelOverlayBuildError>;

    /// The owner a nominal type reference names in the selected composition.
    fn model_type_owner(
        &self,
        language: &str,
        nominal: &TypeRef,
        selection: &ModelProviderSelection,
        cancellation: &brokk_bifrost_core::CancellationToken,
    ) -> std::result::Result<
        ModelTypeOwnerAnswer<SemanticModelSymbol>,
        SemanticModelOverlayBuildError,
    >;

    /// Map a selected contributor to its proved representative. An authority
    /// that cannot establish this mapping must not guess from a spelling.
    fn model_canonical_ref(
        &self,
        _contributor: &ModelSymbolRef,
        _selection: &ModelProviderSelection,
        _cancellation: &brokk_bifrost_core::CancellationToken,
    ) -> std::result::Result<ModelRefMapping, SemanticModelOverlayBuildError> {
        Ok(ModelRefMapping::Unmapped(
            ModelRefMappingGap::ContributorUnavailable,
        ))
    }

    /// SemanticModelOverlay is the single implementation of model member declarations.
    fn model_member_declarations(
        &self,
        owner: &ModelSymbolRef,
        selection: &ModelProviderSelection,
        cancellation: &brokk_bifrost_core::CancellationToken,
    ) -> std::result::Result<Option<ModelOwnerAnswer>, SemanticModelOverlayBuildError>;
    /// SemanticModelOverlay is the single implementation of declared callable results.
    /// None is also returned for a selected callable without a structured
    /// signature, and for `returns: None` from a producer that does not
    /// conform to the returns contract (#7570); it does not mean the symbol
    /// is not a model callable.
    fn model_callable_results(
        &self,
        callable: &ModelSymbolRef,
        selection: &ModelProviderSelection,
        cancellation: &brokk_bifrost_core::CancellationToken,
    ) -> std::result::Result<Option<Vec<Option<TypeRef>>>, SemanticModelOverlayBuildError>;

    fn modeled_external_package_identity(
        &self,
        language: Language,
        import_path: &str,
    ) -> Option<ModeledExternalPackageIdentity>;
    fn declares_jvm_type(&self, fqn: &str) -> bool;
    fn declared_jvm_owner(&self, fqn: &str) -> Option<ExternalOwnerIdentity>;
    fn active_model_set_hash(&self) -> &str;
}
