//! Shared selected-source definition adapter for native language readers.

use crate::CancellationToken;
use crate::analyzer::Language;
use crate::analyzer::languages::BoundedReceiverQuery;
use crate::analyzer::resolution::{
    FactProjectedTypeNodeForm, FactProjectedTypeShape, FactResolutionAnswer,
};
use brokk_bifrost_store_api::resolution::ResolutionCompletion;
use brokk_bifrost_store_api::resolution::ResolutionIncompleteReason;
use brokk_bifrost_store_api::resolution::ResolutionSlotValue;
use brokk_bifrost_store_api::resolution::SemanticId;

use crate::analyzer::resolution::{SelectedResolutionContextSet, SelectedSemanticLocator};
use crate::analyzer::store::resolution_operation::{
    ProjectedNativeMemberContext, SelectedNativeDefinition, SelectedNativeDefinitions,
    SelectedNativeNamedArgument, SelectedNativeReferenceTypes, SelectedNativeReferenceUnits,
    SelectedNativeTypes, SelectedOperationOpenOutcome, SelectedResolutionOperationInput,
};
use brokk_bifrost_store_api::snapshot::WorkspaceSnapshots;

use crate::analyzer::store::resolution_operation::{
    FullSelectedOperation, SelectedResolutionContextMetrics,
};
use brokk_bifrost_store_api::selection::SelectedResolutionLocated;
use brokk_bifrost_store_api::selection::SelectedResolutionOperationOutcome;

use crate::analyzer::store::resolution_publication::SelectedResolutionOverlayInputsOutcome;
use crate::analyzer::store::resolution_selection::SelectedResolutionLanguage;
use crate::analyzer::store_bridge::SelectedStop;
use crate::analyzer::structural::resolution::RejectionReason;
use crate::analyzer::tree_sitter_analyzer::TreeSitterAnalyzerCore;
use crate::analyzer::usages::get_definition::BoundedResolution;
use crate::analyzer::usages::get_definition::trace::{
    self, CallableApplicabilityRecord, TraceCandidate, TraceCandidateRef,
};

use crate::analyzer::usages::get_definition::{
    ClaimSubjectRole, DefinitionLookupDiagnostic, DefinitionLookupOutcome, DefinitionLookupStatus,
    PREDECLARED_SYMBOL_REFERENCE_DIAGNOSTIC_KIND, ResolvedReferenceSite, UnindexedClaim,
};

use crate::analyzer::usages::get_type::{
    TypeLookupDiagnostic, TypeLookupOutcome, TypeLookupStatus, TypeLookupType,
};

use crate::analyzer::usages::target_kind::TypeLookupTargetKind;
use crate::path_utils::rel_path_string;
use brokk_bifrost_core::analyzer::model::DeclarationKind;
use brokk_bifrost_core::analyzer::resolution_facts::BindingProjectionKind;
use brokk_bifrost_core::analyzer::resolution_facts::ResolutionNamespace;
use brokk_bifrost_core::analyzer::structural::callable::ApplicabilityVerdict;
use brokk_bifrost_core::analyzer::usages::receiver_analysis::ReceiverAnalysisWork;
#[cfg(any(test, feature = "test-support"))]
use std::cell::Cell;

/// Completed projected points for one file's call-target batch. Retains at most
/// 4,096 entries, never evicts, and recomputes after admission stops. Nothing
/// survives the batch. Values must never contain selected-operation identities.
///
/// Source identity, selected environment/model and scope are captured once in
/// this owner. Every fresh operation starts at staged epoch zero; later staged
/// products and their epochs remain private to that operation. The in-memory
/// generation/publication witnesses below disable reuse after a change.
///
/// Invocation depth is syntactic (AST ancestors), not resolver recursion state.
/// Outer points currently exclude nested lookup work. Hits return stored direct
/// work and do not introduce a new charge against an outer point's session.
#[cfg(any(test, feature = "test-support"))]
pub struct NativePointBatch {
    file: crate::analyzer::ProjectFile,
    source: std::sync::Arc<str>,
    _source_oid: git2::Oid,
    environment: NativePointEnvironment,
    _scope: crate::analyzer::content_identity::WorkspaceContentIdentity,
    model: (
        Option<
            NativePointPublication<crate::analyzer::semantic_model::ActiveSemanticModelSnapshot>,
        >,
        Option<NativePointPublication<crate::analyzer::semantic_model::SemanticModelOverlay>>,
    ),
    entries: std::cell::RefCell<std::collections::HashMap<NativePointKey, NativePointEntry>>,
    persisted_reads: std::rc::Rc<
        brokk_bifrost_store::analyzer::store::resolution_operation::SelectedPointReadMemos,
    >,
}

#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum NativePointRole {
    DefinitionWithEvidence,
    ExpressionValue,
    CallArgument(u32),
}

#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, PartialEq, Eq, Hash)]
struct NativePointKey {
    // File/content, selected environment, scope, model publication and initial
    // staged epoch are the immutable owner prefix, captured once per batch.
    site: (
        usize,
        usize,
        usize,
        usize,
        usize,
        usize,
        String,
        String,
        String,
    ),
    role: NativePointRole,
    budget: brokk_bifrost_core::analyzer::usages::receiver_analysis::ReceiverAnalysisBudget,
}

// Pin the publication in the owner prefix so its pointer cannot be reused
// during this batch, without requiring structural model equality.
#[cfg(any(test, feature = "test-support"))]
struct NativePointPublication<T>(std::sync::Arc<T>);
#[cfg(any(test, feature = "test-support"))]
impl<T> PartialEq for NativePointPublication<T> {
    fn eq(&self, other: &Self) -> bool {
        std::sync::Arc::ptr_eq(&self.0, &other.0)
    }
}
#[cfg(any(test, feature = "test-support"))]
impl<T> Eq for NativePointPublication<T> {}
#[cfg(any(test, feature = "test-support"))]
#[derive(PartialEq, Eq)]
struct NativePointEnvironment {
    generation: u64,
    snapshots: std::sync::Arc<WorkspaceSnapshots>,
    languages: Vec<SelectedResolutionLanguage>,
    overlays: Vec<brokk_bifrost_store_api::selection::SelectedResolutionOverlayMask>,
    mounts:
        Vec<crate::analyzer::store::resolution_selection::SelectedResolutionContentMountRequest>,
}

#[cfg(any(test, feature = "test-support"))]
#[derive(Clone)]
enum NativePointValue {
    Definition(Box<crate::analyzer::usages::get_definition::DefinitionResolution>),
    Expression(Box<NativeExpressionValueTypeLookup>),
}

#[cfg(any(test, feature = "test-support"))]
struct NativePointEntry {
    value: NativePointValue,
    work: ReceiverAnalysisWork,
    reads: std::sync::Arc<crate::analyzer::ReadLedger>,
    incompleteness: Vec<crate::analyzer::i_analyzer::QueryReadIncomplete>,
}

#[cfg(any(test, feature = "test-support"))]
impl NativePointBatch {
    pub fn new(
        inner: &TreeSitterAnalyzerCore,
        analyzer: &dyn crate::analyzer::IAnalyzer,
        file: crate::analyzer::ProjectFile,
        source: std::sync::Arc<str>,
        cancellation: Option<&CancellationToken>,
    ) -> brokk_bifrost_store_api::error::Result<Option<Self>> {
        let Some(scope) = analyzer.workspace_content_identity() else {
            return Ok(None);
        };
        let generation = analyzer.project().analysis_generation();
        let model = (
            analyzer
                .active_semantic_model_snapshot()
                .map(NativePointPublication),
            analyzer
                .semantic_model_overlay_read()
                .published()
                .map(NativePointPublication),
        );
        let (snapshots, languages) = native_point_operation_inputs(inner)?;
        let (overlays, mounts) = match inner.selected_resolution_overlay_inputs(
            &snapshots,
            &cancellation.cloned().unwrap_or_default(),
        )? {
            SelectedResolutionOverlayInputsOutcome::Ready {
                masks,
                content_mounts,
            } => (masks, content_mounts),
            _ => return Ok(None),
        };
        let source_oid = git2::Oid::hash_object(git2::ObjectType::Blob, source.as_bytes())
            .expect("a source buffer has a Git blob identity");
        let batch = Self {
            file,
            source,
            _source_oid: source_oid,
            _scope: scope,
            model,
            environment: NativePointEnvironment {
                generation,
                snapshots,
                languages,
                overlays,
                mounts,
            },
            entries: std::cell::RefCell::default(),
            persisted_reads: std::rc::Rc::default(),
        };
        Ok(batch.current(analyzer).then_some(batch))
    }

    fn current(&self, analyzer: &dyn crate::analyzer::IAnalyzer) -> bool {
        // These are in-memory witnesses. A publication/generation change ends
        // reuse; it never refreshes or lends a stale prefix to a new operation.
        // The borrowed analyzer fixes scope; mutable project inputs publish a
        // new analysis_generation. Do not rebuild workspace scope per point.
        analyzer.project().analysis_generation() == self.environment.generation
            && analyzer
                .active_semantic_model_snapshot()
                .map(NativePointPublication)
                == self.model.0
            && analyzer
                .semantic_model_overlay_read()
                .published()
                .map(NativePointPublication)
                == self.model.1
    }

    fn key(
        &self,
        inner: &TreeSitterAnalyzerCore,
        query: BoundedReceiverQuery<'_>,
        role: NativePointRole,
    ) -> Option<NativePointKey> {
        if !inner.workspace_declaration_identities_authoritative()
            || trace::recording()
            || !self.current(query.analyzer)
            || (!std::ptr::eq::<str>(query.source, self.source.as_ref())
                && query.source != self.source.as_ref())
        {
            return None;
        }
        let tree = query.tree?;
        let node =
            brokk_bifrost_core::analyzer::usages::reference_site::smallest_named_node_covering(
                tree.root_node(),
                query.site.focus_start_byte,
                query.site.focus_end_byte,
            )?;
        Some(NativePointKey {
            site: (
                query.site.range.start_byte,
                query.site.range.end_byte,
                query.site.range.start_line,
                query.site.range.end_line,
                query.site.focus_start_byte,
                query.site.focus_end_byte,
                node.kind().to_owned(),
                query.site.text.clone(),
                query.site.path.clone(),
            ),
            role,
            budget: query.budget,
        })
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn persisted_reads_for_test(
        &self,
    ) -> &brokk_bifrost_store::analyzer::store::resolution_operation::SelectedPointReadMemos {
        &self.persisted_reads
    }

    pub fn persisted_read_counts_for_test(&self) -> (usize, usize, usize) {
        self.persisted_reads.read_counts_for_test()
    }

    pub fn definition(
        &self,
        inner: &TreeSitterAnalyzerCore,
        query: BoundedReceiverQuery<'_>,
        resolve: impl FnOnce() -> BoundedResolution<
            crate::analyzer::usages::get_definition::DefinitionResolution,
        >,
    ) -> BoundedResolution<crate::analyzer::usages::get_definition::DefinitionResolution> {
        self.resolve(
            inner,
            query,
            NativePointRole::DefinitionWithEvidence,
            resolve,
            |value| NativePointValue::Definition(Box::new(value)),
            |value| match value {
                NativePointValue::Definition(value) => *value,
                NativePointValue::Expression(_) => unreachable!("point role fixes its carrier"),
            },
        )
    }

    pub fn expression(
        &self,
        inner: &TreeSitterAnalyzerCore,
        query: BoundedReceiverQuery<'_>,
        role: NativePointRole,
        resolve: impl FnOnce() -> BoundedResolution<NativeExpressionValueTypeLookup>,
    ) -> BoundedResolution<NativeExpressionValueTypeLookup> {
        assert!(matches!(
            role,
            NativePointRole::ExpressionValue | NativePointRole::CallArgument(_)
        ));
        self.resolve(
            inner,
            query,
            role,
            resolve,
            |value| NativePointValue::Expression(Box::new(value)),
            |value| match value {
                NativePointValue::Expression(value) => *value,
                NativePointValue::Definition(_) => unreachable!("point role fixes its carrier"),
            },
        )
    }

    fn resolve<T: Clone>(
        &self,
        inner: &TreeSitterAnalyzerCore,
        query: BoundedReceiverQuery<'_>,
        role: NativePointRole,
        resolve: impl FnOnce() -> BoundedResolution<T>,
        wrap: impl FnOnce(T) -> NativePointValue,
        unwrap: impl FnOnce(NativePointValue) -> T,
    ) -> BoundedResolution<T> {
        if query
            .cancellation
            .is_some_and(CancellationToken::is_cancelled)
        {
            return BoundedResolution::Cancelled {
                work: ReceiverAnalysisWork::default(),
            };
        }
        assert_eq!(
            &self.file, query.file,
            "one native point batch owns exactly one file"
        );
        let Some(key) = self.key(inner, query, role) else {
            return resolve();
        };
        let cached = self.entries.borrow().get(&key).map(|entry| {
            (
                entry.value.clone(),
                entry.work,
                std::sync::Arc::clone(&entry.reads),
                entry.incompleteness.clone(),
            )
        });
        if let Some((value, work, reads, incompleteness)) = cached {
            crate::analyzer::replay_query_reads(query.analyzer, &reads);
            for reason in incompleteness {
                query.analyzer.record_query_incomplete(reason);
            }
            if query
                .cancellation
                .is_some_and(CancellationToken::is_cancelled)
            {
                return BoundedResolution::Cancelled { work };
            }
            return BoundedResolution::Complete {
                value: unwrap(value),
                work,
            };
        }
        let _fill_scope = crate::analyzer::AnalyzerQueryScope::for_retained_fill(query.analyzer);
        let ((fill, incompleteness), reads) =
            crate::analyzer::capture_query_reads(query.analyzer, || {
                let scope = crate::analyzer::AnalyzerQueryScope::capturing_read_incompleteness(
                    query.analyzer,
                );
                // Keep large language results off the read-capture frames, which
                // remain live while a nested receiver point resolves.
                let fill =
                    crate::analyzer::common::replayable_query_cache_fill(query.analyzer, || {
                        Box::new(resolve())
                    });
                (fill, scope.captured_read_incompleteness())
            });
        let (result, admitted) = match fill {
            Ok(value) => (value, true),
            Err(value) => (value, false),
        };
        let result = *result;
        if admitted
            && !query
                .cancellation
                .is_some_and(CancellationToken::is_cancelled)
            && self.key(inner, query, role).as_ref() == Some(&key)
            && let BoundedResolution::Complete { value, work } = &result
        {
            let value = wrap(value.clone());
            if !value.admissible() {
                // A nested failed point may be consumed as unknown by an
                // enclosing point. That outer fill must not retain the failure.
                crate::analyzer::i_analyzer::join_execution_dependence(query.analyzer);
                return result;
            }
            // The exhaustive DTO audit also classifies optional request-local
            // evidence. A registry-bearing outcome is an ordinary uncached
            // result, never an error or an execution-dependent failure.
            if !value.registry_independent() {
                return result;
            }
            let mut entries = self.entries.borrow_mut();
            if entries.len() < 4_096 {
                entries.insert(
                    key,
                    NativePointEntry {
                        value,
                        work: *work,
                        reads,
                        incompleteness,
                    },
                );
            }
        }
        result
    }
}

#[cfg(any(test, feature = "test-support"))]
impl NativePointValue {
    fn registry_independent(&self) -> bool {
        match self {
            Self::Definition(value) => value.registry_independent(),
            Self::Expression(value) => value.registry_independent(),
        }
    }

    fn admissible(&self) -> bool {
        match self {
            Self::Definition(value) => {
                !matches!(
                    value.outcome.status,
                    DefinitionLookupStatus::Cancelled | DefinitionLookupStatus::ExceededBudget(_)
                ) && !value
                    .outcome
                    .diagnostics
                    .iter()
                    .any(|diagnostic| operational_point_failure(&diagnostic.kind))
            }
            Self::Expression(value) => {
                !matches!(
                    value.value_types.status,
                    TypeLookupStatus::Cancelled | TypeLookupStatus::ExceededBudget(_)
                ) && !value
                    .value_types
                    .diagnostics
                    .iter()
                    .any(|diagnostic| operational_point_failure(&diagnostic.kind))
            }
        }
    }
}

/// The outcome of opening or continuing a native point request in any language.
/// Unavailable carries a stable diagnostic kind.
#[derive(Clone, Debug)]
pub enum NativePointOpen<T> {
    Ready(T),
    Unavailable { kind: &'static str, message: String },
    Cancelled,
}

impl<T> NativePointOpen<T> {
    pub fn unavailable(
        reason: &brokk_bifrost_store_api::selection::SelectedResolutionUnavailable,
    ) -> Self {
        Self::Unavailable {
            kind: "native_unavailable",
            message: format!("{reason:?}"),
        }
    }

    pub fn stale(reason: &brokk_bifrost_store_api::selection::SelectedResolutionStale) -> Self {
        Self::Unavailable {
            kind: "native_stale",
            message: format!("{reason:?}"),
        }
    }

    pub fn store_error(error: &brokk_bifrost_store_api::error::StoreError) -> Self {
        let (kind, message) = native_store_failure(error);
        Self::Unavailable { kind, message }
    }

    pub fn from_result(result: brokk_bifrost_store_api::error::Result<Self>) -> Self {
        result.unwrap_or_else(|error| Self::store_error(&error))
    }

    pub fn map<U>(self, f: impl FnOnce(T) -> U) -> NativePointOpen<U> {
        match self {
            Self::Ready(value) => NativePointOpen::Ready(f(value)),
            Self::Unavailable { kind, message } => NativePointOpen::Unavailable { kind, message },
            Self::Cancelled => NativePointOpen::Cancelled,
        }
    }
}

/// Record a native point store failure on the active request before converting
/// it to a diagnostic. This boundary applies to opening and to every point.
pub fn record_native_point_failure(
    analyzer: &dyn crate::analyzer::i_analyzer::IAnalyzer,
    error: brokk_bifrost_store_api::error::StoreError,
) -> (&'static str, String) {
    let diagnostic = native_store_failure(&error);
    analyzer.record_query_failure(error);
    diagnostic
}

/// Convert the result of opening or continuing a retained native request.
pub fn retained_native_point_result<T>(
    analyzer: &dyn crate::analyzer::i_analyzer::IAnalyzer,
    result: brokk_bifrost_store_api::error::Result<NativePointOpen<T>>,
) -> NativePointOpen<T> {
    result.unwrap_or_else(|error| {
        let (kind, message) = record_native_point_failure(analyzer, error);
        NativePointOpen::Unavailable { kind, message }
    })
}

/// Run one point with fresh work and stop state, joining its reuse verdict
/// while the caller's attribution frame is still active.
pub fn with_retained_native_point_session<T>(
    query: BoundedReceiverQuery<'_>,
    resolve: impl FnOnce(
        &brokk_bifrost_core::analyzer::usages::resolution_session::ResolutionSession,
    ) -> T,
) -> T {
    let session =
        brokk_bifrost_core::analyzer::usages::resolution_session::ResolutionSession::bounded(
            query.budget,
            query.cancellation,
        );
    let result = resolve(&session);
    crate::analyzer::i_analyzer::join_session_verdict(query.analyzer, &session);
    result
}

impl<'a> From<SelectedOperationOpenOutcome<'a>>
    for NativePointOpen<Box<dyn FullSelectedOperation<'a> + 'a>>
{
    fn from(outcome: SelectedOperationOpenOutcome<'a>) -> Self {
        match outcome {
            SelectedOperationOpenOutcome::Ready(operation) => Self::Ready(operation),
            SelectedOperationOpenOutcome::Unavailable(reason) => Self::unavailable(&reason),
            SelectedOperationOpenOutcome::Stale(reason) => Self::stale(&reason),
            SelectedOperationOpenOutcome::Cancelled => Self::Cancelled,
        }
    }
}

impl From<SelectedResolutionOverlayInputsOutcome>
    for NativePointOpen<(
        Vec<brokk_bifrost_store_api::selection::SelectedResolutionOverlayMask>,
        Vec<crate::analyzer::store::resolution_selection::SelectedResolutionContentMountRequest>,
    )>
{
    fn from(outcome: SelectedResolutionOverlayInputsOutcome) -> Self {
        match outcome {
            SelectedResolutionOverlayInputsOutcome::Ready {
                masks,
                content_mounts,
            } => Self::Ready((masks, content_mounts)),
            SelectedResolutionOverlayInputsOutcome::Unavailable(reason) => {
                Self::unavailable(&reason)
            }
            SelectedResolutionOverlayInputsOutcome::Stale(reason) => Self::stale(&reason),
            SelectedResolutionOverlayInputsOutcome::Cancelled => Self::Cancelled,
        }
    }
}

pub fn native_operation_outcome<T>(
    outcome: SelectedResolutionOperationOutcome<T>,
) -> NativePointOpen<T> {
    match outcome {
        SelectedResolutionOperationOutcome::Native(value) => NativePointOpen::Ready(value),
        SelectedResolutionOperationOutcome::Unavailable(reason) => {
            NativePointOpen::unavailable(&reason)
        }
        SelectedResolutionOperationOutcome::Stale(reason) => NativePointOpen::stale(&reason),
        SelectedResolutionOperationOutcome::Cancelled(_) => NativePointOpen::Cancelled,
    }
}

/// The diagnostic kind and message for a store error at a native point boundary.
pub fn native_store_failure(
    error: &brokk_bifrost_store_api::error::StoreError,
) -> (&'static str, String) {
    (native_store_error_kind(error), error.to_string())
}

/// Preserve typed resolution invalidation at every native error boundary.
pub(crate) fn native_store_error_kind(
    error: &brokk_bifrost_store_api::error::StoreError,
) -> &'static str {
    if error.is_stale_resolution() {
        "native_stale"
    } else {
        "native_store_error"
    }
}

#[cfg(any(test, feature = "test-support"))]
fn operational_point_failure(kind: &str) -> bool {
    matches!(
        kind,
        "native_store_error"
            | "native_stale"
            | "native_source_mismatch"
            | "native_identity_authority_unavailable"
            | "native_context_unavailable"
            | "native_unavailable"
    )
}

// This allow-list is deliberately closed. Adding an identity-bearing field to
// a DTO requires auditing it here; raw SemanticId has no implementation. Its
// existing is_context_local predicate lives in the store, but these projected
// DTOs admit neither context-local nor operation-local semantic IDs at all.
#[cfg(any(test, feature = "test-support"))]
pub(crate) trait NativePointRegistryIndependent {
    fn registry_independent(&self) -> bool;
}

#[cfg(any(test, feature = "test-support"))]
macro_rules! native_point_canonical_leaves {
    ($($ty:ty),* $(,)?) => {$(
        impl NativePointRegistryIndependent for $ty {
            fn registry_independent(&self) -> bool { true }
        }
    )*};
}

// Core/model-owned values cannot contain store resolution IDs. This follows
// from dependency direction: bifrost-core and bifrost-semantic do not mention
// SemanticId and cannot depend on the store, so no field added inside these
// whole-type leaves can carry a resolution identity. CodeUnit's SegmentId is
// owned by the process-global name interner, not a point arena.
#[cfg(any(test, feature = "test-support"))]
native_point_canonical_leaves!(
    String,
    str,
    &'static str,
    bool,
    usize,
    u32,
    // A call-binding discharge digest names frozen selected evidence, not a
    // context-local SemanticId; it replays with the same read ledger.
    [u8; 32],
    crate::analyzer::CodeUnit,
    crate::analyzer::ProjectFile,
    crate::analyzer::Range,
    brokk_bifrost_core::analyzer::model::DeclarationKind,
    crate::analyzer::DispatchExtensibility,
    crate::analyzer::semantic_model::TypeRef,
    crate::analyzer::semantic_model::SemanticModelSymbol,
    crate::analyzer::semantic_model::SemanticModelActivationEvidence,
    crate::analyzer::lexical_definitions::FormalParameterSlot,
    crate::analyzer::semantic::ResolverOwnedExternalCalleeIdentity,
);

#[cfg(any(test, feature = "test-support"))]
impl<A: NativePointRegistryIndependent, B: NativePointRegistryIndependent>
    NativePointRegistryIndependent for (A, B)
{
    fn registry_independent(&self) -> bool {
        self.0.registry_independent() && self.1.registry_independent()
    }
}
#[cfg(any(test, feature = "test-support"))]
impl<T: NativePointRegistryIndependent> NativePointRegistryIndependent for Option<T> {
    fn registry_independent(&self) -> bool {
        self.as_ref().is_none_or(T::registry_independent)
    }
}
#[cfg(any(test, feature = "test-support"))]
impl<T: NativePointRegistryIndependent> NativePointRegistryIndependent for Vec<T> {
    fn registry_independent(&self) -> bool {
        self.iter().all(T::registry_independent)
    }
}
#[cfg(any(test, feature = "test-support"))]
impl<T: NativePointRegistryIndependent> NativePointRegistryIndependent for [T] {
    fn registry_independent(&self) -> bool {
        self.iter().all(T::registry_independent)
    }
}
#[cfg(any(test, feature = "test-support"))]
impl<T: NativePointRegistryIndependent + ?Sized> NativePointRegistryIndependent for Box<T> {
    fn registry_independent(&self) -> bool {
        (**self).registry_independent()
    }
}
#[cfg(any(test, feature = "test-support"))]
impl<T: NativePointRegistryIndependent + ?Sized> NativePointRegistryIndependent
    for std::sync::Arc<T>
{
    fn registry_independent(&self) -> bool {
        (**self).registry_independent()
    }
}

#[cfg(any(test, feature = "test-support"))]
macro_rules! native_point_canonical_fields {
    ($ty:ty, $($field:ident),+ $(,)?) => {
        impl NativePointRegistryIndependent for $ty {
            fn registry_independent(&self) -> bool {
                let Self { $($field),+ } = self;
                true $(&& $field.registry_independent())+
            }
        }
    };
}

#[cfg(any(test, feature = "test-support"))]
native_point_canonical_fields!(NativeExpressionValueTypeLookup, static_type, value_types);
#[cfg(any(test, feature = "test-support"))]
native_point_canonical_fields!(
    TypeLookupOutcome,
    status,
    reference,
    types,
    diagnostics,
    target_kind
);
#[cfg(any(test, feature = "test-support"))]
native_point_canonical_fields!(TypeLookupType, fqn, definitions, semantic_model_id);
#[cfg(any(test, feature = "test-support"))]
native_point_canonical_fields!(TypeLookupDiagnostic, kind, message);
#[cfg(any(test, feature = "test-support"))]
native_point_canonical_fields!(
    ResolvedReferenceSite,
    path,
    text,
    range,
    focus_start_byte,
    focus_end_byte
);
#[cfg(any(test, feature = "test-support"))]
native_point_canonical_fields!(
    crate::analyzer::lexical_definitions::LexicalDefinition,
    source_file,
    identifier,
    kind,
    name_range,
    declaration_range
);
#[cfg(any(test, feature = "test-support"))]
native_point_canonical_fields!(
    crate::analyzer::semantic_model::overlay::ModelSymbolRef,
    symbol_id,
    provider
);
#[cfg(any(test, feature = "test-support"))]
native_point_canonical_fields!(
    crate::analyzer::semantic_model::overlay::ModelProvider,
    pack_id,
    pack_version,
    pack_digest
);

#[cfg(any(test, feature = "test-support"))]
native_point_canonical_fields!(
    crate::analyzer::resolution::ExternalMemberIdentity,
    owner,
    ordinal,
    hidden_owner_record_id,
    hidden_visible_lookup
);
#[cfg(any(test, feature = "test-support"))]
native_point_canonical_fields!(
    crate::analyzer::resolution::HiddenExternalMemberLookup,
    receiver_owner,
    receiver_record_id,
    receiver_pack_digest,
    member,
    parameter_count
);
#[cfg(any(test, feature = "test-support"))]
native_point_canonical_fields!(
    crate::analyzer::resolution::ExternalOwnerIdentity,
    provider_id,
    owner_fqn
);

#[cfg(any(test, feature = "test-support"))]
impl NativePointRegistryIndependent for TypeLookupTargetKind {
    fn registry_independent(&self) -> bool {
        match self {
            Self::TypeReference | Self::ValueExpression => true,
            Self::MemberOwner { member_name } => member_name.registry_independent(),
        }
    }
}
#[cfg(any(test, feature = "test-support"))]
impl NativePointRegistryIndependent for TypeLookupStatus {
    fn registry_independent(&self) -> bool {
        match self {
            Self::Resolved
            | Self::Unavailable
            | Self::Incomplete
            | Self::Cancelled
            | Self::NoType
            | Self::Ambiguous
            | Self::UnsupportedLanguage
            | Self::InvalidLocation
            | Self::NotFound
            | Self::ExceededBudget(_) => true,
        }
    }
}

/// Borrow production model/declaration authority when a regression inspects raw
/// selected answers instead of the source-only navigation projection.
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn selected_analyzer_services_for_test(
    analyzer: &dyn crate::analyzer::IAnalyzer,
) -> impl brokk_bifrost_store::analyzer::store::resolution_operation::SelectedAnalyzerServices + '_
{
    crate::analyzer::selected_services::AnalyzerSelectedServices(analyzer)
}

/// Refuse the next selected receiver-proof capture through the analyzer's
/// real scoped read ledger while running the supplied operation.
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn with_unpublishable_selected_receiver_proof_capture_for_test<T>(
    run: impl FnOnce() -> T,
) -> T {
    crate::analyzer::selected_services::with_unpublishable_selected_receiver_proof_capture_for_test(
        run,
    )
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn with_unpublishable_selected_receiver_proof_capture_after_for_test<T>(
    successful_captures: usize,
    run: impl FnOnce() -> T,
) -> T {
    crate::analyzer::selected_services::with_unpublishable_selected_receiver_proof_capture_after_for_test(
        successful_captures,
        run,
    )
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn with_unpublishable_current_instance_receiver_proof_capture_for_test<T>(
    run: impl FnOnce() -> T,
) -> (T, usize) {
    crate::analyzer::selected_services::with_unpublishable_current_instance_receiver_proof_capture_for_test(run)
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn with_unpublishable_owner_application_proof_replay_for_test<T>(
    run: impl FnOnce() -> T,
) -> (T, usize) {
    crate::analyzer::selected_services::with_unpublishable_owner_application_proof_replay_for_test(
        run,
    )
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn with_unpublishable_current_instance_receiver_proof_replay_for_test<T>(
    run: impl FnOnce() -> T,
) -> (T, usize) {
    crate::analyzer::selected_services::with_unpublishable_current_instance_receiver_proof_replay_for_test(run)
}

/// Borrow the same engine service dispatch used by native point queries.
#[doc(hidden)]
pub fn selected_analyzer_services(
    analyzer: &dyn crate::analyzer::IAnalyzer,
) -> impl crate::analyzer::store::resolution_operation::SelectedAnalyzerServices + '_ {
    crate::analyzer::selected_services::AnalyzerSelectedServices(analyzer)
}

/// Select a proven carrier identity, excluding owner-only member projections.
/// An explicit expression slot takes precedence over binding projections.
#[doc(hidden)]
pub fn selected_value_type_for_barrier(
    answer: &FactResolutionAnswer,
    query_result_slot: Option<SemanticId>,
) -> Result<
    Option<brokk_bifrost_store_api::resolution::ResolutionTypeRef>,
    crate::analyzer::semantic::ValueTypeBarrierReason,
> {
    let mut selection = BarrierValueTypeSelection::default();
    selection.observe(answer, query_result_slot)?;
    selection.finish()
}

/// Accumulate carrier candidates before rejecting incomplete type evidence.
/// Ambiguity remains proven even when other resolution evidence is incomplete.
#[derive(Default)]
#[doc(hidden)]
pub struct BarrierValueTypeSelection {
    selected: Option<brokk_bifrost_store_api::resolution::ResolutionTypeRef>,
    incomplete: bool,
}

impl BarrierValueTypeSelection {
    /// Observe one selected answer, preserving ambiguity across answers and slots.
    pub fn observe(
        &mut self,
        answer: &FactResolutionAnswer,
        query_result_slot: Option<SemanticId>,
    ) -> Result<
        Option<brokk_bifrost_store_api::resolution::ResolutionTypeRef>,
        crate::analyzer::semantic::ValueTypeBarrierReason,
    > {
        use crate::analyzer::semantic::ValueTypeBarrierReason::{AmbiguousType, IncompleteType};
        if answer.binding().targets().len() > 1 {
            return Err(AmbiguousType);
        }
        self.incomplete |= answer.completion() != &ResolutionCompletion::Complete;
        let (_, kind, _) =
            crate::analyzer::usages::get_type::projection_target_kind(answer.projections());
        let slots = answer
            .projections()
            .iter()
            .filter(|projection| {
                query_result_slot.is_none()
                    && Some(projection.kind()) == kind
                    && projection.kind() != BindingProjectionKind::TargetMemberOwnerType
            })
            .map(|projection| projection.output_slot())
            .chain(
                answer
                    .observed_type_identity()
                    .filter(|_| query_result_slot.is_none()),
            )
            .chain(query_result_slot);
        for slot in slots {
            let frontier = answer
                .projected_frontiers()
                .iter()
                .find(|frontier| frontier.slot() == slot)
                .ok_or(IncompleteType)?;
            self.incomplete |= frontier.completion() != &ResolutionCompletion::Complete;
            for value in frontier.possible_values() {
                if self.selected.is_some_and(|previous| previous != value.ty()) {
                    return Err(AmbiguousType);
                }
                self.selected = Some(value.ty());
            }
        }
        Ok(self.selected)
    }

    /// An incomplete unique candidate is never sufficient to apply a kill.
    pub fn finish(
        self,
    ) -> Result<
        Option<brokk_bifrost_store_api::resolution::ResolutionTypeRef>,
        crate::analyzer::semantic::ValueTypeBarrierReason,
    > {
        if self.incomplete {
            Err(crate::analyzer::semantic::ValueTypeBarrierReason::IncompleteType)
        } else {
            Ok(self.selected)
        }
    }
}

#[doc(hidden)]
pub enum NativePointContext {
    Ready {
        context: Box<SelectedResolutionContextSet>,
        selected_import_model: Option<Box<SelectedNativeImportModel>>,
    },
    Unavailable,
    Cancelled,
}

#[derive(Clone, Debug)]
#[doc(hidden)]
pub struct SelectedNativeImportModel {
    #[doc(hidden)]
    pub symbol: std::sync::Arc<crate::analyzer::semantic_model::SemanticModelSymbol>,
    #[doc(hidden)]
    pub source_token: brokk_bifrost_store_api::resolution::SemanticId,
    #[doc(hidden)]
    pub gap_reason: brokk_bifrost_store_api::resolution::SemanticId,
}

struct NativePointReference<'a> {
    #[cfg(any(test, feature = "test-support"))]
    batch: Option<&'a NativePointBatch>,
    query: BoundedReceiverQuery<'a>,
    namespace: Option<ResolutionNamespace>,
    call_argument_ordinal: Option<u32>,
    convention_reference: bool,
}

#[doc(hidden)]
pub fn native_point_operation_inputs(
    inner: &TreeSitterAnalyzerCore,
) -> Result<
    (
        std::sync::Arc<WorkspaceSnapshots>,
        Vec<SelectedResolutionLanguage>,
    ),
    brokk_bifrost_store_api::error::StoreError,
> {
    let language = inner.adapter().language();
    if matches!(
        language,
        Language::Java | Language::Kotlin | Language::Scala
    ) {
        let snapshots = match inner.pinned_jvm_workspace_snapshots() {
            Some(pinned) => pinned,
            None => {
                // Standalone non-composite analyzer fallback: select current
                // JVM heads once for this whole operation.
                let storage_languages = ["java", "kotlin", "scala"].map(str::to_owned);
                std::sync::Arc::new(
                    inner.selected_workspace_snapshots_for_current_languages(&storage_languages)?,
                )
            }
        };
        let languages = [
            ("java", Language::Java),
            ("kotlin", Language::Kotlin),
            ("scala", Language::Scala),
        ]
        .into_iter()
        .filter(|(storage_language, _)| snapshots.contains_key(*storage_language))
        .map(|(storage_language, semantic_language)| {
            SelectedResolutionLanguage::new(storage_language, semantic_language)
        })
        .collect();
        Ok((snapshots, languages))
    } else {
        // #14426: direct operation openers can run before a query exists.
        // Keep one lifecycle selection for this operation until entry owns it.
        let snapshots = inner.selected_workspace_snapshots();
        let languages = vec![SelectedResolutionLanguage::with_epoch(
            language.config_label(),
            language,
            brokk_bifrost_resolution_api::backend::resolution_producer_epoch(inner.adapter()),
        )];
        Ok((snapshots, languages))
    }
}

#[cfg(any(test, feature = "test-support"))]
thread_local! {
    static NATIVE_POINT_OPERATION_OPEN_COUNT: Cell<usize> = const { Cell::new(0) };
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn reset_native_point_operation_open_count_for_test() {
    NATIVE_POINT_OPERATION_OPEN_COUNT.with(|count| count.set(0));
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn native_point_operation_open_count_for_test() -> usize {
    NATIVE_POINT_OPERATION_OPEN_COUNT.with(Cell::get)
}

#[doc(hidden)]
pub fn open_native_point_operation<'a>(
    inner: &'a TreeSitterAnalyzerCore,
    cancellation: &CancellationToken,
) -> brokk_bifrost_store_api::error::Result<SelectedOperationOpenOutcome<'a>> {
    open_native_point_operation_with_input(inner, cancellation, |input| input)
}

#[doc(hidden)]
pub fn open_native_point_operation_with_services<'a>(
    inner: &'a TreeSitterAnalyzerCore,
    services: &'a dyn crate::analyzer::store::resolution_operation::SelectedAnalyzerServices,
    cancellation: &CancellationToken,
) -> brokk_bifrost_store_api::error::Result<SelectedOperationOpenOutcome<'a>> {
    open_native_point_operation_with_input(inner, cancellation, |input| {
        input.with_analyzer(services)
    })
}

#[doc(hidden)]
pub fn open_native_point_operation_with_input<'a>(
    inner: &'a TreeSitterAnalyzerCore,
    cancellation: &CancellationToken,
    prepare_input: impl for<'selection> FnOnce(
        SelectedResolutionOperationInput<'a, 'selection>,
    ) -> SelectedResolutionOperationInput<'a, 'selection>,
) -> brokk_bifrost_store_api::error::Result<SelectedOperationOpenOutcome<'a>> {
    #[cfg(any(test, feature = "test-support"))]
    NATIVE_POINT_OPERATION_OPEN_COUNT.with(|count| count.set(count.get().saturating_add(1)));
    let language = inner.adapter().language();
    let (snapshots, languages) = native_point_operation_inputs(inner)?;
    if !languages
        .iter()
        .any(|selected| selected.semantic_language() == language)
    {
        return Ok(SelectedOperationOpenOutcome::Unavailable(
            brokk_bifrost_store_api::selection::SelectedResolutionUnavailable::MissingWorkspaceSnapshot {
                storage_language: language.config_label().to_owned(),
            },
        ));
    }
    Ok(
        match crate::analyzer::store_bridge::open_selected(
            inner,
            snapshots.as_ref(),
            &languages,
            cancellation,
            |input| {
                let input = with_request_hierarchy_crosswalks(inner, input);
                prepare_input(with_selected_binary_operation_provider(input, &languages))
            },
        )? {
            Ok(operation) => SelectedOperationOpenOutcome::Ready(operation),
            Err(SelectedStop::Cancelled) => SelectedOperationOpenOutcome::Cancelled,
            Err(SelectedStop::Stale(reason)) => SelectedOperationOpenOutcome::Stale(reason),
            Err(SelectedStop::Unavailable(reason)) => {
                SelectedOperationOpenOutcome::Unavailable(reason)
            }
        },
    )
}

#[doc(hidden)]
pub fn with_selected_binary_operation_provider<'project, 'selection>(
    input: SelectedResolutionOperationInput<'project, 'selection>,
    languages: &[SelectedResolutionLanguage],
) -> SelectedResolutionOperationInput<'project, 'selection> {
    // Rust currently supplies its provider through its own operation path.
    // A mixed Rust/Kotlin operation cannot safely use one provider for both.
    if languages
        .iter()
        .any(|language| language.semantic_language() == Language::Rust)
        && languages
            .iter()
            .any(|language| language.semantic_language() == Language::Kotlin)
    {
        return input;
    }
    let mut seen = std::collections::HashSet::new();
    let mut providers = languages.iter().filter_map(|language| {
        let language = language.semantic_language();
        if !seen.insert(language) {
            return None;
        }
        crate::analyzer::languages::language_support(language)
            .and_then(|support| support.binary_operation_type_provider())
    });
    let provider = providers.next();
    if providers.next().is_some() {
        return input;
    }
    match provider {
        Some(provider) => input.with_binary_operation_type_provider(provider),
        None => input,
    }
}

brokk_bifrost_core::domain_memo_set! {
    /// Mount crosswalks that this request's selected operations built
    /// (#14616). A Python class question opens its own operation, so without
    /// reuse one policy run projected a generated file's crosswalk once per
    /// class in it. The memo is request-scoped (it dies with the analyzer's
    /// query read cache) and its region is charged to the analyzer's retention
    /// budget.
    struct HierarchyCrosswalks {
        entries: brokk_bifrost_core::domain_memo::ReplayingRegion<
            RequestHierarchyCrosswalkKey,
            PublishedHierarchyCrosswalk,
        >,
    }
}

/// A crosswalk's key within the outer request that built it. Overlapping
/// requests on one analyzer share the query's memo registry, and a build may
/// read request-pinned inputs, so another request never reuses it.
#[derive(Clone, PartialEq, Eq, Hash)]
struct RequestHierarchyCrosswalkKey {
    request: u64,
    key: crate::analyzer::store::resolution_operation::native_units::HierarchyCrosswalkKey,
}

impl brokk_bifrost_core::retention_budget::RetainedBytes for RequestHierarchyCrosswalkKey {
    fn retained_bytes(&self) -> usize {
        std::mem::size_of::<u64>() + self.key.retained_bytes()
    }
}

/// A complete crosswalk with the read receipt of the build that made it.
struct PublishedHierarchyCrosswalk {
    crosswalk: std::sync::Arc<
        dyn crate::analyzer::store::resolution_operation::native_units::HeldHierarchyCrosswalk,
    >,
    receipt: crate::analyzer::common::QueryCacheBuildReceipt,
}

/// A published crosswalk as an operation holds it: the budgeted handle keeps
/// its bytes charged until the operation drops it.
struct LeasedHierarchyCrosswalk {
    published: brokk_bifrost_core::retention_budget::BudgetedValue<PublishedHierarchyCrosswalk>,
    /// The read capture its receipt last reached. A walk asks one capture
    /// for many classes of a file, and replaying the receipt again there
    /// would visit every key once per class.
    replayed_into: std::sync::Mutex<std::sync::Weak<crate::analyzer::ReadLedger>>,
    /// Reusable only in the capture that built it, replaying its receipt on
    /// every reuse: the receipt carries that capture's unattributed mark,
    /// which another capture must not inherit.
    capture_bound: bool,
}

impl LeasedHierarchyCrosswalk {
    /// A crosswalk whose reads the current capture already holds: the build
    /// forwarded them, or the memo hit replayed them.
    fn new(
        published: brokk_bifrost_core::retention_budget::BudgetedValue<PublishedHierarchyCrosswalk>,
        capture_bound: bool,
    ) -> Self {
        Self {
            published,
            capture_bound,
            replayed_into: std::sync::Mutex::new(
                crate::analyzer::i_analyzer::current_thread_read_ledger()
                    .map_or_else(std::sync::Weak::new, |ledger| {
                        std::sync::Arc::downgrade(&ledger)
                    }),
            ),
        }
    }
}

impl crate::analyzer::store::resolution_operation::native_units::HeldHierarchyCrosswalk
    for LeasedHierarchyCrosswalk
{
    fn crosswalk(
        &self,
    ) -> &crate::analyzer::store::resolution_operation::native_units::HierarchyCrosswalk {
        self.published.crosswalk.crosswalk()
    }
    fn reusable(&self) -> bool {
        !self.capture_bound
            || crate::analyzer::i_analyzer::current_thread_read_ledger().is_some_and(|current| {
                self.replayed_into
                    .lock()
                    .expect("crosswalk replay record poisoned")
                    .upgrade()
                    .is_some_and(|built_in| std::sync::Arc::ptr_eq(&built_in, &current))
            })
    }
    fn holdable(&self) -> bool {
        matches!(
            self.published,
            brokk_bifrost_core::retention_budget::BudgetedValue::Retained(_)
        )
    }
    fn replay(&self) {
        let current = crate::analyzer::i_analyzer::current_thread_read_ledger();
        let mut replayed_into = self
            .replayed_into
            .lock()
            .expect("crosswalk replay record poisoned");
        if let Some(current) = &current
            && !self.capture_bound
            && replayed_into
                .upgrade()
                .is_some_and(|last| std::sync::Arc::ptr_eq(&last, current))
        {
            return;
        }
        self.published.receipt.replay();
        *replayed_into = current.map_or_else(std::sync::Weak::new, |ledger| {
            std::sync::Arc::downgrade(&ledger)
        });
    }
}
impl brokk_bifrost_core::domain_memo::ReplayEntry for PublishedHierarchyCrosswalk {}

impl brokk_bifrost_core::retention_budget::RetainedBytes for PublishedHierarchyCrosswalk {
    fn retained_bytes(&self) -> usize {
        std::mem::size_of::<Self>()
            + self.crosswalk.crosswalk().retained_bytes()
            + self.receipt.allocated_bytes()
    }
}

/// The share handed to every selected operation this analyzer opens: its
/// request's memo, or within no request a memo of the operation's own.
struct RequestHierarchyCrosswalks<'a> {
    analyzer: &'a dyn crate::analyzer::IAnalyzer,
    memo: std::sync::Arc<HierarchyCrosswalks>,
    request: u64,
}

impl crate::analyzer::store::resolution_operation::native_units::HierarchyCrosswalkShare
    for RequestHierarchyCrosswalks<'_>
{
    /// Restore the crosswalk another operation of this request built,
    /// replaying that build's reads into the caller's ledger, or build it,
    /// keeping its receipt, and publish it when the build is complete.
    fn crosswalk(
        &self,
        key: Option<
            crate::analyzer::store::resolution_operation::native_units::HierarchyCrosswalkKey,
        >,
        build: &mut dyn FnMut() -> brokk_bifrost_store_api::error::Result<
            brokk_bifrost_core::analyzer::reuse_verdict::Judged<
                crate::analyzer::store::resolution_operation::native_units::HierarchyCrosswalkBuild,
            >,
        >,
    ) -> brokk_bifrost_store_api::error::Result<
        crate::analyzer::store::resolution_operation::native_units::HierarchyCrosswalkBuild,
    > {
        use crate::analyzer::store::resolution_operation::native_units::HierarchyCrosswalkBuild;
        use brokk_bifrost_core::retention_budget::BudgetedValue;
        let key = key.map(|key| RequestHierarchyCrosswalkKey {
            request: self.request,
            key,
        });
        if let Some(published) = key.as_ref().and_then(|key| {
            self.memo
                .entries
                .get(key, |published| published.receipt.replay())
        }) {
            return Ok(HierarchyCrosswalkBuild::Ready(std::sync::Arc::new(
                LeasedHierarchyCrosswalk::new(BudgetedValue::Retained(published), false),
            )));
        }
        // The build charges the caller's session, whose stops mark this
        // capture; join their verdict while the capture is open.
        let (built, receipt) =
            crate::analyzer::common::capture_query_cache_build(self.analyzer, || {
                build().map(|judged| {
                    self.analyzer.join_reuse_verdict(judged.reuse);
                    judged.value
                })
            });
        let crosswalk = match built? {
            HierarchyCrosswalkBuild::Ready(crosswalk) => crosswalk,
            stopped => return Ok(stopped),
        };
        // A build that depended on budget, cancellation or a store failure is
        // used once: a later lookup builds afresh and sees the failure or stop
        // as it is then.
        if !receipt.request_memo_admissible() {
            return Ok(HierarchyCrosswalkBuild::Ready(crosswalk));
        }
        // A build whose reads were not all attributed is never published, and
        // is reused only in the capture that built it, replaying its receipt
        // there each time: another capture must not inherit the mark.
        if receipt.unattributed_reads() > 0 {
            return Ok(HierarchyCrosswalkBuild::Ready(std::sync::Arc::new(
                LeasedHierarchyCrosswalk::new(
                    BudgetedValue::request_only(PublishedHierarchyCrosswalk { crosswalk, receipt }),
                    true,
                ),
            )));
        }
        let published = PublishedHierarchyCrosswalk { crosswalk, receipt };
        // A complete build is published; a private build stays with this
        // operation. A refused or closed region returns the build
        // request-owned; either way the operation holds it with its receipt.
        let held = match key {
            Some(key) => self.memo.entries.insert(key, published),
            None => BudgetedValue::request_only(published),
        };
        Ok(HierarchyCrosswalkBuild::Ready(std::sync::Arc::new(
            LeasedHierarchyCrosswalk::new(held, false),
        )))
    }
}

/// Give a selected operation the crosswalks of the analyzer's active outer
/// request. Within no request the operation gets a memo of its own, charged
/// to the analyzer's budget.
#[doc(hidden)]
pub fn with_request_hierarchy_crosswalks<'a, 'selection>(
    inner: &'a TreeSitterAnalyzerCore,
    input: SelectedResolutionOperationInput<'a, 'selection>,
) -> SelectedResolutionOperationInput<'a, 'selection> {
    let request = crate::analyzer::i_analyzer::current_outer_request();
    let memo = match (
        inner.active_query_request_memo::<HierarchyCrosswalks>(),
        &request,
    ) {
        (Some(memo), Some(_)) => memo,
        _ => inner.standalone_request_memo::<HierarchyCrosswalks>(),
    };
    input.with_hierarchy_crosswalks(std::sync::Arc::new(RequestHierarchyCrosswalks {
        analyzer: inner,
        memo,
        request: request.map_or(0, |request| request.id()),
    }))
}

brokk_bifrost_core::domain_memo_set! {
    /// Pure persisted reads that this request's selected point operations
    /// made (#15340). Every JVM call site opens its own operation, and without
    /// reuse each one reread the same rows of the file it resolves in: on one
    /// Scala file of 159 call sites, 145,734 reference local-path evidence
    /// reads for 1,693 distinct sites. A call-target batch is too small an
    /// owner, because one file's sites reach the resolver through several
    /// batches. The memo is request-scoped (it dies with the analyzer's query
    /// read cache) and its region is charged to the analyzer's retention
    /// budget.
    struct RequestPointReads {
        entries: brokk_bifrost_core::domain_memo::ReplayingRegion<
            RequestPointReadKey,
            PublishedPointRead,
        >,
    }
}

/// A point read's key within the outer request that made it. Overlapping
/// requests on one analyzer share the query's memo registry, and a read
/// may depend on request-pinned inputs, so another request never reuses it.
#[derive(Clone, PartialEq, Eq, Hash)]
struct RequestPointReadKey {
    request: u64,
    key: crate::analyzer::store::resolution_operation::PointReadKey,
}

impl brokk_bifrost_core::retention_budget::RetainedBytes for RequestPointReadKey {
    fn retained_bytes(&self) -> usize {
        std::mem::size_of::<u64>() + self.key.retained_bytes()
    }
}

/// One read's rows with the read receipt of the operation that made it.
struct PublishedPointRead {
    rows: crate::analyzer::store::resolution_operation::PointReadRows,
    receipt: crate::analyzer::common::QueryCacheBuildReceipt,
}
impl brokk_bifrost_core::domain_memo::ReplayEntry for PublishedPointRead {}

impl brokk_bifrost_core::retention_budget::RetainedBytes for PublishedPointRead {
    fn retained_bytes(&self) -> usize {
        std::mem::size_of_val(&self.receipt)
            + self.rows.retained_bytes()
            + self.receipt.allocated_bytes()
    }
}

/// The share handed to a native point's selected operation: its request's
/// point reads.
struct RequestPointReadShare<'a> {
    analyzer: &'a dyn crate::analyzer::IAnalyzer,
    memo: std::sync::Arc<RequestPointReads>,
    request: u64,
}

impl crate::analyzer::store::resolution_operation::PointReadShare for RequestPointReadShare<'_> {
    /// Return the rows another operation of this request read, replaying that
    /// read's receipt into the caller's ledger, or read them, keeping the
    /// receipt, and publish them when the read is complete. The caller gets
    /// its own copy either way, so an eviction never frees rows in use.
    fn rows(
        &self,
        key: crate::analyzer::store::resolution_operation::PointReadKey,
        read: &mut dyn FnMut() -> brokk_bifrost_store_api::error::Result<
            Option<crate::analyzer::store::resolution_operation::PointReadRows>,
        >,
    ) -> brokk_bifrost_store_api::error::Result<
        Option<crate::analyzer::store::resolution_operation::PointReadRows>,
    > {
        let key = RequestPointReadKey {
            request: self.request,
            key,
        };
        if let Some(published) = self
            .memo
            .entries
            .get(&key, |published| published.receipt.replay())
        {
            #[cfg(any(test, feature = "test-support"))]
            REQUEST_POINT_READ_HITS.with(|hits| hits.set(hits.get() + 1));
            return Ok(Some(published.rows.clone()));
        }
        let (rows, receipt) =
            crate::analyzer::common::capture_query_cache_build(self.analyzer, read);
        let Some(rows) = rows? else {
            return Ok(None);
        };
        // A read that depended on budget, cancellation or a store failure, or
        // whose reads were not all attributed, serves only its own operation.
        if receipt.request_memo_admissible() && receipt.unattributed_reads() == 0 {
            // A refused or closed region keeps nothing; the caller has its rows.
            drop(self.memo.entries.insert(
                key,
                PublishedPointRead {
                    rows: rows.clone(),
                    receipt,
                },
            ));
        }
        Ok(Some(rows))
    }
}

#[cfg(any(test, feature = "test-support"))]
thread_local! {
    static REQUEST_POINT_READ_HITS: Cell<usize> = const { Cell::new(0) };
}

/// The active request's published point reads, and the hits this thread has
/// taken from any request's since the process started.
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn request_point_read_counts_for_test(inner: &TreeSitterAnalyzerCore) -> (usize, usize) {
    (
        inner
            .active_query_request_memo::<RequestPointReads>()
            .map_or(0, |memo| memo.entries.stats().entries),
        REQUEST_POINT_READ_HITS.with(Cell::get),
    )
}

/// The point reads of the analyzer's active outer request, for one selected
/// operation. Within no request an operation shares nothing.
#[doc(hidden)]
pub fn request_point_reads<'a>(
    inner: &TreeSitterAnalyzerCore,
    analyzer: &'a dyn crate::analyzer::IAnalyzer,
) -> Option<std::sync::Arc<dyn crate::analyzer::store::resolution_operation::PointReadShare + 'a>> {
    let memo = inner.active_query_request_memo::<RequestPointReads>()?;
    let request = crate::analyzer::i_analyzer::current_outer_request()?;
    Some(std::sync::Arc::new(RequestPointReadShare {
        analyzer,
        memo,
        request: request.id(),
    }))
}

#[doc(hidden)]
pub fn resolve_native_definition_bounded(
    inner: &TreeSitterAnalyzerCore,
    query: BoundedReceiverQuery<'_>,
    reference_namespace: Option<ResolutionNamespace>,
    prepare_context: impl FnOnce(
        &dyn FullSelectedOperation<'_>,
        &str,
        &CancellationToken,
    ) -> brokk_bifrost_store_api::error::Result<NativePointContext>,
    after_open: impl FnOnce(),
) -> BoundedResolution<DefinitionLookupOutcome> {
    match resolve_native_definition_answer_bounded(
        inner,
        query,
        reference_namespace,
        prepare_context,
        after_open,
        |_| (),
    ) {
        BoundedResolution::Complete {
            value: (outcome, _),
            work,
        } => BoundedResolution::Complete {
            value: outcome,
            work,
        },
        BoundedResolution::Unavailable { reason, work } => {
            BoundedResolution::Unavailable { reason, work }
        }
        BoundedResolution::Cancelled { work } => BoundedResolution::Cancelled { work },
        BoundedResolution::Exceeded { limit, work } => BoundedResolution::Exceeded { limit, work },
    }
}

/// Resolve a definition and project the selected native answer it came from
/// before the selected operation ends. The projection observes the answer
/// only; navigation renders the same outcome either way.
#[doc(hidden)]
pub fn resolve_native_definition_answer_bounded<T>(
    inner: &TreeSitterAnalyzerCore,
    query: BoundedReceiverQuery<'_>,
    reference_namespace: Option<ResolutionNamespace>,
    prepare_context: impl FnOnce(
        &dyn FullSelectedOperation<'_>,
        &str,
        &CancellationToken,
    ) -> brokk_bifrost_store_api::error::Result<NativePointContext>,
    after_open: impl FnOnce(),
    project: impl FnOnce(&SelectedNativeReferenceUnits) -> T,
) -> BoundedResolution<(DefinitionLookupOutcome, Option<T>)> {
    resolve_native_definition_reference(
        inner,
        NativePointReference {
            #[cfg(any(test, feature = "test-support"))]
            batch: None,
            query,
            namespace: reference_namespace,
            call_argument_ordinal: None,
            convention_reference: false,
        },
        prepare_context,
        after_open,
        project,
    )
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn resolve_native_definition_bounded_in_batch(
    inner: &TreeSitterAnalyzerCore,
    query: BoundedReceiverQuery<'_>,
    reference_namespace: Option<ResolutionNamespace>,
    batch: Option<&NativePointBatch>,
    prepare_context: impl FnOnce(
        &dyn FullSelectedOperation<'_>,
        &str,
        &CancellationToken,
    ) -> brokk_bifrost_store_api::error::Result<NativePointContext>,
    after_open: impl FnOnce(),
) -> BoundedResolution<DefinitionLookupOutcome> {
    match resolve_native_definition_reference(
        inner,
        NativePointReference {
            batch,
            query,
            namespace: reference_namespace,
            call_argument_ordinal: None,
            convention_reference: false,
        },
        prepare_context,
        after_open,
        |_| (),
    ) {
        BoundedResolution::Complete {
            value: (outcome, _),
            work,
        } => BoundedResolution::Complete {
            value: outcome,
            work,
        },
        BoundedResolution::Unavailable { reason, work } => {
            BoundedResolution::Unavailable { reason, work }
        }
        BoundedResolution::Cancelled { work } => BoundedResolution::Cancelled { work },
        BoundedResolution::Exceeded { limit, work } => BoundedResolution::Exceeded { limit, work },
    }
}

/// Retain a selected query's structured binding evidence before navigation
/// renders its diagnostic identities. The callback observes this answer only.
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn resolve_native_definition_answer_bounded_in_batch<T>(
    inner: &TreeSitterAnalyzerCore,
    query: BoundedReceiverQuery<'_>,
    reference_namespace: Option<ResolutionNamespace>,
    batch: Option<&NativePointBatch>,
    prepare_context: impl FnOnce(
        &dyn FullSelectedOperation<'_>,
        &str,
        &CancellationToken,
    ) -> brokk_bifrost_store_api::error::Result<NativePointContext>,
    after_open: impl FnOnce(),
    project: impl FnOnce(&SelectedNativeReferenceUnits) -> T,
) -> BoundedResolution<(DefinitionLookupOutcome, Option<T>)> {
    resolve_native_definition_reference(
        inner,
        NativePointReference {
            batch,
            query,
            namespace: reference_namespace,
            call_argument_ordinal: None,
            convention_reference: false,
        },
        prepare_context,
        after_open,
        project,
    )
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
#[expect(
    clippy::too_many_arguments,
    reason = "selected context, convention selector and projection are independent inputs"
)]
pub fn resolve_native_convention_answer_bounded_in_batch<T>(
    inner: &TreeSitterAnalyzerCore,
    query: BoundedReceiverQuery<'_>,
    reference_namespace: Option<ResolutionNamespace>,
    batch: Option<&NativePointBatch>,
    convention_reference: bool,
    prepare_context: impl FnOnce(
        &dyn FullSelectedOperation<'_>,
        &str,
        &CancellationToken,
    ) -> brokk_bifrost_store_api::error::Result<NativePointContext>,
    after_open: impl FnOnce(),
    project: impl FnOnce(&SelectedNativeReferenceUnits) -> T,
) -> BoundedResolution<(DefinitionLookupOutcome, Option<T>)> {
    resolve_native_definition_reference(
        inner,
        NativePointReference {
            batch,
            query,
            namespace: reference_namespace,
            call_argument_ordinal: None,
            convention_reference,
        },
        prepare_context,
        after_open,
        project,
    )
}

fn resolve_native_definition_reference<T>(
    inner: &TreeSitterAnalyzerCore,
    reference: NativePointReference<'_>,
    prepare_context: impl FnOnce(
        &dyn FullSelectedOperation<'_>,
        &str,
        &CancellationToken,
    ) -> brokk_bifrost_store_api::error::Result<NativePointContext>,
    after_open: impl FnOnce(),
    project: impl FnOnce(&SelectedNativeReferenceUnits) -> T,
) -> BoundedResolution<(DefinitionLookupOutcome, Option<T>)> {
    let query = reference.query;
    let convention_reference = reference.convention_reference;
    resolve_native_point_bounded(
        inner,
        reference,
        prepare_context,
        after_open,
        |operation, context, locator, cancellation, selected_import_gap| {
            operation.resolve_native_reference_units_bounded_with_import_gap(
                context,
                locator,
                query.budget,
                cancellation,
                &mut SelectedResolutionContextMetrics,
                selected_import_gap,
            )
        },
        |answer, work, selected_import_model| match answer.definitions {
            SelectedNativeDefinitions::Cancelled => BoundedResolution::Cancelled { work },
            _ => {
                let projected = project(&answer);
                let obligations = answer.query_obligations.clone();
                let owners = answer.absent_member_owners.clone();
                let mut value = adapt_definition_answer_impl(
                    query.analyzer,
                    query.site,
                    inner.adapter().language(),
                    answer,
                    selected_import_model,
                );
                let member = if convention_reference {
                    "close"
                } else {
                    query
                        .source
                        .get(query.site.focus_start_byte..query.site.focus_end_byte)
                        .expect("a resolved reference focus lies inside its source")
                };
                // Interpret absence before adding independent selected-environment scope.
                state_absent_member(&mut value, member, &owners);
                append_query_obligation_diagnostics(&mut value, &obligations);
                BoundedResolution::Complete {
                    value: (value, Some(projected)),
                    work,
                }
            }
        },
        |site, kind, message, certificate| {
            use brokk_bifrost_store_api::selection::ReferenceInventoryCompleteness;
            let mut outcome = unavailable_definition(site, kind, message);
            outcome.inventory_evidence = certificate.clone();
            match certificate {
                Some(ReferenceInventoryCompleteness::Certified) => {
                    outcome.status = DefinitionLookupStatus::NotAReference;
                    outcome.diagnostics[0].kind = "native_not_a_reference".into();
                    if let Some(key) = crate::analyzer::structural::provider::StructuralFactProvider::structural_file_read_key(inner, query.file) {
                        query.analyzer.record_read(key);
                    }
                }
                Some(ReferenceInventoryCompleteness::Incomplete(completion, frozen_reasons)) => {
                    outcome.incomplete_evidence = Some(
                        crate::analyzer::usages::get_definition::DefinitionLookupEvidence {
                            completion,
                            reasons: Vec::new(),
                            snapshot_stops: Vec::new(),
                            frozen_reasons,
                        },
                    );
                }
                _ => {}
            }
            (outcome, None)
        },
    )
}

/// Say that a member is absent where the answer proved it: the lookup searched
/// complete owner inventories and none declares the member.
///
/// JVM member points and Go composite-literal labels report this shared
/// absent-member proof as `no_indexed_definition`. Binding diagnostics retain
/// their existing interpretation; query scope does not suppress absence.
/// The caller supplies the structurally
/// selected member token; this helper does not interpret source syntax.
fn state_absent_member(
    value: &mut DefinitionLookupOutcome,
    member: &str,
    owners: &[crate::analyzer::CodeUnit],
) {
    if owners.is_empty()
        || value.status != DefinitionLookupStatus::NoDefinition
        || !value.definitions.is_empty()
        || value.lexical_definition.is_some()
        || value
            .diagnostics
            .iter()
            .any(|diagnostic| diagnostic.kind != "query_obligation")
    {
        return;
    }
    let owners = owners
        .iter()
        .map(|owner| format!("`{}`", owner.fq_name_str()))
        .collect::<Vec<_>>();
    let (owners, inherits) = match owners.as_slice() {
        [owner] => (owner.clone(), "it inherits"),
        _ => (owners.join(", "), "they inherit"),
    };
    value.diagnostics.push(DefinitionLookupDiagnostic {
        claim: None,
        kind: "no_indexed_definition".into(),
        message: format!("`{member}` is not a member of {owners} or anything {inherits}"),
    });
}

fn resolve_native_point_bounded<T, O>(
    inner: &TreeSitterAnalyzerCore,
    reference: NativePointReference<'_>,
    prepare_context: impl FnOnce(
        &dyn FullSelectedOperation<'_>,
        &str,
        &CancellationToken,
    ) -> brokk_bifrost_store_api::error::Result<NativePointContext>,
    after_open: impl FnOnce(),
    resolve: impl FnOnce(
        Box<dyn FullSelectedOperation<'_> + '_>,
        SelectedResolutionContextSet,
        &SelectedSemanticLocator,
        &CancellationToken,
        Option<(
            brokk_bifrost_store_api::resolution::SemanticId,
            brokk_bifrost_store_api::resolution::SemanticId,
        )>,
    ) -> brokk_bifrost_store_api::error::Result<
        BoundedResolution<SelectedResolutionOperationOutcome<SelectedResolutionLocated<T>>>,
    >,
    adapt: impl FnOnce(
        T,
        ReceiverAnalysisWork,
        Option<std::sync::Arc<crate::analyzer::semantic_model::SemanticModelSymbol>>,
    ) -> BoundedResolution<O>,
    unavailable_value: impl Fn(
        &ResolvedReferenceSite,
        &str,
        String,
        Option<brokk_bifrost_store_api::selection::ReferenceInventoryCompleteness>,
    ) -> O,
) -> BoundedResolution<O> {
    let NativePointReference {
        #[cfg(any(test, feature = "test-support"))]
        batch,
        query,
        namespace,
        call_argument_ordinal,
        convention_reference,
    } = reference;
    let unavailable = |kind: &str, message: String| BoundedResolution::Complete {
        value: unavailable_value(query.site, kind, message, None),
        work: ReceiverAnalysisWork::default(),
    };
    let cancellation = query.cancellation.cloned().unwrap_or_default();
    let cancelled = || BoundedResolution::Cancelled {
        work: ReceiverAnalysisWork::default(),
    };
    if cancellation.is_cancelled() {
        return cancelled();
    }
    if !inner.workspace_declaration_identities_authoritative() {
        return unavailable(
            "native_identity_authority_unavailable",
            "selected native declaration identities are not authoritative".into(),
        );
    }
    let attempt = || -> Result<_, brokk_bifrost_store_api::error::StoreError> {
        let language = inner.adapter().language();
        #[cfg(any(test, feature = "test-support"))]
        let frozen = batch.filter(|batch| batch.current(query.analyzer));
        #[cfg(not(any(test, feature = "test-support")))]
        let frozen: Option<&()> = None;
        let (snapshots, languages) = match frozen {
            #[cfg(any(test, feature = "test-support"))]
            Some(batch) => (
                std::sync::Arc::clone(&batch.environment.snapshots),
                batch.environment.languages.clone(),
            ),
            _ => native_point_operation_inputs(inner)?,
        };
        if !languages
            .iter()
            .any(|selected| selected.semantic_language() == language)
        {
            return Ok(unavailable(
                "native_unavailable",
                format!(
                    "selected {} workspace snapshot is unavailable",
                    language.config_label()
                ),
            ));
        }
        let (masks, content_mounts) = match frozen {
            #[cfg(any(test, feature = "test-support"))]
            Some(batch) => (
                batch.environment.overlays.clone(),
                batch.environment.mounts.clone(),
            ),
            _ => match NativePointOpen::from(
                inner.selected_resolution_overlay_inputs(&snapshots, &cancellation)?,
            ) {
                NativePointOpen::Ready(inputs) => inputs,
                NativePointOpen::Unavailable { kind, message } => {
                    return Ok(unavailable(kind, message));
                }
                NativePointOpen::Cancelled => return Ok(cancelled()),
            },
        };
        let services = crate::analyzer::selected_services::AnalyzerSelectedServices(query.analyzer);
        let input = SelectedResolutionOperationInput::new(
            inner.project(),
            inner.workspace_id(),
            &snapshots,
            &languages,
            &masks,
        )
        .with_content_mounts(content_mounts)
        .with_analyzer(&services);
        let input = with_selected_binary_operation_provider(input, &languages);
        let input = match request_point_reads(inner, query.analyzer) {
            Some(share) => input.with_point_reads(share),
            None => input,
        };
        let operation = match NativePointOpen::from(
            inner
                .analyzer_store()
                .open_selected_operation(input, &cancellation)?,
        ) {
            NativePointOpen::Ready(operation) => operation,
            NativePointOpen::Unavailable { kind, message } => {
                return Ok(unavailable(kind, message));
            }
            NativePointOpen::Cancelled => return Ok(cancelled()),
        };
        // This handle retains only the finite implicit roots for this operation's
        // scope and epoch, and dies with the point query. Export inside its capture.
        let mut root_read_guard = crate::analyzer::root_presence::RootPresenceExportGuard {
            analyzer: query.analyzer,
            handle: Some(operation.root_presence_read_handle()),
        };
        #[cfg(any(test, feature = "test-support"))]
        NATIVE_POINT_OPERATION_OPEN_COUNT.with(|count| count.set(count.get().saturating_add(1)));
        #[cfg(any(test, feature = "test-support"))]
        let operation = if let Some(batch) = frozen {
            let mut operation = operation;
            operation.install_point_read_memos_for_test(batch.persisted_reads.clone());
            operation
        } else {
            operation
        };
        after_open();
        if cancellation.is_cancelled() {
            return Ok(cancelled());
        }
        if !inner.source_matches_selected_native_content(query.file, query.source) {
            return Ok(unavailable(
                "native_source_mismatch",
                "supplied native reference text differs from the admitted selected source".into(),
            ));
        }
        let path = rel_path_string(query.file);
        let (context, selected_import_model) =
            match prepare_context(&*operation, &path, &cancellation)? {
                NativePointContext::Ready {
                    context,
                    selected_import_model,
                } => (*context, selected_import_model),
                NativePointContext::Unavailable => {
                    return Ok(unavailable(
                        "native_context_unavailable",
                        "selected native import context is unavailable".into(),
                    ));
                }
                NativePointContext::Cancelled => return Ok(cancelled()),
            };
        let selected_import_gap = selected_import_model
            .as_ref()
            .map(|model| (model.source_token, model.gap_reason));
        let selected_import_symbol = selected_import_model.map(|model| model.symbol);
        let locator = match namespace {
            Some(namespace) => SelectedSemanticLocator::for_reference_range_in_namespace(
                language.config_label(),
                path,
                query.site.focus_start_byte,
                query.site.focus_end_byte,
                namespace,
            ),
            None => SelectedSemanticLocator::for_reference_range(
                language.config_label(),
                path,
                query.site.focus_start_byte,
                query.site.focus_end_byte,
            ),
        };
        let locator = if convention_reference {
            locator.for_convention_reference()
        } else {
            locator
        };
        let locator = match call_argument_ordinal {
            Some(ordinal) => locator.with_call_argument_ordinal(ordinal),
            None => locator,
        };
        let result = resolve(
            operation,
            context,
            &locator,
            &cancellation,
            selected_import_gap,
        )?;
        root_read_guard.export_now();
        Ok(match result {
            BoundedResolution::Exceeded { limit, work } => {
                BoundedResolution::Exceeded { limit, work }
            }
            BoundedResolution::Unavailable { reason, work } => {
                BoundedResolution::Unavailable { reason, work }
            }
            BoundedResolution::Cancelled { work } => BoundedResolution::Cancelled { work },
            BoundedResolution::Complete { value, work } => {
                let outcome = match native_operation_outcome(value) {
                    NativePointOpen::Ready(SelectedResolutionLocated::Found(answer)) => {
                        return Ok(adapt(answer, work, selected_import_symbol));
                    }
                    NativePointOpen::Ready(SelectedResolutionLocated::Missing(certificate)) => {
                        unavailable_value(
                            query.site,
                            "native_reference_unavailable",
                            "the selected producer has no reference at this source range".into(),
                            Some(certificate),
                        )
                    }
                    NativePointOpen::Unavailable { kind, message } => {
                        unavailable_value(query.site, kind, message, None)
                    }
                    NativePointOpen::Cancelled => return Ok(BoundedResolution::Cancelled { work }),
                };
                BoundedResolution::Complete {
                    value: outcome,
                    work,
                }
            }
        })
    };
    let (result, provider_stopped) =
        crate::analyzer::i_analyzer::capture_provider_stop_during(query.analyzer, attempt);
    match result {
        Ok(result) => result,
        Err(_) if provider_stopped && cancellation.is_cancelled() => cancelled(),
        Err(_) if provider_stopped => unavailable(
            "native_context_unavailable",
            "JVM external provider is not prepared".into(),
        ),
        Err(error) => {
            let (kind, message) = record_native_point_failure(query.analyzer, error);
            unavailable(kind, message)
        }
    }
}

#[doc(hidden)]
pub fn unavailable_definition(
    site: &ResolvedReferenceSite,
    kind: &str,
    message: String,
) -> DefinitionLookupOutcome {
    DefinitionLookupOutcome {
        selection_reason: None,
        selected_sites: Vec::new(),
        inventory_evidence: None,
        incomplete_evidence: None,
        modeled_definitions: Vec::new(),
        status: DefinitionLookupStatus::Unavailable,
        reference: Some(site.clone()),
        definitions: Vec::new(),
        lexical_definition: None,
        diagnostics: vec![DefinitionLookupDiagnostic {
            claim: None,
            kind: kind.into(),
            message,
        }],
    }
}

// A conflict remains ambiguous when its routes converge on one canonical
// endpoint or one alternative has no display projection. Other gaps still
// mean that the binding is incomplete.
#[doc(hidden)]
pub fn is_precedence_ambiguity(completion: &ResolutionCompletion) -> bool {
    matches!(completion, ResolutionCompletion::Incomplete(reasons)
        if reasons.iter().all(|reason| matches!(reason,
            ResolutionIncompleteReason::InconsistentPrecedence(_))))
}

/// Static labels for typed binding gaps whose variant describes the open
/// selection. Operational stops and opaque semantic identities have no label.
#[doc(hidden)]
pub fn selection_reason_from_completion(completion: &ResolutionCompletion) -> Option<&'static str> {
    let ResolutionCompletion::Incomplete(reasons) = completion else {
        return None;
    };
    reasons
        .iter()
        .filter_map(|reason| match reason {
            ResolutionIncompleteReason::CyclicExpansion(_) => Some("CyclicExpansion"),
            ResolutionIncompleteReason::CyclicPrefixDependency(_) => Some("CyclicPrefixDependency"),
            ResolutionIncompleteReason::InconsistentPrecedence(_) => Some("InconsistentPrecedence"),
            ResolutionIncompleteReason::OpenBoundary { .. } => Some("OpenBoundary"),
            ResolutionIncompleteReason::UnmountedFile { .. } => Some("UnmountedFile"),
            ResolutionIncompleteReason::ReceiverSubclassObligation(_) => {
                Some("ReceiverSubclassObligation")
            }
            ResolutionIncompleteReason::OverlayFrontierUnknown(_) => Some("OverlayFrontierUnknown"),
            ResolutionIncompleteReason::InactiveCfgTarget(_) => Some("InactiveCfgTarget"),
            ResolutionIncompleteReason::StoredGap { origin, .. } => Some(origin.kind().label()),
            ResolutionIncompleteReason::RustUnownedReverseCaller(_) => {
                Some("RustUnownedReverseCaller")
            }
            ResolutionIncompleteReason::Cancelled
            | ResolutionIncompleteReason::UnsupportedSemantic(_)
            | ResolutionIncompleteReason::ReceiverBudgetExhausted(_)
            | ResolutionIncompleteReason::TimeBudgetExceeded(_)
            | ResolutionIncompleteReason::Unclassified(_)
            | ResolutionIncompleteReason::ProviderPublicationChanged(_) => None,
        })
        .min()
}

#[doc(hidden)]
pub fn adapt_definition_answer(
    analyzer: &dyn crate::analyzer::IAnalyzer,
    site: &ResolvedReferenceSite,
    language: Language,
    answer: SelectedNativeReferenceUnits,
) -> DefinitionLookupOutcome {
    let obligations = answer.query_obligations.clone();
    let mut outcome = adapt_definition_answer_impl(analyzer, site, language, answer, None);
    append_query_obligation_diagnostics(&mut outcome, &obligations);
    outcome
}

fn append_query_obligation_diagnostics(
    outcome: &mut DefinitionLookupOutcome,
    obligations: &brokk_bifrost_resolution_api::resolution::QueryObligations,
) {
    outcome.diagnostics.extend(
        obligations
            .iter()
            .map(|obligation| DefinitionLookupDiagnostic {
                claim: None,
                kind: "query_obligation".into(),
                message: obligation.to_string(),
            }),
    );
}

/// Join only operational stops on a selected binding. A stopped speculative
/// probe marks the whole computation because it could have changed selection;
/// direct tool-surface completeness is tracked by #18759.
#[doc(hidden)]
pub fn join_selected_binding_stop(
    analyzer: &dyn crate::analyzer::IAnalyzer,
    completion: &brokk_bifrost_store_api::resolution::ResolutionCompletion,
    reasons: &[crate::analyzer::usages::get_definition::DefinitionLookupReason],
) {
    use crate::analyzer::usages::get_definition::DefinitionLookupReason;
    use brokk_bifrost_store_api::resolution::ResolutionCompletion;
    let mut stopped = false;
    if let ResolutionCompletion::Incomplete(binding_reasons) = completion {
        stopped = binding_reasons
            .iter()
            .any(|reason| reason.is_execution_stop());
    }
    stopped |= reasons.iter().any(|reason| match reason {
        DefinitionLookupReason::Execution(_) => true,
        DefinitionLookupReason::QueryRead { cause, .. } => cause.execution_cause().is_some(),
        _ => false,
    });
    if stopped {
        if brokk_bifrost_core::profiling::counters_enabled() {
            brokk_bifrost_core::profile_count!("selected_binding_stop.joined", 1);
        }
        crate::analyzer::i_analyzer::join_execution_dependence(analyzer);
    }
}

fn adapt_definition_answer_impl(
    analyzer: &dyn crate::analyzer::IAnalyzer,
    site: &ResolvedReferenceSite,
    language: Language,
    answer: SelectedNativeReferenceUnits,
    selected_import_model: Option<
        std::sync::Arc<crate::analyzer::semantic_model::SemanticModelSymbol>,
    >,
) -> DefinitionLookupOutcome {
    join_selected_binding_stop(analyzer, answer.answer.binding().completion(), &[]);
    let trace_start = trace::native_projection_start();
    let member_contexts = answer.member_contexts;
    let declared_visibilities = answer.declared_visibilities;
    let trace_provenance = answer.trace_provenance;
    let absent_literal_member = language == Language::Go
        && answer.answer.site_metadata().is_some_and(|metadata| {
            metadata.site_kind()
                == brokk_bifrost_core::analyzer::resolution_facts::ResolutionSiteKind::CompositeLiteralKeyReference
        });
    if let Some(identity) = answer.predeclared_symbol {
        return DefinitionLookupOutcome {
            selection_reason: None,
            selected_sites: Vec::new(),
            inventory_evidence: None,
            incomplete_evidence: None,
            modeled_definitions: Vec::new(),
            status: DefinitionLookupStatus::NoDefinition,
            reference: Some(site.clone()),
            definitions: Vec::new(),
            lexical_definition: None,
            diagnostics: vec![DefinitionLookupDiagnostic {
                // Go's universe names no declaration that a model could own. Its
                // identity can differ from the written name, as `uint8` does for `byte`.
                claim: (language != Language::Go && identity != site.text)
                    .then(|| UnindexedClaim::resolved_external(identity, ClaimSubjectRole::Any)),
                kind: PREDECLARED_SYMBOL_REFERENCE_DIAGNOSTIC_KIND.into(),
                message: format!("`{}` is a predeclared {language:?} symbol", site.text),
            }],
        };
    }
    if let Some(named_argument) = answer.named_argument {
        let (status, definitions, lexical_definition, diagnostics) = match named_argument {
            SelectedNativeNamedArgument::Resolved(_, SelectedNativeDefinition::Unit(unit)) => (
                DefinitionLookupStatus::Resolved,
                vec![unit],
                None,
                Vec::new(),
            ),
            SelectedNativeNamedArgument::Resolved(
                _,
                SelectedNativeDefinition::Lexical(lexical),
            ) => (
                DefinitionLookupStatus::Resolved,
                Vec::new(),
                Some(lexical),
                Vec::new(),
            ),
            SelectedNativeNamedArgument::Resolved(
                _,
                SelectedNativeDefinition::Intrinsic { .. }
                | SelectedNativeDefinition::ExternalOwner { .. },
            ) => {
                unreachable!("a named argument selects a parameter, not an intrinsic type")
            }
            SelectedNativeNamedArgument::Incomplete(message) => (
                DefinitionLookupStatus::Incomplete,
                Vec::new(),
                None,
                vec![DefinitionLookupDiagnostic {
                    claim: None,
                    kind: "named_argument_resolution_incomplete".into(),
                    message,
                }],
            ),
            SelectedNativeNamedArgument::Absent(message) => (
                DefinitionLookupStatus::NoDefinition,
                Vec::new(),
                None,
                vec![DefinitionLookupDiagnostic {
                    claim: None,
                    kind: "python_named_argument_absent".into(),
                    message,
                }],
            ),
        };
        let outcome = DefinitionLookupOutcome {
            selection_reason: (status == DefinitionLookupStatus::Incomplete
                && matches!(
                    language,
                    Language::Python
                        | Language::Kotlin
                        | Language::Rust
                        | Language::JavaScript
                        | Language::TypeScript
                ))
            .then_some("named_argument_resolution_incomplete"),
            selected_sites: Vec::new(),
            inventory_evidence: None,
            incomplete_evidence: None,
            modeled_definitions: Vec::new(),
            status,
            reference: Some(site.clone()),
            definitions,
            lexical_definition,
            diagnostics,
        };
        record_native_member_contexts(language, analyzer, member_contexts);
        trace::record_selected_units(&outcome);
        trace::record_native_declared_visibilities(&declared_visibilities);
        return outcome;
    }
    let SelectedNativeDefinitions::Ready(units) = answer.definitions else {
        return unavailable_definition(
            site,
            "native_definition_projection_unavailable",
            "selected native definitions have no supported source-unit projection".into(),
        );
    };
    let mut definitions_by_identity = std::collections::HashMap::new();
    let mut lexical_definitions = Vec::new();
    let mut intrinsic_definitions = Vec::new();
    let mut canonical_language_roots = Vec::new();
    let mut indexed_external_owners = Vec::new();
    let mut model_declared_owners = Vec::new();
    for (identity, definition) in units {
        match definition {
            SelectedNativeDefinition::Unit(unit) => {
                definitions_by_identity.insert(identity, unit);
            }
            SelectedNativeDefinition::Lexical(lexical) => lexical_definitions.push(lexical),
            SelectedNativeDefinition::Intrinsic { canonical_name, .. } => {
                intrinsic_definitions.push(canonical_name);
            }
            SelectedNativeDefinition::ExternalOwner { owner, authority } => match authority {
                crate::analyzer::store::resolution_operation::ExternalOwnerDefinitionAuthority::IndexedDeclaration => {
                    indexed_external_owners.push(owner);
                }
                crate::analyzer::store::resolution_operation::ExternalOwnerDefinitionAuthority::ModelDeclared => {
                    model_declared_owners.push(owner);
                }
                crate::analyzer::store::resolution_operation::ExternalOwnerDefinitionAuthority::CanonicalLanguageRoot => {
                    canonical_language_roots.push(owner.owner_fqn.to_string());
                }
                crate::analyzer::store::resolution_operation::ExternalOwnerDefinitionAuthority::OtherIntrinsicOwner => {
                    unreachable!("other external owners use their existing projection path")
                }
            },
        }
    }
    if !intrinsic_definitions.is_empty()
        && !crate::analyzer::resolution::projects_intrinsic_definitions(language)
        && indexed_external_owners.is_empty()
        && model_declared_owners.is_empty()
    {
        return unavailable_definition(
            site,
            "native_definition_projection_unavailable",
            "selected native definitions have no supported source-unit projection".into(),
        );
    }
    for (identity, unit) in answer.callable_applicability_candidates {
        definitions_by_identity.insert(identity, unit);
    }
    record_native_callable_applicability(
        language,
        analyzer,
        &answer.answer,
        &definitions_by_identity,
        &member_contexts,
    );
    let mut definitions = answer
        .answer
        .binding()
        .targets()
        .iter()
        .filter_map(|identity| definitions_by_identity.get(identity).cloned())
        .collect::<Vec<_>>();
    definitions.sort_unstable();
    definitions.dedup();
    let diagnostic_identities = answer
        .diagnostic_identities
        .into_iter()
        .collect::<std::collections::HashMap<_, _>>();
    let project_identity = |identity: SemanticId| {
        crate::analyzer::store::resolution_operation::native_units::public_diagnostic_identity(
            "semantic",
            definitions_by_identity.get(&identity),
            None,
            None,
        )
    };
    let project_identity = |identity: SemanticId| {
        diagnostic_identities
            .get(&identity)
            .cloned()
            .unwrap_or_else(|| project_identity(identity))
    };
    let completion = answer.answer.binding().completion();
    let mut incomplete_hierarchy_names = answer
        .named_reasons
        .iter()
        .filter(|(kind, _)| *kind == "UnsupportedHierarchyTraversal")
        .map(|(_, evidence)| evidence.clone())
        .collect::<Vec<_>>();
    incomplete_hierarchy_names.sort_unstable();
    incomplete_hierarchy_names.dedup();
    // Binding-completion labels have explicit precedence: lexical selection,
    // selected import routes, receiver/member selection, input availability,
    // environment scope, then generic service obligations. Never use
    // diagnostic order: an earlier diagnostic may describe a different fact.
    let selection_reason = match language {
        Language::Python => [
            "python_lexical_selection_open",
            "python_root_unknown_binder",
            "python_builtin_fallback_before_writer",
            "python_module_cell_written",
            "python_relative_context_open",
            "python_provider_open",
            "python_named_argument_open",
            "python_receiver_subclass_member_missing",
            "python_source_implicit_protocol_open",
            "python_receiver_owner_ambiguous",
            "python_classmethod_identity_unavailable",
            "python_receiver_decorator_open",
            "python_class_decorator_unproven",
            "python_model_member_inventory_open",
            "python_model_descriptor_role_unknown",
            "python_model_allocator_result_unknown",
            "python_binding_format_stale",
            "python_binding_rows_missing",
            "python_environment_open",
            "python_unknown_placement",
            "python_dynamic_receiver_mutation_open",
            "python_import_activation_open",
            "python_service_obligation",
        ]
        .into_iter()
        .find(|reason| answer.named_reasons.iter().any(|(kind, _)| kind == reason))
        .or_else(|| {
            ["UnsupportedHierarchyTraversal", "OwnerInventoryOpen"]
                .into_iter()
                .find(|reason| answer.named_reasons.iter().any(|(kind, _)| kind == reason))
        }),
        // These names are emitted by JVM binding-completion producers, not
        // inferred from diagnostic order. Applicability takes precedence;
        // the rest use the order below, independent of evidence order.
        Language::Kotlin => [
            "UnsupportedCallApplicability",
            "UnsupportedHierarchyTraversal",
            "OwnerInventoryOpen",
            "jvm-default-import-package-open",
            "jvm-import-alias-route-open",
            "jvm-import-member-route-open",
            "jvm-import-receiver-route-open",
            "jvm-import-member-access-gap",
            "jvm-import-owner-open",
            "jvm-import-selector-open",
            "jvm-package-alias-route-open",
            "jvm-inherited-member-type-competing",
            "jvm-inherited-member-type-open",
            "jvm-inherited-member-type-unsupported-form",
            "jvm-expression-prefix-unproven",
            "jvm-external-member-source-unavailable",
            "jvm-source-member-access-unavailable",
            "JvmPackPackageMemberOpen",
            "jvm-source-domain-open",
            "jvm-unit-package-unknown",
            "jvm-package-provider-partial",
            "jvm-package-provider-unacquired",
            "jvm-context-incomplete",
        ]
        .into_iter()
        .find(|reason| answer.named_reasons.iter().any(|(kind, _)| kind == reason)),
        _ => None,
    }
    .or_else(|| {
        matches!(
            language,
            Language::Python
                | Language::Kotlin
                | Language::Rust
                | Language::JavaScript
                | Language::TypeScript
        )
        .then(|| selection_reason_from_completion(completion))
        .flatten()
    });
    let mut diagnostics = answer
        .named_reasons
        .into_iter()
        .map(|(kind, message)| project_named_definition_reason(kind, message))
        .collect::<Vec<_>>();
    if !intrinsic_definitions.is_empty() {
        diagnostics.push(DefinitionLookupDiagnostic {
            claim: None,
            kind: "intrinsic_type_reference".into(),
            message: format!(
                "intrinsic type bindings have no source location: {intrinsic_definitions:?}"
            ),
        });
    }
    if !canonical_language_roots.is_empty() {
        diagnostics.push(DefinitionLookupDiagnostic {
            claim: None,
            kind: "intrinsic_type_reference".into(),
            message: format!(
                "intrinsic type bindings have no source location: {canonical_language_roots:?}"
            ),
        });
    }
    if !indexed_external_owners.is_empty() {
        diagnostics.push(DefinitionLookupDiagnostic {
            claim: None,
            kind: "indexed_external_declaration_no_source".into(),
            message: format!(
                "indexed external declaration has no available source projection: {indexed_external_owners:?}"
            ),
        });
    }
    for owner in &model_declared_owners {
        diagnostics.push(model_declared_owner_diagnostic(
            owner,
            &model_declared_owners,
        ));
    }
    if lexical_definitions.len() > 1 {
        diagnostics.push(DefinitionLookupDiagnostic {
            claim: None,
            kind: "ambiguous_lexical_definition".into(),
            message: format!(
                "selected native binding has multiple lexical declarations: {lexical_definitions:?}"
            ),
        });
    }
    let lexical_definition =
        (lexical_definitions.len() == 1).then(|| lexical_definitions.remove(0));
    let target_count = answer.answer.binding().targets().len();
    // In a language where reassignments are one declaration, native
    // alternatives may be different writers of one public declaration, and
    // definition ambiguity concerns the public declarations; value and flow
    // consumers retain the original alternatives. Elsewhere, two declarations
    // that share a display identity (duplicate Java methods) stay ambiguous.
    // A missing projection cannot establish that two alternatives coincide.
    let definition_target_count = if crate::analyzer::languages::language_knowledge(language)
        .is_some_and(|support| support.reassignments_are_one_declaration())
        && answer
            .answer
            .binding()
            .targets()
            .iter()
            .all(|identity| definitions_by_identity.contains_key(identity))
    {
        definitions.len()
    } else {
        target_count
    };
    // Both frontends publish equal-precedence conflicts explicitly. Keep the
    // ambiguity even when one canonical endpoint has no display projection.
    let inconsistent_precedence = matches!(language, Language::Go | Language::Rust)
        && matches!(completion, ResolutionCompletion::Incomplete(reasons)
            if reasons.iter().any(|reason| matches!(reason,
                ResolutionIncompleteReason::InconsistentPrecedence(_))));
    let scala_type_ambiguity =
        language == Language::Scala && native_scala_type_ambiguity(&answer.answer);
    let only_inconsistent_precedence =
        inconsistent_precedence && is_precedence_ambiguity(completion);
    let is_incomplete =
        !matches!(completion, ResolutionCompletion::Complete) && !only_inconsistent_precedence;
    let unproven_term_family = is_incomplete
        && crate::analyzer::languages::language_knowledge(language)
            .is_some_and(|support| support.call_target_lookup_routes().is_some())
        && answer
            .answer
            .callable_candidate_applicability()
            .iter()
            .any(|candidate| candidate.verdict() == ApplicabilityVerdict::Unknown);
    let ambiguous =
        (definition_target_count > 1 || inconsistent_precedence) && !unproven_term_family;
    if ambiguous {
        // An ambiguous binding has status `Ambiguous`, so its ambiguity is the
        // primary diagnostic. Open evidence that also limits completeness,
        // such as unproven cross-root source access, follows it.
        diagnostics.insert(0, DefinitionLookupDiagnostic {
            claim: None,
            kind: if scala_type_ambiguity {
                "ambiguous_scala_type"
            } else {
                "ambiguous_definition"
            }
            .into(),
            message: format!(
                "selected native binding has ambiguous alternatives: {:?}",
                crate::analyzer::store::resolution_operation::native_units::public_diagnostic_targets(answer.answer.binding().targets(), project_identity)
            ),
        });
    }
    if is_incomplete {
        let message = if language == Language::Scala && !incomplete_hierarchy_names.is_empty() {
            format!(
                "selected native binding is incomplete because hierarchy traversal is unavailable for unindexed supertype(s): {incomplete_hierarchy_names:?}"
            )
        } else {
            format!("selected native binding is incomplete: {}", crate::analyzer::store::resolution_operation::native_units::public_completion_details(completion, project_identity))
        };
        diagnostics.push(DefinitionLookupDiagnostic {
            claim: None,
            kind: "incomplete_binding".into(),
            message,
        });
    }
    let external_family = answer.external_members.first().filter(|first| {
        answer.external_members.len() == target_count
            && lexical_definition.is_none()
            && definitions.is_empty()
            && answer.external_members.iter().all(|member| {
                member.identity.owner == first.identity.owner
                    && member.member_name == first.member_name
            })
    });
    if let Some(first) = external_family {
        diagnostics.push(DefinitionLookupDiagnostic {
            claim: first.identity.diagnostic_owner().map(|owner| {
                crate::analyzer::usages::get_definition::UnindexedClaim::external_boundary(
                    format!("{owner}.{}", first.member_name),
                    crate::analyzer::usages::get_definition::ClaimSubjectRole::Member,
                )
            }),
            kind: "native_external_member_inventory".into(),
            message: format!(
                "indexed external member rows {:?}; static={}{}",
                answer
                    .external_members
                    .iter()
                    .map(|member| member.identity.diagnostic())
                    .collect::<Vec<_>>(),
                first.is_static,
                first
                    .pack
                    .as_ref()
                    .map_or_else(String::new, |(id, version)| format!(
                        "; pack={id}@{version}"
                    ))
            ),
        });
    }
    let unindexed_family = match &answer.direct_target {
        Some(
            crate::analyzer::store::resolution_operation::NativeExternalMemberTarget::Unindexed {
                provider_path,
                provider_package_id,
                member_name,
            },
        ) if target_count == 0 && definitions.is_empty() && lexical_definition.is_none() => {
            Some((provider_path, provider_package_id, member_name))
        }
        _ => None,
    };
    if let Some((path, package_id, member)) = unindexed_family {
        diagnostics.push(DefinitionLookupDiagnostic {
            claim: Some(
                crate::analyzer::usages::get_definition::UnindexedClaim::external_boundary(
                    format!("{path}.{member}"),
                    crate::analyzer::usages::get_definition::ClaimSubjectRole::Member,
                ),
            ),
            kind: "native_unindexed_external_member".into(),
            message: format!(
                "external member {member:?} of unindexed provider {path:?}, package_id={package_id:?}; value type unknown"
            ),
        });
    }
    let status = if ambiguous {
        DefinitionLookupStatus::Ambiguous
    } else if unindexed_family.is_some()
        || (external_family.is_some() && !ambiguous && !is_incomplete)
        // A model-declared owner is the type-level counterpart of an
        // unindexed provider: its boundary status wins over Incomplete.
        || !model_declared_owners.is_empty()
    {
        DefinitionLookupStatus::UnresolvableImportBoundary
    } else if is_incomplete {
        DefinitionLookupStatus::Incomplete
    } else if !indexed_external_owners.is_empty() {
        DefinitionLookupStatus::UnresolvableImportBoundary
    } else {
        match definition_target_count {
            0 => DefinitionLookupStatus::NoDefinition,
            1 if !intrinsic_definitions.is_empty() || !canonical_language_roots.is_empty() => {
                DefinitionLookupStatus::NoDefinition
            }
            1 => DefinitionLookupStatus::Resolved,
            _ => unreachable!("multiple native targets are ambiguous"),
        }
    };
    if status == DefinitionLookupStatus::Resolved
        && definitions.is_empty()
        && let Some(local) = &lexical_definition
        && crate::analyzer::languages::language_knowledge(language)
            .is_some_and(|support| support.native_local_binding_diagnostic())
    {
        let kind = if matches!(
            local.kind,
            DeclarationKind::TypeParameter | DeclarationKind::BlockLocalType
        ) {
            "local_type_binding"
        } else {
            crate::analyzer::usages::get_definition::LOCAL_VARIABLE_REFERENCE_DIAGNOSTIC_KIND
        };
        diagnostics.push(DefinitionLookupDiagnostic {
            claim: None,
            kind: kind.into(),
            message: format!("selected native binding identifies a local declaration: {local:?}"),
        });
    }
    if status == DefinitionLookupStatus::NoDefinition
        && let Some(kind) = crate::analyzer::store::store_language_support_for_hook(
            language,
            "call_applicability_adapter",
        )
        .and_then(|support| support.no_applicable_call_diagnostic())
    {
        let mut rejected = answer
            .answer
            .callable_candidate_applicability()
            .iter()
            .filter(|candidate| candidate.verdict() == ApplicabilityVerdict::Inapplicable)
            .map(|candidate| {
                format!(
                    "{}: {} ({})",
                    project_identity(candidate.target()),
                    candidate.verdict().label(),
                    candidate
                        .reason()
                        .map(|reason| reason.label())
                        .unwrap_or("none")
                )
            })
            .collect::<Vec<_>>();
        rejected.sort_unstable();
        if !rejected.is_empty() {
            diagnostics.push(DefinitionLookupDiagnostic {
                kind: kind.into(),
                message: format!("indexed callable alternatives rejected this call: {rejected:?}"),
                claim: None,
            });
        }
    }
    if language == Language::Java
        && status == DefinitionLookupStatus::NoDefinition
        && answer
            .answer
            .site_metadata()
            .is_some_and(|metadata| metadata.namespace() == ResolutionNamespace::Constructor)
    {
        let mut rejected_constructors = answer
            .answer
            .callable_candidate_applicability()
            .iter()
            .filter(|candidate| candidate.verdict() == ApplicabilityVerdict::Inapplicable)
            .map(|candidate| {
                format!(
                    "{}: {} ({})",
                    project_identity(candidate.target()),
                    candidate.verdict().label(),
                    candidate
                        .reason()
                        .map(|reason| reason.label())
                        .unwrap_or("none")
                )
            })
            .collect::<Vec<_>>();
        rejected_constructors.sort_unstable();
        if !rejected_constructors.is_empty() {
            diagnostics.push(DefinitionLookupDiagnostic {
                kind: "no_applicable_java_constructor".into(),
                message: format!(
                    "indexed Java constructors rejected this call: {rejected_constructors:?}"
                ),
                claim: None,
            });
        }
    }
    let use_import_model = (target_count == 0 && lexical_definition.is_none())
        .then_some(selected_import_model)
        .flatten();
    let modeled_definitions = use_import_model.into_iter().collect::<Vec<_>>();
    let status =
        if status == DefinitionLookupStatus::NoDefinition && !modeled_definitions.is_empty() {
            DefinitionLookupStatus::Resolved
        } else {
            status
        };
    let mut outcome = DefinitionLookupOutcome {
        selection_reason: (status == DefinitionLookupStatus::Incomplete)
            .then_some(selection_reason)
            .flatten(),
        selected_sites: Vec::new(),
        inventory_evidence: None,
        incomplete_evidence: None,
        modeled_definitions,
        status,
        reference: Some({
            let mut reference = site.clone();
            if let [canonical_name] = intrinsic_definitions.as_slice() {
                reference.text.clone_from(canonical_name);
            } else if let [canonical_name] = canonical_language_roots.as_slice() {
                reference.text.clone_from(canonical_name);
            } else if let Some((path, _, member)) = unindexed_family {
                reference.text = format!("{path}.{member}");
            } else if let Some(member) = external_family
                && let Some(owner) = member.identity.diagnostic_owner()
            {
                reference.text = format!("{owner}.{}", member.member_name);
            }
            reference
        }),
        definitions,
        lexical_definition,
        diagnostics,
    };
    if absent_literal_member {
        state_absent_member(&mut outcome, &site.text, &answer.absent_member_owners);
    }
    record_native_member_contexts(language, analyzer, member_contexts);
    trace::record_selected_units(&outcome);
    trace::record_native_provenance(
        &outcome,
        trace_start,
        trace_provenance.rows,
        trace_provenance.rejection_coverage,
    );
    trace::record_native_declared_visibilities(&declared_visibilities);
    trace::record_native_invocation_evidence(
        trace_start,
        &answer
            .answer
            .callable_candidate_applicability()
            .iter()
            .filter_map(|candidate| {
                let unit = definitions_by_identity.get(&candidate.target())?;
                Some((
                    unit.clone(),
                    candidate.phase(),
                    candidate.failing_argument(),
                ))
            })
            .collect::<Vec<_>>(),
    );
    outcome
}

fn model_declared_owner_diagnostic(
    owner: &crate::analyzer::resolution::ExternalOwnerIdentity,
    owners: &[crate::analyzer::resolution::ExternalOwnerIdentity],
) -> DefinitionLookupDiagnostic {
    DefinitionLookupDiagnostic {
        claim: Some(
            crate::analyzer::usages::get_definition::UnindexedClaim::external_boundary(
                owner.owner_fqn.to_string(),
                crate::analyzer::usages::get_definition::ClaimSubjectRole::Type,
            ),
        ),
        kind: "model_declared_external_declaration_no_source".into(),
        message: format!(
            "model-declared external declaration has no available source projection: {owners:?}"
        ),
    }
}

fn native_scala_type_ambiguity(answer: &FactResolutionAnswer) -> bool {
    answer.projections().iter().any(|projection| {
        if !matches!(
            projection.kind(),
            BindingProjectionKind::TargetTypeIdentity
                | BindingProjectionKind::TargetTypeOrDeclaredValueType
        ) {
            return false;
        }
        answer
            .projected_frontiers()
            .iter()
            .find(|frontier| frontier.slot() == projection.output_slot())
            .is_some_and(|frontier| {
                let values = frontier.possible_values();
                !values.is_empty()
                    && values.iter().all(|value| {
                        matches!(value, ResolutionSlotValue::TypeObject(ty, _) if ty.indirection() == 0)
                    })
            })
    })
}

fn record_native_member_contexts(
    language: Language,
    analyzer: &dyn crate::analyzer::IAnalyzer,
    contexts: Vec<ProjectedNativeMemberContext>,
) {
    if !trace::recording() {
        return;
    }
    let mut selected = Vec::new();
    let mut minimum_tier = None;
    for context in contexts {
        if !context.selected && context.rejection.is_none() {
            continue;
        }
        let outcome = context.rejection.map_or(
            crate::analyzer::structural::CandidateOutcome::Selected,
            crate::analyzer::structural::CandidateOutcome::Rejected,
        );
        let Some((tier, enrichment)) =
            native_member_attribution(language, analyzer, &context, outcome)
        else {
            continue;
        };
        if let Some(reason) = context.rejection {
            trace::record(
                TraceCandidate::rejected(
                    TraceCandidateRef::Unit(context.target),
                    Some(tier),
                    reason,
                )
                .with_member(enrichment),
            );
            continue;
        }
        minimum_tier = Some(minimum_tier.map_or(
            tier,
            |found: crate::analyzer::structural::PrecedenceTier| found.min(tier),
        ));
        selected.push((context.target.fq_name(), enrichment));
    }
    if let Some(tier) = minimum_tier {
        trace::stage_tier(
            tier,
            selected.iter().map(|(name, _)| name.clone()).collect(),
        );
    }
    trace::stage_member_context(selected);
}

fn native_member_attribution(
    language: Language,
    analyzer: &dyn crate::analyzer::IAnalyzer,
    context: &ProjectedNativeMemberContext,
    outcome: crate::analyzer::structural::CandidateOutcome,
) -> Option<(
    crate::analyzer::structural::PrecedenceTier,
    trace::MemberEnrichment,
)> {
    assert!(
        !context.owner_path.is_empty(),
        "member route has a receiver owner"
    );
    let owner = context
        .owner_path
        .last()
        .expect("non-empty member route has an owner");
    let depth = context.owner_path.len() - 1;
    let crate::analyzer::languages::NativeMemberAttribution {
        dispatch_tier,
        relations,
        precedence_tier,
    } = crate::analyzer::languages::language_support_for_hook(
        language,
        "native_member_attribution",
    )?
    .native_member_attribution(analyzer, context, outcome)?;
    assert_eq!(relations.len(), depth, "one relation per route hop");
    let enrichment = trace::MemberEnrichment {
        owner: owner.clone(),
        hierarchy_depth: depth,
        dispatch_tier,
        applicability: context.applicability,
        route: context
            .owner_path
            .windows(2)
            .zip(relations)
            .enumerate()
            .map(|(hop, (pair, relation))| trace::HierarchyHopRecord {
                hop,
                from: pair[0].clone(),
                to: pair[1].clone(),
                relation,
            })
            .collect(),
    };
    Some((precedence_tier, enrichment))
}

fn record_native_callable_applicability(
    language: Language,
    analyzer: &dyn crate::analyzer::IAnalyzer,
    answer: &crate::analyzer::resolution::FactResolutionAnswer,
    definitions: &std::collections::HashMap<
        brokk_bifrost_store_api::resolution::SemanticId,
        crate::analyzer::CodeUnit,
    >,
    member_contexts: &[ProjectedNativeMemberContext],
) {
    if !trace::recording() {
        return;
    }
    let mut selected_context = Vec::new();
    for candidate in answer.callable_candidate_applicability() {
        let Some(unit) = definitions.get(&candidate.target()) else {
            continue;
        };
        let record = CallableApplicabilityRecord {
            verdict: candidate.verdict(),
            reason: candidate.reason(),
        };
        if answer
            .binding()
            .targets()
            .binary_search(&candidate.target())
            .is_ok()
        {
            selected_context.push((unit.fq_name(), record));
        } else if matches!(
            candidate.verdict(),
            ApplicabilityVerdict::Inapplicable | ApplicabilityVerdict::LessSpecific
        ) {
            let member = member_contexts
                .iter()
                .find(|context| context.target_identity == candidate.target())
                .and_then(|context| {
                    native_member_attribution(
                        language,
                        analyzer,
                        context,
                        crate::analyzer::structural::CandidateOutcome::Rejected(
                            RejectionReason::CallableApplicabilityDeferred,
                        ),
                    )
                });
            let mut rejected = TraceCandidate::rejected(
                TraceCandidateRef::Unit(unit.clone()),
                member.as_ref().map(|(tier, _)| *tier),
                RejectionReason::CallableApplicabilityDeferred,
            )
            .with_callable(record);
            if let Some((_, enrichment)) = member {
                rejected = rejected.with_member(enrichment);
            }
            trace::record(rejected);
        }
    }
    trace::stage_callable_context(selected_context);
}

#[doc(hidden)]
pub fn resolve_native_type_bounded(
    inner: &TreeSitterAnalyzerCore,
    query: BoundedReceiverQuery<'_>,
    prepare_context: impl FnOnce(
        &dyn FullSelectedOperation<'_>,
        &str,
        &CancellationToken,
    ) -> brokk_bifrost_store_api::error::Result<NativePointContext>,
    after_open: impl FnOnce(),
) -> BoundedResolution<TypeLookupOutcome> {
    // A plain type lookup consumes the rendered result only. Keep static-term
    // materialization in expression/conversion queries so other language point
    // queries do not pay for an unused recursive transport value.
    resolve_native_point_bounded(
        inner,
        NativePointReference {
            #[cfg(any(test, feature = "test-support"))]
            batch: None,
            query,
            namespace: None,
            call_argument_ordinal: None,
            convention_reference: false,
        },
        prepare_context,
        after_open,
        |operation, context, locator, cancellation, _| {
            operation.resolve_native_type_site_bounded(
                context,
                locator,
                query.budget,
                cancellation,
                &mut SelectedResolutionContextMetrics,
            )
        },
        |answer, work, _| match answer.value_types {
            SelectedNativeTypes::Cancelled => BoundedResolution::Cancelled { work },
            _ => BoundedResolution::Complete {
                value: adapt_type_answer(
                    query.analyzer,
                    query.site,
                    inner.adapter().language(),
                    answer,
                ),
                work,
            },
        },
        |site, kind, message, _| unavailable_type(site, kind, message),
    )
}

/// Resolve a native type while retaining its complete public evidence for a
/// language's carrier translation. Agreement remains in BarrierValueTypeSelection.
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn resolve_native_observed_value_type_bounded(
    inner: &TreeSitterAnalyzerCore,
    query: BoundedReceiverQuery<'_>,
    prepare_context: impl FnOnce(
        &dyn FullSelectedOperation<'_>,
        &str,
        &CancellationToken,
    ) -> brokk_bifrost_store_api::error::Result<NativePointContext>,
    translate: impl FnOnce(
        &SelectedNativeReferenceTypes,
    ) -> crate::analyzer::semantic::ObservedValueType,
) -> BoundedResolution<crate::analyzer::semantic::ObservedValueType> {
    use crate::analyzer::semantic::{ObservedValueType, ValueTypeBarrierReason};
    resolve_native_point_bounded(
        inner,
        NativePointReference {
            #[cfg(any(test, feature = "test-support"))]
            batch: None,
            query,
            namespace: None,
            call_argument_ordinal: None,
            convention_reference: false,
        },
        prepare_context,
        || {},
        |operation, context, locator, cancellation, _| {
            operation.resolve_native_type_site_bounded(
                context,
                locator,
                query.budget,
                cancellation,
                &mut SelectedResolutionContextMetrics,
            )
        },
        |answer, work, _| match answer.value_types {
            SelectedNativeTypes::Cancelled => BoundedResolution::Cancelled { work },
            _ => BoundedResolution::Complete {
                value: translate(&answer),
                work,
            },
        },
        |_, _, _, _| ObservedValueType::Undecided(ValueTypeBarrierReason::IncompleteType),
    )
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
#[derive(Clone)]
pub struct NativeExpressionValueTypeLookup {
    #[doc(hidden)]
    pub static_type: Option<crate::analyzer::semantic_model::TypeRef>,
    #[doc(hidden)]
    pub value_types: TypeLookupOutcome,
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn resolve_native_call_argument_type_bounded(
    inner: &TreeSitterAnalyzerCore,
    query: BoundedReceiverQuery<'_>,
    argument_ordinal: u32,
    prepare_context: impl FnOnce(
        &dyn FullSelectedOperation<'_>,
        &str,
        &CancellationToken,
    ) -> brokk_bifrost_store_api::error::Result<NativePointContext>,
    after_open: impl FnOnce(),
) -> BoundedResolution<NativeExpressionValueTypeLookup> {
    resolve_native_expression_type_projection_bounded(
        inner,
        NativePointReference {
            #[cfg(any(test, feature = "test-support"))]
            batch: None,
            query,
            namespace: None,
            call_argument_ordinal: Some(argument_ordinal),
            convention_reference: false,
        },
        prepare_context,
        after_open,
    )
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn resolve_native_expression_value_type_bounded_in_batch(
    inner: &TreeSitterAnalyzerCore,
    query: BoundedReceiverQuery<'_>,
    batch: Option<&NativePointBatch>,
    prepare_context: impl FnOnce(
        &dyn FullSelectedOperation<'_>,
        &str,
        &CancellationToken,
    ) -> brokk_bifrost_store_api::error::Result<NativePointContext>,
    after_open: impl FnOnce(),
) -> BoundedResolution<NativeExpressionValueTypeLookup> {
    resolve_native_expression_type_projection_bounded(
        inner,
        NativePointReference {
            batch,
            query,
            namespace: None,
            call_argument_ordinal: None,
            convention_reference: false,
        },
        prepare_context,
        after_open,
    )
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn resolve_native_call_argument_type_bounded_in_batch(
    inner: &TreeSitterAnalyzerCore,
    query: BoundedReceiverQuery<'_>,
    argument_ordinal: u32,
    batch: Option<&NativePointBatch>,
    prepare_context: impl FnOnce(
        &dyn FullSelectedOperation<'_>,
        &str,
        &CancellationToken,
    ) -> brokk_bifrost_store_api::error::Result<NativePointContext>,
    after_open: impl FnOnce(),
) -> BoundedResolution<NativeExpressionValueTypeLookup> {
    resolve_native_expression_type_projection_bounded(
        inner,
        NativePointReference {
            batch,
            query,
            namespace: None,
            call_argument_ordinal: Some(argument_ordinal),
            convention_reference: false,
        },
        prepare_context,
        after_open,
    )
}

#[cfg(any(test, feature = "test-support"))]
fn resolve_native_expression_type_projection_bounded(
    inner: &TreeSitterAnalyzerCore,
    reference: NativePointReference<'_>,
    prepare_context: impl FnOnce(
        &dyn FullSelectedOperation<'_>,
        &str,
        &CancellationToken,
    ) -> brokk_bifrost_store_api::error::Result<NativePointContext>,
    after_open: impl FnOnce(),
) -> BoundedResolution<NativeExpressionValueTypeLookup> {
    let query = reference.query;
    resolve_native_point_bounded(
        inner,
        reference,
        prepare_context,
        after_open,
        |operation, context, locator, cancellation, _selected_import_gap| {
            operation.resolve_native_type_site_bounded(
                context,
                locator,
                query.budget,
                cancellation,
                &mut SelectedResolutionContextMetrics,
            )
        },
        |answer, work, _selected_import_model| match answer.value_types {
            SelectedNativeTypes::Cancelled => BoundedResolution::Cancelled { work },
            _ => {
                let static_type = project_native_static_type(&answer);
                BoundedResolution::Complete {
                    value: NativeExpressionValueTypeLookup {
                        value_types: adapt_type_answer(
                            query.analyzer,
                            query.site,
                            inner.adapter().language(),
                            answer,
                        ),
                        static_type,
                    },
                    work,
                }
            }
        },
        |site, kind, message, _| NativeExpressionValueTypeLookup {
            value_types: unavailable_type(site, kind, message),
            static_type: None,
        },
    )
}

/// Keep the selected structured type term; display strings cannot distinguish
/// array/application structure or a source declaration from an external name.
#[cfg(any(test, feature = "test-support"))]
fn project_native_static_type(
    answer: &SelectedNativeReferenceTypes,
) -> Option<crate::analyzer::semantic_model::TypeRef> {
    use crate::analyzer::semantic_model::TypeRef;
    use brokk_bifrost_store_api::resolution::SemanticId;
    let SelectedNativeTypes::Ready {
        nominal,
        intrinsic,
        external_owners,
    } = &answer.value_types
    else {
        return None;
    };
    let resolve_identity = |identity: SemanticId| {
        if let Some(descriptor) = intrinsic.iter().find(|item| item.identity() == identity) {
            if descriptor.kind()
                == brokk_bifrost_core::analyzer::resolution_facts::IntrinsicTypeKind::Structural
            {
                return None;
            }
            let name = if descriptor.spelling() == "null" {
                "<null>"
            } else {
                descriptor.spelling()
            };
            return Some(TypeRef::named(name));
        }
        if let Some((_, SelectedNativeDefinition::Unit(unit))) =
            nominal.iter().find(|(id, _)| *id == identity)
        {
            return Some(TypeRef::Declared {
                id: unit.declaration_id().as_str().to_owned(),
                arguments: Vec::new(),
                nullable: false,
            });
        }
        external_owners
            .iter()
            .find(|(id, _)| *id == identity)
            .map(|(_, owner)| TypeRef::named(owner.owner_fqn.as_ref()))
    };
    let selected_kind =
        crate::analyzer::usages::get_type::projection_target_kind(answer.answer.projections()).1;
    let slots = answer
        .query_result_slot
        .or_else(|| answer.answer.observed_type_identity())
        .into_iter()
        .chain(
            answer
                .answer
                .projections()
                .iter()
                .filter(|projection| {
                    answer.query_result_slot.is_none() && Some(projection.kind()) == selected_kind
                })
                .map(|projection| projection.output_slot()),
        )
        .collect::<std::collections::BTreeSet<_>>();
    let mut selected = None;
    for slot in slots {
        let frontier = answer
            .answer
            .projected_frontiers()
            .iter()
            .find(|frontier| frontier.slot() == slot)?;
        let ty = if let Some(shape) = answer
            .answer
            .projected_type_shapes()
            .iter()
            .find(|shape| shape.output_slot() == slot)
        {
            if !shape.supported() || shape.completion() != &ResolutionCompletion::Complete {
                return None;
            }
            let nodes = shape
                .nodes()
                .iter()
                .map(|node| (node.slot(), node))
                .collect::<std::collections::HashMap<_, _>>();
            let mut terms = std::collections::HashMap::<SemanticId, TypeRef>::new();
            let mut active = std::collections::HashSet::new();
            // TypeRef transport uses recursively owned terms. Match the model
            // domain's validated depth before constructing or cloning one;
            // malformed deep source graphs still use an iterative traversal.
            let max_depth = crate::analyzer::semantic_model::DecodeLimits::default().max_depth;
            let mut pending = vec![(shape.root_slot(), false, 1_usize)];
            while let Some((slot, finish, depth)) = pending.pop() {
                if depth > max_depth {
                    return None;
                }
                let node = nodes.get(&slot)?;
                if node.indirection() != 0 {
                    return None;
                }
                if !finish {
                    if terms.contains_key(&slot) {
                        continue;
                    }
                    if !active.insert(slot) {
                        return None;
                    }
                    pending.push((slot, true, depth));
                    match node.form() {
                        FactProjectedTypeNodeForm::Alias(child) => {
                            pending.push((*child, false, depth))
                        }
                        FactProjectedTypeNodeForm::Array(child) => {
                            pending.push((*child, false, depth + 1))
                        }
                        FactProjectedTypeNodeForm::Applied(arguments) => pending.extend(
                            arguments
                                .iter()
                                .rev()
                                .map(|child| (*child, false, depth + 1)),
                        ),
                        FactProjectedTypeNodeForm::Leaf => {}
                        _ => return None,
                    }
                    continue;
                }
                let ty = match node.form() {
                    FactProjectedTypeNodeForm::Alias(child) => terms.get(child)?.clone(),
                    FactProjectedTypeNodeForm::Array(child) => TypeRef::Array {
                        element: Box::new(terms.get(child)?.clone()),
                    },
                    FactProjectedTypeNodeForm::Leaf => resolve_identity(node.identity())?,
                    FactProjectedTypeNodeForm::Applied(arguments) => {
                        let mut head = resolve_identity(node.identity())?;
                        let actuals = arguments
                            .iter()
                            .map(|child| terms.get(child).cloned())
                            .collect::<Option<Vec<_>>>()?;
                        match &mut head {
                            TypeRef::Named { arguments, .. }
                            | TypeRef::Declared { arguments, .. } => *arguments = actuals,
                            _ => return None,
                        }
                        head
                    }
                    _ => return None,
                };
                terms.insert(slot, ty);
                active.remove(&slot);
            }
            terms.remove(&shape.root_slot())?
        } else {
            if frontier.completion() != &ResolutionCompletion::Complete {
                return None;
            }
            let [value] = frontier.possible_values() else {
                return None;
            };
            if value.ty().indirection() != 0 {
                return None;
            }
            resolve_identity(value.ty().identity())?
        };
        if selected.as_ref().is_some_and(|previous| previous != &ty) {
            return None;
        }
        selected = Some(ty);
    }
    selected
}

#[doc(hidden)]
pub fn unavailable_type(
    site: &ResolvedReferenceSite,
    kind: &str,
    message: String,
) -> TypeLookupOutcome {
    TypeLookupOutcome {
        status: TypeLookupStatus::Unavailable,
        reference: Some(site.clone()),
        types: Vec::new(),
        target_kind: TypeLookupTargetKind::ValueExpression,
        diagnostics: vec![TypeLookupDiagnostic {
            kind: kind.into(),
            message,
        }],
    }
}

#[doc(hidden)]
pub fn adapt_type_answer(
    analyzer: &dyn crate::analyzer::IAnalyzer,
    site: &ResolvedReferenceSite,
    language: Language,
    answer: SelectedNativeReferenceTypes,
) -> TypeLookupOutcome {
    let identities = answer
        .diagnostic_identities
        .iter()
        .cloned()
        .collect::<std::collections::HashMap<_, _>>();
    adapt_type_answer_with_spelling(
        analyzer,
        site,
        language,
        answer,
        |spelling, value, diagnostics| {
            let depth = value.ty().indirection();
            if depth == 0 {
                Some(spelling.to_owned())
            } else if language == Language::Go {
                Some(format!("{}{spelling}", "*".repeat(depth as usize)))
            } else {
                // Python's own producers emit no indirection, but a pack or model
                // type fact is external data that may carry one. Python has no
                // spelling for it, so it is reported like any other language's.
                diagnostics.push(TypeLookupDiagnostic {
                kind: "unsupported_type_indirection".into(),
                message: format!(
                    "selected {language:?} type {} has unsupported indirection {depth}",
                    identities.get(&value.ty().identity()).cloned().unwrap_or_else(|| crate::analyzer::store::resolution_operation::native_units::public_diagnostic_identity(spelling, None, None, None))
                ),
            });
                None
            }
        },
    )
}

/// Whether a completion leaves a nominal type answer open. A Python value
/// whose only incompleteness is the receiver-subclass obligation (`cls`,
/// `self`) still has an exact nominal identity: the obligation says a subclass
/// may change member lookup, and dispatch keeps that obligation.
fn nominal_type_complete(language: Language, completion: &ResolutionCompletion) -> bool {
    match completion {
        ResolutionCompletion::Complete => true,
        ResolutionCompletion::Incomplete(reasons) => {
            language == Language::Python
                && reasons.iter().count() > 0
                && reasons.iter().all(|reason| {
                    matches!(
                        reason,
                        ResolutionIncompleteReason::ReceiverSubclassObligation(_)
                    )
                })
        }
    }
}

fn adapt_type_answer_with_spelling(
    analyzer: &dyn crate::analyzer::IAnalyzer,
    site: &ResolvedReferenceSite,
    language: Language,
    answer: SelectedNativeReferenceTypes,
    mut render_spelling: impl FnMut(
        &str,
        ResolutionSlotValue,
        &mut Vec<TypeLookupDiagnostic>,
    ) -> Option<String>,
) -> TypeLookupOutcome {
    join_selected_binding_stop(analyzer, answer.answer.binding().completion(), &[]);
    let SelectedNativeTypes::Ready {
        nominal,
        intrinsic,
        external_owners,
    } = answer.value_types
    else {
        return unavailable_type(
            site,
            "native_type_projection_unavailable",
            "selected native type identities have no supported source projection".into(),
        );
    };
    let identities = answer
        .diagnostic_identities
        .into_iter()
        .collect::<std::collections::HashMap<_, _>>();
    let project_identity = |semantic: SemanticId| {
        identities.get(&semantic).cloned().unwrap_or_else(|| {
            let unit = nominal
                .iter()
                .find_map(|(id, definition)| match definition {
                    SelectedNativeDefinition::Unit(unit) if *id == semantic => Some(unit),
                    _ => None,
                });
            crate::analyzer::store::resolution_operation::native_units::public_diagnostic_identity(
                "semantic", unit, None, None,
            )
        })
    };
    let mut diagnostics = answer
        .named_reasons
        .into_iter()
        .map(|(kind, message)| TypeLookupDiagnostic {
            kind: kind.into(),
            message,
        })
        .collect::<Vec<_>>();
    if let Some(
        crate::analyzer::store::resolution_operation::NativeExternalMemberTarget::Unindexed {
            provider_path,
            provider_package_id,
            member_name,
        },
    ) = answer.direct_target
    {
        diagnostics.push(TypeLookupDiagnostic { kind: "native_unindexed_external_member".into(), message: format!("external member {member_name:?} of unindexed provider {provider_path:?}, package_id={provider_package_id:?}; value type unknown") });
    }
    let resolution = answer.answer;
    let observed = resolution
        .observed_type_identity()
        .filter(|_| answer.query_result_slot.is_none());
    let (mut target_kind, selected, kinds) = if answer.query_result_slot.is_some() {
        (TypeLookupTargetKind::ValueExpression, None, Vec::new())
    } else if observed.is_some() {
        (
            TypeLookupTargetKind::TypeReference,
            Some(BindingProjectionKind::TargetTypeIdentity),
            vec![BindingProjectionKind::TargetTypeIdentity],
        )
    } else {
        crate::analyzer::usages::get_type::projection_target_kind(resolution.projections())
    };
    if language == Language::Java
        && observed.is_none()
        && selected == Some(BindingProjectionKind::TargetTypeOrDeclaredValueType)
    {
        let slots = resolution
            .projections()
            .iter()
            .filter(|projection| {
                projection.kind() == BindingProjectionKind::TargetTypeOrDeclaredValueType
            })
            .map(|projection| projection.output_slot())
            .collect::<Vec<_>>();
        let frontiers = slots
            .iter()
            .filter_map(|slot| {
                resolution
                    .projected_frontiers()
                    .iter()
                    .find(|frontier| frontier.slot() == *slot)
            })
            .collect::<Vec<_>>();
        if !frontiers.is_empty()
            && frontiers.iter().all(|frontier| {
                !frontier.possible_values().is_empty()
                    && frontier
                        .possible_values()
                        .iter()
                        .all(|value| matches!(value, ResolutionSlotValue::TypeObject(_, _)))
            })
        {
            target_kind = TypeLookupTargetKind::TypeReference;
        }
    }
    // A Python expression whose values are all class objects (`cls`) names the
    // class, not an instance of it.
    if language == Language::Python && observed.is_none() {
        let frontiers = resolution
            .projections()
            .iter()
            .filter(|projection| Some(projection.kind()) == selected)
            .map(|projection| projection.output_slot())
            .chain(answer.query_result_slot)
            .map(|slot| {
                resolution
                    .projected_frontiers()
                    .iter()
                    .find(|frontier| frontier.slot() == slot)
            })
            .collect::<Vec<_>>();
        if !frontiers.is_empty()
            && frontiers.iter().all(|frontier| {
                frontier.is_some_and(|frontier| {
                    !frontier.possible_values().is_empty()
                        && frontier
                            .possible_values()
                            .iter()
                            .all(|value| matches!(value, ResolutionSlotValue::TypeObject(_, _)))
                })
            })
        {
            target_kind = TypeLookupTargetKind::TypeReference;
        }
    }
    let shapes = resolution
        .projected_type_shapes()
        .iter()
        .map(|shape| (shape.output_slot(), shape))
        .collect::<std::collections::HashMap<_, _>>();
    let mut complete = nominal_type_complete(language, resolution.binding().completion());
    for frontier in resolution.projected_frontiers() {
        if let Some(shape) = shapes.get(&frontier.slot()) {
            complete &= shape.supported() && nominal_type_complete(language, shape.completion());
        } else {
            complete &= nominal_type_complete(language, frontier.completion());
        }
    }
    if !complete {
        diagnostics.push(TypeLookupDiagnostic {
            kind: "incomplete_native_type".into(),
            message: format!(
                "selected native type evidence is incomplete after supported substitutions: {}",
                crate::analyzer::store::resolution_operation::native_units::public_completion_details(resolution.completion(), project_identity)
            ),
        });
    }
    let slots = resolution
        .projections()
        .iter()
        .filter(|projection| Some(projection.kind()) == selected)
        .map(|projection| projection.output_slot())
        .chain(observed)
        .chain(answer.query_result_slot);
    let mut examined = false;
    let mut canonical = std::collections::BTreeMap::new();
    for slot in slots {
        let Some(frontier) = resolution
            .projected_frontiers()
            .iter()
            .find(|frontier| frontier.slot() == slot)
        else {
            complete = false;
            diagnostics.push(TypeLookupDiagnostic {
                kind: "missing_typed_frontier".into(),
                message: format!(
                    "selected native type slot {} has no frontier",
                    project_identity(slot)
                ),
            });
            continue;
        };
        examined = true;
        if let Some(shape) = shapes.get(&slot) {
            if shape.supported()
                && let Some((fqn, definitions)) =
                    render_projected_type_shape(shape, &nominal, &intrinsic, &external_owners)
            {
                canonical
                    .entry((
                        slot,
                        brokk_bifrost_core::analyzer::type_layers::TypeLayers::NONE,
                    ))
                    .or_insert(TypeLookupType {
                        fqn,
                        definitions,
                        semantic_model_id: None,
                    });
                continue;
            } else {
                complete = false;
                diagnostics.push(TypeLookupDiagnostic {
                    kind: "unsupported_substituted_type_shape".into(),
                    message: format!(
                        "selected type shape is not supported for slot {}",
                        project_identity(shape.output_slot())
                    ),
                });
            }
            // An unsupported compound shape limits substitution/rendering;
            // it does not invalidate nominal alternatives already proved by
            // the frontier. Keep those alternatives with incomplete status.
        }
        complete &= nominal_type_complete(language, frontier.completion());
        for value in frontier.possible_values() {
            let identity = value.ty().identity();
            let layers = value.ty().layers();
            let projected = if let Some(descriptor) = intrinsic
                .iter()
                .find(|descriptor| descriptor.identity() == identity)
            {
                Some((descriptor.spelling().to_owned(), Vec::new()))
            } else {
                nominal
                    .iter()
                    .find(|(candidate, _)| *candidate == identity)
                    .and_then(|(_, definition)| match definition {
                        SelectedNativeDefinition::Unit(unit) => {
                            Some((unit.fq_name().to_string(), vec![unit.clone()]))
                        }
                        SelectedNativeDefinition::Intrinsic { canonical_name, .. } => {
                            Some((canonical_name.clone(), Vec::new()))
                        }
                        SelectedNativeDefinition::ExternalOwner { owner, .. } => {
                            Some((owner.owner_fqn.to_string(), Vec::new()))
                        }
                        SelectedNativeDefinition::Lexical(_) => None,
                    })
                    .or_else(|| {
                        external_owners
                            .iter()
                            .find(|(candidate, _)| *candidate == identity)
                            .map(|(_, owner)| (owner.owner_fqn.to_string(), Vec::new()))
                    })
            };
            let Some((spelling, definitions)) = projected else {
                complete = false;
                diagnostics.push(TypeLookupDiagnostic {
                    kind: "missing_nominal_type_definition".into(),
                    message: format!(
                        "selected native type {} has no nominal source unit",
                        project_identity(identity)
                    ),
                });
                continue;
            };
            let Some(fqn) = render_spelling(&spelling, *value, &mut diagnostics) else {
                complete = false;
                continue;
            };
            canonical
                .entry((identity, layers))
                .or_insert(TypeLookupType {
                    fqn,
                    definitions,
                    semantic_model_id: None,
                });
        }
    }
    if !examined {
        complete = false;
        diagnostics.push(TypeLookupDiagnostic {
            kind: "unprojected_type_frontier".into(),
            message: "selected native reference has no examined type frontier".into(),
        });
    }
    // The reported type list of a Python answer leaves out `types.NoneType`
    // beside another type, so `Result | None` reports `Result`. The value set
    // and completion keep it; an answer naming only NoneType still reports it.
    if language == Language::Python && canonical.values().any(|ty| ty.fqn != "types.NoneType") {
        canonical.retain(|_, ty| ty.fqn != "types.NoneType");
    }
    if kinds.len() > 1 {
        diagnostics.push(TypeLookupDiagnostic {
            kind: "ambiguous_type_projection_kind".into(),
            message: format!(
                "selected native reference has projection kinds {kinds:?}; selected {selected:?}"
            ),
        });
    }
    let status = if !complete {
        TypeLookupStatus::Incomplete
    } else {
        match canonical.len() {
            0 => {
                diagnostics.push(TypeLookupDiagnostic {
                    kind: "native_no_typed_projection".into(),
                    message: "the selected native type frontier was complete and named no type"
                        .into(),
                });
                TypeLookupStatus::NoType
            }
            1 => TypeLookupStatus::Resolved,
            _ => {
                diagnostics.push(TypeLookupDiagnostic {
                    kind: "ambiguous_type".into(),
                    message: format!("selected native type identities: {:?}", {
                        let mut identities = canonical
                            .keys()
                            .map(|(identity, layers)| {
                                (project_identity(*identity), layers.indirection())
                            })
                            .collect::<Vec<_>>();
                        identities.sort_unstable();
                        identities
                    }),
                });
                TypeLookupStatus::Ambiguous
            }
        }
    };
    TypeLookupOutcome {
        status,
        reference: Some(site.clone()),
        target_kind,
        types: canonical.into_values().collect(),
        diagnostics,
    }
}

fn render_projected_type_shape(
    shape: &FactProjectedTypeShape,
    nominal: &[(
        brokk_bifrost_store_api::resolution::SemanticId,
        SelectedNativeDefinition,
    )],
    intrinsic: &[crate::analyzer::resolution::FactIntrinsicTypeDescriptor],
    external_owners: &[(
        brokk_bifrost_store_api::resolution::SemanticId,
        crate::analyzer::resolution::ExternalOwnerIdentity,
    )],
) -> Option<(String, Vec<crate::analyzer::CodeUnit>)> {
    use brokk_bifrost_store_api::resolution::SemanticId;

    let mut definitions = std::collections::BTreeMap::<String, crate::analyzer::CodeUnit>::new();
    let spelling = render_type_shape_with(shape, |node, rendered| {
        let mut resolve_identity = |identity: SemanticId| -> Option<String> {
            if let Some(descriptor) = intrinsic.iter().find(|item| item.identity() == identity) {
                return Some(descriptor.spelling().to_owned());
            }
            if let Some((_, owner)) = external_owners
                .iter()
                .find(|(candidate, _)| *candidate == identity)
            {
                return Some(owner.owner_fqn.to_string());
            }
            match nominal
                .iter()
                .find(|(candidate, _)| *candidate == identity)
                .map(|(_, definition)| definition)?
            {
                SelectedNativeDefinition::Unit(unit) => {
                    let fqn = unit.fq_name().to_string();
                    definitions
                        .entry(fqn.clone())
                        .or_insert_with(|| unit.clone());
                    Some(fqn)
                }
                SelectedNativeDefinition::Intrinsic { canonical_name, .. } => {
                    Some(canonical_name.clone())
                }
                SelectedNativeDefinition::ExternalOwner { owner, .. } => {
                    Some(owner.owner_fqn.to_string())
                }
                SelectedNativeDefinition::Lexical(_) => None,
            }
        };
        let indirection = usize::try_from(node.indirection()).ok()?;
        let spelling = match node.form() {
            FactProjectedTypeNodeForm::Alias(child) => rendered.get(child)?.clone(),
            FactProjectedTypeNodeForm::Leaf => resolve_identity(node.identity())?,
            FactProjectedTypeNodeForm::Slice(element) => {
                format!("[]{}", rendered.get(element)?)
            }
            FactProjectedTypeNodeForm::Array(element) => format!("{}[]", rendered.get(element)?),
            FactProjectedTypeNodeForm::Channel { .. } | FactProjectedTypeNodeForm::Unsupported => {
                return None;
            }
            FactProjectedTypeNodeForm::Map { key, value } => {
                format!("map[{}]{}", rendered.get(key)?, rendered.get(value)?)
            }
            FactProjectedTypeNodeForm::Applied(arguments) => {
                let base = resolve_identity(node.identity())?;
                let arguments = arguments
                    .iter()
                    .map(|argument| rendered.get(argument).cloned())
                    .collect::<Option<Vec<_>>>()?;
                format!("{base}[{}]", arguments.join(", "))
            }
        };
        let spelling = if indirection == 0 {
            spelling
        } else {
            format!("{}{spelling}", "*".repeat(indirection))
        };
        Some(spelling)
    })?;
    Some((spelling, definitions.into_values().collect()))
}

/// Render a flat selected type expression with language-owned spelling hooks.
/// The shared walk owns cycle detection and stack-safe child evaluation.
#[doc(hidden)]
pub fn render_type_shape_with(
    shape: &FactProjectedTypeShape,
    render: impl FnMut(
        &crate::analyzer::resolution::FactProjectedTypeNode,
        &std::collections::HashMap<brokk_bifrost_store_api::resolution::SemanticId, String>,
    ) -> Option<String>,
) -> Option<String> {
    brokk_bifrost_resolution_api::resolution::answer_dto::fold_projected_type_shape_with(
        shape, render,
    )
}

/// Caller-visible native type evidence for the private differential harness.
/// Available only for tests or the existing test-support feature.
#[cfg(any(test, feature = "test-support"))]
#[derive(Debug)]
pub struct NativeTypeProbe {
    pub status: &'static str,
    pub types: Vec<TypeLookupType>,
    pub diagnostics: Vec<(String, String)>,
    pub reference: Option<ResolvedReferenceSite>,
    pub target_kind: TypeLookupTargetKind,
}

/// Owned evidence for the unordered value union of an exact local binder.
/// `observed_frontier_complete` describes the selected assignment-value slot,
/// independently of the binding answer's combined completion.
#[cfg(any(test, feature = "test-support"))]
#[derive(Debug)]
pub struct NativeAssignmentValueProbe {
    pub status: &'static str,
    pub types: Vec<TypeLookupType>,
    pub diagnostics: Vec<(String, String)>,
    pub reference: Option<ResolvedReferenceSite>,
    pub observed_frontier_complete: bool,
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn adapt_assignment_value_probe(
    analyzer: &dyn crate::analyzer::IAnalyzer,
    site: &ResolvedReferenceSite,
    language: Language,
    answer: brokk_bifrost_store::analyzer::store::resolution_operation::SelectedNativeAssignmentValue,
) -> NativeAssignmentValueProbe {
    let observed_frontier_complete = answer.observed_frontier_complete;
    let support = crate::analyzer::languages::language_support_for_hook(
        language,
        "assignment_value_type_spelling",
    );
    let outcome = match support.and_then(|support| support.assignment_value_type_spelling()) {
        Some(render) => {
            adapt_type_answer_with_spelling(analyzer, site, language, answer.types, render)
        }
        None => adapt_type_answer(analyzer, site, language, answer.types),
    };
    NativeAssignmentValueProbe {
        status: outcome.status.as_str(),
        types: outcome.types,
        diagnostics: outcome
            .diagnostics
            .into_iter()
            .map(|diagnostic| (diagnostic.kind, diagnostic.message))
            .collect(),
        reference: outcome.reference,
        observed_frontier_complete,
    }
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn unavailable_assignment_value_probe(
    site: &ResolvedReferenceSite,
    kind: &str,
    message: String,
) -> NativeAssignmentValueProbe {
    NativeAssignmentValueProbe {
        status: TypeLookupStatus::Incomplete.as_str(),
        types: Vec::new(),
        diagnostics: vec![(kind.to_owned(), message)],
        reference: Some(site.clone()),
        observed_frontier_complete: false,
    }
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn map_bounded<T, U>(
    value: BoundedResolution<T>,
    map: impl FnOnce(T) -> U,
) -> BoundedResolution<U> {
    match value {
        BoundedResolution::Complete { value, work } => BoundedResolution::Complete {
            value: map(value),
            work,
        },
        BoundedResolution::Exceeded { limit, work } => BoundedResolution::Exceeded { limit, work },
        BoundedResolution::Unavailable { reason, work } => {
            BoundedResolution::Unavailable { reason, work }
        }
        BoundedResolution::Cancelled { work } => BoundedResolution::Cancelled { work },
    }
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn probe_jvm_assignment_value(
    inner: &TreeSitterAnalyzerCore,
    query: BoundedReceiverQuery<'_>,
) -> BoundedResolution<NativeAssignmentValueProbe> {
    let language = inner.adapter().language();
    resolve_native_point_bounded(
        inner,
        NativePointReference {
            #[cfg(any(test, feature = "test-support"))]
            batch: None,
            query,
            namespace: None,
            call_argument_ordinal: None,
            convention_reference: false,
        },
        |operation, path, cancellation| {
            use brokk_bifrost_store::analyzer::store::resolution_operation::JvmImportContext;
            Ok(
                match operation.jvm_import_context(language, path, cancellation)? {
                    JvmImportContext::Ready { context, .. } => NativePointContext::Ready {
                        context,
                        selected_import_model: None,
                    },
                    JvmImportContext::Unavailable => NativePointContext::Unavailable,
                    JvmImportContext::Cancelled => NativePointContext::Cancelled,
                },
            )
        },
        || {},
        |mut operation, context, locator, cancellation, _| {
            operation.resolve_native_assignment_value_bounded(
                context,
                locator,
                query.budget,
                cancellation,
            )
        },
        |answer, work, _| BoundedResolution::Complete {
            value: adapt_assignment_value_probe(query.analyzer, query.site, language, answer),
            work,
        },
        |site, kind, message, _| unavailable_assignment_value_probe(site, kind, message),
    )
}

/// Probe a local reference's persisted ObservedValue through selected readers
/// and the production typed evaluator. The location must select the reference
/// token itself, for example `current` in `current.summary()`.
#[cfg(any(test, feature = "test-support"))]
pub fn probe_native_assignment_value(
    analyzer: &dyn crate::analyzer::IAnalyzer,
    request: &brokk_bifrost_core::analyzer::usages::reference_site::SourceLocationRequest,
    source: &str,
    budget: brokk_bifrost_core::analyzer::usages::receiver_analysis::ReceiverAnalysisBudget,
    cancellation: &CancellationToken,
) -> Result<BoundedResolution<NativeAssignmentValueProbe>, String> {
    let language = crate::analyzer::common::language_for_file(&request.file);
    if cancellation.is_cancelled() {
        return Ok(BoundedResolution::Cancelled {
            work: ReceiverAnalysisWork::default(),
        });
    }
    if let Some(outcome) = ensure_probe_resolution(analyzer, language, cancellation)? {
        return Ok(outcome);
    }
    if !analyzer.indexed_source_matches(&request.file, source) {
        return Err(
            "assignment-value probe source differs from the selected analyzer source".into(),
        );
    }
    let tree = crate::analyzer::usages::get_definition::parse_tree_for_language(
        &request.file,
        language,
        source,
    )
    .ok_or_else(|| format!("assignment-value probe could not parse {:?}", request.file))?;
    let site = brokk_bifrost_core::analyzer::usages::reference_site::resolve_reference_site(
        request,
        source,
        Some(tree.root_node()),
    )?;
    let query = BoundedReceiverQuery {
        analyzer,
        file: &request.file,
        source,
        tree: Some(&tree),
        site: &site,
        budget,
        cancellation: Some(cancellation),
    };
    let answer = match crate::analyzer::languages::language_support_for_hook(
        language,
        "probe_assignment_value",
    ) {
        Some(support) => support.probe_assignment_value(query, request, cancellation)?,
        None => None,
    };
    answer.ok_or_else(|| format!("assignment-value probe does not admit {language:?}"))
}

/// Prepare the deferred per-file resolution for `language`'s family before a
/// native probe reads persisted interiors, mapping cancellation and
/// unavailability to the probe's typed outcomes.
#[cfg(any(test, feature = "test-support"))]
fn ensure_probe_resolution<T>(
    analyzer: &dyn crate::analyzer::IAnalyzer,
    language: crate::analyzer::Language,
    cancellation: &CancellationToken,
) -> Result<Option<BoundedResolution<T>>, String> {
    let languages =
        crate::analyzer::language_family::DiagnosticLanguageFamily::of_language(language)
            .map_or(&[][..], |family| family.languages());
    match analyzer
        .ensure_resolution_for_languages_for_tool(languages, cancellation, cancellation)
        .map_err(|error| error.to_string())?
    {
        crate::analyzer::ResolutionEnsureOutcome::Ready(_) => Ok(None),
        crate::analyzer::ResolutionEnsureOutcome::Cancelled => {
            Ok(Some(BoundedResolution::Cancelled {
                work: Default::default(),
            }))
        }
        crate::analyzer::ResolutionEnsureOutcome::NotPrepared { .. }
        | crate::analyzer::ResolutionEnsureOutcome::StillPreparing { .. } => {
            Ok(Some(BoundedResolution::Unavailable {
                reason: "resolution_not_prepared",
                work: Default::default(),
            }))
        }
    }
}

#[cfg(any(test, feature = "test-support"))]
fn with_native_probe<T>(
    analyzer: &dyn crate::analyzer::IAnalyzer,
    request: &brokk_bifrost_core::analyzer::usages::reference_site::SourceLocationRequest,
    source: &str,
    budget: brokk_bifrost_core::analyzer::usages::receiver_analysis::ReceiverAnalysisBudget,
    cancellation: &CancellationToken,
    resolve: impl FnOnce(
        &'static dyn crate::analyzer::languages::StructuralReceiverResolver,
        BoundedReceiverQuery<'_>,
    ) -> BoundedResolution<T>,
) -> Result<BoundedResolution<T>, String> {
    let language = crate::analyzer::common::language_for_file(&request.file);
    let support =
        crate::analyzer::languages::language_support_for_hook(language, "native_rollout_points");
    let Some(points) = support
        .and_then(|support| support.native_rollout_points())
        .or_else(|| {
            (language == crate::analyzer::Language::Go)
                .then(|| support.and_then(|support| support.structural_receiver()))
                .flatten()
        })
    else {
        return Err(format!("native rollout probe does not admit {language:?}"));
    };
    if let Some(outcome) = ensure_probe_resolution(analyzer, language, cancellation)? {
        return Ok(outcome);
    }
    let tree = crate::analyzer::usages::get_definition::parse_tree_for_language(
        &request.file,
        language,
        source,
    )
    .ok_or_else(|| format!("native rollout probe could not parse {:?}", request.file))?;
    let site = brokk_bifrost_core::analyzer::usages::reference_site::resolve_reference_site(
        request,
        source,
        Some(tree.root_node()),
    )?;
    Ok(resolve(
        points,
        BoundedReceiverQuery {
            analyzer,
            file: &request.file,
            source,
            tree: Some(&tree),
            site: &site,
            budget,
            cancellation: Some(cancellation),
        },
    ))
}

/// Probe the selected native definition reader.
#[cfg(any(test, feature = "test-support"))]
pub fn probe_native_definition(
    analyzer: &dyn crate::analyzer::IAnalyzer,
    request: &brokk_bifrost_core::analyzer::usages::reference_site::SourceLocationRequest,
    source: &str,
    budget: brokk_bifrost_core::analyzer::usages::receiver_analysis::ReceiverAnalysisBudget,
    cancellation: &CancellationToken,
) -> Result<BoundedResolution<DefinitionLookupOutcome>, String> {
    with_native_probe(
        analyzer,
        request,
        source,
        budget,
        cancellation,
        |points, query| points.resolve_definition_bounded(query),
    )
}

/// Probe the selected native definition reader with a definition trace
/// installed, and return the candidate rows it recorded.
#[cfg(any(test, feature = "test-support"))]
pub fn probe_native_definition_trace(
    analyzer: &dyn crate::analyzer::IAnalyzer,
    request: &brokk_bifrost_core::analyzer::usages::reference_site::SourceLocationRequest,
    source: &str,
    budget: brokk_bifrost_core::analyzer::usages::receiver_analysis::ReceiverAnalysisBudget,
    cancellation: &CancellationToken,
) -> Result<
    (
        BoundedResolution<DefinitionLookupOutcome>,
        Vec<TraceCandidate>,
    ),
    String,
> {
    let session = trace::TraceSession::install();
    let resolution = probe_native_definition(analyzer, request, source, budget, cancellation)?;
    Ok((resolution, session.take_request()))
}

/// Probe native type identity and completion through the same selected operation.
#[cfg(any(test, feature = "test-support"))]
pub fn probe_native_type(
    analyzer: &dyn crate::analyzer::IAnalyzer,
    request: &brokk_bifrost_core::analyzer::usages::reference_site::SourceLocationRequest,
    source: &str,
    budget: brokk_bifrost_core::analyzer::usages::receiver_analysis::ReceiverAnalysisBudget,
    cancellation: &CancellationToken,
) -> Result<BoundedResolution<NativeTypeProbe>, String> {
    let result = with_native_probe(
        analyzer,
        request,
        source,
        budget,
        cancellation,
        |points, query| points.resolve_type_bounded(query),
    )?;
    Ok(match result {
        BoundedResolution::Complete { value, work } => BoundedResolution::Complete {
            value: NativeTypeProbe {
                status: value.status.as_str(),
                types: value.types,
                diagnostics: value
                    .diagnostics
                    .into_iter()
                    .map(|reason| (reason.kind, reason.message))
                    .collect(),
                reference: value.reference,
                target_kind: value.target_kind,
            },
            work,
        },
        BoundedResolution::Unavailable { reason, work } => {
            BoundedResolution::Unavailable { reason, work }
        }
        BoundedResolution::Cancelled { work } => BoundedResolution::Cancelled { work },
        BoundedResolution::Exceeded { limit, work } => BoundedResolution::Exceeded { limit, work },
    })
}

/// Render a named native reason at the product projection boundary. Typed
/// language authority contexts stay intact until this final rendering step.
#[doc(hidden)]
pub fn project_named_definition_reason(
    kind: &str,
    reason: impl std::fmt::Display,
) -> DefinitionLookupDiagnostic {
    DefinitionLookupDiagnostic {
        claim: None,
        kind: kind.into(),
        message: reason.to_string(),
    }
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn open_native_point_operation_for_test<'a>(
    inner: &'a TreeSitterAnalyzerCore,
    cancellation: &CancellationToken,
) -> brokk_bifrost_store_api::error::Result<
    brokk_bifrost_store::analyzer::store::resolution_operation::SelectedResolutionOperationOpenOutcome<'a, 'a>,
>{
    open_native_point_operation_with_input_for_test(inner, cancellation, |input| input)
}
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn open_native_point_operation_with_services_for_test<'a>(
    inner: &'a TreeSitterAnalyzerCore,
    services: &'a dyn crate::analyzer::store::resolution_operation::SelectedAnalyzerServices,
    cancellation: &CancellationToken,
) -> brokk_bifrost_store_api::error::Result<
    brokk_bifrost_store::analyzer::store::resolution_operation::SelectedResolutionOperationOpenOutcome<'a, 'a>,
>{
    open_native_point_operation_with_input_for_test(inner, cancellation, |input| {
        input.with_analyzer(services)
    })
}
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn open_native_point_operation_with_input_for_test<'a>(
    inner: &'a TreeSitterAnalyzerCore,
    cancellation: &CancellationToken,
    prepare_input: impl for<'selection> FnOnce(
        SelectedResolutionOperationInput<'a, 'selection>,
    ) -> SelectedResolutionOperationInput<'a, 'selection>,
) -> brokk_bifrost_store_api::error::Result<
    brokk_bifrost_store::analyzer::store::resolution_operation::SelectedResolutionOperationOpenOutcome<'a, 'a>,
>{
    #[cfg(any(test, feature = "test-support"))]
    NATIVE_POINT_OPERATION_OPEN_COUNT.with(|count| count.set(count.get().saturating_add(1)));
    let language = inner.adapter().language();
    let (snapshots, languages) = native_point_operation_inputs(inner)?;
    if !languages
        .iter()
        .any(|selected| selected.semantic_language() == language)
    {
        return Ok(brokk_bifrost_store::analyzer::store::resolution_operation::SelectedResolutionOperationOpenOutcome::Unavailable(
            brokk_bifrost_store_api::selection::SelectedResolutionUnavailable::MissingWorkspaceSnapshot {
                storage_language: language.config_label().to_owned(),
            },
        ));
    }
    let (masks, content_mounts) = match inner
        .selected_resolution_overlay_inputs(snapshots.as_ref(), cancellation)?
    {
        SelectedResolutionOverlayInputsOutcome::Ready {
            masks,
            content_mounts,
        } => (masks, content_mounts),
        SelectedResolutionOverlayInputsOutcome::Unavailable(reason) => {
            return Ok(brokk_bifrost_store::analyzer::store::resolution_operation::SelectedResolutionOperationOpenOutcome::Unavailable(reason));
        }
        SelectedResolutionOverlayInputsOutcome::Stale(reason) => {
            return Ok(brokk_bifrost_store::analyzer::store::resolution_operation::SelectedResolutionOperationOpenOutcome::Stale(reason));
        }
        SelectedResolutionOverlayInputsOutcome::Cancelled => {
            return Ok(brokk_bifrost_store::analyzer::store::resolution_operation::SelectedResolutionOperationOpenOutcome::Cancelled);
        }
    };
    let input = with_request_hierarchy_crosswalks(
        inner,
        SelectedResolutionOperationInput::new(
            inner.project(),
            inner.workspace_id(),
            snapshots.as_ref(),
            &languages,
            &masks,
        )
        .with_content_mounts(content_mounts),
    );
    let input = with_selected_binary_operation_provider(input, &languages);
    crate::analyzer::store::concrete_store_for_test(inner.analyzer_store().as_ref())
        .open_selected_resolution_operation(prepare_input(input), cancellation)
}

#[cfg(test)]
mod assignment_value_tests {
    use super::*;

    // Counter sites are process-global. Run exact delta assertions in a child
    // process, as the SQL profiling counter tests do, so other tests cannot
    // increment the same site concurrently.
    fn isolated_counter_test(name: &str) -> bool {
        const CHILD: &str = "BIFROST_18694_COUNTER_CHILD";
        if std::env::var_os(CHILD).is_some() {
            return true;
        }
        let module = module_path!().split_once("::").unwrap().1;
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", &format!("{module}::{name}")])
            .env(CHILD, "1")
            .env("BIFROST_COUNTERS", "1")
            .env("BIFROST_SQL_PROFILE", "18694-counter-test")
            .output()
            .unwrap();
        assert!(output.status.success(), "counter child failed: {output:?}");
        assert!(
            String::from_utf8_lossy(&output.stdout).contains("1 passed"),
            "counter child must execute its exact test: {output:?}"
        );
        false
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#18694: native selected binding budget stops were dropped before dispatch"
    )]
    fn selected_native_binding_stops_refuse_reuse() {
        use crate::analyzer::capture_query_reads;
        use brokk_bifrost_core::analyzer::resolution_facts::{
            ResolutionSiteId, ResolutionSiteKind,
        };
        use brokk_bifrost_resolution_api::resolution::{
            FactReferenceSiteMetadata, QueryObligations,
        };
        let analyzer = crate::analyzer::multi_analyzer::MultiAnalyzer::default();
        let site = crate::analyzer::usages::reference_site::ResolvedReferenceSite {
            path: "x.py".into(),
            text: "f".into(),
            range: crate::analyzer::Range {
                start_byte: 0,
                end_byte: 1,
                start_line: 0,
                end_line: 0,
            },
            focus_start_byte: 0,
            focus_end_byte: 1,
        };
        let semantic = SemanticId::for_test("binding stop");
        for (reason, expected) in [
            (
                ResolutionIncompleteReason::ReceiverBudgetExhausted(semantic),
                true,
            ),
            (
                ResolutionIncompleteReason::TimeBudgetExceeded(semantic),
                true,
            ),
            (
                ResolutionIncompleteReason::CyclicPrefixDependency(semantic),
                true,
            ),
            (
                ResolutionIncompleteReason::UnsupportedSemantic(semantic),
                false,
            ),
        ] {
            for projectable in [true, false] {
                let metadata = FactReferenceSiteMetadata::new(
                    ResolutionSiteId::new(1),
                    ResolutionNamespace::Value,
                    ResolutionSiteKind::ValueReference,
                    0,
                    1,
                    true,
                    None,
                    None,
                );
                let answer = FactResolutionAnswer::from_selected_summary_binding(
                    metadata,
                    Vec::new(),
                    ResolutionCompletion::incomplete([reason]),
                );
                let selected = SelectedNativeReferenceUnits {
                    java_qualified_super_proven: false,
                    java_inherited_external_member: None,
                    query_obligations: QueryObligations::empty(),
                    answer,
                    argument_binding: None,
                    argument_reason_digests: Vec::new(),
                    call_binding_reason_digests: Vec::new(),
                    constructor_hierarchy_reason_digests: Vec::new(),
                    static_type_qualifier_reason_digests: Vec::new(),
                    obscuring_name_reason_digests: Vec::new(),
                    definitions: if projectable {
                        SelectedNativeDefinitions::Ready(Vec::new())
                    } else {
                        SelectedNativeDefinitions::Unavailable
                    },
                    external_members: Vec::new(),
                    model_member_selection: None,
                    direct_target: None,
                    named_argument: None,
                    predeclared_symbol: None,
                    callable_applicability_candidates: Vec::new(),
                    member_contexts: Vec::new(),
                    trace_provenance: Default::default(),
                    declared_visibilities: Vec::new(),
                    absent_member_owners: Vec::new(),
                    named_reasons: Vec::new(),
                    diagnostic_identities: Vec::new(),
                    explicit_import_boundary: None,
                };
                let execution =
                    std::sync::Arc::new(crate::analyzer::EvaluationExecution::default());
                let _execution = execution.install();
                let (outcome, reads) = capture_query_reads(&analyzer, || {
                    adapt_definition_answer(&analyzer, &site, Language::Python, selected)
                });
                assert_eq!(!execution.verdict().is_content(), expected, "{outcome:?}");
                assert_eq!(
                    outcome.status,
                    if projectable {
                        DefinitionLookupStatus::Incomplete
                    } else {
                        DefinitionLookupStatus::Unavailable
                    }
                );
                assert_eq!(reads.publishable_keys().is_none(), expected, "{reads:?}");
            }
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21805: open named-argument selection lost its declared label"
    )]
    fn incomplete_named_argument_declares_reason() {
        use brokk_bifrost_core::analyzer::resolution_facts::{
            ResolutionSiteId, ResolutionSiteKind,
        };
        use brokk_bifrost_resolution_api::resolution::{
            FactReferenceSiteMetadata, QueryObligations,
        };
        let analyzer = crate::analyzer::multi_analyzer::MultiAnalyzer::default();
        let site = crate::analyzer::usages::reference_site::ResolvedReferenceSite {
            path: "x.py".into(),
            text: "missing".into(),
            range: crate::analyzer::Range {
                start_byte: 0,
                end_byte: 7,
                start_line: 1,
                end_line: 1,
            },
            focus_start_byte: 0,
            focus_end_byte: 7,
        };
        for language in [Language::Python, Language::Kotlin, Language::Go] {
            let metadata = FactReferenceSiteMetadata::new(
                ResolutionSiteId::new(1),
                ResolutionNamespace::Value,
                ResolutionSiteKind::ValueReference,
                0,
                1,
                true,
                None,
                None,
            );
            let answer = FactResolutionAnswer::from_selected_summary_binding(
                metadata,
                Vec::new(),
                ResolutionCompletion::Complete,
            );
            let selected = SelectedNativeReferenceUnits {
                java_qualified_super_proven: false,
                java_inherited_external_member: None,
                query_obligations: QueryObligations::empty(),
                answer,
                argument_binding: None,
                argument_reason_digests: Vec::new(),
                call_binding_reason_digests: Vec::new(),
                constructor_hierarchy_reason_digests: Vec::new(),
                static_type_qualifier_reason_digests: Vec::new(),
                obscuring_name_reason_digests: Vec::new(),
                definitions: SelectedNativeDefinitions::Ready(Vec::new()),
                external_members: Vec::new(),
                model_member_selection: None,
                direct_target: None,
                named_argument: Some(SelectedNativeNamedArgument::Incomplete(
                    "unknown parameter".into(),
                )),
                predeclared_symbol: None,
                callable_applicability_candidates: Vec::new(),
                member_contexts: Vec::new(),
                trace_provenance: Default::default(),
                declared_visibilities: Vec::new(),
                absent_member_owners: Vec::new(),
                named_reasons: Vec::new(),
                diagnostic_identities: Vec::new(),
                explicit_import_boundary: None,
            };
            let outcome = adapt_definition_answer(&analyzer, &site, language, selected);
            assert_eq!(outcome.status, DefinitionLookupStatus::Incomplete);
            assert_eq!(
                outcome.selection_reason,
                (language != Language::Go).then_some("named_argument_resolution_incomplete")
            );
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#18694: selected native type projection discarded a binding stop"
    )]
    fn selected_native_type_binding_stops_refuse_reuse() {
        use crate::analyzer::{EvaluationExecution, capture_query_reads};
        use brokk_bifrost_core::analyzer::resolution_facts::{
            ResolutionSiteId, ResolutionSiteKind,
        };
        use brokk_bifrost_resolution_api::resolution::FactReferenceSiteMetadata;
        let analyzer = crate::analyzer::multi_analyzer::MultiAnalyzer::default();
        let site = crate::analyzer::usages::reference_site::ResolvedReferenceSite {
            path: "x.py".into(),
            text: "f".into(),
            range: crate::analyzer::Range {
                start_byte: 0,
                end_byte: 1,
                start_line: 0,
                end_line: 0,
            },
            focus_start_byte: 0,
            focus_end_byte: 1,
        };
        let semantic = SemanticId::for_test("type binding stop");
        for (reason, stopped) in [
            (
                ResolutionIncompleteReason::ReceiverBudgetExhausted(semantic),
                true,
            ),
            (
                ResolutionIncompleteReason::UnsupportedSemantic(semantic),
                false,
            ),
        ] {
            let metadata = FactReferenceSiteMetadata::new(
                ResolutionSiteId::new(1),
                ResolutionNamespace::Value,
                ResolutionSiteKind::ValueReference,
                0,
                1,
                true,
                None,
                None,
            );
            let selected = SelectedNativeReferenceTypes {
                diagnostic_identities: Vec::new(),
                named_reasons: Vec::new(),
                answer: FactResolutionAnswer::from_selected_summary_binding(
                    metadata,
                    Vec::new(),
                    ResolutionCompletion::incomplete([reason]),
                ),
                value_types: SelectedNativeTypes::Unavailable,
                query_result_slot: None,
                direct_target: None,
            };
            let execution = std::sync::Arc::new(EvaluationExecution::default());
            let _execution = execution.install();
            let (outcome, receipt) = capture_query_reads(&analyzer, || {
                adapt_type_answer(&analyzer, &site, Language::Python, selected)
            });
            assert_eq!(
                outcome.status,
                TypeLookupStatus::Unavailable,
                "projection gap must be exercised"
            );
            assert_eq!(!execution.verdict().is_content(), stopped);
            assert_eq!(receipt.publishable_keys().is_none(), stopped);
        }
    }

    #[test]
    fn selected_binding_join_accepts_only_typed_execution_evidence() {
        use crate::analyzer::capture_query_reads;
        use crate::analyzer::read_ledger::DerivationExecutionCause;
        use crate::analyzer::usages::get_definition::DefinitionLookupReason;
        let analyzer = crate::analyzer::multi_analyzer::MultiAnalyzer::default();
        let semantic = SemanticId::for_test("selected binding");
        for (reasons, stopped) in [
            (
                vec![DefinitionLookupReason::Execution(
                    DerivationExecutionCause::Budget,
                )],
                true,
            ),
            (
                vec![DefinitionLookupReason::QueryRead {
                    semantic,
                    cause: crate::analyzer::i_analyzer::QueryReadIncomplete::Cancelled,
                }],
                true,
            ),
            (
                vec![DefinitionLookupReason::MacroFragmentNoNamespace],
                false,
            ),
        ] {
            let (_, receipt) = capture_query_reads(&analyzer, || {
                join_selected_binding_stop(&analyzer, &ResolutionCompletion::Complete, &reasons);
            });
            assert_eq!(receipt.publishable_keys().is_none(), stopped);
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#18694: cyclic binding stops were treated as reusable content"
    )]
    fn cyclic_prefix_binding_stops_refuse_reuse() {
        use crate::analyzer::{EvaluationExecution, capture_query_reads};
        let analyzer = crate::analyzer::multi_analyzer::MultiAnalyzer::default();
        let semantic = SemanticId::for_test("cycle");
        let execution = std::sync::Arc::new(EvaluationExecution::default());
        let _execution = execution.install();
        let (_, receipt) = capture_query_reads(&analyzer, || {
            join_selected_binding_stop(
                &analyzer,
                &ResolutionCompletion::incomplete([
                    ResolutionIncompleteReason::CyclicPrefixDependency(semantic),
                ]),
                &[],
            );
        });
        assert!(!execution.verdict().is_content());
        assert!(receipt.publishable_keys().is_none());
    }

    #[test]
    fn selected_binding_join_counter_counts_only_joined_stops() {
        if !isolated_counter_test("selected_binding_join_counter_counts_only_joined_stops") {
            return;
        }
        let analyzer = crate::analyzer::multi_analyzer::MultiAnalyzer::default();
        let name = "selected_binding_stop.joined";
        let before = brokk_bifrost_core::profiling::counters_snapshot()
            .expect("child enables counters")
            .get(name)
            .copied()
            .unwrap_or(0);
        let semantic = SemanticId::for_test("counter");
        for reason in [
            ResolutionIncompleteReason::UnsupportedSemantic(semantic),
            ResolutionIncompleteReason::CyclicPrefixDependency(semantic),
            ResolutionIncompleteReason::ReceiverBudgetExhausted(semantic),
        ] {
            join_selected_binding_stop(&analyzer, &ResolutionCompletion::incomplete([reason]), &[]);
        }
        let after = brokk_bifrost_core::profiling::counters_snapshot().unwrap();
        assert_eq!(after.get(name).copied(), Some(before + 2));
    }

    #[test]
    fn native_open_failure_vocabulary() {
        use brokk_bifrost_store_api::error::StoreError;
        use brokk_bifrost_store_api::selection::{
            SelectedResolutionStale, SelectedResolutionUnavailable,
        };

        let cases: [(NativePointOpen<()>, Option<&str>); 5] = [
            (
                NativePointOpen::unavailable(&SelectedResolutionUnavailable::NestedRustOperation),
                Some("native_unavailable"),
            ),
            (
                NativePointOpen::stale(&SelectedResolutionStale::MountInventoryChanged),
                Some("native_stale"),
            ),
            (
                NativePointOpen::store_error(&StoreError::stale_resolution("stale")),
                Some("native_stale"),
            ),
            (
                NativePointOpen::store_error(&StoreError::new("error")),
                Some("native_store_error"),
            ),
            (
                native_operation_outcome(SelectedResolutionOperationOutcome::Cancelled(
                    ResolutionCompletion::Complete,
                )),
                None,
            ),
        ];
        for (outcome, expected) in cases {
            match (outcome, expected) {
                (NativePointOpen::Unavailable { kind, .. }, Some(expected)) => {
                    assert_eq!(kind, expected)
                }
                (NativePointOpen::Cancelled, None) => {}
                _ => panic!("unexpected native point outcome"),
            }
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#9783: model-declared owner lost the Java external-boundary claim"
    )]
    fn model_declared_owner_keeps_external_boundary_claim() {
        let owner = crate::analyzer::resolution::ExternalOwnerIdentity {
            provider_id: std::sync::Arc::from("pack"),
            owner_fqn: std::sync::Arc::from("java.nio.file.Path"),
        };
        let diagnostic = model_declared_owner_diagnostic(&owner, std::slice::from_ref(&owner));
        assert_eq!(
            diagnostic.kind,
            "model_declared_external_declaration_no_source"
        );
        assert_eq!(
            diagnostic.claim,
            Some(
                crate::analyzer::usages::get_definition::UnindexedClaim::external_boundary(
                    "java.nio.file.Path",
                    crate::analyzer::usages::get_definition::ClaimSubjectRole::Type,
                )
            )
        );
    }
}
