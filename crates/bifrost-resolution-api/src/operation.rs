//! The core read facade of one selected resolution operation.
//!
//! The store owns the connection-bound operation behind
//! [`SelectedOperation`]. The trait carries exactly the questions the engine
//! and the language analyses ask of it, so a consumer holds
//! `&dyn SelectedOperation<'input>` and never names a connection, a memo or
//! the concrete `ReadySelectedResolution`.
//!
//! An operation is request and thread local (it holds `Rc` and `RefCell`
//! state), so none of these traits require `Send` or `Sync`. `'input` is the
//! lifetime of the borrowed request input (project, analyzer services and
//! models) that the operation's installed services may hold. A store outlives
//! its operations' input, so an owned operation is a
//! `Box<dyn SelectedOperation<'input> + 'input>`.
//!
//! Language-specific questions live in language capability traits that extend
//! this one; none is declared here.
//!
//! Object-safety rewrites of the concrete inherent API:
//!
//! * `finish_native<T>` is [`SelectedOperation::finish_native_status`] plus
//!   [`SelectedOperationExt::finish_native`].
//! * Consuming `self` methods take `self: Box<Self>`.
//! * `declaration_at_range_bounded<P>` is
//!   [`SelectedOperation::declaration_at_range_bounded_callback`] plus its
//!   [`SelectedOperationExt`] wrapper. The two names differ on purpose: a
//!   method of `dyn SelectedOperation` shadows an extension method of the same
//!   name, so a shared name would hide the generic wrapper from every trait
//!   object.

#[doc(hidden)]
pub enum ContextRegistrationOutcome {
    Ready,
    Cancelled,
}
pub mod cache;
pub mod crosswalk;
pub mod go;
pub mod open;
pub mod point_read;
pub mod publication;
pub mod selected_read;
pub mod selection;
pub mod services;
pub use go::{GoSelectedOperation, GoSelectedOperationExt};
pub mod native;
pub mod python;
pub use python::{PythonSelectedOperation, PythonSelectedOperationExt};
pub mod jvm;
pub use jvm::{JvmSelectedOperation, JvmSelectedOperationExt};
pub mod rust;
pub use rust::{RustSelectedOperation, RustSelectedOperationExt};
pub mod stage;

use self::native::{
    LocatedSemantic, NativeReferenceTypesOutcome, NativeReferenceUnitsOutcome,
    SelectedDiagnosticIdentity, SelectedNativeDefinitions,
};
use crate::graph_stage::GraphStageReadScope;
use crate::inventory::SelectedMountInventory;
use crate::resolution::{
    BatchResolutionFragmentSource, BindingFragmentId, JvmSelectedRootPresence,
    NormalizedDirectParents, ResolutionCompletion, SelectedContextIdentities,
    SelectedFactOperationBlueprintConstruction, SelectedResolutionContextInputs,
    SelectedResolutionContextSet, SelectedResolutionContextValidationOutcome,
    SelectedResolutionMountOrdinal, SelectedSemanticLocator, SelectedTypedFactSource, SemanticId,
};
use brokk_bifrost_core::CancellationToken;
use brokk_bifrost_core::analyzer::usages::receiver_analysis::ReceiverAnalysisBudget;
use brokk_bifrost_core::analyzer::usages::resolution_session::{
    BoundedResolution, ResolutionSession,
};
use brokk_bifrost_core::analyzer::{CodeUnit, Language};
use brokk_bifrost_semantic::analyzer::semantic::read_ledger::{
    SelectedReceiverProofAnswer, SelectedReceiverProofQuestion,
};
use brokk_bifrost_store_api::Oid;
use brokk_bifrost_store_api::error::Result;
use brokk_bifrost_store_api::selection::SelectedResolutionOperationOutcome;
use std::rc::Rc;

/// Operation-local work used to validate and compile selected context.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[doc(hidden)]
pub struct SelectedResolutionContextMetrics;

impl SelectedResolutionContextMetrics {
    pub fn assert_fresh(&self) {
        assert_eq!(
            self, &Self,
            "selected resolution context metrics must be fresh and default-valued"
        );
    }
}

/// One requested mount of a selected operation.
#[derive(Clone, Debug, PartialEq, Eq)]
#[doc(hidden)]
pub struct SelectedResolutionOperationMount {
    #[doc(hidden)]
    pub ordinal: SelectedResolutionMountOrdinal,
    #[doc(hidden)]
    pub storage_language: String,
    #[doc(hidden)]
    pub persisted_relative_path: String,
    #[doc(hidden)]
    pub semantic_language: Language,
    #[doc(hidden)]
    pub fragment: BindingFragmentId,
}

impl SelectedResolutionOperationMount {
    #[doc(hidden)]
    pub const fn ordinal(&self) -> SelectedResolutionMountOrdinal {
        self.ordinal
    }

    #[doc(hidden)]
    pub fn storage_language(&self) -> &str {
        &self.storage_language
    }

    #[doc(hidden)]
    pub fn persisted_relative_path(&self) -> &str {
        &self.persisted_relative_path
    }

    #[doc(hidden)]
    pub const fn semantic_language(&self) -> Language {
        self.semantic_language
    }

    #[doc(hidden)]
    pub const fn fragment(&self) -> BindingFragmentId {
        self.fragment
    }
}

/// Requested operation metadata, answered without exposing the mount table's
/// connection, selected-read cache or analyzer services.
///
/// Point reads never enumerate the table; only [`SelectedMountLookup::mounts`]
/// does, and only an explicit query-owned enumeration calls it.
#[doc(hidden)]
pub trait SelectedMountLookup {
    fn mount_count(&self) -> usize;

    fn mounts(&self) -> Result<Vec<SelectedResolutionOperationMount>>;

    fn mount_by_ordinal(
        &self,
        ordinal: SelectedResolutionMountOrdinal,
    ) -> Result<SelectedResolutionOperationMount>;

    fn mount_for_fragment(
        &self,
        fragment: BindingFragmentId,
    ) -> Result<Option<SelectedResolutionOperationMount>>;

    /// The selected blob ID for one path in this inventory.
    fn blob_for_path(
        &self,
        storage_language: &str,
        persisted_relative_path: &str,
    ) -> Result<Option<i64>>;

    /// Content identity for one file in this operation's selected inventory.
    fn blob_oid_for_path(
        &self,
        storage_language: &str,
        persisted_relative_path: &str,
    ) -> Result<Option<Oid>>;

    /// Whether the path is selected for the language: presence only, with no
    /// mount record to consume.
    fn path_selected(&self, storage_language: &str, persisted_relative_path: &str) -> Result<bool>;

    fn mount_for_path(
        &self,
        storage_language: &str,
        persisted_relative_path: &str,
    ) -> Result<Option<SelectedResolutionOperationMount>>;
}

/// Root-presence decisions consumed by one selected JVM operation.
#[doc(hidden)]
pub type ConsumedJvmRootPresence = Vec<(String, JvmSelectedRootPresence)>;

/// The finite JVM root decisions an operation has consumed so far.
#[doc(hidden)]
pub trait RootPresenceReads {
    fn consumed(&self) -> ConsumedJvmRootPresence;
}

/// A query-scoped view of the selected operation's finite JVM root decisions.
#[derive(Clone)]
#[doc(hidden)]
pub struct JvmRootPresenceReadHandle {
    reads: Rc<dyn RootPresenceReads>,
}

impl JvmRootPresenceReadHandle {
    pub fn new(reads: Rc<dyn RootPresenceReads>) -> Self {
        Self { reads }
    }

    pub fn consumed(&self) -> ConsumedJvmRootPresence {
        self.reads.consumed()
    }
}

/// A scope an operation opened and closes by dropping.
///
/// The value carries no methods: what matters is its lifetime. Holders keep it
/// for the span the scope was opened for and drop it, in reverse order of
/// opening, before the operation they borrowed it from.
#[doc(hidden)]
pub trait OperationScope {}

/// The reader of a declaration lookup: it sees the operation, the declarations
/// found and the lookup's cancellation and session, and runs before the lookup
/// ends.
#[doc(hidden)]
pub type DeclarationProjection<'a, 'input> = dyn FnMut(
        &dyn SelectedOperation<'input>,
        &[SemanticId],
        &CancellationToken,
        &ResolutionSession,
    ) -> Result<()>
    + 'a;

/// What one selected operation answers, without naming its store.
#[doc(hidden)]
pub trait SelectedOperation<'input> {
    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    fn install_point_read_memos_for_test(&mut self, _memos: Rc<dyn std::any::Any>) {
        unimplemented!()
    }
    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    fn resolve_native_assignment_value_bounded(
        &mut self,
        _context: SelectedResolutionContextSet,
        _locator: &SelectedSemanticLocator,
        _budget: ReceiverAnalysisBudget,
        _cancellation: &CancellationToken,
    ) -> Result<BoundedResolution<native::NativeAssignmentValueOutcome>> {
        unimplemented!()
    }
    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    fn read_selected_receiver_proofs_after_transfer_batch_for_test(
        &self,
        _questions: &[SelectedReceiverProofQuestion],
        _cancellation: &CancellationToken,
    ) -> Result<Vec<Option<SelectedReceiverProofAnswer>>> {
        unimplemented!()
    }
    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    fn register_context(
        &self,
        _blueprint: &dyn crate::resolution::snapshot_api::SelectedFactResolutionBlueprintApi,
        _cancellation: &CancellationToken,
    ) -> Result<ContextRegistrationOutcome> {
        unimplemented!()
    }
    /// The mount inventory this operation reads through.
    fn inventory(&self) -> &dyn SelectedMountInventory;

    /// A shared handle to the mount inventory, for a holder that must keep the
    /// inventory alive while it lends the operation's selection (a read
    /// frame). It owns no borrow of the operation.
    fn inventory_handle(&self) -> Rc<dyn SelectedMountInventory + 'input>;

    /// The identities this request's contexts and reasons were interned under.
    fn context_identities(&self) -> &SelectedContextIdentities;

    /// This operation's mount table, with the readers every mount question
    /// goes through.
    fn mount_table(&self) -> &dyn SelectedMountLookup;

    /// The context set that carries none of this operation's own relations.
    fn empty_contexts(
        &self,
        reverse_inventory_completion: &ResolutionCompletion,
    ) -> Result<SelectedResolutionContextSet>;

    fn prepare_context(
        &self,
        context: SelectedResolutionContextSet,
        cancellation: &CancellationToken,
        metrics: &SelectedResolutionContextMetrics,
    ) -> Result<SelectedResolutionContextValidationOutcome>;

    fn collect_blueprint(
        &self,
        context: SelectedResolutionContextInputs,
        cancellation: &CancellationToken,
    ) -> Result<SelectedFactOperationBlueprintConstruction>;

    fn lexical_source(&self) -> Box<dyn BatchResolutionFragmentSource + '_>;

    fn typed_source(&self) -> Box<dyn SelectedTypedFactSource + '_>;

    /// Immediate parents under a language's selected-root capability.
    /// Unavailable selection or installation is explicit, never an empty
    /// answer.
    fn selected_normalized_direct_parents(
        &self,
        target: &CodeUnit,
        cancellation: &CancellationToken,
        session: &ResolutionSession,
    ) -> Result<BoundedResolution<SelectedResolutionOperationOutcome<NormalizedDirectParents>>>;

    /// Revalidate the selection and authorize the caller's value as this
    /// operation's result; see [`SelectedOperationExt::finish_native`].
    ///
    /// A root-less Rust graph build stages one crate at a time and combines
    /// their summaries, so the revalidation that used to end a single staging
    /// call belongs to the caller that owns the whole result.
    fn finish_native_status(
        &mut self,
        completion: &ResolutionCompletion,
        cancellation: &CancellationToken,
    ) -> Result<SelectedResolutionOperationOutcome<()>>;

    /// Replay the exact selected source question without invoking resolution.
    fn read_selected_receiver_proof(
        &self,
        question: &SelectedReceiverProofQuestion,
        cancellation: &CancellationToken,
    ) -> Result<Option<SelectedReceiverProofAnswer>>;

    /// Project diagnostic operands through this operation's selected
    /// identities.
    fn diagnostic_definitions(
        &self,
        definitions: &[SemanticId],
        cancellation: &CancellationToken,
    ) -> Result<Option<Vec<SelectedDiagnosticIdentity>>>;

    /// Locate a source unit through the selected definition crosswalk.
    fn selected_hierarchy_definition(
        &self,
        target: &CodeUnit,
        cancellation: &CancellationToken,
        session: &ResolutionSession,
    ) -> Result<LocatedSemantic>;

    /// Map only the identities returned by the current hierarchy request.
    fn selected_hierarchy_definition_units(
        &self,
        definitions: &[SemanticId],
        cancellation: &CancellationToken,
        session: &ResolutionSession,
    ) -> Result<SelectedNativeDefinitions>;

    fn resolve_native_type_site_bounded(
        self: Box<Self>,
        context: SelectedResolutionContextSet,
        locator: &SelectedSemanticLocator,
        budget: ReceiverAnalysisBudget,
        cancellation: &CancellationToken,
        context_metrics: &mut SelectedResolutionContextMetrics,
    ) -> Result<BoundedResolution<NativeReferenceTypesOutcome>>;

    fn resolve_native_reference_units_bounded_with_import_gap(
        self: Box<Self>,
        context: SelectedResolutionContextSet,
        locator: &SelectedSemanticLocator,
        budget: ReceiverAnalysisBudget,
        cancellation: &CancellationToken,
        context_metrics: &mut SelectedResolutionContextMetrics,
        selected_import_gap: Option<(SemanticId, SemanticId)>,
    ) -> Result<BoundedResolution<NativeReferenceUnitsOutcome>>;

    /// Read the declarations at one declaration range and let `project` read
    /// them while the lookup's session is open. `project` runs at most once and
    /// never after cancellation. Returns `None` when the range is not a
    /// declaration route; see [`SelectedOperationExt::declaration_at_range_bounded`].
    fn declaration_at_range_bounded_callback(
        &mut self,
        locator: &SelectedSemanticLocator,
        budget: ReceiverAnalysisBudget,
        cancellation: &CancellationToken,
        project: &mut DeclarationProjection<'_, 'input>,
    ) -> Result<Option<BoundedResolution<SelectedResolutionOperationOutcome<()>>>>;

    fn root_presence_read_handle(&self) -> JvmRootPresenceReadHandle;

    /// Root presence decisions actually consumed by this selected operation.
    fn consumed_root_presence(&self) -> ConsumedJvmRootPresence;

    /// Open the file-context peer-plan memo scope. The previous plans return
    /// when the scope drops.
    fn file_context_peer_memo_scope(&self) -> Box<dyn OperationScope + '_>;

    /// Install the read memos and transaction one graph stage shares across
    /// its units; see [`crate::graph_stage::GraphStageGuard`].
    fn begin_graph_stage(&self) -> Result<Box<dyn GraphStageReadScope + '_>>;
}

/// The generic wrappers the object-safe [`SelectedOperation`] cannot declare.
#[doc(hidden)]
pub trait SelectedOperationExt<'input>: SelectedOperation<'input> {
    /// Revalidate the selection and authorize `value` as this operation's
    /// result. Every non-native outcome is returned unchanged.
    fn finish_native<T>(
        &mut self,
        value: T,
        completion: &ResolutionCompletion,
        cancellation: &CancellationToken,
    ) -> Result<SelectedResolutionOperationOutcome<T>> {
        Ok(match self.finish_native_status(completion, cancellation)? {
            SelectedResolutionOperationOutcome::Native(()) => {
                SelectedResolutionOperationOutcome::Native(value)
            }
            SelectedResolutionOperationOutcome::Cancelled(completion) => {
                SelectedResolutionOperationOutcome::Cancelled(completion)
            }
            SelectedResolutionOperationOutcome::Stale(reason) => {
                SelectedResolutionOperationOutcome::Stale(reason)
            }
            SelectedResolutionOperationOutcome::Unavailable(reason) => {
                SelectedResolutionOperationOutcome::Unavailable(reason)
            }
        })
    }

    /// Look up the declarations at one declaration range and project them.
    ///
    /// The language supplies the projection of the found declarations and the
    /// value to return when the lookup was cancelled. `project` runs at most
    /// once, and only while the lookup is neither cancelled nor stopped.
    fn declaration_at_range_bounded<P>(
        &mut self,
        locator: &SelectedSemanticLocator,
        budget: ReceiverAnalysisBudget,
        cancellation: &CancellationToken,
        project: impl FnOnce(
            &dyn SelectedOperation<'input>,
            &[SemanticId],
            &CancellationToken,
            &ResolutionSession,
        ) -> Result<P>,
        cancelled: P,
    ) -> Result<Option<BoundedResolution<SelectedResolutionOperationOutcome<P>>>> {
        let mut project = Some(project);
        let mut projection = None;
        let outcome = self.declaration_at_range_bounded_callback(
            locator,
            budget,
            cancellation,
            &mut |operation, definitions, cancellation, session| {
                let project = project
                    .take()
                    .expect("a declaration projection runs at most once");
                projection = Some(project(operation, definitions, cancellation, session)?);
                Ok(())
            },
        )?;
        // A lookup that never ran the projection stopped first; it answers
        // with the caller's cancelled value, as the unwrapped route did.
        let mut cancelled = Some(cancelled);
        Ok(outcome.map(|bounded| {
            bounded.map(|outcome| match outcome {
                SelectedResolutionOperationOutcome::Native(()) => {
                    SelectedResolutionOperationOutcome::Native(projection.take().unwrap_or_else(
                        || cancelled.take().expect("the cancelled value is used once"),
                    ))
                }
                SelectedResolutionOperationOutcome::Cancelled(completion) => {
                    SelectedResolutionOperationOutcome::Cancelled(completion)
                }
                SelectedResolutionOperationOutcome::Stale(reason) => {
                    SelectedResolutionOperationOutcome::Stale(reason)
                }
                SelectedResolutionOperationOutcome::Unavailable(reason) => {
                    SelectedResolutionOperationOutcome::Unavailable(reason)
                }
            })
        }))
    }
}

impl<'input, T: SelectedOperation<'input> + ?Sized> SelectedOperationExt<'input> for T {}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    /// An operation that answers only the two methods the generic wrappers
    /// are built from.
    struct Scripted {
        status: Option<SelectedResolutionOperationOutcome<()>>,
        /// Whether the declaration lookup reaches its projection.
        reaches_projection: bool,
        projections_offered: Cell<usize>,
    }

    impl Scripted {
        fn new(status: SelectedResolutionOperationOutcome<()>, reaches_projection: bool) -> Self {
            Self {
                status: Some(status),
                reaches_projection,
                projections_offered: Cell::new(0),
            }
        }
    }

    impl SelectedOperation<'static> for Scripted {
        fn inventory(&self) -> &dyn SelectedMountInventory {
            unimplemented!()
        }
        fn inventory_handle(&self) -> Rc<dyn SelectedMountInventory + 'static> {
            unimplemented!()
        }
        fn context_identities(&self) -> &SelectedContextIdentities {
            unimplemented!()
        }
        fn mount_table(&self) -> &dyn SelectedMountLookup {
            unimplemented!()
        }
        fn empty_contexts(&self, _: &ResolutionCompletion) -> Result<SelectedResolutionContextSet> {
            unimplemented!()
        }
        fn prepare_context(
            &self,
            _: SelectedResolutionContextSet,
            _: &CancellationToken,
            _: &SelectedResolutionContextMetrics,
        ) -> Result<SelectedResolutionContextValidationOutcome> {
            unimplemented!()
        }
        fn collect_blueprint(
            &self,
            _: SelectedResolutionContextInputs,
            _: &CancellationToken,
        ) -> Result<SelectedFactOperationBlueprintConstruction> {
            unimplemented!()
        }
        fn lexical_source(&self) -> Box<dyn BatchResolutionFragmentSource + '_> {
            unimplemented!()
        }
        fn typed_source(&self) -> Box<dyn SelectedTypedFactSource + '_> {
            unimplemented!()
        }
        fn selected_normalized_direct_parents(
            &self,
            _: &CodeUnit,
            _: &CancellationToken,
            _: &ResolutionSession,
        ) -> Result<BoundedResolution<SelectedResolutionOperationOutcome<NormalizedDirectParents>>>
        {
            unimplemented!()
        }
        fn finish_native_status(
            &mut self,
            _: &ResolutionCompletion,
            _: &CancellationToken,
        ) -> Result<SelectedResolutionOperationOutcome<()>> {
            Ok(self.status.take().expect("one finish per script"))
        }
        fn read_selected_receiver_proof(
            &self,
            _: &SelectedReceiverProofQuestion,
            _: &CancellationToken,
        ) -> Result<Option<SelectedReceiverProofAnswer>> {
            unimplemented!()
        }
        fn diagnostic_definitions(
            &self,
            _: &[SemanticId],
            _: &CancellationToken,
        ) -> Result<Option<Vec<SelectedDiagnosticIdentity>>> {
            unimplemented!()
        }
        fn selected_hierarchy_definition(
            &self,
            _: &CodeUnit,
            _: &CancellationToken,
            _: &ResolutionSession,
        ) -> Result<LocatedSemantic> {
            unimplemented!()
        }
        fn selected_hierarchy_definition_units(
            &self,
            _: &[SemanticId],
            _: &CancellationToken,
            _: &ResolutionSession,
        ) -> Result<SelectedNativeDefinitions> {
            unimplemented!()
        }
        fn resolve_native_type_site_bounded(
            self: Box<Self>,
            _: SelectedResolutionContextSet,
            _: &SelectedSemanticLocator,
            _: ReceiverAnalysisBudget,
            _: &CancellationToken,
            _: &mut SelectedResolutionContextMetrics,
        ) -> Result<BoundedResolution<NativeReferenceTypesOutcome>> {
            unimplemented!()
        }
        fn resolve_native_reference_units_bounded_with_import_gap(
            self: Box<Self>,
            _: SelectedResolutionContextSet,
            _: &SelectedSemanticLocator,
            _: ReceiverAnalysisBudget,
            _: &CancellationToken,
            _: &mut SelectedResolutionContextMetrics,
            _: Option<(SemanticId, SemanticId)>,
        ) -> Result<BoundedResolution<NativeReferenceUnitsOutcome>> {
            unimplemented!()
        }
        fn declaration_at_range_bounded_callback(
            &mut self,
            _: &SelectedSemanticLocator,
            _: ReceiverAnalysisBudget,
            cancellation: &CancellationToken,
            project: &mut DeclarationProjection<'_, 'static>,
        ) -> Result<Option<BoundedResolution<SelectedResolutionOperationOutcome<()>>>> {
            if self.reaches_projection {
                self.projections_offered
                    .set(self.projections_offered.get() + 1);
                project(&*self, &[], cancellation, &ResolutionSession::unbounded())?;
            }
            Ok(Some(BoundedResolution::Complete {
                value: SelectedResolutionOperationOutcome::Native(()),
                work: Default::default(),
            }))
        }
        fn root_presence_read_handle(&self) -> JvmRootPresenceReadHandle {
            unimplemented!()
        }
        fn consumed_root_presence(&self) -> ConsumedJvmRootPresence {
            unimplemented!()
        }
        fn file_context_peer_memo_scope(&self) -> Box<dyn OperationScope + '_> {
            unimplemented!()
        }
        fn begin_graph_stage(&self) -> Result<Box<dyn GraphStageReadScope + '_>> {
            unimplemented!()
        }
    }

    #[test]
    fn finish_native_carries_the_value_only_on_a_native_status() {
        let token = CancellationToken::new();
        let mut native = Scripted::new(SelectedResolutionOperationOutcome::Native(()), false);
        assert!(matches!(
            native
                .finish_native("value", &ResolutionCompletion::Complete, &token)
                .unwrap(),
            SelectedResolutionOperationOutcome::Native("value")
        ));
        let mut cancelled = Scripted::new(
            SelectedResolutionOperationOutcome::Cancelled(ResolutionCompletion::Complete),
            false,
        );
        assert!(matches!(
            cancelled
                .finish_native("value", &ResolutionCompletion::Complete, &token)
                .unwrap(),
            SelectedResolutionOperationOutcome::Cancelled(ResolutionCompletion::Complete)
        ));
    }

    #[test]
    fn declaration_wrapper_projects_once_and_falls_back_to_the_cancelled_value() {
        let token = CancellationToken::new();
        let locator = SelectedSemanticLocator::for_declaration_range("go", "a.go", 0, 1);
        let budget = ReceiverAnalysisBudget::default();
        let project = |_: &dyn SelectedOperation<'static>,
                       _: &[SemanticId],
                       _: &CancellationToken,
                       _: &ResolutionSession| Ok("projected");

        // The lookup reached its projection: the value is the projection, and
        // the callback was offered exactly once.
        let mut reached = Scripted::new(SelectedResolutionOperationOutcome::Native(()), true);
        let outcome = reached
            .declaration_at_range_bounded(&locator, budget, &token, project, "cancelled")
            .unwrap()
            .unwrap();
        assert!(matches!(
            outcome,
            BoundedResolution::Complete {
                value: SelectedResolutionOperationOutcome::Native("projected"),
                ..
            }
        ));
        assert_eq!(reached.projections_offered.get(), 1);

        // The lookup stopped before projecting: the caller's cancelled value
        // answers, and the projection never ran.
        let mut stopped = Scripted::new(SelectedResolutionOperationOutcome::Native(()), false);
        let outcome = stopped
            .declaration_at_range_bounded(
                &locator,
                budget,
                &token,
                |_: &dyn SelectedOperation<'static>, _: &[SemanticId], _: &_, _: &_| {
                    panic!("a stopped lookup must not project")
                },
                "cancelled",
            )
            .unwrap()
            .unwrap();
        assert!(matches!(
            outcome,
            BoundedResolution::Complete {
                value: SelectedResolutionOperationOutcome::Native("cancelled"),
                ..
            }
        ));
    }
}
