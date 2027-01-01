//! The shared language stage capability of a selected resolution operation.
//!
//! The graph stages of Go, Rust, JVM and Python all run on the same operation
//! facade plus a handful of language questions that the shared stage kernel
//! asks. [`GraphStageOperation`] carries exactly those questions, so a stage
//! adapter holds `&dyn GraphStageOperation<'input>` and never names the
//! store's concrete operation, its ready state or a connection.
//!
//! The full per-language operation traits (point resolution, hierarchy,
//! reverse routes, summaries) are not declared here; each lands with its
//! language's consumers.
//!
//! Object-safety rewrites of the concrete inherent API:
//!
//! * `rust_crate_keys_for_files` takes a slice instead of an iterator.
//! * `with_rust_forward_crate_scope` is [`GraphStageOperation::enter_rust_forward_crate_scope`]
//!   plus [`GraphStageOperationExt::with_rust_forward_crate_scope`], which
//!   opens the scope, then the caller's frame, then runs, and drops them in
//!   the reverse order.
//! * The Rust and JVM helper tables are erased to
//!   `Box<dyn GraphStageHelperTables>`.

use super::native::SelectedNativeDefinitions;
use super::{OperationScope, SelectedOperation};
use crate::graph_stage::{GraphFileSkipReason, GraphStageHelperTables};
use crate::resolution::go_external_authority::GoSelectedExternalImport;
use crate::resolution::snapshot_api::{
    SelectedFactResolutionBlueprintApi, SelectedFactResolutionBlueprintHandle,
};
use crate::resolution::{
    BatchResolutionFragmentSource, BindingFragmentId, BindingNodeId, FactReferenceBatchAnswer,
    FactReferenceSiteMetadata, FactResolutionBatchSummary, PartialPathId, ResolutionCompletion,
    ResolutionIdentityTranslation, ResolutionIncompleteReason, ResolutionLookupSemanticRecipe,
    SelectedResolutionContextInputs, SelectedResolutionContextSet, SelectedResolutionMountOrdinal,
    SelectedSemanticProvenance, SelectedTypedFactSource, SemanticId, StackVariableId,
    worker_answer::WorkerAnswer,
};
use brokk_bifrost_core::CancellationToken;
use brokk_bifrost_core::analyzer::structural::resolution::BoundaryStatus;
use brokk_bifrost_core::analyzer::usages::resolution_session::ResolutionSession;
use brokk_bifrost_core::analyzer::{CodeUnit, Language, ProjectFile};
use brokk_bifrost_core::hash::{HashMap, HashSet};
use brokk_bifrost_store_api::error::Result;
use brokk_bifrost_store_api::go_package_context::GoContextIdentity;
use brokk_bifrost_store_api::selection::SelectedResolutionOperationOutcome;
use std::any::Any;
use std::path::Path;

#[doc(hidden)]
pub use crate::operation::python::PythonSelectedEnvironment;

/// One selected Go package instance and source role: the unit of a Go graph
/// stage.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[doc(hidden)]
pub struct GoPackageStageUnit {
    #[doc(hidden)]
    pub context_id: i64,
    #[doc(hidden)]
    pub package_id: i64,
    #[doc(hidden)]
    pub world: Option<crate::resolution::go_external_authority::GoBuildWorld>,
    #[doc(hidden)]
    pub source_role: String,
}

/// The demand inputs the prepared contexts of one Go unit's files contribute.
#[derive(Clone)]
#[doc(hidden)]
pub struct GoDemandContext {
    #[doc(hidden)]
    pub context_id: i64,
    #[doc(hidden)]
    pub world: Option<crate::resolution::go_external_authority::GoBuildWorld>,
    #[doc(hidden)]
    pub caller_package_id: Option<i64>,
    #[doc(hidden)]
    pub import_packages: HashMap<(SelectedResolutionMountOrdinal, SemanticId), i64>,
    #[doc(hidden)]
    pub context_completions: HashMap<SelectedResolutionMountOrdinal, ResolutionCompletion>,
    /// File-local binder names, distinct from whether providers are complete.
    #[doc(hidden)]
    pub import_name_completions: HashMap<SelectedResolutionMountOrdinal, ResolutionCompletion>,
    #[doc(hidden)]
    /// External binder authority, including source-less GoTool packages.
    pub modeled_imports:
        HashMap<(SelectedResolutionMountOrdinal, SemanticId), GoSelectedExternalImport>,
}

impl GoDemandContext {
    #[doc(hidden)]
    pub fn merge(&mut self, other: Self) {
        assert_eq!(
            self.context_id, other.context_id,
            "one selected Go operation uses one publication context"
        );
        assert_eq!(
            self.world, other.world,
            "Go demands must share one build world"
        );
        assert_eq!(
            self.caller_package_id, other.caller_package_id,
            "Go demands must share one package instance"
        );
        for (key, package) in other.import_packages {
            if let Some(previous) = self.import_packages.insert(key, package) {
                assert_eq!(
                    previous, package,
                    "one selected Go import binding has one package provider"
                );
            }
        }
        for (key, provider) in other.modeled_imports {
            if let Some(previous) = self.modeled_imports.insert(key, provider.clone()) {
                assert_eq!(
                    previous, provider,
                    "one selected Go import has one model provider"
                );
            }
        }
        for (mount, completion) in other.context_completions {
            if let Some(previous) = self.context_completions.insert(mount, completion.clone()) {
                assert_eq!(
                    previous, completion,
                    "one selected Go caller mount has one prepared context completion"
                );
            }
        }
        for (mount, completion) in other.import_name_completions {
            if let Some(previous) = self
                .import_name_completions
                .insert(mount, completion.clone())
            {
                assert_eq!(
                    previous, completion,
                    "one Go file has one import-name inventory"
                );
            }
        }
    }
}

/// Inputs for one caller file's shared Go forward operation.
#[doc(hidden)]
pub struct GoForwardOperationContext<'a> {
    #[doc(hidden)]
    pub blueprint: &'a dyn SelectedFactResolutionBlueprintApi,
    #[doc(hidden)]
    pub demand: GoDemandContext,
    #[doc(hidden)]
    pub caller_path: &'a str,
    #[doc(hidden)]
    pub lexical: &'a dyn BatchResolutionFragmentSource,
    #[doc(hidden)]
    pub typed: &'a dyn SelectedTypedFactSource,
    #[doc(hidden)]
    pub cancellation: &'a CancellationToken,
    #[doc(hidden)]
    pub session: &'a ResolutionSession,
}

/// The file-local context a Go graph stage needs from one caller file.
#[doc(hidden)]
pub enum GoGraphFileContext {
    Ready {
        context: Box<SelectedResolutionContextSet>,
        demand: Box<GoDemandContext>,
    },
    Unavailable,
    Cancelled,
}

/// A coverage or closure gap one JVM import context attaches to a reference.
#[derive(Clone, Debug, PartialEq, Eq)]
#[doc(hidden)]
pub struct JvmImportContextGap {
    #[doc(hidden)]
    pub source_token: SemanticId,
    #[doc(hidden)]
    pub source_reference: Option<SemanticId>,
    #[doc(hidden)]
    pub lookup: ResolutionLookupSemanticRecipe,
    #[doc(hidden)]
    pub reason: SemanticId,
    #[doc(hidden)]
    pub kind: &'static str,
    #[doc(hidden)]
    pub owner: Option<String>,
    #[doc(hidden)]
    pub boundary_status: Option<BoundaryStatus>,
    #[doc(hidden)]
    pub nominal_type_identity: Option<SemanticId>,
    #[doc(hidden)]
    pub external_member_targets: Vec<SemanticId>,
    #[doc(hidden)]
    pub pack_completion: ResolutionCompletion,
    #[doc(hidden)]
    pub suppress_if_same_package_candidate: bool,
}

/// Inputs for one caller file's shared JVM forward operation.
#[doc(hidden)]
pub struct JvmForwardOperationContext<'a> {
    pub storage_language: &'a str,
    pub blueprint: &'a dyn SelectedFactResolutionBlueprintApi,
    pub caller_path: &'a str,
    pub import_gaps: &'a [JvmImportContextGap],
    pub lexical: &'a dyn BatchResolutionFragmentSource,
    pub typed: &'a dyn SelectedTypedFactSource,
    pub cancellation: &'a CancellationToken,
    pub session: &'a ResolutionSession,
}

/// The file-local context a JVM graph stage needs from one caller file.
#[doc(hidden)]
pub enum JvmGraphFileContext {
    Ready {
        context: Box<SelectedResolutionContextSet>,
        scoped_gaps: Vec<JvmImportContextGap>,
    },
    Unavailable,
    Cancelled,
}

/// What a Rust graph stage's projection answers for one definition.
#[doc(hidden)]
pub enum RustGraphDefinition {
    Unit(CodeUnit),
    /// A definition the graph cannot draw: a lexical binding, a language
    /// universe entry or an item without a unit. The graph's nodes are
    /// `CodeUnit`s, so this is no failure of the request.
    OutOfGraph,
    /// A definition with no source projection, or with several placements of
    /// which the unit cannot select one. It is a hole in the answer that the
    /// request must report.
    Unprojected,
}

/// Everything a graph stage adapter asks of its operation.
#[doc(hidden)]
pub trait GraphStageOperation<'input>: SelectedOperation<'input> {
    /// Collect the blueprint of a validated context, then register it. `None`
    /// reports cancellation.
    fn publish_graph_context(
        &self,
        context: SelectedResolutionContextInputs,
        cancellation: &CancellationToken,
        session: &ResolutionSession,
    ) -> Result<Option<SelectedFactResolutionBlueprintHandle>>;

    /// [`GraphStageOperation::publish_graph_context`] through the JVM
    /// context-blueprint projection memo.
    fn publish_jvm_graph_context(
        &self,
        context: SelectedResolutionContextInputs,
        cancellation: &CancellationToken,
        session: &ResolutionSession,
    ) -> Result<Option<SelectedFactResolutionBlueprintHandle>>;

    /// The operation's lexical source, restricted to `fragments` where the
    /// default forward seed enumeration is concerned.
    fn forward_lexical_source<'a>(
        &'a self,
        fragments: &'a HashSet<BindingFragmentId>,
    ) -> Box<dyn BatchResolutionFragmentSource + 'a>;

    /// [`GraphStageOperation::forward_lexical_source`], restricted further to
    /// references that start in one of `starts`: sorted, disjoint byte ranges.
    /// A reference without a source site is kept, because no range can rule it
    /// out. Only seed enumeration is restricted, never dependency lookup.
    fn forward_lexical_source_for_starts<'a>(
        &'a self,
        fragments: &'a HashSet<BindingFragmentId>,
        starts: &'a [std::ops::Range<usize>],
    ) -> Box<dyn BatchResolutionFragmentSource + 'a>;

    fn reference_projection_facts(
        &self,
        batch: &FactReferenceBatchAnswer,
        cancellation: &CancellationToken,
    ) -> Result<Vec<(SemanticId, String, FactReferenceSiteMetadata)>>;

    fn binding_declaration_projection_facts(
        &self,
        batch: &FactReferenceBatchAnswer,
        cancellation: &CancellationToken,
    ) -> Result<Vec<(SemanticId, SemanticId)>>;

    /// The full selected provenance of each definition, in order. `None`
    /// reports cancellation.
    fn semantic_provenances(
        &self,
        definitions: &[SemanticId],
        cancellation: &CancellationToken,
    ) -> Result<Option<Vec<SelectedSemanticProvenance>>>;

    fn project_native_definition_units(
        &self,
        definitions: &[SemanticId],
        cancellation: &CancellationToken,
        session: &ResolutionSession,
    ) -> Result<SelectedNativeDefinitions>;

    /// The store-owned execution of independent worker operations.
    fn graph_stage_workers(&self) -> Box<dyn GraphStageWorkers + '_>;

    /// The file-context peer memo of one unit, with its hit count.
    fn file_context_graph_stage_tables(&self) -> Box<dyn GraphStageHelperTables + '_>;

    fn initialize_go_base_profile(&self, base: &[u8; 32]);

    fn go_context_for_file(&self, base: &[u8; 32], path: &str)
    -> Result<Option<GoContextIdentity>>;

    fn go_package_stage_unit_for_path(
        &self,
        context_id: i64,
        path: &str,
        cancellation: &CancellationToken,
    ) -> Result<Option<GoPackageStageUnit>>;

    fn go_graph_file_exclusion_for_domain(
        &self,
        base: &[u8; 32],
        path: &str,
        placement_context: Option<i64>,
        module_dir: Option<&Path>,
        module_path: Option<&str>,
        cancellation: &CancellationToken,
    ) -> Result<GraphFileSkipReason>;

    fn go_graph_file_context(
        &self,
        context_id: i64,
        path: &str,
        source_role: &str,
        cancellation: &CancellationToken,
    ) -> Result<GoGraphFileContext>;

    fn bound_go_context_publications(&self) -> Vec<GoContextIdentity>;

    fn stage_go_reference_batches(
        &self,
        context: GoForwardOperationContext<'_>,
        maximum_batch_size: usize,
        stager: &mut dyn FnMut(&FactReferenceBatchAnswer) -> Result<()>,
    ) -> Result<FactResolutionBatchSummary>;

    fn jvm_graph_stage_tables(&self) -> Box<dyn GraphStageHelperTables + '_>;

    fn jvm_graph_file_context(
        &self,
        source_language: Language,
        caller_path: &str,
        cancellation: &CancellationToken,
    ) -> Result<JvmGraphFileContext>;

    fn stage_jvm_reference_batches(
        &self,
        context: JvmForwardOperationContext<'_>,
        maximum_batch_size: usize,
        sink: &mut dyn FnMut(&FactReferenceBatchAnswer) -> Result<()>,
    ) -> Result<FactResolutionBatchSummary>;

    #[allow(clippy::too_many_arguments)]
    fn stage_python_reference_batches(
        &self,
        environment: &PythonSelectedEnvironment,
        blueprint: &dyn SelectedFactResolutionBlueprintApi,
        fragments: &HashSet<BindingFragmentId>,
        session: &ResolutionSession,
        cancellation: &CancellationToken,
        maximum_batch_size: usize,
        sink: &mut dyn FnMut(&FactReferenceBatchAnswer) -> Result<()>,
    ) -> Result<FactResolutionBatchSummary>;

    fn rust_crate_keys_for_files(
        &self,
        files: &[&Path],
        cancellation: &CancellationToken,
    ) -> Result<Vec<[u8; 32]>>;

    fn rust_crate_member_paths(
        &self,
        crate_key: [u8; 32],
        cancellation: &CancellationToken,
    ) -> Result<Vec<String>>;

    fn rust_graph_stage_tables(&self) -> Box<dyn GraphStageHelperTables + '_>;

    fn prepare_rust_unit_macro_overlay_and_context(
        &self,
        crate_keys: Vec<[u8; 32]>,
        files: &[ProjectFile],
        cancellation: &CancellationToken,
    ) -> Result<SelectedResolutionOperationOutcome<SelectedResolutionContextSet>>;

    /// Narrow the forward scope to `crate_keys` until the returned scope drops.
    fn enter_rust_forward_crate_scope(
        &self,
        crate_keys: &[[u8; 32]],
        cancellation: &CancellationToken,
    ) -> Result<Box<dyn OperationScope + '_>>;

    /// One answer for each requested definition, for a unit that stages
    /// `crate_keys`. `None` reports cancellation.
    fn project_rust_graph_definitions(
        &self,
        crate_keys: &[[u8; 32]],
        definitions: &[SemanticId],
        cancellation: &CancellationToken,
        session: &ResolutionSession,
    ) -> Result<Option<Vec<(SemanticId, RustGraphDefinition)>>>;

    #[allow(clippy::too_many_arguments)]
    fn stage_rust_workspace_reference_batches(
        &self,
        crate_keys: &[[u8; 32]],
        blueprint: &dyn SelectedFactResolutionBlueprintApi,
        lexical: &dyn BatchResolutionFragmentSource,
        typed: &dyn SelectedTypedFactSource,
        cancellation: &CancellationToken,
        maximum_batch_size: usize,
        sink: &mut dyn FnMut(&FactReferenceBatchAnswer) -> Result<()>,
    ) -> Result<FactResolutionBatchSummary>;
}

/// The generic forms the object-safe [`GraphStageOperation`] cannot declare.
#[doc(hidden)]
pub trait GraphStageOperationExt<'input>: GraphStageOperation<'input> {
    /// Run `run` inside the crate scope and the frame `frame` opens within it.
    /// The frame drops before the scope, including on unwind.
    fn with_rust_forward_crate_scope<T, Frame>(
        &self,
        crate_keys: &[[u8; 32]],
        cancellation: &CancellationToken,
        frame: impl FnOnce(&Self) -> Result<Frame>,
        run: impl FnOnce() -> Result<T>,
    ) -> Result<T> {
        // Declared after the scope, so it drops first.
        let _scope = self.enter_rust_forward_crate_scope(crate_keys, cancellation)?;
        let _frame = frame(self)?;
        run()
    }
}

impl<'input, T: GraphStageOperation<'input> + ?Sized> GraphStageOperationExt<'input> for T {}

/// The independent worker operations of one graph request.
///
/// The store opens each worker's own reader from the request's captured
/// authority, runs the items on a bounded pool, and hands every answer back
/// with its runtime aliases re-interned by the owner. The generic driver
/// ([`crate::graph_stage::run_graph_stages`]) keeps the typed adapter and its
/// payloads on its own side of this seam: they cross it as
/// [`ErasedWorkerAnswer`]s.
#[doc(hidden)]
pub trait GraphStageWorkers {
    /// Run item `index` of the request on `worker`, a long-lived reader of its
    /// own. `dispatch_order` is a permutation of `0..item_count`. Returned
    /// final statuses follow item order. `consume` runs on the calling thread
    /// and receives each Native payload once, in item order, while workers are
    /// still running. A payload is re-interned into the owner's identities when
    /// it is taken, so a consumer that drops a delivery pays nothing for it. Delivery is provisional: reader finalization can replace
    /// already delivered slots with failures, so the caller checks every final
    /// status before publishing accumulated output. Delivery stops at the
    /// first unsuccessful slot or consumer error. A worker retires on its
    /// first non-Native item outcome and fills its other slots with that
    /// outcome; slots never dispatched before the shared deadline or
    /// cancellation stay empty.
    #[allow(clippy::too_many_arguments, clippy::type_complexity)]
    fn schedule(
        &self,
        item_count: usize,
        dispatch_order: &[usize],
        worker_count: usize,
        cancellation: &CancellationToken,
        work: &(
             dyn for<'worker> Fn(
            &dyn GraphStageOperation<'worker>,
            usize,
        )
            -> Result<SelectedResolutionOperationOutcome<ErasedWorkerAnswer>>
                 + Sync
         ),
        consume: &mut dyn FnMut(usize, DeliveredAnswer<'_>) -> Result<()>,
    ) -> Result<Vec<Option<Result<SelectedResolutionOperationOutcome<()>>>>>;

    /// The target bytes of one chunk, given the equal-share target the driver
    /// computed. A test backend can force one chunk per file.
    fn chunk_target_bytes(&self, computed: u64) -> u64 {
        computed
    }

    /// One unit was split into more than one chunk. Observed by tests.
    fn note_chunked_unit(&self) {}
}

/// One worker answer, delivered to the owner. Calling it re-interns the
/// answer's runtime aliases into the owner's identities.
#[doc(hidden)]
pub type DeliveredAnswer<'a> = Box<dyn FnOnce() -> Result<ErasedWorkerAnswer> + 'a>;

/// A worker answer of any type, carried across the object-safe worker seam.
#[doc(hidden)]
pub struct ErasedWorkerAnswer(Box<dyn DynWorkerAnswer>);

trait DynWorkerAnswer: Send {
    fn translate_boxed(
        self: Box<Self>,
        translation: &dyn ResolutionIdentityTranslation,
    ) -> Box<dyn DynWorkerAnswer>;

    fn into_any(self: Box<Self>) -> Box<dyn Any>;
}

impl<A: WorkerAnswer + 'static> DynWorkerAnswer for A {
    fn translate_boxed(
        self: Box<Self>,
        translation: &dyn ResolutionIdentityTranslation,
    ) -> Box<dyn DynWorkerAnswer> {
        Box::new((*self).translate(&Forward(translation)))
    }

    fn into_any(self: Box<Self>) -> Box<dyn Any> {
        self
    }
}

/// Lends a translation, sized or not, to a generic walk.
struct Forward<'a, T: ?Sized>(&'a T);

impl<T: ResolutionIdentityTranslation + ?Sized> ResolutionIdentityTranslation for Forward<'_, T> {
    fn semantic(&self, semantic: SemanticId) -> SemanticId {
        self.0.semantic(semantic)
    }

    fn node(&self, node: BindingNodeId) -> BindingNodeId {
        self.0.node(node)
    }

    fn path(&self, path: PartialPathId) -> PartialPathId {
        self.0.path(path)
    }

    fn stack_variable(&self, variable: StackVariableId) -> StackVariableId {
        self.0.stack_variable(variable)
    }

    fn fragment(&self, fragment: BindingFragmentId) -> BindingFragmentId {
        self.0.fragment(fragment)
    }

    fn operation_local_reason(
        &self,
        reason: &ResolutionIncompleteReason,
    ) -> ResolutionIncompleteReason {
        self.0.operation_local_reason(reason)
    }
}

impl ErasedWorkerAnswer {
    pub fn new<A: WorkerAnswer + 'static>(answer: A) -> Self {
        Self(Box::new(answer))
    }

    /// The answer, which must be of the type that was erased.
    pub fn into_inner<A: 'static>(self) -> A {
        *self
            .0
            .into_any()
            .downcast::<A>()
            .expect("a worker answer is read back as the type it was erased from")
    }
}

impl WorkerAnswer for ErasedWorkerAnswer {
    fn translate(self, translation: &impl ResolutionIdentityTranslation) -> Self {
        Self(self.0.translate_boxed(&Forward(translation)))
    }
}
